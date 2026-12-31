package ai

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/netguard"
)

// EgressError carries a stable machine-readable code for Provider policy
// failures without exposing credentials.
type EgressError struct {
	Code    string
	Message string
}

func (e *EgressError) Error() string { return e.Message }

// NormalizeEgressClass treats missing/unknown values as external; only an
// explicit "internal" declaration (set by an administrator) is internal.
func NormalizeEgressClass(v string) string {
	if strings.EqualFold(strings.TrimSpace(v), "internal") {
		return "internal"
	}
	return "external"
}

// ValidateBaseURL parses and normalizes a Provider base URL. Only http/https
// without embedded credentials is accepted; query/fragment are rejected so the
// configured origin/path is the only outbound target.
func ValidateBaseURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("base_url 不能为空")
	}
	if len(raw) > 2048 {
		return "", errors.New("base_url 过长")
	}
	if strings.ContainsAny(raw, "\r\n\t ") {
		return "", errors.New("base_url 包含非法空白字符")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("base_url 格式不正确")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("base_url 仅支持 http 或 https")
	}
	if u.User != nil {
		return "", errors.New("base_url 不允许包含用户信息（userinfo）")
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", errors.New("base_url 缺少主机名")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("base_url 不允许包含查询参数或片段")
	}
	if u.Opaque != "" {
		return "", errors.New("base_url 格式不正确")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	normalized := u.String()
	normalized = strings.TrimRight(normalized, "/")
	if normalized == "" {
		return "", errors.New("base_url 格式不正确")
	}
	return normalized, nil
}

func forbiddenMetadataHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	switch h {
	case "metadata", "metadata.google.internal", "metadata.goog", "instance-data",
		"instance-data.ec2.internal", "metadata.azure.com", "metadata.azure.internal":
		return true
	}
	if strings.HasSuffix(h, ".metadata.google.internal") {
		return true
	}
	return false
}

// IsForbiddenInternalIP blocks link-local, metadata and other special-purpose
// destinations for internal Providers. Private and loopback addresses are
// allowed because the administrator explicitly declared this Provider as an
// internal/local Ollama-style endpoint.
func IsForbiddenInternalIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	blocked := []net.IP{
		net.ParseIP("169.254.169.254"),
		net.ParseIP("169.254.170.2"),
		net.ParseIP("100.100.100.200"),
		net.ParseIP("192.0.0.192"),
		net.ParseIP("fd00:ec2::254"),
	}
	for _, b := range blocked {
		if b != nil && ip.Equal(b) {
			return true
		}
	}
	return false
}

func validateInternalHostLiteral(host string) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return errors.New("主机名不能为空")
	}
	if forbiddenMetadataHost(host) {
		return errors.New("internal Provider 不允许指向元数据服务地址")
	}
	if ip := net.ParseIP(host); ip != nil {
		if IsForbiddenInternalIP(ip) {
			return errors.New("internal Provider 不允许链路本地、元数据或特殊用途地址")
		}
	}
	return nil
}

func resolveInternalHost(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if IsForbiddenInternalIP(ip) {
			return nil, errors.New("internal Provider 不允许链路本地、元数据或特殊用途地址")
		}
		return []net.IP{ip}, nil
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(lookupCtx, host)
	if err != nil {
		return nil, fmt.Errorf("无法解析内部 Provider 地址 %s", host)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("内部 Provider 地址 %s 未解析到任何 IP", host)
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		if IsForbiddenInternalIP(a.IP) {
			return nil, errors.New("internal Provider 解析到链路本地、元数据或特殊用途地址")
		}
		ips = append(ips, a.IP)
	}
	return ips, nil
}

// ValidateInternalURL validates an internal Provider base URL, resolving
// hostnames to ensure none resolve to link-local/metadata destinations.
func ValidateInternalURL(ctx context.Context, raw string) (string, error) {
	normalized, err := ValidateBaseURL(raw)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(normalized)
	if err != nil {
		return "", errors.New("base_url 格式不正确")
	}
	if err := validateInternalHostLiteral(u.Hostname()); err != nil {
		return "", err
	}
	if _, err := resolveInternalHost(ctx, u.Hostname()); err != nil {
		return "", err
	}
	return normalized, nil
}

func validateSavedInternalURL(raw string) error {
	normalized, err := ValidateBaseURL(raw)
	if err != nil {
		return err
	}
	u, err := url.Parse(normalized)
	if err != nil {
		return errors.New("base_url 格式不正确")
	}
	return validateInternalHostLiteral(u.Hostname())
}

// ValidateProviderEndpoint applies egress-class policy and URL validation. It
// is used both before saving and before every outbound request/test.
func ValidateProviderEndpoint(ctx context.Context, settings Settings, p Provider) (string, error) {
	normalized, err := ValidateBaseURL(p.BaseURL)
	if err != nil {
		return "", &EgressError{Code: "invalid_provider_url", Message: err.Error()}
	}
	egress := NormalizeEgressClass(p.EgressClass)
	if egress == "internal" {
		if _, err := ValidateInternalURL(ctx, normalized); err != nil {
			return "", &EgressError{Code: "egress_blocked", Message: err.Error()}
		}
		return normalized, nil
	}
	if !settings.ExternalEgressEnabled {
		return "", &EgressError{Code: "external_egress_disabled", Message: "外部出网默认关闭，请先在 AI 设置中开启 external_egress_enabled"}
	}
	if _, err := netguard.ValidateURL(ctx, normalized, nil); err != nil {
		return "", &EgressError{Code: "egress_blocked", Message: "外部 Provider 地址未通过出网校验：" + err.Error()}
	}
	return normalized, nil
}

// sameHostRedirect rejects redirects to a different host authority (hostname
// and port). It compares the URL Host field rather than only Hostname so a
// redirect to another port on the same machine is not followed.
func sameHostRedirect(baseHost string) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if req.URL.User != nil {
			return errors.New("redirect with userinfo is not allowed")
		}
		if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
			return errors.New("redirect scheme is not allowed")
		}
		if !strings.EqualFold(req.URL.Host, baseHost) {
			return errors.New("redirect to a different host is not allowed")
		}
		return nil
	}
}

func newInternalHTTPClient(timeout time.Duration, baseHost string) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          10,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: timeout,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			ips, err := resolveInternalHost(ctx, host)
			if err != nil {
				return nil, err
			}
			var lastErr error
			for _, ip := range ips {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			if lastErr == nil {
				lastErr = errors.New("无法连接 internal Provider")
			}
			return nil, lastErr
		},
	}
	same := sameHostRedirect(baseHost)
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if err := same(req, via); err != nil {
				return err
			}
			// Re-check the resolved address on every redirect (the transport
			// dialer also enforces this immediately before connecting).
			_, err := resolveInternalHost(req.Context(), req.URL.Hostname())
			return err
		},
	}
}

// NewProviderHTTPClient builds an outbound HTTP client strictly bound to the
// configured Provider base URL. Environment proxies are always disabled and
// redirects to a different host are rejected.
func NewProviderHTTPClient(ctx context.Context, settings Settings, p Provider, timeout time.Duration) (*http.Client, string, error) {
	normalized, err := ValidateProviderEndpoint(ctx, settings, p)
	if err != nil {
		return nil, "", err
	}
	u, err := url.Parse(normalized)
	if err != nil {
		return nil, "", &EgressError{Code: "invalid_provider_url", Message: "base_url 格式不正确"}
	}
	if NormalizeEgressClass(p.EgressClass) == "internal" {
		return newInternalHTTPClient(timeout, u.Host), normalized, nil
	}
	client := netguard.NewHTTPClient(timeout, nil)
	client.Timeout = timeout
	baseHost := u.Host
	baseValidateRedirect := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := sameHostRedirect(baseHost)(req, via); err != nil {
			return err
		}
		if baseValidateRedirect != nil {
			return baseValidateRedirect(req, via)
		}
		_, err := netguard.ValidateURL(req.Context(), req.URL.String(), nil)
		return err
	}
	return client, normalized, nil
}

// ---------- OpenAI-compatible client ----------

type apiToolFunction struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

type apiToolCall struct {
	ID       string          `json:"id"`
	Type     string          `json:"type"`
	Function apiToolFunction `json:"function"`
}

type apiMessage struct {
	Role       string        `json:"role"`
	Content    string        `json:"content"`
	ToolCalls  []apiToolCall `json:"tool_calls,omitempty"`
	ToolCallID string        `json:"tool_call_id,omitempty"`
}

type apiToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters"`
}

type apiTool struct {
	Type     string     `json:"type"`
	Function apiToolDef `json:"function"`
}

type TokenUsage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	TotalTokens      int `json:"total_tokens"`
}

type AssembledToolCall struct {
	Index     int
	ID        string
	Type      string
	Name      string
	Arguments string
}

type chatResult struct {
	Content      string
	ToolCalls    []AssembledToolCall
	Usage        *TokenUsage
	FinishReason string
	Model        string
}

type upstreamError struct {
	StatusCode int
	Code       string
	Message    string
	Detail     string
	Retryable  bool
}

func (e *upstreamError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return e.Code
}

type chatRequest struct {
	Model      string       `json:"model"`
	Messages   []apiMessage `json:"messages"`
	Tools      []apiTool    `json:"tools,omitempty"`
	ToolChoice string       `json:"tool_choice,omitempty"`
	Stream     bool         `json:"stream"`
	MaxTokens  int          `json:"max_tokens,omitempty"`
}

type deltaToolFunction struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

type deltaToolCall struct {
	Index    int               `json:"index"`
	ID       string            `json:"id"`
	Type     string            `json:"type"`
	Function deltaToolFunction `json:"function"`
}

type chatChunk struct {
	ID      string `json:"id"`
	Model   string `json:"model"`
	Choices []struct {
		Index int `json:"index"`
		Delta struct {
			Content   *string         `json:"content"`
			ToolCalls []deltaToolCall `json:"tool_calls"`
		} `json:"delta"`
		Message struct {
			Content   string          `json:"content"`
			ToolCalls []deltaToolCall `json:"tool_calls"`
		} `json:"message"`
		FinishReason *string `json:"finish_reason"`
	} `json:"choices"`
	Usage *TokenUsage `json:"usage"`
	Error *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
		Code    any    `json:"code"`
	} `json:"error"`
}

type toolCallAccumulator struct {
	id        string
	typ       string
	name      string
	arguments strings.Builder
}

func accumulateToolCalls(accs map[int]*toolCallAccumulator, calls []deltaToolCall) {
	for i, tc := range calls {
		idx := tc.Index
		if idx == 0 && len(calls) > 1 && i > 0 && tc.Index == 0 {
			// Some compatible servers omit index; keep each array position
			// distinct when multiple calls arrive together.
			idx = i
		}
		acc := accs[idx]
		if acc == nil {
			acc = &toolCallAccumulator{}
			accs[idx] = acc
		}
		if tc.ID != "" {
			acc.id = tc.ID
		}
		if tc.Type != "" {
			acc.typ = tc.Type
		}
		if tc.Function.Name != "" {
			if acc.name == "" {
				acc.name = tc.Function.Name
			} else if acc.name != tc.Function.Name && !strings.HasSuffix(acc.name, tc.Function.Name) {
				acc.name += tc.Function.Name
			}
		}
		if tc.Function.Arguments != "" {
			acc.arguments.WriteString(tc.Function.Arguments)
		}
	}
}

func assembledToolCalls(accs map[int]*toolCallAccumulator) []AssembledToolCall {
	indices := make([]int, 0, len(accs))
	for idx := range accs {
		indices = append(indices, idx)
	}
	sort.Ints(indices)
	out := make([]AssembledToolCall, 0, len(indices))
	for _, idx := range indices {
		acc := accs[idx]
		typ := acc.typ
		if typ == "" {
			typ = "function"
		}
		out = append(out, AssembledToolCall{Index: idx, ID: acc.id, Type: typ, Name: acc.name, Arguments: acc.arguments.String()})
	}
	return out
}

func isTimeoutError(err error, ctx context.Context) bool {
	return errors.Is(err, context.DeadlineExceeded) || (ctx != nil && errors.Is(ctx.Err(), context.DeadlineExceeded))
}

// streamChatOnce performs one streaming HTTP call and parses OpenAI-compatible
// SSE chunks. emitted reports whether any content delta was delivered to the
// caller; retries are only allowed when nothing was emitted.
func streamChatOnce(
	ctx context.Context,
	client *http.Client,
	endpoint string,
	apiKey string,
	model string,
	messages []apiMessage,
	tools []apiTool,
	timeout time.Duration,
	onDelta func(string) error,
) (chatResult, bool, error) {
	res := chatResult{}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	body := chatRequest{Model: model, Messages: messages, Tools: tools, Stream: true}
	if len(tools) > 0 {
		body.ToolChoice = "auto"
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return res, false, &upstreamError{Code: "request_encode_failed", Message: "模型请求构造失败"}
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint+"/chat/completions", bytes.NewReader(payload))
	if err != nil {
		return res, false, &upstreamError{Code: "request_build_failed", Message: "模型请求构造失败"}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return res, false, ctx.Err()
		}
		msg := RedactValue(err.Error(), apiKey)
		code := "network_error"
		retryable := true
		if isTimeoutError(err, reqCtx) || errors.Is(err, context.DeadlineExceeded) {
			code = "timeout"
			retryable = false
			msg = "模型服务请求超时"
		} else if errors.Is(err, context.Canceled) {
			return res, false, ctx.Err()
		}
		return res, false, &upstreamError{Code: code, Message: msg, Retryable: retryable}
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		detail := truncateRunesEllipsis(RedactValue(strings.TrimSpace(string(raw)), apiKey), 300)
		return res, false, &upstreamError{
			StatusCode: resp.StatusCode,
			Code:       "upstream_http_error",
			Message:    fmt.Sprintf("模型服务请求失败（HTTP %d）", resp.StatusCode),
			Detail:     detail,
			Retryable:  resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500,
		}
	}

	emitted := false
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "application/json") {
		var whole chatChunk
		if err := json.NewDecoder(io.LimitReader(resp.Body, 8*1024*1024)).Decode(&whole); err != nil {
			return res, false, &upstreamError{Code: "invalid_response", Message: "模型服务返回无法解析的响应"}
		}
		if whole.Error != nil {
			return res, false, &upstreamError{Code: "provider_error", Message: "模型服务返回错误：" + truncateRunesEllipsis(RedactValue(whole.Error.Message, apiKey), 200)}
		}
		if whole.Model != "" {
			res.Model = whole.Model
		}
		if whole.Usage != nil {
			u := *whole.Usage
			res.Usage = &u
		}
		accs := map[int]*toolCallAccumulator{}
		for _, ch := range whole.Choices {
			text := ch.Message.Content
			if text == "" && ch.Delta.Content != nil {
				text = *ch.Delta.Content
			}
			if text != "" {
				res.Content += text
				if onDelta != nil {
					emitted = true
					if err := onDelta(text); err != nil {
						return res, emitted, err
					}
				}
			}
			accumulateToolCalls(accs, ch.Message.ToolCalls)
			accumulateToolCalls(accs, ch.Delta.ToolCalls)
			if ch.FinishReason != nil {
				res.FinishReason = *ch.FinishReason
			}
		}
		res.ToolCalls = assembledToolCalls(accs)
		return res, emitted, nil
	}

	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	accs := map[int]*toolCallAccumulator{}
	var dataLines []string
	streamDone := false
	var streamErr error

	processData := func(data string) error {
		data = strings.TrimSpace(data)
		if data == "" {
			return nil
		}
		if data == "[DONE]" {
			streamDone = true
			return nil
		}
		var chunk chatChunk
		if err := json.Unmarshal([]byte(data), &chunk); err != nil {
			// Ignore non-JSON keepalive/comment payloads from some gateways.
			return nil
		}
		if chunk.Error != nil {
			return &upstreamError{Code: "provider_error", Message: "模型服务返回错误：" + truncateRunesEllipsis(RedactValue(chunk.Error.Message, apiKey), 200)}
		}
		if chunk.Model != "" {
			res.Model = chunk.Model
		}
		if chunk.Usage != nil {
			u := *chunk.Usage
			res.Usage = &u
		}
		for _, ch := range chunk.Choices {
			if ch.Delta.Content != nil && *ch.Delta.Content != "" {
				text := *ch.Delta.Content
				res.Content += text
				if onDelta != nil {
					emitted = true
					if err := onDelta(text); err != nil {
						return err
					}
				}
			}
			if len(ch.Delta.ToolCalls) > 0 {
				accumulateToolCalls(accs, ch.Delta.ToolCalls)
			}
			if len(ch.Message.ToolCalls) > 0 {
				// Rare non-streaming style chunk inside an SSE stream.
				for i := range ch.Message.ToolCalls {
					if ch.Message.ToolCalls[i].Index == 0 {
						ch.Message.ToolCalls[i].Index = i
					}
				}
				accumulateToolCalls(accs, ch.Message.ToolCalls)
			}
			if ch.Message.Content != "" && (ch.Delta.Content == nil || *ch.Delta.Content == "") {
				res.Content += ch.Message.Content
				if onDelta != nil {
					emitted = true
					if err := onDelta(ch.Message.Content); err != nil {
						return err
					}
				}
			}
			if ch.FinishReason != nil {
				res.FinishReason = *ch.FinishReason
			}
		}
		return nil
	}

	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		if line == "" {
			if len(dataLines) > 0 {
				if err := processData(strings.Join(dataLines, "\n")); err != nil {
					if isContextErr(err) {
						return res, emitted, err
					}
					streamErr = err
					break
				}
				dataLines = nil
			}
			if streamDone {
				break
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "data:") {
			v := strings.TrimPrefix(line, "data:")
			v = strings.TrimPrefix(v, " ")
			// Most compatible servers send one JSON object per data line with
			// or without a following blank line. Process immediately when it
			// is valid complete JSON so streams without blank separators work.
			if len(dataLines) == 0 && json.Valid([]byte(v)) {
				if err := processData(v); err != nil {
					if isContextErr(err) {
						return res, emitted, err
					}
					streamErr = err
					break
				}
				if streamDone {
					break
				}
				continue
			}
			dataLines = append(dataLines, v)
		}
	}
	if streamErr == nil && len(dataLines) > 0 && !streamDone {
		if err := processData(strings.Join(dataLines, "\n")); err != nil && !isContextErr(err) {
			streamErr = err
		}
	}
	if streamErr != nil {
		return res, emitted, streamErr
	}
	if err := sc.Err(); err != nil {
		if ctx.Err() != nil {
			return res, emitted, ctx.Err()
		}
		if reqCtx.Err() != nil {
			return res, emitted, &upstreamError{Code: "timeout", Message: "模型服务响应超时", Retryable: false}
		}
		return res, emitted, &upstreamError{Code: "stream_interrupted", Message: "模型服务响应中断", Retryable: !emitted}
	}
	if ctx.Err() != nil {
		return res, emitted, ctx.Err()
	}
	res.ToolCalls = assembledToolCalls(accs)
	return res, emitted, nil
}

func isContextErr(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func retryableUpstream(err error) bool {
	var ue *upstreamError
	if errors.As(err, &ue) {
		return ue.Retryable
	}
	return false
}

// callChatWithRetry retries at most once per upstream request for 429/5xx or
// network errors, with exponential-style short backoff capped under 1s. It
// never retries after bytes were streamed to the client.
func callChatWithRetry(
	ctx context.Context,
	client *http.Client,
	endpoint string,
	apiKey string,
	model string,
	messages []apiMessage,
	tools []apiTool,
	timeout time.Duration,
	onDelta func(string) error,
) (chatResult, error) {
	var lastRes chatResult
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		res, emitted, err := streamChatOnce(ctx, client, endpoint, apiKey, model, messages, tools, timeout, onDelta)
		lastRes = res
		lastErr = err
		if err == nil {
			return res, nil
		}
		if ctx.Err() != nil {
			return res, err
		}
		if attempt == 0 && !emitted && retryableUpstream(err) {
			backoff := time.Duration(400*(attempt+1)) * time.Millisecond // ≤1s
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return res, ctx.Err()
			case <-timer.C:
			}
			continue
		}
		return res, err
	}
	return lastRes, lastErr
}

// ProviderTestResult is returned by POST /ai/providers/{id}/test. Failures are
// reported as HTTP 200 with ok=false and a stable error_code so the UI can
// display the reason.
type ProviderTestResult struct {
	OK        bool   `json:"ok"`
	LatencyMS int64  `json:"latency_ms"`
	Model     string `json:"model,omitempty"`
	Message   string `json:"message,omitempty"`
	ErrorCode string `json:"error_code,omitempty"`
}

// testProviderConnection validates the egress policy and performs a minimal
// non-streaming OpenAI-compatible chat completion. Error text and response
// body snippets are redacted before being returned.
func testProviderConnection(ctx context.Context, settings Settings, prov Provider, apiKey string) ProviderTestResult {
	start := time.Now()
	timeout := time.Duration(prov.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	result := ProviderTestResult{Model: prov.Model}
	fail := func(code, msg string) ProviderTestResult {
		result.OK = false
		result.LatencyMS = time.Since(start).Milliseconds()
		result.ErrorCode = code
		result.Message = truncateRunesEllipsis(RedactValue(msg, apiKey), 300)
		return result
	}
	client, endpoint, err := NewProviderHTTPClient(ctx, settings, prov, timeout)
	if err != nil {
		var ee *EgressError
		if errors.As(err, &ee) {
			return fail(ee.Code, ee.Message)
		}
		return fail("invalid_provider_url", err.Error())
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	body := chatRequest{
		Model: prov.Model,
		Messages: []apiMessage{
			{Role: "system", Content: "connection test"},
			{Role: "user", Content: "ping"},
		},
		Stream:    false,
		MaxTokens: 8,
	}
	payload, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint+"/chat/completions", bytes.NewReader(payload))
	if err != nil {
		return fail("request_build_failed", "连接测试请求构造失败")
	}
	req.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	resp, err := client.Do(req)
	if err != nil {
		if isTimeoutError(err, reqCtx) || errors.Is(err, context.DeadlineExceeded) {
			return fail("timeout", "连接测试超时")
		}
		return fail("network_error", err.Error())
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if resp.StatusCode/100 != 2 {
		msg := fmt.Sprintf("模型服务返回 HTTP %d", resp.StatusCode)
		if detail := strings.TrimSpace(string(raw)); detail != "" {
			msg += "：" + truncateRunesEllipsis(RedactValue(detail, apiKey), 200)
		}
		return fail("upstream_http_error", msg)
	}
	var parsed struct {
		Model   string `json:"model"`
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return fail("invalid_response", "模型服务返回无法解析的响应")
	}
	if parsed.Error != nil {
		return fail("provider_error", parsed.Error.Message)
	}
	if parsed.Model != "" {
		result.Model = parsed.Model
	}
	if len(parsed.Choices) > 0 && strings.TrimSpace(parsed.Choices[0].Message.Content) != "" {
		result.Message = truncateRunesEllipsis(RedactValue(strings.TrimSpace(parsed.Choices[0].Message.Content), apiKey), 120)
	} else {
		result.Message = "连接成功"
	}
	result.OK = true
	result.LatencyMS = time.Since(start).Milliseconds()
	return result
}
