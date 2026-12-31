package alerts

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/netguard"
	"github.com/mkzhou1991/micro-ops/internal/secure"
)

const (
	channelTypeWebhook = "webhook"
	channelTypeFeishu  = "feishu"
	channelTypeSMTP    = "smtp"

	eventAlertFired    = "alert.fired"
	eventAlertResolved = "alert.resolved"
	eventTest          = "test"

	maxResponseBody = 4096
)

type WebhookConfig struct {
	URL     string            `json:"url"`
	Secret  string            `json:"secret,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
}

type FeishuConfig struct {
	URL    string `json:"url"`
	Secret string `json:"secret,omitempty"`
}

type SMTPConfig struct {
	Host     string   `json:"host"`
	Port     int      `json:"port"`
	Username string   `json:"username,omitempty"`
	Password string   `json:"password,omitempty"`
	From     string   `json:"from"`
	To       []string `json:"to"`
	// TLS is normalized to "", "starttls", "tls" or "none". It accepts a JSON
	// boolean or string from clients: true => STARTTLS required, false => none.
	TLS string `json:"tls,omitempty"`
}

// UnmarshalJSON accepts both boolean and string forms of "tls" and rejects
// unknown fields.
func (c *SMTPConfig) UnmarshalJSON(data []byte) error {
	var wire struct {
		Host     string          `json:"host"`
		Port     int             `json:"port"`
		Username string          `json:"username"`
		Password string          `json:"password"`
		From     string          `json:"from"`
		To       []string        `json:"to"`
		TLS      json.RawMessage `json:"tls"`
	}
	if err := decodeStrictJSON(data, &wire); err != nil {
		return err
	}
	mode, err := parseTLSMode(wire.TLS)
	if err != nil {
		return err
	}
	c.Host, c.Port, c.Username, c.Password = wire.Host, wire.Port, wire.Username, wire.Password
	c.From, c.To, c.TLS = wire.From, wire.To, mode
	return nil
}

func parseTLSMode(raw json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", nil
	}
	var b bool
	if err := json.Unmarshal(trimmed, &b); err == nil {
		if b {
			return "starttls", nil
		}
		return "none", nil
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", errors.New("config.tls 必须为布尔值或字符串")
	}
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "auto":
		return "", nil
	case "starttls":
		return "starttls", nil
	case "tls", "ssl":
		return "tls", nil
	case "none", "plain", "off", "false":
		return "none", nil
	case "true":
		return "starttls", nil
	default:
		return "", errors.New("config.tls 必须为 auto、starttls、tls 或 none")
	}
}

func normalizeChannelConfig(typ string, raw json.RawMessage) (any, []byte, error) {
	if isJSONEmpty(raw) {
		return nil, nil, errors.New("config 不能为空")
	}
	switch typ {
	case channelTypeWebhook:
		var c WebhookConfig
		if err := decodeStrictJSON(raw, &c); err != nil {
			return nil, nil, fmt.Errorf("webhook config 格式错误: %v", err)
		}
		c.URL = strings.TrimSpace(c.URL)
		if _, err := validateHTTPURLSyntax(c.URL); err != nil {
			return nil, nil, err
		}
		if len(c.Secret) > 4096 {
			return nil, nil, errors.New("webhook secret 过长")
		}
		if len(c.Headers) > 32 {
			return nil, nil, errors.New("webhook headers 不能超过 32 个")
		}
		headers := make(map[string]string, len(c.Headers))
		for k, v := range c.Headers {
			name := strings.TrimSpace(k)
			if !validHeaderName(name) {
				return nil, nil, fmt.Errorf("webhook header 名称非法: %q", name)
			}
			lower := strings.ToLower(name)
			if lower == "host" || lower == "content-length" || lower == "transfer-encoding" ||
				lower == "connection" || lower == "upgrade" || lower == "x-microops-signature" {
				return nil, nil, fmt.Errorf("webhook header 不允许设置 %s", name)
			}
			if strings.ContainsAny(v, "\r\n\x00") || len(v) > 2048 {
				return nil, nil, fmt.Errorf("webhook header %s 的值非法", name)
			}
			headers[name] = v
		}
		if len(headers) == 0 {
			headers = nil
		}
		c.Headers = headers
		b, err := json.Marshal(c)
		if err != nil {
			return nil, nil, err
		}
		return &c, b, nil
	case channelTypeFeishu:
		var c FeishuConfig
		if err := decodeStrictJSON(raw, &c); err != nil {
			return nil, nil, fmt.Errorf("feishu config 格式错误: %v", err)
		}
		c.URL = strings.TrimSpace(c.URL)
		if _, err := validateHTTPURLSyntax(c.URL); err != nil {
			return nil, nil, err
		}
		if len(c.Secret) > 4096 {
			return nil, nil, errors.New("feishu secret 过长")
		}
		b, err := json.Marshal(c)
		if err != nil {
			return nil, nil, err
		}
		return &c, b, nil
	case channelTypeSMTP:
		var c SMTPConfig
		if err := decodeStrictJSON(raw, &c); err != nil {
			return nil, nil, fmt.Errorf("smtp config 格式错误: %v", err)
		}
		c.Host = strings.TrimSpace(c.Host)
		if c.Host == "" || len(c.Host) > 255 || strings.ContainsAny(c.Host, " \t\r\n\x00") ||
			strings.Contains(c.Host, "://") {
			return nil, nil, errors.New("smtp host 非法")
		}
		if c.Port < 1 || c.Port > 65535 {
			return nil, nil, errors.New("smtp port 必须在 1-65535 之间")
		}
		if c.Password != "" && c.Username == "" {
			return nil, nil, errors.New("smtp 配置密码时 username 不能为空")
		}
		if len(c.Username) > 512 || len(c.Password) > 1024 {
			return nil, nil, errors.New("smtp 凭据过长")
		}
		from, err := parseMailAddress(c.From)
		if err != nil {
			return nil, nil, fmt.Errorf("smtp from 非法: %v", err)
		}
		c.From = from
		if len(c.To) == 0 || len(c.To) > 50 {
			return nil, nil, errors.New("smtp to 必须包含 1-50 个收件人")
		}
		to := make([]string, 0, len(c.To))
		for _, rawAddr := range c.To {
			addr, err := parseMailAddress(rawAddr)
			if err != nil {
				return nil, nil, fmt.Errorf("smtp to 非法: %v", err)
			}
			to = append(to, addr)
		}
		c.To = to
		switch c.TLS {
		case "", "auto", "starttls", "tls", "none":
		default:
			return nil, nil, errors.New("smtp tls 模式非法")
		}
		b, err := json.Marshal(c)
		if err != nil {
			return nil, nil, err
		}
		return &c, b, nil
	default:
		return nil, nil, errors.New("不支持的渠道类型")
	}
}

func parseMailAddress(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw, "\r\n\x00") {
		return "", errors.New("地址为空或包含非法字符")
	}
	addr, err := mail.ParseAddress(raw)
	if err != nil {
		return "", err
	}
	if addr.Address == "" || strings.ContainsAny(addr.Address, "\r\n") {
		return "", errors.New("地址格式非法")
	}
	return addr.Address, nil
}

func validateHTTPURLSyntax(raw string) (*url.URL, error) {
	if raw == "" || len(raw) > 4096 || strings.ContainsAny(raw, " \t\r\n\x00") {
		return nil, errors.New("URL 为空或包含非法字符")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("URL 格式错误: %v", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("URL 仅支持 http 或 https")
	}
	if u.User != nil {
		return nil, errors.New("URL 不允许包含凭据")
	}
	if u.Hostname() == "" {
		return nil, errors.New("URL 缺少主机名")
	}
	return u, nil
}

func validHeaderName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		}
		return false
	}
	return true
}

func notificationConfigAAD(channelID string) string {
	return "config.notification_channels.config_enc:" + channelID
}

func encryptChannelConfig(key []byte, channelID string, plain []byte) (string, error) {
	if len(key) == 0 {
		return "", errors.New("master key unavailable")
	}
	return secure.Encrypt(key, plain, notificationConfigAAD(channelID))
}

func decryptChannelConfig(key []byte, channelID, ciphertext string) (json.RawMessage, error) {
	if strings.TrimSpace(ciphertext) == "" {
		return nil, errors.New("empty ciphertext")
	}
	if len(key) == 0 {
		return nil, errors.New("master key unavailable")
	}
	plain, err := secure.Decrypt(key, ciphertext, notificationConfigAAD(channelID))
	if err != nil {
		return nil, errors.New("decrypt failed")
	}
	if !json.Valid(plain) {
		return nil, errors.New("decrypted config is not valid JSON")
	}
	return json.RawMessage(plain), nil
}

// channelConfigMask returns a safe display projection. It never includes
// secrets, passwords, usernames, full recipient addresses, or raw config.
func channelConfigMask(typ string, plain []byte) (map[string]any, error) {
	cfg, _, err := normalizeChannelConfig(typ, plain)
	if err != nil {
		return nil, err
	}
	switch c := cfg.(type) {
	case *WebhookConfig:
		host := ""
		if u, err := url.Parse(c.URL); err == nil {
			host = u.Host
		}
		return map[string]any{
			"type": "webhook", "url_host": host,
			"has_secret": c.Secret != "", "header_count": len(c.Headers),
		}, nil
	case *FeishuConfig:
		host := ""
		if u, err := url.Parse(c.URL); err == nil {
			host = u.Host
		}
		return map[string]any{
			"type": "feishu", "url_host": host, "has_secret": c.Secret != "",
		}, nil
	case *SMTPConfig:
		domains := make([]string, 0, len(c.To))
		for _, to := range c.To {
			if i := strings.LastIndex(to, "@"); i >= 0 && i+1 < len(to) {
				domains = append(domains, strings.ToLower(to[i+1:]))
			}
		}
		domains = sortedUnique(domains)
		return map[string]any{
			"type": "smtp", "host": c.Host, "port": c.Port,
			"tls": effectiveSMTPTLS(c), "has_username": c.Username != "",
			"has_secret": c.Password != "", "has_password": c.Password != "",
			"to_domains": domains, "to_count": len(c.To),
		}, nil
	default:
		return nil, errors.New("unsupported channel type")
	}
}

// sendError carries whether a failure is worth retrying. Permanent failures
// (bad URL/SSRF block, HTTP 4xx, config decrypt failure) finalize immediately.
type sendError struct {
	err       error
	retryable bool
}

func (e *sendError) Error() string { return e.err.Error() }
func (e *sendError) Unwrap() error { return e.err }

func retryableSendError(err error) *sendError {
	if err == nil {
		return nil
	}
	if se, ok := err.(*sendError); ok {
		return se
	}
	return &sendError{err: err, retryable: true}
}

func permanentSendError(format string, args ...any) *sendError {
	return &sendError{err: fmt.Errorf(format, args...), retryable: false}
}

// channelForSend is the minimal channel projection needed by the worker/test
// sender. config_enc is decrypted only inside sendChannel.
type channelForSend struct {
	ID        string
	Name      string
	Type      string
	Enabled   bool
	ConfigEnc string
}

func sendChannel(ctx context.Context, allowed []*net.IPNet, key []byte, ch *channelForSend, payload []byte) *sendError {
	if ch == nil {
		return permanentSendError("通知渠道不存在")
	}
	if !ch.Enabled {
		return permanentSendError("通知渠道已禁用")
	}
	raw, err := decryptChannelConfig(key, ch.ID, ch.ConfigEnc)
	if err != nil {
		// Never include ciphertext, key material or a raw decrypt error.
		return permanentSendError("渠道配置解密失败")
	}
	cfg, _, err := normalizeChannelConfig(ch.Type, raw)
	if err != nil {
		return permanentSendError("渠道配置无效")
	}
	switch c := cfg.(type) {
	case *WebhookConfig:
		return sendWebhook(ctx, allowed, c, payload)
	case *FeishuConfig:
		return sendFeishu(ctx, allowed, c, payload)
	case *SMTPConfig:
		return sendSMTP(ctx, allowed, c, payload)
	default:
		return permanentSendError("不支持的渠道类型")
	}
}

func buildDeliveryPayload(event string, alert map[string]any, now time.Time) ([]byte, error) {
	if alert == nil {
		alert = map[string]any{}
	}
	return json.Marshal(map[string]any{
		"event": event, "alert": alert, "sent_at": now.UTC(),
	})
}

func refreshPayload(payload []byte, event string, now time.Time) ([]byte, error) {
	var env map[string]any
	if err := json.Unmarshal(payload, &env); err != nil || env == nil {
		return nil, errors.New("通知载荷无效")
	}
	if event != "" {
		env["event"] = event
	}
	if _, ok := env["alert"]; !ok {
		env["alert"] = map[string]any{}
	}
	env["sent_at"] = now.UTC()
	return json.Marshal(env)
}

func parseEnvelope(payload []byte) (event string, alert map[string]any, sentAt time.Time) {
	var env struct {
		Event  string         `json:"event"`
		Alert  map[string]any `json:"alert"`
		SentAt time.Time      `json:"sent_at"`
	}
	_ = json.Unmarshal(payload, &env)
	return env.Event, env.Alert, env.SentAt
}

func formatNotificationText(payload []byte) string {
	event, alert, sentAt := parseEnvelope(payload)
	if event == eventTest {
		ts := sentAt
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		return "MicroOps 通知渠道测试\n时间: " + ts.Format(time.RFC3339)
	}
	title := "告警触发"
	if event == eventAlertResolved {
		title = "告警恢复"
	} else if event != eventAlertFired {
		title = "通知"
	}
	summary := stringFromMap(alert, "summary")
	severity := stringFromMap(alert, "severity")
	var b strings.Builder
	b.WriteString("[" + title + "]")
	if severity != "" {
		b.WriteString(" [" + severity + "]")
	}
	if summary != "" {
		b.WriteString(" " + summary)
	}
	if host := stringFromMap(alert, "host_name"); host != "" {
		b.WriteString("\n主机: " + host)
	}
	if v, ok := numberFromMap(alert, "value"); ok {
		line := "\n当前值: " + formatValue(v)
		if t, ok := numberFromMap(alert, "threshold"); ok {
			line += " / 阈值: " + formatValue(t)
		}
		b.WriteString(line)
	}
	if id := stringFromMap(alert, "id"); id != "" {
		b.WriteString("\n告警 ID: " + id)
	}
	if event == eventAlertResolved {
		b.WriteString("\n恢复时间: " + sentAt.Format(time.RFC3339))
	} else if sentAt.IsZero() {
		b.WriteString("\n发送时间: " + time.Now().UTC().Format(time.RFC3339))
	} else {
		b.WriteString("\n发送时间: " + sentAt.Format(time.RFC3339))
	}
	return b.String()
}

func stringFromMap(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

func numberFromMap(m map[string]any, key string) (float64, bool) {
	if m == nil {
		return 0, false
	}
	switch v := m[key].(type) {
	case float64:
		return v, true
	case int:
		return float64(v), true
	case json.Number:
		f, err := v.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}

func redactURLError(err error, rawURL string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if u, perr := url.Parse(rawURL); perr == nil && u.Host != "" {
		msg = strings.ReplaceAll(msg, rawURL, u.Scheme+"://"+u.Host)
	}
	return truncateString(sanitizeSingleLine(msg), 512)
}

func sendWebhook(ctx context.Context, allowed []*net.IPNet, cfg *WebhookConfig, payload []byte) *sendError {
	if _, err := netguard.ValidateURL(ctx, cfg.URL, allowed); err != nil {
		return permanentSendError("webhook 目标地址被安全策略拒绝: %v", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL, bytes.NewReader(payload))
	if err != nil {
		return permanentSendError("webhook 请求构造失败")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "MicroOps-Notifier/1.0")
	for k, v := range cfg.Headers {
		req.Header.Set(k, v)
	}
	if cfg.Secret != "" {
		mac := hmac.New(sha256.New, []byte(cfg.Secret))
		_, _ = mac.Write(payload)
		req.Header.Set("X-MicroOps-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	client := netguard.NewHTTPClient(10*time.Second, allowed)
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return &sendError{err: errors.New("webhook 请求失败: " + redactURLError(err, cfg.URL)), retryable: true}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBody))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	retryable := resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusRequestTimeout
	return &sendError{err: fmt.Errorf("webhook 返回 HTTP %d", resp.StatusCode), retryable: retryable}
}

func sendFeishu(ctx context.Context, allowed []*net.IPNet, cfg *FeishuConfig, payload []byte) *sendError {
	if _, err := netguard.ValidateURL(ctx, cfg.URL, allowed); err != nil {
		return permanentSendError("飞书目标地址被安全策略拒绝: %v", err)
	}
	body := map[string]any{
		"msg_type": "text",
		"content":  map[string]any{"text": formatNotificationText(payload)},
	}
	if cfg.Secret != "" {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		mac := hmac.New(sha256.New, []byte(ts+"\n"+cfg.Secret))
		body["timestamp"] = ts
		body["sign"] = base64.StdEncoding.EncodeToString(mac.Sum(nil))
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return permanentSendError("飞书请求构造失败")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL, bytes.NewReader(raw))
	if err != nil {
		return permanentSendError("飞书请求构造失败")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "MicroOps-Notifier/1.0")
	client := netguard.NewHTTPClient(10*time.Second, allowed)
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return &sendError{err: errors.New("飞书请求失败: " + redactURLError(err, cfg.URL)), retryable: true}
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		retryable := resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusRequestTimeout
		return &sendError{err: fmt.Errorf("飞书返回 HTTP %d", resp.StatusCode), retryable: retryable}
	}
	// Feishu reports business failures with HTTP 200 and a non-zero code.
	var result struct {
		Code       *int   `json:"code"`
		StatusCode *int   `json:"StatusCode"`
		Msg        string `json:"msg"`
	}
	if json.Unmarshal(respBody, &result) == nil {
		if result.Code != nil && *result.Code != 0 {
			return permanentSendError("飞书返回错误码 %d: %s", *result.Code, truncateString(sanitizeSingleLine(result.Msg), 128))
		}
		if result.StatusCode != nil && *result.StatusCode != 0 {
			return permanentSendError("飞书返回错误码 %d: %s", *result.StatusCode, truncateString(sanitizeSingleLine(result.Msg), 128))
		}
	}
	return nil
}

// resolveAllowedSMTPIPs performs the same SSRF check as netguard for raw SMTP
// sockets: every resolved address must be public or explicitly allowlisted.
func resolveAllowedSMTPIPs(ctx context.Context, host string, allowed []*net.IPNet) ([]net.IP, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil, errors.New("SMTP 主机为空")
	}
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		lookupCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		addrs, err := net.DefaultResolver.LookupIPAddr(lookupCtx, host)
		if err != nil {
			return nil, fmt.Errorf("解析 SMTP 主机失败: %w", err)
		}
		for _, a := range addrs {
			ips = append(ips, a.IP)
		}
	}
	if len(ips) == 0 {
		return nil, errors.New("SMTP 主机没有可用地址")
	}
	for _, ip := range ips {
		if netguard.IsForbiddenIP(ip, allowed) {
			return nil, fmt.Errorf("SMTP 目标地址 %s 被安全策略拒绝", ip.String())
		}
	}
	return ips, nil
}

// effectiveSMTPTLS resolves the configured TLS mode for a concrete port.
func effectiveSMTPTLS(cfg *SMTPConfig) string {
	switch cfg.TLS {
	case "tls":
		return "tls"
	case "none":
		return "none"
	case "starttls":
		if cfg.Port == 465 {
			return "tls"
		}
		return "starttls"
	default:
		if cfg.Port == 465 {
			return "tls"
		}
		return "auto"
	}
}

func buildSMTPMessage(cfg *SMTPConfig, payload []byte) ([]byte, error) {
	event, alert, sentAt := parseEnvelope(payload)
	subject := "[MicroOps] 通知"
	switch event {
	case eventTest:
		subject = "[MicroOps] 通知渠道测试"
	case eventAlertResolved:
		subject = "[MicroOps][已恢复] " + stringFromMap(alert, "summary")
	case eventAlertFired:
		sev := stringFromMap(alert, "severity")
		subject = "[MicroOps][告警]"
		if sev != "" {
			subject += "[" + sev + "]"
		}
		subject += " " + stringFromMap(alert, "summary")
	default:
		subject = "[MicroOps] " + formatNotificationText(payload)
	}
	subject = truncateString(sanitizeSingleLine(subject), 200)
	body := formatNotificationText(payload)
	body = strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\r", "\n")
	body = strings.ReplaceAll(body, "\n", "\r\n")
	date := sentAt
	if date.IsZero() {
		date = time.Now().UTC()
	}
	var b strings.Builder
	b.WriteString("From: " + cfg.From + "\r\n")
	b.WriteString("To: " + strings.Join(cfg.To, ", ") + "\r\n")
	b.WriteString("Subject: " + mime.QEncoding.Encode("utf-8", subject) + "\r\n")
	b.WriteString("Date: " + date.Format(time.RFC1123Z) + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	b.WriteString("Content-Transfer-Encoding: 8bit\r\n")
	b.WriteString("\r\n")
	b.WriteString(body)
	if !strings.HasSuffix(body, "\r\n") {
		b.WriteString("\r\n")
	}
	return []byte(b.String()), nil
}

func sendSMTP(ctx context.Context, allowed []*net.IPNet, cfg *SMTPConfig, payload []byte) *sendError {
	msg, err := buildSMTPMessage(cfg, payload)
	if err != nil {
		return permanentSendError("邮件构造失败")
	}
	return sendSMTPMessage(ctx, allowed, cfg, msg)
}

func smtpErrorToSendError(err error) *sendError {
	if err == nil {
		return nil
	}
	retryable := true
	var tpErr *textproto.Error
	if errors.As(err, &tpErr) {
		// 4xx SMTP replies are temporary; 5xx replies are permanent.
		if tpErr.Code >= 500 && tpErr.Code < 600 {
			retryable = false
		}
	}
	// Security policy denials are permanent.
	if strings.Contains(err.Error(), "被安全策略拒绝") {
		retryable = false
	}
	return &sendError{err: errors.New(truncateString(sanitizeSingleLine(err.Error()), 512)), retryable: retryable}
}

func sendSMTPMessage(ctx context.Context, allowed []*net.IPNet, cfg *SMTPConfig, msg []byte) *sendError {
	ips, err := resolveAllowedSMTPIPs(ctx, cfg.Host, allowed)
	if err != nil {
		return smtpErrorToSendError(err)
	}
	mode := effectiveSMTPTLS(cfg)
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	var conn net.Conn
	for _, ip := range ips {
		addr := net.JoinHostPort(ip.String(), strconv.Itoa(cfg.Port))
		c, derr := dialer.DialContext(ctx, "tcp", addr)
		if derr == nil {
			conn = c
			break
		}
		err = derr
	}
	if conn == nil {
		return &sendError{err: fmt.Errorf("SMTP 连接失败: %s", redactNetError(err, cfg.Host)), retryable: true}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	tlsConfig := &tls.Config{ServerName: cfg.Host, MinVersion: tls.VersionTLS12}
	usingTLS := mode == "tls"
	if usingTLS {
		tlsConn := tls.Client(conn, tlsConfig)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return &sendError{err: fmt.Errorf("SMTP TLS 握手失败: %s", redactNetError(err, cfg.Host)), retryable: true}
		}
		conn = tlsConn
	}
	client, err := smtp.NewClient(conn, cfg.Host)
	if err != nil {
		return smtpErrorToSendError(fmt.Errorf("SMTP 握手失败: %s", redactNetError(err, cfg.Host)))
	}
	defer func() { _ = client.Close() }()
	if !usingTLS && mode != "none" {
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(tlsConfig); err != nil {
				return &sendError{err: fmt.Errorf("SMTP STARTTLS 失败: %s", redactNetError(err, cfg.Host)), retryable: true}
			}
			usingTLS = true
		} else if mode == "starttls" {
			return permanentSendError("SMTP 服务器不支持 STARTTLS")
		}
	}
	if cfg.Username != "" {
		auth := smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.Host)
		if err := client.Auth(auth); err != nil {
			return smtpErrorToSendError(fmt.Errorf("SMTP 认证失败: %s", redactNetError(err, cfg.Host)))
		}
	}
	_ = usingTLS
	if err := client.Mail(cfg.From); err != nil {
		return smtpErrorToSendError(err)
	}
	for _, to := range cfg.To {
		if err := client.Rcpt(to); err != nil {
			return smtpErrorToSendError(err)
		}
	}
	w, err := client.Data()
	if err != nil {
		return smtpErrorToSendError(err)
	}
	if _, err := w.Write(msg); err != nil {
		_ = w.Close()
		return smtpErrorToSendError(err)
	}
	if err := w.Close(); err != nil {
		return smtpErrorToSendError(err)
	}
	_ = client.Quit()
	return nil
}

func redactNetError(err error, host string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if host != "" {
		msg = strings.ReplaceAll(msg, host, "<smtp-host>")
	}
	return truncateString(sanitizeSingleLine(msg), 256)
}
