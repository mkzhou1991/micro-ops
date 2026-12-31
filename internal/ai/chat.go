package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/auth"
)

type chatRuntime struct {
	mode     string
	provider *Provider
	client   *http.Client
	endpoint string
	apiKey   string
	timeout  time.Duration
}

type chatOutcome struct {
	content   string
	citations []Citation
	tokenIn   int
	tokenOut  int
	errorCode string
	records   []ToolCallRecord
	aborted   bool
}

type sseErrorPayload struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// resolveChatRuntime selects Provider mode when the active Provider is enabled,
// supports tools and passes egress policy; otherwise it falls back to explicit
// local-rules mode when enabled, or returns a 403 provider-not-configured
// error when local diagnostics is also disabled.
func (a *AIServer) resolveChatRuntime(ctx context.Context, settings Settings) (*chatRuntime, *aiHTTPError, error) {
	var active *Provider
	if strings.TrimSpace(settings.ActiveProviderID) != "" {
		prov, err := loadProviderByID(ctx, a, settings.ActiveProviderID)
		if err == nil {
			active = prov
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return nil, nil, err
		}
	}
	providerReason := ""
	if active == nil {
		providerReason = "未配置启用的 Provider"
	} else if !active.Enabled {
		providerReason = "当前 Provider 已停用"
	} else if !active.SupportsTools {
		providerReason = "当前 Provider 不支持工具调用"
	} else {
		key, err := decryptProviderKey(a.srv.Key, *active)
		if err != nil {
			providerReason = "Provider 密钥无法解密"
		} else {
			timeout := time.Duration(active.TimeoutSeconds) * time.Second
			if timeout <= 0 {
				timeout = 90 * time.Second
			}
			client, endpoint, cerr := NewProviderHTTPClient(ctx, settings, *active, timeout)
			if cerr == nil {
				return &chatRuntime{
					mode: "provider", provider: active, client: client, endpoint: endpoint,
					apiKey: key, timeout: timeout,
				}, nil, nil
			}
			providerReason = "Provider 地址未通过校验"
			var ee *EgressError
			if errors.As(cerr, &ee) {
				providerReason = ee.Message
			}
		}
	}
	if settings.LocalDiagnosticsEnabled {
		return &chatRuntime{mode: "local"}, nil, nil
	}
	msg := "未配置可用的 AI Provider，且本地只读规则诊断已关闭"
	if providerReason != "" {
		msg = "没有可用的 AI Provider（" + providerReason + "），且本地只读规则诊断已关闭"
	}
	return nil, &aiHTTPError{Status: http.StatusForbidden, Code: "ai_provider_not_configured", Message: msg}, nil
}

func (a *AIServer) handlePostMessage(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	convID := chi.URLParam(r, "id")
	var req struct {
		Content string `json:"content"`
	}
	if err := api.DecodeJSON(r, &req); err != nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "请求格式错误")
		return
	}
	content := strings.TrimSpace(req.Content)
	if content == "" {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "消息内容不能为空")
		return
	}
	if utf8.RuneCountInString(content) > 8000 {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "消息内容不能超过 8000 字符")
		return
	}
	conv, err := loadConversationByID(r.Context(), a, convID)
	if errors.Is(err, pgx.ErrNoRows) {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "会话不存在")
		return
	}
	if err != nil {
		a.srv.Log.Error("load ai conversation failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "会话查询失败")
		return
	}
	// Sending messages is strictly owner-only (even administrators cannot post
	// into another user's conversation).
	if p == nil || conv.UserID != p.UserID {
		api.WriteError(w, r, http.StatusForbidden, "forbidden", "仅会话所有者可以发送消息")
		return
	}
	settings, err := loadSettings(r.Context(), a)
	if err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "AI 设置读取失败")
		return
	}
	if !settings.Enabled {
		api.WriteError(w, r, http.StatusForbidden, "ai_disabled", "AI 助手未启用，请联系管理员在 AI 设置中开启")
		return
	}
	runtime, herr, err := a.resolveChatRuntime(r.Context(), settings)
	if err != nil {
		a.srv.Log.Error("resolve ai chat runtime failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "AI 模式解析失败")
		return
	}
	if herr != nil {
		api.WriteError(w, r, herr.Status, herr.Code, herr.Message)
		return
	}
	_, userSeq, _, err := a.insertUserMessage(r.Context(), conv.ID, content)
	if err != nil {
		a.srv.Log.Error("insert ai user message failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "消息保存失败")
		return
	}

	reqCtx, cancel := context.WithCancel(r.Context())
	defer cancel()
	sse := newSSEWriter(w, cancel)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	stopHeartbeat := sse.startHeartbeat(reqCtx)
	defer stopHeartbeat()

	assistantID := newID("msg")
	var outcome chatOutcome
	if runtime.mode == "provider" {
		outcome = a.runProviderChat(reqCtx, sse, p, conv, assistantID, content, userSeq, runtime)
	} else {
		outcome = a.runLocalChat(reqCtx, sse, p, conv.ID, assistantID, content)
	}
	if outcome.citations == nil {
		outcome.citations = []Citation{}
	}
	modelName := "local-rules"
	if runtime.mode == "provider" && runtime.provider != nil {
		modelName = runtime.provider.Model
	}
	persistCtx, persistCancel := context.WithTimeout(context.WithoutCancel(r.Context()), 15*time.Second)
	defer persistCancel()
	mv, saveErr := a.saveAssistantMessage(persistCtx, p, conv.ID, assistantID, outcome.content,
		outcome.citations, outcome.tokenIn, outcome.tokenOut, 0, outcome.errorCode, modelName, outcome.records)
	if saveErr != nil {
		a.srv.Log.Error("save ai assistant message failed", "error", saveErr)
		_ = sse.emit("error", sseErrorPayload{Code: "persist_failed", Message: "助手消息保存失败"})
		return
	}
	if !outcome.aborted {
		_ = sse.emit("done", map[string]any{"message": mv, "model": modelName})
	}
}

// localInvoker adapts the audited Executor to local-rules and emits SSE
// tool_call/tool_result events.
type localInvoker struct {
	sse         *sseWriter
	exec        *Executor
	p           *auth.Principal
	convID      string
	assistantID string
	records     *[]ToolCallRecord
}

func (l *localInvoker) Invoke(ctx context.Context, name string, args map[string]any) (ToolResult, error) {
	if err := l.sse.emit("tool_call", map[string]any{"name": name, "args_summary": argsSummary(args)}); err != nil {
		return ToolResult{}, err
	}
	res, rec, terr := l.exec.Run(ctx, l.p, l.convID, l.assistantID, name, args)
	*l.records = append(*l.records, rec)
	summary := res.Summary
	if summary == "" && terr == nil {
		summary = "工具执行完成"
	}
	payload := map[string]any{
		"name": name, "summary": summary, "duration_ms": rec.DurationMS, "truncated": rec.Truncated,
	}
	if terr != nil {
		summary = "工具错误（" + terr.Code + "）：" + truncateRunesEllipsis(terr.Message, 160)
		payload["summary"] = summary
		payload["error_code"] = terr.Code
	}
	if err := l.sse.emit("tool_result", payload); err != nil {
		if terr != nil {
			return ToolResult{}, err
		}
		return res, err
	}
	if terr != nil {
		return ToolResult{}, terr
	}
	return res, nil
}

func (a *AIServer) runLocalChat(ctx context.Context, sse *sseWriter, p *auth.Principal,
	convID, assistantID, question string) chatOutcome {
	out := chatOutcome{}
	records := []ToolCallRecord{}
	hosts, err := a.loadLocalHosts(ctx, p)
	if err != nil {
		// Host lookup failure degrades to "no matching host", which produces an
		// explicit data-insufficient answer; no fabricated data.
		if a.srv.Log != nil {
			a.srv.Log.Warn("local rules host lookup failed", "error", err)
		}
		hosts = nil
	}
	inv := &localInvoker{sse: sse, exec: a.exec, p: p, convID: convID, assistantID: assistantID, records: &records}
	ans := RunLocalRules(ctx, question, hosts, inv)
	out.records = records
	out.content = ans.Content
	out.citations = ans.Citations
	if out.citations == nil {
		out.citations = []Citation{}
	}
	if ctx.Err() != nil {
		out.errorCode = "aborted"
		out.aborted = true
		return out
	}
	// Stream the deterministic answer in rune-safe chunks.
	runes := []rune(out.content)
	const chunkSize = 240
	for i := 0; i < len(runes); i += chunkSize {
		end := i + chunkSize
		if end > len(runes) {
			end = len(runes)
		}
		if err := sse.emit("delta", map[string]string{"text": string(runes[i:end])}); err != nil {
			out.errorCode = "aborted"
			out.aborted = true
			return out
		}
	}
	return out
}

func (a *AIServer) loadHistoryMessages(ctx context.Context, convID string, beforeSeq, limit int) []apiMessage {
	rows, err := a.srv.Store.Pool.Query(ctx, `SELECT id, role, content_enc FROM ai.messages
		WHERE conversation_id=$1 AND seq < $2 AND role IN ('user','assistant')
		ORDER BY seq DESC LIMIT $3`, convID, beforeSeq, limit)
	if err != nil {
		return nil
	}
	defer rows.Close()
	type hist struct{ role, content string }
	items := make([]hist, 0, limit)
	for rows.Next() {
		var id, role, enc string
		if err := rows.Scan(&id, &role, &enc); err != nil {
			continue
		}
		raw, derr := secureDecryptContent(a, id, enc)
		if derr != nil {
			continue
		}
		items = append(items, hist{role: role, content: raw})
	}
	out := make([]apiMessage, 0, len(items))
	for i := len(items) - 1; i >= 0; i-- {
		out = append(out, apiMessage{Role: items[i].role, Content: items[i].content})
	}
	return out
}

func estimateMessagesTokens(msgs []apiMessage) int {
	var b strings.Builder
	for _, m := range msgs {
		b.WriteString(m.Content)
		for _, tc := range m.ToolCalls {
			b.WriteString(tc.Function.Name)
			b.WriteString(tc.Function.Arguments)
		}
	}
	return EstimateTokens(b.String())
}

func estimateResultTokens(res chatResult) int {
	var b strings.Builder
	b.WriteString(res.Content)
	for _, tc := range res.ToolCalls {
		b.WriteString(tc.Name)
		b.WriteString(tc.Arguments)
	}
	return EstimateTokens(b.String())
}

func usageForCall(res chatResult, requestMessages []apiMessage) (int, int) {
	inTok, outTok := 0, 0
	if res.Usage != nil {
		inTok = res.Usage.PromptTokens
		outTok = res.Usage.CompletionTokens
	}
	if inTok <= 0 {
		inTok = estimateMessagesTokens(requestMessages)
	}
	if outTok <= 0 {
		outTok = estimateResultTokens(res)
	}
	return inTok, outTok
}

func recordUsageDaily(ctx context.Context, a *AIServer, userID, model string, tokensIn, tokensOut int) {
	if a == nil || a.srv == nil || a.srv.Store == nil || a.srv.Store.Pool == nil {
		return
	}
	usageCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_, err := a.srv.Store.Pool.Exec(usageCtx, `INSERT INTO ai.usage_daily
		(day, user_id, model, tokens_in, tokens_out, cost_est, requests)
		VALUES (CURRENT_DATE, $1, $2, $3, $4, 0, 1)
		ON CONFLICT (day, user_id, model) DO UPDATE SET
			tokens_in = ai.usage_daily.tokens_in + EXCLUDED.tokens_in,
			tokens_out = ai.usage_daily.tokens_out + EXCLUDED.tokens_out,
			cost_est = ai.usage_daily.cost_est + EXCLUDED.cost_est,
			requests = ai.usage_daily.requests + 1`,
		userID, model, tokensIn, tokensOut)
	if err != nil && a.srv.Log != nil {
		a.srv.Log.Warn("record ai usage failed", "error", err)
	}
}

type toolResultBudget struct {
	remaining int
}

func newToolResultBudget(n int) *toolResultBudget { return &toolResultBudget{remaining: n} }

// wrap encloses raw tool output in an untrusted wrapper while guaranteeing
// that the total bytes added to the model conversation never exceed 64KB.
// Truncation is UTF-8/entity safe enough for prompt data and is reported to the
// caller so it can be persisted in ai.tool_calls.truncated.
func (b *toolResultBudget) wrap(source, id, raw string) (string, bool) {
	openTag := `<untrusted source="` + escapeUntrustedAttr(source) + `" id="` + escapeUntrustedAttr(id) + `">`
	closeTag := `</untrusted>`
	overhead := len(openTag) + len(closeTag)
	if b.remaining <= 0 {
		return "", true
	}
	if b.remaining < overhead+16 {
		b.remaining = 0
		return "", true
	}
	avail := b.remaining - overhead
	escaped := escapeUntrustedContent(raw)
	truncated := false
	if len(escaped) > avail {
		const suffix = "[truncated]"
		cutLen := avail - len(suffix)
		if cutLen < 1 {
			cutLen = 0
		}
		cut, _ := truncateEscapedBytes(escaped, cutLen)
		escaped = cut + suffix
		if len(escaped) > avail {
			escaped, _ = truncateEscapedBytes(escaped, avail)
		}
		truncated = true
	}
	content := openTag + escaped + closeTag
	if len(content) > b.remaining {
		cut, _ := truncateEscapedBytes(content, b.remaining)
		content = cut
		truncated = true
	}
	b.remaining -= len(content)
	if b.remaining < 0 {
		b.remaining = 0
	}
	return content, truncated
}

func emitSSEError(sse *sseWriter, code, message string) {
	_ = sse.emit("error", sseErrorPayload{Code: code, Message: message})
}

func (a *AIServer) runProviderChat(ctx context.Context, sse *sseWriter, p *auth.Principal,
	conv *conversationRow, assistantID, question string, userSeq int, rt *chatRuntime) chatOutcome {
	out := chatOutcome{citations: []Citation{}}
	collector := newCitationCollector()
	records := make([]ToolCallRecord, 0)
	budget := newToolResultBudget(totalToolResultMax)

	history := a.loadHistoryMessages(ctx, conv.ID, userSeq, 24)
	messages := make([]apiMessage, 0, len(history)+2)
	messages = append(messages, apiMessage{Role: "system", Content: systemPrompt})
	messages = append(messages, history...)
	messages = append(messages, apiMessage{Role: "user", Content: question})
	allowedTools := a.registry.ToolsJSON(p)
	model := rt.provider.Model

	finish := func(errorCode string, aborted bool) chatOutcome {
		out.records = records
		out.citations = collector.List()
		out.errorCode = errorCode
		out.aborted = aborted
		return out
	}

	content := ""
	for round := 0; round <= maxToolCallRounds; round++ {
		if ctx.Err() != nil {
			out.content = content
			return finish("aborted", true)
		}
		canUseTools := round < maxToolCallRounds
		var callTools []apiTool
		if canUseTools && len(allowedTools) > 0 {
			callTools = allowedTools
		}
		reqMessages := append([]apiMessage(nil), messages...)
		onDelta := func(text string) error {
			content += text
			if err := sse.emit("delta", map[string]string{"text": text}); err != nil {
				return err
			}
			return nil
		}
		res, err := callChatWithRetry(ctx, rt.client, rt.endpoint, rt.apiKey, model, reqMessages, callTools, rt.timeout, onDelta)
		inTok, outTok := usageForCall(res, reqMessages)
		out.tokenIn += inTok
		out.tokenOut += outTok
		if p != nil {
			recordUsageDaily(ctx, a, p.UserID, model, inTok, outTok)
		}
		if err != nil {
			out.content = content
			if ctx.Err() != nil || errors.Is(err, context.Canceled) {
				return finish("aborted", true)
			}
			var ue *upstreamError
			if errors.As(err, &ue) && ue.Code == "timeout" {
				emitSSEError(sse, "upstream_timeout", "模型服务请求超时")
				return finish("upstream_timeout", false)
			}
			if errors.Is(err, context.DeadlineExceeded) {
				emitSSEError(sse, "upstream_timeout", "模型服务请求超时")
				return finish("upstream_timeout", false)
			}
			emitSSEError(sse, "upstream_error", "模型服务请求失败，请稍后重试")
			return finish("upstream_error", false)
		}
		if len(res.ToolCalls) == 0 {
			if content == "" {
				content = "（模型未返回可展示内容）数据不足，无法确认。"
				_ = sse.emit("delta", map[string]string{"text": content})
			}
			out.content = content
			return finish("", false)
		}
		if !canUseTools || len(callTools) == 0 {
			out.content = content
			emitSSEError(sse, "tool_loop_limit", "工具调用轮次超过上限")
			return finish("tool_loop_limit", false)
		}
		// Build the assistant tool_calls message (IDs are required for tool
		// result correlation).
		toolCallsForMsg := make([]apiToolCall, 0, len(res.ToolCalls))
		for i := range res.ToolCalls {
			id := res.ToolCalls[i].ID
			if id == "" {
				id = fmt.Sprintf("call_%d_%d", round, i)
			}
			args := res.ToolCalls[i].Arguments
			if strings.TrimSpace(args) == "" {
				args = "{}"
			}
			toolCallsForMsg = append(toolCallsForMsg, apiToolCall{
				ID: id, Type: "function",
				Function: apiToolFunction{Name: res.ToolCalls[i].Name, Arguments: args},
			})
		}
		messages = append(messages, apiMessage{Role: "assistant", Content: res.Content, ToolCalls: toolCallsForMsg})
		for i, tc := range res.ToolCalls {
			if ctx.Err() != nil {
				out.content = content
				return finish("aborted", true)
			}
			tcID := toolCallsForMsg[i].ID
			invalidArgs := false
			argsMap := map[string]any{}
			rawArgs := strings.TrimSpace(tc.Arguments)
			if rawArgs != "" {
				if err := json.Unmarshal([]byte(rawArgs), &argsMap); err != nil || argsMap == nil {
					invalidArgs = true
					argsMap = map[string]any{}
				}
			}
			argsSum := argsSummary(argsMap)
			if invalidArgs {
				argsSum = truncateRunesEllipsis(RedactSecrets(rawArgs), 300)
			}
			if err := sse.emit("tool_call", map[string]any{"name": tc.Name, "args_summary": argsSum}); err != nil {
				out.content = content
				return finish("aborted", true)
			}
			// Invalid JSON is executed through the registry with empty args so
			// schema validation records a safe validation_failed tool error and
			// still writes the audit/tool_call record.
			execArgs := argsMap
			if invalidArgs {
				// Every closed-registry schema forbids additional properties, so
				// this sentinel deterministically yields validation_failed without
				// running the handler with default arguments.
				execArgs = map[string]any{"__invalid_json_arguments__": true}
			}
			resTool, rec, terr := a.exec.Run(ctx, p, conv.ID, assistantID, tc.Name, execArgs)
			records = append(records, rec)
			summary := resTool.Summary
			if terr != nil {
				summary = "工具错误（" + terr.Code + "）：" + truncateRunesEllipsis(terr.Message, 160)
			} else if summary == "" {
				summary = "工具执行完成"
			}
			trPayload := map[string]any{
				"name": tc.Name, "summary": summary, "duration_ms": rec.DurationMS, "truncated": rec.Truncated,
			}
			if terr != nil {
				trPayload["error_code"] = terr.Code
			}
			if err := sse.emit("tool_result", trPayload); err != nil {
				out.content = content
				return finish("aborted", true)
			}
			if terr != nil {
				rawErr := fmt.Sprintf(`{"error":{"code":%q,"message":%q}}`, terr.Code, terr.Message)
				wrapped, _ := budget.wrap("tool:"+tc.Name, tcID, rawErr)
				messages = append(messages, apiMessage{Role: "tool", ToolCallID: tcID, Content: wrapped})
				continue
			}
			indexed := collector.Add(resTool.Citations...)
			payloadObj := map[string]any{"data": resTool.Data, "citations": indexed}
			raw, merr := json.Marshal(payloadObj)
			if merr != nil {
				raw = []byte(`{"data":"工具结果序列化失败"}`)
			}
			wrapped, truncated := budget.wrap("tool:"+tc.Name, tcID, string(raw))
			if truncated {
				records[len(records)-1].Truncated = true
			}
			messages = append(messages, apiMessage{Role: "tool", ToolCallID: tcID, Content: wrapped})
		}
	}
	out.content = content
	return finish("tool_loop_limit", false)
}

// secureDecryptContent decrypts a stored message body using its AAD.
func secureDecryptContent(a *AIServer, messageID, ciphertext string) (string, error) {
	raw, err := decryptMessageContent(a.srv.Key, messageID, ciphertext)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}
