package ai

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/audit"
	"github.com/mkzhou1991/micro-ops/internal/auth"
)

type analysisResult struct {
	Content   string
	Citations []Citation
	ToolCalls []ToolCallView
	Model     string
	CreatedAt time.Time
}

type collectInvoker struct {
	exec        *Executor
	p           *auth.Principal
	convID      string
	assistantID string
	records     *[]ToolCallRecord
}

func (c *collectInvoker) Invoke(ctx context.Context, name string, args map[string]any) (ToolResult, error) {
	res, rec, terr := c.exec.Run(ctx, c.p, c.convID, c.assistantID, name, args)
	*c.records = append(*c.records, rec)
	if terr != nil {
		return ToolResult{}, terr
	}
	return res, nil
}

// discardResponseWriter lets the JSON analysis endpoints reuse the exact same
// Provider streaming/tool loop without emitting SSE to the client.
type discardResponseWriter struct {
	h http.Header
}

func newDiscardResponseWriter() *discardResponseWriter {
	return &discardResponseWriter{h: http.Header{}}
}

func (d *discardResponseWriter) Header() http.Header         { return d.h }
func (d *discardResponseWriter) Write(b []byte) (int, error) { return len(b), nil }
func (d *discardResponseWriter) WriteHeader(int)             {}
func (d *discardResponseWriter) Flush()                      {}

func recordsToViews(records []ToolCallRecord) []ToolCallView {
	out := make([]ToolCallView, 0, len(records))
	for _, rec := range records {
		argsAny := any(map[string]any{})
		if rec.ArgsRedacted != nil {
			argsAny = rec.ArgsRedacted
		}
		metaAny := any(map[string]any{})
		if rec.ResultMeta != nil {
			metaAny = rec.ResultMeta
		}
		out = append(out, ToolCallView{
			ID: rec.ID, ToolName: rec.ToolName, ArgsJSONRedacted: argsAny, ResultMetaJSON: metaAny,
			DurationMS: rec.DurationMS, Truncated: rec.Truncated, CreatedAt: rec.CreatedAt,
		})
	}
	return out
}

// analyzeQuestion runs the same read-only ToolRegistry/local-rules/Provider
// pipeline for the non-streaming JSON analysis endpoints.
func (a *AIServer) analyzeQuestion(ctx context.Context, p *auth.Principal, question string) (*analysisResult, *aiHTTPError, error) {
	settings, err := loadSettings(ctx, a)
	if err != nil {
		return nil, nil, err
	}
	if !settings.Enabled {
		return nil, &aiHTTPError{Status: http.StatusForbidden, Code: "ai_disabled", Message: "AI 助手未启用，请联系管理员在 AI 设置中开启"}, nil
	}
	runtime, herr, err := a.resolveChatRuntime(ctx, settings)
	if err != nil {
		return nil, nil, err
	}
	if herr != nil {
		return nil, herr, nil
	}
	if runtime.mode == "provider" {
		discard := newDiscardResponseWriter()
		sse := newSSEWriter(discard, nil)
		conv := &conversationRow{ID: "", ContextType: "analysis"}
		outcome := a.runProviderChat(ctx, sse, p, conv, "", question, 0, runtime)
		if outcome.aborted || ctx.Err() != nil {
			return nil, &aiHTTPError{Status: http.StatusServiceUnavailable, Code: "aborted", Message: "请求已取消"}, nil
		}
		if outcome.errorCode != "" && strings.TrimSpace(outcome.content) == "" {
			code := outcome.errorCode
			if code == "" {
				code = "upstream_error"
			}
			return nil, &aiHTTPError{Status: http.StatusBadGateway, Code: code, Message: "模型分析失败"}, nil
		}
		return &analysisResult{
			Content: outcome.content, Citations: outcome.citations, ToolCalls: recordsToViews(outcome.records),
			Model: runtime.provider.Model, CreatedAt: time.Now().UTC(),
		}, nil, nil
	}
	records := make([]ToolCallRecord, 0)
	inv := &collectInvoker{exec: a.exec, p: p, convID: "", assistantID: "", records: &records}
	hosts, err := a.loadLocalHosts(ctx, p)
	if err != nil {
		hosts = nil
	}
	ans := RunLocalRules(ctx, question, hosts, inv)
	if ctx.Err() != nil {
		return nil, &aiHTTPError{Status: http.StatusServiceUnavailable, Code: "aborted", Message: "请求已取消"}, nil
	}
	citations := ans.Citations
	if citations == nil {
		citations = []Citation{}
	}
	return &analysisResult{
		Content: ans.Content, Citations: citations, ToolCalls: recordsToViews(records),
		Model: "local-rules", CreatedAt: time.Now().UTC(),
	}, nil, nil
}

type alertForAnalysis struct {
	ID        string
	RuleID    string
	RuleName  string
	HostID    string
	HostName  string
	GroupID   string
	Status    string
	Severity  string
	Summary   string
	Value     *float64
	Threshold *float64
	StartedAt time.Time
}

func (a *AIServer) handleAlertAIAnalysis(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if id == "" {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "告警 ID 不能为空")
		return
	}
	var body struct{}
	if err := api.DecodeOptionalJSON(r, &body); err != nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "请求格式错误")
		return
	}
	var ar alertForAnalysis
	err := a.srv.Store.Pool.QueryRow(r.Context(), `SELECT i.id, i.rule_id, r.name, COALESCE(i.host_id,''),
		COALESCE(h.name,''), COALESCE(h.group_id,''), i.status, i.severity, i.summary,
		i.value, i.threshold, i.started_at
		FROM config.alert_instances i
		JOIN config.alert_rules r ON r.id = i.rule_id
		LEFT JOIN config.hosts h ON h.id = i.host_id
		WHERE i.id=$1`, id).
		Scan(&ar.ID, &ar.RuleID, &ar.RuleName, &ar.HostID, &ar.HostName, &ar.GroupID,
			&ar.Status, &ar.Severity, &ar.Summary, &ar.Value, &ar.Threshold, &ar.StartedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		api.WriteError(w, r, http.StatusForbidden, "forbidden", "FORBIDDEN: 告警不存在或不在当前账号范围内")
		return
	}
	if err != nil {
		a.srv.Log.Error("load alert for ai analysis failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "告警查询失败")
		return
	}
	if p == nil || (p.Role != "admin" && !p.HasGlobalScope()) {
		if ar.HostID == "" || !ScopeAllowsGroup(p, ar.GroupID) {
			api.WriteError(w, r, http.StatusForbidden, "forbidden", "FORBIDDEN: 告警不存在或不在当前账号范围内")
			return
		}
	}
	question := fmt.Sprintf("请只读分析告警（告警 ID %s）：规则 %s，严重级别 %s，状态 %s，摘要 %s。",
		ar.ID, ar.RuleName, ar.Severity, ar.Status, defaultIfEmpty(ar.Summary, "无"))
	if ar.HostName != "" || ar.HostID != "" {
		question += fmt.Sprintf(" 涉及主机 %s（%s）。", defaultIfEmpty(ar.HostName, ar.HostID), ar.HostID)
	}
	res, herr, err := a.analyzeQuestion(r.Context(), p, question)
	if err != nil {
		a.srv.Log.Error("alert ai analysis failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "告警 AI 分析失败")
		return
	}
	if herr != nil {
		api.WriteError(w, r, herr.Status, herr.Code, herr.Message)
		return
	}
	if res.Citations == nil {
		res.Citations = []Citation{}
	}
	if res.ToolCalls == nil {
		res.ToolCalls = []ToolCallView{}
	}
	ev := audit.FromPrincipal(p, "AI_ALERT_ANALYSIS", "alert", ar.ID, ar.HostID)
	ev.Params = map[string]any{
		"alert_id": ar.ID, "rule_id": ar.RuleID, "model": res.Model,
		"tool_call_count": len(res.ToolCalls), "citation_count": len(res.Citations),
	}
	if err := audit.Log(r.Context(), a.srv.Store.Pool, ev); err != nil {
		a.srv.Log.Error("audit ai alert analysis failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "分析审计写入失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"alert_id": ar.ID, "content": res.Content, "analysis": res.Content,
		"citations": res.Citations, "tool_calls": res.ToolCalls,
		"model": res.Model, "created_at": res.CreatedAt,
	})
}

func (a *AIServer) handleHostAIDiagnosis(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if id == "" {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "主机 ID 不能为空")
		return
	}
	var body struct{}
	if err := api.DecodeOptionalJSON(r, &body); err != nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "请求格式错误")
		return
	}
	rec, err := loadScopedHostByID(r.Context(), a.srv, p, id)
	if errors.Is(err, pgx.ErrNoRows) {
		api.WriteError(w, r, http.StatusForbidden, "forbidden", "FORBIDDEN: 主机不存在或不在当前账号范围内")
		return
	}
	if err != nil {
		a.srv.Log.Error("load host for ai diagnosis failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "主机查询失败")
		return
	}
	if !ScopeAllowsGroup(p, rec.GroupID) {
		api.WriteError(w, r, http.StatusForbidden, "forbidden", "FORBIDDEN: 主机不存在或不在当前账号范围内")
		return
	}
	question := fmt.Sprintf("请只读诊断主机 %s（%s）的状态、CPU、内存、磁盘、告警与近期变更。", rec.Name, rec.ID)
	res, herr, err := a.analyzeQuestion(r.Context(), p, question)
	if err != nil {
		a.srv.Log.Error("host ai diagnosis failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "主机 AI 诊断失败")
		return
	}
	if herr != nil {
		api.WriteError(w, r, herr.Status, herr.Code, herr.Message)
		return
	}
	if res.Citations == nil {
		res.Citations = []Citation{}
	}
	if res.ToolCalls == nil {
		res.ToolCalls = []ToolCallView{}
	}
	ev := audit.FromPrincipal(p, "AI_HOST_DIAGNOSIS", "host", rec.ID, rec.ID)
	ev.Params = map[string]any{
		"host_id": rec.ID, "model": res.Model,
		"tool_call_count": len(res.ToolCalls), "citation_count": len(res.Citations),
	}
	if err := audit.Log(r.Context(), a.srv.Store.Pool, ev); err != nil {
		a.srv.Log.Error("audit ai host diagnosis failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "诊断审计写入失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"host_id": rec.ID, "content": res.Content, "analysis": res.Content,
		"citations": res.Citations, "tool_calls": res.ToolCalls,
		"model": res.Model, "created_at": res.CreatedAt,
	})
}
