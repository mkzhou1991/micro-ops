package actions

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/mkzhou1991/micro-ops/gen/agentv1"
	"github.com/mkzhou1991/micro-ops/internal/agentproxy"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/audit"
	"github.com/mkzhou1991/micro-ops/internal/auth"
)

const defaultJobWorkers = 4

// proxyClient is the subset of agentproxy.Server used by this module. Keeping
// it as an interface lets tests exercise the full preview/submit/worker flow
// with a deterministic in-memory agent proxy.
type proxyClient interface {
	Command(ctx context.Context, hostID, kind string, args any, timeout time.Duration) (json.RawMessage, error)
	RegisterActionWaiter(jobID string) <-chan *agentv1.ActionResult
	UnregisterActionWaiter(jobID string)
	SendAction(ctx context.Context, hostID, jobID, actionType string, params any, reason string, timeout time.Duration) error
	SendActionCancel(hostID, jobID string) error
	Online(hostID string) bool
}

// Service owns the actions/jobs/runbooks feature registered on api.Server.
type Service struct {
	srv     *api.Server
	hub     *Hub
	proxy   proxyClient
	workers int
	wake    chan struct{}
	wg      sync.WaitGroup
}

// NewService constructs the feature service (no goroutines started).
func NewService(s *api.Server) *Service {
	workers := defaultJobWorkers
	if raw := strings.TrimSpace(os.Getenv("MICROMGR_JOB_WORKERS")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			if n < 1 {
				n = 1
			}
			if n > 32 {
				n = 32
			}
			workers = n
		}
	}
	svc := &Service{srv: s, hub: NewHub(), workers: workers, wake: make(chan struct{}, 1)}
	if s != nil && s.Proxy != nil {
		svc.proxy = s.Proxy
	}
	return svc
}

// Register wires the actions/jobs/runbooks feature into the API server.
func Register(s *api.Server) {
	if s == nil {
		return
	}
	svc := NewService(s)
	s.AddFeature(svc.routes, svc.Start)
}

func (svc *Service) routes(r chi.Router) {
	r.Post("/actions/preview", svc.handlePreview)
	r.Post("/actions", svc.handleSubmit)

	r.Get("/jobs", svc.srv.Require(auth.PermActionsRead, svc.handleListJobs))
	r.Get("/jobs/{id}", svc.srv.Require(auth.PermActionsRead, svc.handleGetJob))
	r.Post("/jobs/{id}/cancel", svc.srv.Require(auth.PermActionsRead, svc.handleCancelJob))
	r.Get("/jobs/{id}/stream", svc.srv.Require(auth.PermActionsRead, svc.handleJobStream))
	r.Get("/events/stream", svc.srv.Require(auth.PermActionsRead, svc.handleEventStream))

	r.Get("/runbooks", svc.srv.Require(auth.PermActionsRead, svc.handleListRunbooks))
	r.Patch("/runbooks/{id}", svc.handlePatchRunbook)
}

func (svc *Service) logWarn(msg string, args ...any) {
	if svc != nil && svc.srv != nil && svc.srv.Log != nil {
		svc.srv.Log.Warn(msg, args...)
	}
}

func (svc *Service) logError(msg string, args ...any) {
	if svc != nil && svc.srv != nil && svc.srv.Log != nil {
		svc.srv.Log.Error(msg, args...)
	}
}

func (svc *Service) wakeWorker() {
	select {
	case svc.wake <- struct{}{}:
	default:
	}
}

// decodeStrictJSON decodes one JSON object, rejecting unknown fields, trailing
// values and non-integer-preserving number decoding.
func decodeStrictJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return errors.New("request body is required")
	}
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("request body must contain a single JSON object")
	}
	return nil
}

func decodeParamsMap(raw []byte) (map[string]any, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return map[string]any{}, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("params must contain a single JSON value")
	}
	if v == nil {
		return map[string]any{}, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("params must be a JSON object")
	}
	return m, nil
}

func writeErrorDetails(w http.ResponseWriter, r *http.Request, status int, code, message string, details map[string]any) {
	body := map[string]any{
		"error": api.ErrorDetail{Code: code, Message: message, RequestID: api.RequestIDFrom(r.Context())},
	}
	for k, v := range details {
		body[k] = v
	}
	api.WriteJSON(w, status, body)
}

func parseBoundedInt(raw string, def, min, max int) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return def
	}
	if n < min {
		return min
	}
	if n > max {
		return max
	}
	return n
}

func mergeParams(base map[string]any, extra map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(extra))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

// auditAccessDenied writes an ACCESS_DENIED event in its own transaction.
func (svc *Service) auditAccessDenied(ctx context.Context, p *auth.Principal, permissions []string, targetID string, extra map[string]any) {
	if svc == nil || svc.srv == nil || svc.srv.Store == nil || p == nil {
		return
	}
	params := mergeParams(map[string]any{"permissions": permissions}, extra)
	ev := audit.FromPrincipal(p, "ACCESS_DENIED", "permission", targetID, "")
	ev.Result, ev.ResultCode, ev.Params = "denied", "auth.forbidden", params
	actx, cancel := ensureAuditCtx(ctx)
	defer cancel()
	if err := audit.Log(actx, svc.srv.Store.Pool, ev); err != nil {
		svc.logWarn("audit access denied failed", "error", err)
	}
}

// auditActionDenied writes an ACTION_DENIED event in its own transaction.
func (svc *Service) auditActionDenied(ctx context.Context, p *auth.Principal, actionType, resultCode, message string, extra map[string]any) {
	if svc == nil || svc.srv == nil || svc.srv.Store == nil || p == nil {
		return
	}
	params := mergeParams(map[string]any{"action_type": actionType, "message": message}, extra)
	ev := audit.FromPrincipal(p, "ACTION_DENIED", "action", actionType, "")
	ev.Result, ev.ResultCode, ev.Params = "denied", resultCode, params
	actx, cancel := ensureAuditCtx(ctx)
	defer cancel()
	if err := audit.Log(actx, svc.srv.Store.Pool, ev); err != nil {
		svc.logWarn("audit action denied failed", "error", err)
	}
}

func ensureAuditCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx != nil && ctx.Err() == nil {
		return ctx, func() {}
	}
	return context.WithTimeout(context.Background(), 3*time.Second)
}

// ensureDBContext returns ctx when still alive, otherwise a bounded background
// context so in-flight target outcomes can be finalized during shutdown.
func ensureDBContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx != nil && ctx.Err() == nil {
		return ctx, func() {}
	}
	return context.WithTimeout(context.Background(), 5*time.Second)
}

// classifyHelperError maps helper/agent errors to API status/code/message.
func classifyHelperError(err error) (int, string, string) {
	if err == nil {
		return 500, "internal_error", "未知错误"
	}
	if errors.Is(err, agentproxy.ErrHostOffline) {
		return http.StatusConflict, "host_offline", "主机离线或隧道不存在，无法获取预览"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return http.StatusGatewayTimeout, "helper_timeout", "helper 预览超时"
	}
	if errors.Is(err, context.Canceled) {
		return http.StatusServiceUnavailable, "helper_unavailable", "请求在等待 helper 期间被取消"
	}
	var re *agentproxy.RemoteError
	if errors.As(err, &re) {
		code := strings.ToLower(strings.TrimSpace(re.Code))
		msg := truncateUTF8(strings.TrimSpace(re.Message), 300)
		switch code {
		case "helper_unavailable", "helper_not_running":
			return http.StatusServiceUnavailable, "helper_unavailable", "helper 不可用，无法获取预览" + suffixDetail(msg)
		case "policy_denied":
			return http.StatusForbidden, "capability_disabled", "主机本地策略拒绝该操作" + suffixDetail(msg)
		case "validation_failed":
			return http.StatusUnprocessableEntity, "validation_failed", "参数校验失败" + suffixDetail(msg)
		default:
			if strings.Contains(strings.ToLower(re.Message), "helper is not running") || strings.Contains(strings.ToLower(re.Message), "helper not connected") {
				return http.StatusServiceUnavailable, "helper_unavailable", "helper 不可用，无法获取预览" + suffixDetail(msg)
			}
			if code == "" {
				code = "helper_error"
			}
			return http.StatusBadGateway, "helper_error", "helper 返回错误（" + code + "）" + suffixDetail(msg)
		}
	}
	return http.StatusBadGateway, "helper_error", "helper 调用失败: " + truncateUTF8(err.Error(), 300)
}

func suffixDetail(detail string) string {
	if detail == "" {
		return ""
	}
	return ": " + detail
}
