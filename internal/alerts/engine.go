package alerts

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/audit"
	"github.com/mkzhou1991/micro-ops/internal/auth"
	"github.com/mkzhou1991/micro-ops/internal/ids"
	"github.com/mkzhou1991/micro-ops/internal/netguard"
)

// Engine owns the alert evaluator, the notification outbox worker and their
// HTTP handlers. One Engine is created per api.Server.
type Engine struct {
	s       *api.Server
	log     *slog.Logger
	allowed []*net.IPNet

	tick          time.Duration
	workerTick    time.Duration
	retentionDays int

	startOnce sync.Once
}

// Register wires the alerts module into the API server. main only needs to
// call alerts.Register(srv) before srv.Start(ctx) and srv.Router().
func Register(s *api.Server) {
	e := newEngine(s)
	s.AddFeature(e.routes, e.Start)
}

func newEngine(s *api.Server) *Engine {
	allowed, err := netguard.ParseAllowlist(s.Cfg.ProbeAllowedCIDR)
	if err != nil {
		// Fail closed: a malformed allowlist means no private destinations are
		// permitted for notifications.
		allowed = nil
		if s.Log != nil {
			s.Log.Warn("invalid probe allowlist; notification egress allowlist disabled", "error", err)
		}
	}
	tick := s.Cfg.EvalInterval
	if tick <= 0 || tick > 5*time.Second {
		tick = 5 * time.Second
	}
	log := s.Log
	if log == nil {
		log = slog.Default()
	}
	return &Engine{
		s: s, log: log, allowed: allowed,
		tick: tick, workerTick: time.Second, retentionDays: s.Cfg.AlertRetentionDays,
	}
}

func (e *Engine) routes(r chi.Router) {
	s := e.s
	r.Get("/alerts", s.Require(auth.PermAlertsRead, e.handleListAlerts))
	r.Get("/alerts/{id}", s.Require(auth.PermAlertsRead, e.handleGetAlert))
	r.Post("/alerts/{id}/ack", s.Require(auth.PermAlertsManage, e.handleAckAlert))
	r.Post("/alerts/{id}/silence", s.Require(auth.PermAlertsManage, e.handleSilenceAlert))

	// Rule management is an operator/admin configuration surface.
	r.Get("/alert-rules", e.anyPerm([]string{auth.PermAlertsRead, auth.PermAlertsManage}, e.handleListRules))
	r.Post("/alert-rules", s.Require(auth.PermAlertsManage, e.handleCreateRule))
	r.Patch("/alert-rules/{id}", s.Require(auth.PermAlertsManage, e.handleUpdateRule))
	r.Delete("/alert-rules/{id}", s.Require(auth.PermAlertsManage, e.handleDeleteRule))

	r.Get("/silences", e.anyPerm([]string{auth.PermAlertsRead, auth.PermAlertsManage}, e.handleListSilences))
	r.Post("/silences", s.Require(auth.PermAlertsManage, e.handleCreateSilence))
	r.Delete("/silences/{id}", s.Require(auth.PermAlertsManage, e.handleDeleteSilence))

	r.Get("/notification-channels", e.anyPerm([]string{auth.PermAlertsRead, auth.PermAlertsManage, auth.PermSystemManage}, e.handleListChannels))
	r.Post("/notification-channels", e.anyPerm([]string{auth.PermAlertsManage, auth.PermSystemManage}, e.handleCreateChannel))
	r.Patch("/notification-channels/{id}", e.anyPerm([]string{auth.PermAlertsManage, auth.PermSystemManage}, e.handleUpdateChannel))
	r.Delete("/notification-channels/{id}", e.anyPerm([]string{auth.PermAlertsManage, auth.PermSystemManage}, e.handleDeleteChannel))
	r.Post("/notification-channels/{id}/test", e.anyPerm([]string{auth.PermAlertsManage, auth.PermSystemManage}, e.handleTestChannel))
	r.Get("/notification-deliveries", e.anyPerm([]string{auth.PermAlertsRead, auth.PermAlertsManage, auth.PermSystemManage}, e.handleListDeliveries))
}

// anyPerm allows any one of the listed permissions. When none match, it falls
// back to the standard Require gate so the 403 response and ACCESS_DENIED
// audit stay identical to every other module.
func (e *Engine) anyPerm(perms []string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := auth.FromContext(r.Context())
		if !ok {
			api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
			return
		}
		for _, perm := range perms {
			if p.Can(perm) {
				h(w, r)
				return
			}
		}
		e.s.Require(perms[0], h)(w, r)
	}
}

// Start launches the evaluator and delivery worker. It is guarded so a single
// process runs at most one evaluator loop even if Start is called twice.
func (e *Engine) Start(ctx context.Context) {
	e.startOnce.Do(func() {
		go e.evalLoop(ctx)
		go e.deliveryLoop(ctx)
		go e.retentionLoop(ctx)
	})
}

type apiError struct {
	status  int
	code    string
	message string
}

func (e *apiError) Error() string { return e.message }

func newAPIError(status int, code, message string) *apiError {
	return &apiError{status: status, code: code, message: message}
}

func validationError(format string, args ...any) *apiError {
	return newAPIError(http.StatusUnprocessableEntity, "validation_failed", fmt.Sprintf(format, args...))
}

var errAlertNotFound = newAPIError(http.StatusNotFound, "not_found", "告警不存在或不在当前账号范围内")

func (e *Engine) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var ae *apiError
	if errors.As(err, &ae) {
		api.WriteError(w, r, ae.status, ae.code, ae.message)
		return
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		api.WriteError(w, r, http.StatusConflict, "conflict", "名称已存在")
		return
	}
	e.log.Error("alerts request failed", "method", r.Method, "path", r.URL.Path, "error", err)
	api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "服务内部错误")
}

func (e *Engine) internalError(w http.ResponseWriter, r *http.Request, message string, err error) {
	e.log.Error("alerts request failed", "method", r.Method, "path", r.URL.Path, "error", err)
	api.WriteError(w, r, http.StatusInternalServerError, "internal_error", message)
}

func auditTx(ctx context.Context, tx pgx.Tx, p *auth.Principal, action, targetType, targetID, hostID string, params any) error {
	ev := audit.FromPrincipal(p, action, targetType, targetID, hostID)
	ev.Params = params
	return audit.Insert(ctx, tx, ev)
}

// scopeClause returns an SQL fragment of the form
// " AND (<host_id IS NULL OR <hostAlias>.group_id = ANY($N))".
func scopeClause(p *auth.Principal, hostAlias string, nextArg int, hostIDExpr string) (string, []any, bool) {
	if p == nil || p.HasGlobalScope() {
		return "", nil, false
	}
	groups := make([]string, 0, len(p.ScopeGroups))
	for g := range p.ScopeGroups {
		groups = append(groups, g)
	}
	sort.Strings(groups)
	clause := fmt.Sprintf(" AND (%s IS NULL OR %s.group_id = ANY($%d))", hostIDExpr, hostAlias, nextArg)
	return clause, []any{groups}, true
}

func principalOf(r *http.Request) *auth.Principal {
	p, _ := auth.FromContext(r.Context())
	return p
}

func principalName(p *auth.Principal) string {
	if p == nil {
		return ""
	}
	if p.Username != "" {
		return p.Username
	}
	return p.UserID
}

func newID(prefix string) string { return ids.New(prefix) }

func scanRule(scanner interface{ Scan(dest ...any) error }) (Rule, error) {
	var r Rule
	err := scanner.Scan(
		&r.ID, &r.Name, &r.Type, &r.TargetJSON, &r.ConditionJSON,
		&r.ForSeconds, &r.IntervalSeconds, &r.Severity, &r.ChannelsJSON,
		&r.Enabled, &r.IsBuiltin, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt,
	)
	return r, err
}

const ruleColumns = `id, name, type, target_json, condition_json, for_seconds, interval_seconds,
	severity, channels_json, enabled, is_builtin, created_by, created_at, updated_at`

const alertColumns = `a.id, a.rule_id, a.host_id, a.status, a.severity, a.summary, a.labels_json,
	a.value, a.threshold, a.started_at, a.last_seen_at, a.last_notified_at, a.acked_by, a.acked_at,
	a.resolved_at, a.silence_until, r.name, COALESCE(h.name, '')`

func scanAlertItem(scanner interface{ Scan(dest ...any) error }) (AlertItem, error) {
	var a AlertItem
	err := scanner.Scan(
		&a.ID, &a.RuleID, &a.HostID, &a.Status, &a.Severity, &a.Summary, &a.LabelsJSON,
		&a.Value, &a.Threshold, &a.StartedAt, &a.LastSeenAt, &a.LastNotifiedAt,
		&a.AckedBy, &a.AckedAt, &a.ResolvedAt, &a.SilenceUntil, &a.RuleName, &a.HostName,
	)
	return a, err
}
