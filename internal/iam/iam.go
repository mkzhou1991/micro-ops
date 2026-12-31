// Package iam implements identity, API token, system settings, audit and
// timeline APIs for the MicroOps control plane.
package iam

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/audit"
	"github.com/mkzhou1991/micro-ops/internal/auth"
)

type service struct {
	s *api.Server
}

// Register wires the IAM and audit HTTP routes onto the shared API server.
func Register(s *api.Server) {
	if s == nil {
		return
	}
	svc := &service{s: s}
	s.AddFeature(svc.routes, nil)
}

func (svc *service) routes(r chi.Router) {
	// Users and roles.
	r.Get("/users", svc.require(auth.PermUsersManage, svc.handleListUsers))
	r.Post("/users", svc.require(auth.PermUsersManage, svc.handleCreateUser))
	r.Patch("/users/{id}", svc.require(auth.PermUsersManage, svc.handlePatchUser))
	r.Post("/users/{id}/reset-password", svc.require(auth.PermUsersManage, svc.handleResetUserPassword))
	r.Post("/users/{id}/reset-totp", svc.require(auth.PermUsersManage, svc.handleResetUserTOTP))
	r.Get("/roles", svc.handleListRoles)

	// API tokens are self-service for any logged-in account; admins may manage
	// every account's tokens. Interactive sessions only: an API token must not
	// be able to mint or revoke tokens.
	r.Get("/api-tokens", svc.requireSession(svc.handleListAPITokens))
	r.Post("/api-tokens", svc.requireSession(svc.handleCreateAPIToken))
	r.Delete("/api-tokens/{id}", svc.requireSession(svc.handleRevokeAPIToken))

	// System settings.
	r.Get("/settings", svc.handleGetSettings)
	r.Patch("/settings", svc.require(auth.PermSystemManage, svc.handlePatchSettings))

	// Audit log, chain verification and anchors.
	r.Get("/audit/events", svc.require(auth.PermAuditRead, svc.handleListAuditEvents))
	r.Get("/audit/events/export", svc.require(auth.PermAuditExport, svc.handleExportAuditEvents))
	r.Post("/audit/verify", svc.require(auth.PermAuditRead, svc.handleVerifyAudit))
	r.Get("/audit/anchors", svc.require(auth.PermAuditRead, svc.handleListAuditAnchors))
	r.Post("/audit/anchors", svc.requireAny([]string{auth.PermSystemManage, auth.PermAuditExport}, svc.handleCreateAuditAnchor))

	// Aggregated event timeline.
	r.Get("/timeline", svc.require(auth.PermTimelineRead, svc.handleTimeline))
}

type httpError struct {
	status  int
	code    string
	message string
}

func (e *httpError) Error() string { return e.message }

func validationError(message string) error {
	return &httpError{status: http.StatusUnprocessableEntity, code: "validation_failed", message: message}
}

func conflictError(message string) error {
	return &httpError{status: http.StatusConflict, code: "conflict", message: message}
}

func notFoundError(message string) error {
	return &httpError{status: http.StatusNotFound, code: "not_found", message: message}
}

func forbiddenError(message string) error {
	return &httpError{status: http.StatusForbidden, code: "auth.forbidden", message: message}
}

// fail maps domain errors to the standard API error envelope and keeps
// unexpected database errors out of responses.
func (svc *service) fail(w http.ResponseWriter, r *http.Request, err error, fallback string) {
	var he *httpError
	if errors.As(err, &he) {
		api.WriteError(w, r, he.status, he.code, he.message)
		return
	}
	if svc.s != nil && svc.s.Log != nil {
		svc.s.Log.Error("iam request failed", "path", r.URL.Path, "error", err)
	}
	api.WriteError(w, r, http.StatusInternalServerError, "internal_error", fallback)
}

func principalFrom(r *http.Request) (*auth.Principal, bool) {
	p, ok := auth.FromContext(r.Context())
	return p, ok && p != nil
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	if err := api.DecodeJSON(r, dst); err != nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "请求格式错误")
		return false
	}
	return true
}

func decodeOptionalEmptyBody(w http.ResponseWriter, r *http.Request) bool {
	var req struct{}
	if err := api.DecodeOptionalJSON(r, &req); err != nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "请求格式错误")
		return false
	}
	return true
}

// requireAny gates a route on any one of the supplied permissions. The shared
// api.Server.Require helper only supports a single permission, while audit
// anchors are allowed for either system.manage or audit.export.
func (svc *service) requireAny(permissions []string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := principalFrom(r)
		if !ok {
			api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
			return
		}
		for _, permission := range permissions {
			if principalCan(p, permission) {
				next(w, r)
				return
			}
		}
		svc.denyPermission(w, r, p, permissions)
	}
}

// principalCan evaluates permissions with token scopes enforced even for
// admin-owned tokens. The shared Principal.Can treats the admin role as a
// wildcard, so without this local guard an admin token carrying only
// hosts:read would still pass users.manage / system.manage / audit.export.
func principalCan(p *auth.Principal, permission string) bool {
	if p == nil {
		return false
	}
	if p.AuthType == "token" {
		return p.Permissions != nil && p.Permissions[permission]
	}
	return p.Can(permission)
}

func (svc *service) denyPermission(w http.ResponseWriter, r *http.Request, p *auth.Principal, permissions []string) {
	target := "permission"
	if len(permissions) > 0 {
		target = permissions[0]
	}
	ev := audit.FromPrincipal(p, "ACCESS_DENIED", "permission", target, "")
	ev.Result, ev.ResultCode = "denied", "auth.forbidden"
	ev.Params = map[string]any{"permissions": permissions, "path": r.URL.Path, "method": r.Method}
	_ = audit.Log(r.Context(), svc.s.Store.Pool, ev)
	api.WriteError(w, r, http.StatusForbidden, "auth.forbidden", "当前账号没有执行该操作的权限")
}

// require keeps using api.Server.Require for the actual gate and audit trail,
// while additionally applying token-scope semantics from principalCan.
func (svc *service) require(permission string, next http.HandlerFunc) http.HandlerFunc {
	gated := svc.s.Require(permission, next)
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := principalFrom(r)
		if !ok {
			gated(w, r)
			return
		}
		if !principalCan(p, permission) {
			svc.denyPermission(w, r, p, []string{permission})
			return
		}
		gated(w, r)
	}
}

// requireSession ensures interactive session credentials are used for token
// lifecycle management.
func (svc *service) requireSession(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := principalFrom(r)
		if !ok {
			api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
			return
		}
		if p.AuthType == "token" {
			ev := audit.FromPrincipal(p, "ACCESS_DENIED", "session", "api_tokens", "")
			ev.Result, ev.ResultCode = "denied", "auth.forbidden"
			ev.Params = map[string]any{"path": r.URL.Path, "method": r.Method, "reason": "interactive_session_required"}
			_ = audit.Log(r.Context(), svc.s.Store.Pool, ev)
			api.WriteError(w, r, http.StatusForbidden, "auth.forbidden", "API Token 不能管理 Token，请使用浏览器会话")
			return
		}
		next(w, r)
	}
}

// rowScanner is implemented by both pgx.Row and pgx.Rows.
type rowScanner interface {
	Scan(dest ...any) error
}

func parseBoundedInt(raw string, fallback, minValue, maxValue int, name string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < minValue || n > maxValue {
		return 0, validationError(fmt.Sprintf("%s 必须为 %d-%d 的整数", name, minValue, maxValue))
	}
	return n, nil
}

func parsePagination(q url.Values) (page, pageSize int, err error) {
	page, err = parseBoundedInt(q.Get("page"), 1, 1, 1_000_000, "page")
	if err != nil {
		return 0, 0, err
	}
	pageSize, err = parseBoundedInt(q.Get("page_size"), 20, 1, 100, "page_size")
	if err != nil {
		return 0, 0, err
	}
	return page, pageSize, nil
}

func sortedScopeGroups(p *auth.Principal) []string {
	if p == nil {
		return []string{}
	}
	out := make([]string, 0, len(p.ScopeGroups))
	for group := range p.ScopeGroups {
		if group != "" {
			out = append(out, group)
		}
	}
	sort.Strings(out)
	return out
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func decodeStringSlice(raw []byte) []string {
	var out []string
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return nonNilStrings(out)
}
