package api

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/internal/audit"
	"github.com/mkzhou1991/micro-ops/internal/auth"
	"github.com/mkzhou1991/micro-ops/internal/secure"
)

type ctxKey string

const (
	ctxRequestID ctxKey = "request_id"
	ctxPrincipal        = "principal"
)

func requestIDFrom(ctx context.Context) string {
	if v, ok := ctx.Value(ctxRequestID).(string); ok {
		return v
	}
	return ""
}

type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = 200
	}
	n, err := s.ResponseWriter.Write(b)
	s.bytes += n
	return n, err
}

// Flush lets SSE responses flush through the logging wrapper.
func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Hijack lets WebSocket upgrades (Web SSH terminal) take over the connection
// through the request-id/logging wrapper.
func (s *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := s.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("underlying ResponseWriter does not support hijacking")
	}
	return h.Hijack()
}

// Unwrap is used by http.ResponseController and newer stdlib helpers.
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func (s *Server) baseMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		reqID := r.Header.Get("X-Request-ID")
		if len(reqID) < 8 || len(reqID) > 64 {
			reqID = newRequestID()
		}
		ctx := context.WithValue(r.Context(), ctxRequestID, reqID)
		r = r.WithContext(ctx)
		w.Header().Set("X-Request-ID", reqID)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		rec := &statusRecorder{ResponseWriter: w}
		defer func() {
			if p := recover(); p != nil {
				s.Log.Error("http handler panic", "panic", p, "stack", string(debug.Stack()), "path", r.URL.Path)
				if rec.status == 0 {
					writeError(rec, r, http.StatusInternalServerError, "internal_error", "服务内部错误")
				}
			}
			s.Log.Info("http request", "method", r.Method, "path", r.URL.Path, "status", rec.status,
				"duration_ms", time.Since(start).Milliseconds(), "request_id", reqID, "remote", clientIP(r))
		}()
		if strings.HasPrefix(r.URL.Path, "/api/") && r.Method != http.MethodGet && r.Method != http.MethodHead {
			r.Body = http.MaxBytesReader(rec, r.Body, 2<<20)
		}
		next.ServeHTTP(rec, r)
	})
}

func newRequestID() string {
	tok, err := secure.RandomToken(12)
	if err != nil {
		return hex.EncodeToString([]byte(time.Now().Format("20060102150405.000000")))
	}
	return "req_" + tok
}

func clientIP(r *http.Request) string {
	host := r.RemoteAddr
	if i := strings.LastIndex(host, ":"); i > 0 {
		host = host[:i]
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return "unknown"
	}
	return host
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func sessionToken(r *http.Request) string {
	c, err := r.Cookie("micromgr_session")
	if err != nil {
		return ""
	}
	return c.Value
}

// authenticate resolves either a browser session cookie or a bearer API
// token into a Principal. It never trusts client-supplied roles.
func (s *Server) authenticate(r *http.Request) (*auth.Principal, error) {
	ctx := r.Context()
	if token := bearerToken(r); token != "" {
		if !strings.HasPrefix(token, "mgr_") {
			return nil, errors.New("invalid token")
		}
		var p auth.Principal
		var scopeGroupsRaw, tokenScopesRaw []byte
		var disabled bool
		var expiresAt, revokedAt *time.Time
		err := s.Store.Pool.QueryRow(ctx, `SELECT u.id, u.username, u.display_name, u.role, u.scope_groups, u.disabled,
			t.id, t.scopes, t.expires_at, t.revoked_at
			FROM config.api_tokens t JOIN config.users u ON u.id=t.user_id WHERE t.token_hash=$1`, hashToken(token)).
			Scan(&p.UserID, &p.Username, &p.DisplayName, &p.Role, &scopeGroupsRaw, &disabled, &p.TokenID, &tokenScopesRaw, &expiresAt, &revokedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, errors.New("invalid token")
		}
		if err != nil {
			return nil, err
		}
		if disabled || (expiresAt != nil && time.Now().After(*expiresAt)) || revokedAt != nil {
			return nil, errors.New("token expired or revoked")
		}
		var scopes []string
		_ = json.Unmarshal(tokenScopesRaw, &scopes)
		var groups []string
		_ = json.Unmarshal(scopeGroupsRaw, &groups)
		p.AuthType, p.Permissions = "token", auth.IntersectTokenPermissions(p.Role, scopes)
		p.ScopeGroups = toSet(groups)
		p.SourceIP, p.RequestID = clientIP(r), requestIDFrom(ctx)
		_, _ = s.Store.Pool.Exec(ctx, `UPDATE config.api_tokens SET last_used_at=now() WHERE id=$1`, p.TokenID)
		return &p, nil
	}
	tok := sessionToken(r)
	if tok == "" {
		return nil, errors.New("authentication required")
	}
	var p auth.Principal
	var groupsRaw []byte
	var expires time.Time
	err := s.Store.Pool.QueryRow(ctx, `SELECT u.id, u.username, u.display_name, u.role, u.scope_groups, s.csrf_token, s.expires_at
		FROM config.sessions s JOIN config.users u ON u.id=s.user_id
		WHERE s.token_hash=$1 AND u.disabled=false`, hashToken(tok)).
		Scan(&p.UserID, &p.Username, &p.DisplayName, &p.Role, &groupsRaw, &p.CSRFToken, &expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errors.New("authentication required")
	}
	if err != nil {
		return nil, err
	}
	if time.Now().After(expires) {
		_, _ = s.Store.Pool.Exec(ctx, `DELETE FROM config.sessions WHERE token_hash=$1`, hashToken(tok))
		return nil, errors.New("session expired")
	}
	var groups []string
	_ = json.Unmarshal(groupsRaw, &groups)
	p.AuthType, p.Permissions, p.ScopeGroups = "session", auth.PermissionSet(p.Role), toSet(groups)
	p.SourceIP, p.RequestID = clientIP(r), requestIDFrom(ctx)
	_, _ = s.Store.Pool.Exec(ctx, `UPDATE config.sessions SET last_seen_at=now() WHERE token_hash=$1 AND last_seen_at < now()-interval '60 seconds'`, hashToken(tok))
	return &p, nil
}

func toSet(vals []string) map[string]bool {
	out := map[string]bool{}
	for _, v := range vals {
		out[v] = true
	}
	return out
}

// requireAuth authenticates cookie/token credentials and enforces CSRF for
// cookie-authenticated state-changing requests.
func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := s.authenticate(r)
		if err != nil {
			writeError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
			return
		}
		if p.AuthType == "session" && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if !strings.EqualFold(r.Header.Get("X-CSRF-Token"), p.CSRFToken) || p.CSRFToken == "" {
				writeError(w, r, http.StatusForbidden, "csrf.invalid", "CSRF 校验失败，请刷新页面后重试")
				return
			}
			if origin := r.Header.Get("Origin"); origin != "" {
				if !sameOrigin(origin, r.Host) {
					writeError(w, r, http.StatusForbidden, "csrf.invalid", "请求来源校验失败")
					return
				}
			}
		}
		ctx := auth.WithPrincipal(r.Context(), p)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func sameOrigin(origin, host string) bool {
	origin = strings.TrimSuffix(strings.ToLower(origin), "/")
	if strings.HasPrefix(origin, "http://") {
		origin = strings.TrimPrefix(origin, "http://")
	} else if strings.HasPrefix(origin, "https://") {
		origin = strings.TrimPrefix(origin, "https://")
	}
	return strings.EqualFold(origin, host)
}

func (s *Server) require(permission string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := auth.FromContext(r.Context())
		if !ok {
			writeError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
			return
		}
		if !p.Can(permission) {
			ev := audit.FromPrincipal(p, "ACCESS_DENIED", "permission", permission, "")
			ev.Result, ev.ResultCode, ev.Params = "denied", "auth.forbidden", map[string]any{"permission": permission, "path": r.URL.Path, "method": r.Method}
			_ = audit.Log(r.Context(), s.Store.Pool, ev)
			writeError(w, r, http.StatusForbidden, "auth.forbidden", "当前账号没有执行该操作的权限")
			return
		}
		next(w, r)
	}
}

// Require is the exported permission gate used by feature packages.
func (s *Server) Require(permission string, next http.HandlerFunc) http.HandlerFunc {
	return s.require(permission, next)
}

func loggerWithRequestID(log *slog.Logger) *slog.Logger {
	return log.With("component", "api")
}
