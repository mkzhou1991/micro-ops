package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/internal/audit"
	"github.com/mkzhou1991/micro-ops/internal/auth"
	"github.com/mkzhou1991/micro-ops/internal/ids"
	"github.com/mkzhou1991/micro-ops/internal/secure"
)

const sessionCookieName = "micromgr_session"

var usernameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{3,64}$`)

type loginLimiter struct {
	mu       sync.Mutex
	failures map[string][]time.Time
}

func newLoginLimiter() *loginLimiter {
	return &loginLimiter{failures: map[string][]time.Time{}}
}

func (l *loginLimiter) recent(key string, now time.Time) []time.Time {
	var keep []time.Time
	for _, t := range l.failures[key] {
		if now.Sub(t) < 5*time.Minute {
			keep = append(keep, t)
		}
	}
	l.failures[key] = keep
	return keep
}

func (l *loginLimiter) Allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.recent(key, now)) < 5
}

func (l *loginLimiter) Fail(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.failures[key] = append(l.recent(key, now), now)
}

func (l *loginLimiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.failures, key)
}

func (s *Server) handleSetupStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var initialized bool
	if err := s.Store.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM config.users)`).Scan(&initialized); err != nil {
		writeError(w, r, 500, "internal_error", "无法读取初始化状态")
		return
	}
	writeJSON(w, 200, map[string]any{
		"initialized": initialized, "ca_fingerprint": caFingerprint(s.PKI.CACertPEM),
		"setup_token_required": !initialized, "setup_token_source": setupTokenSource(s),
		"agent_gateway": s.Cfg.AgentAddr, "version": Version,
	})
}

func setupTokenSource(s *Server) string {
	if s.Cfg.SetupToken != "" {
		return "env"
	}
	return "file"
}

func (s *Server) handleSetupInit(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SetupToken  string `json:"setup_token"`
		Username    string `json:"username"`
		Email       string `json:"email"`
		DisplayName string `json:"display_name"`
		Password    string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, 422, "validation_failed", "请求格式错误: "+err.Error())
		return
	}
	req.SetupToken = strings.TrimSpace(req.SetupToken)
	req.Username = strings.TrimSpace(req.Username)
	if subtle.ConstantTimeCompare([]byte(hashToken(req.SetupToken)), []byte(hashToken(s.setupToken))) != 1 {
		writeError(w, r, 403, "invalid_setup_token", "初始化 Token 不正确")
		return
	}
	if !usernameRE.MatchString(req.Username) {
		writeError(w, r, 422, "validation_failed", "用户名需为 3-64 位字母、数字、点、下划线或短横线")
		return
	}
	if err := auth.ValidatePasswordStrength(req.Password); err != nil {
		writeError(w, r, 422, "validation_failed", err.Error())
		return
	}
	passwordHash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeError(w, r, 500, "internal_error", "密码处理失败")
		return
	}
	totpSecret, err := auth.GenerateTOTPSecret()
	if err != nil {
		writeError(w, r, 500, "internal_error", "TOTP 初始化失败")
		return
	}
	userID := ids.New("u")
	secretEnc, err := secure.Encrypt(s.Key, []byte(totpSecret), "config.users.totp_secret_enc:"+userID)
	if err != nil {
		writeError(w, r, 500, "internal_error", "TOTP 加密失败")
		return
	}
	challenge, err := secure.RandomToken(32)
	if err != nil {
		writeError(w, r, 500, "internal_error", "challenge 生成失败")
		return
	}
	expires := time.Now().Add(15 * time.Minute)
	displayName := strings.TrimSpace(req.DisplayName)
	if displayName == "" {
		displayName = req.Username
	}
	err = s.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `SELECT pg_advisory_xact_lock(742003)`); err != nil {
			return err
		}
		var count int
		if err := tx.QueryRow(r.Context(), `SELECT count(*) FROM config.users`).Scan(&count); err != nil {
			return err
		}
		if count > 0 {
			return &apiErr{status: 409, code: "conflict", message: "系统已完成初始化"}
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO config.users
			(id, username, email, display_name, password_hash, role, totp_secret_enc, totp_enabled)
			VALUES ($1,$2,$3,$4,$5,'admin',$6,false)`,
			userID, req.Username, strings.TrimSpace(req.Email), displayName, passwordHash, secretEnc); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO config.auth_challenges(token_hash, user_id, purpose, expires_at)
			VALUES ($1,$2,'setup_totp',$3)`, hashToken(challenge), userID, expires); err != nil {
			return err
		}
		ev := audit.FromPrincipal(nil, "SETUP_INIT", "user", userID, "")
		ev.ActorID, ev.ActorName, ev.ActorType, ev.SourceIP, ev.RequestID = userID, req.Username, "user", clientIP(r), requestIDFrom(r.Context())
		ev.Params = map[string]any{"username": req.Username, "role": "admin"}
		return audit.Insert(r.Context(), tx, ev)
	})
	if err != nil {
		var ae *apiErr
		if errors.As(err, &ae) {
			writeError(w, r, ae.status, ae.code, ae.message)
			return
		}
		writeError(w, r, 500, "internal_error", "初始化失败，请检查数据库连接")
		return
	}
	writeJSON(w, 201, map[string]any{
		"user_id": userID, "username": req.Username, "totp_secret": totpSecret,
		"otpauth_uri": auth.OTPAuthURI("MicroOps", req.Username, totpSecret),
		"challenge":   challenge, "expires_at": expires.UTC(),
	})
}

type apiErr struct {
	status  int
	code    string
	message string
}

var (
	errTOTPReplay        = errors.New("totp code already used")
	errTOTPChallengeUsed = errors.New("totp challenge already consumed")
)

func (e *apiErr) Error() string { return e.message }

type userRecord struct {
	ID, Username, Email, DisplayName, Role string
	PasswordHash                           string
	TotpSecretEnc                          *string
	TotpEnabled, Disabled                  bool
	ScopeGroups                            []byte
}

func (s *Server) loadUser(ctx context.Context, where string, arg any) (*userRecord, error) {
	var u userRecord
	err := s.Store.Pool.QueryRow(ctx, `SELECT id, username, email, display_name, role, password_hash,
		totp_secret_enc, totp_enabled, disabled, scope_groups FROM config.users WHERE `+where, arg).
		Scan(&u.ID, &u.Username, &u.Email, &u.DisplayName, &u.Role, &u.PasswordHash,
			&u.TotpSecretEnc, &u.TotpEnabled, &u.Disabled, &u.ScopeGroups)
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, 422, "validation_failed", "请求格式错误")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	now := time.Now()
	limitKey := strings.ToLower(req.Username) + "|" + clientIP(r)
	if !s.loginLimiter.Allow(limitKey, now) {
		writeError(w, r, 429, "rate_limited", "登录失败次数过多，请 5 分钟后再试")
		return
	}
	u, err := s.loadUser(r.Context(), `lower(username)=lower($1)`, req.Username)
	if err != nil || auth.VerifyPassword(u.PasswordHash, req.Password) == false {
		s.loginLimiter.Fail(limitKey, now)
		s.auditAuthEvent(r, "AUTH_LOGIN_FAILED", req.Username, "", "failure", "invalid_credentials")
		writeError(w, r, 401, "invalid_credentials", "用户名或密码错误")
		return
	}
	if u.Disabled {
		s.auditAuthEvent(r, "AUTH_LOGIN_FAILED", u.Username, u.ID, "denied", "account_disabled")
		writeError(w, r, 403, "account_disabled", "账号已被禁用")
		return
	}
	if !u.TotpEnabled {
		writeError(w, r, 403, "totp_setup_required", "账号尚未完成 TOTP 绑定，请完成首次启动引导或联系管理员重置")
		return
	}
	challenge, _ := secure.RandomToken(32)
	expires := now.Add(5 * time.Minute)
	if _, err := s.Store.Pool.Exec(r.Context(), `INSERT INTO config.auth_challenges(token_hash, user_id, purpose, expires_at)
		VALUES ($1,$2,'login',$3)`, hashToken(challenge), u.ID, expires); err != nil {
		writeError(w, r, 500, "internal_error", "登录挑战创建失败")
		return
	}
	writeJSON(w, 200, map[string]any{
		"totp_required": true, "challenge": challenge, "expires_at": expires.UTC(),
		"username": u.Username, "display_name": u.DisplayName,
	})
}

func (s *Server) auditAuthEvent(r *http.Request, action, username, userID, result, code string) {
	ev := audit.Event{
		ActorID: userID, ActorName: username, ActorType: "user", SourceIP: clientIP(r),
		Action: action, TargetType: "user", TargetID: userID, Result: result, ResultCode: code,
		RequestID: requestIDFrom(r.Context()),
	}
	if err := audit.Log(r.Context(), s.Store.Pool, ev); err != nil {
		s.Log.Error("audit write failed", "action", action, "error", err)
	}
}

func (s *Server) handleVerify2FA(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Challenge string `json:"challenge"`
		Code      string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, 422, "validation_failed", "请求格式错误")
		return
	}
	now := time.Now()
	limitKey := "totp|" + clientIP(r) + "|" + hashToken(req.Challenge)[:16]
	if !s.loginLimiter.Allow(limitKey, now) {
		writeError(w, r, 429, "rate_limited", "验证码尝试次数过多，请重新登录后再试")
		return
	}
	var userID, purpose string
	var expires time.Time
	var challengeAttempts int
	err := s.Store.Pool.QueryRow(r.Context(), `SELECT user_id, purpose, expires_at, attempts FROM config.auth_challenges WHERE token_hash=$1`,
		hashToken(req.Challenge)).Scan(&userID, &purpose, &expires, &challengeAttempts)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, 401, "invalid_challenge", "验证已过期，请重新登录")
		return
	}
	if err != nil {
		writeError(w, r, 500, "internal_error", "验证失败")
		return
	}
	if now.After(expires) || (purpose != "login" && purpose != "setup_totp") {
		_, _ = s.Store.Pool.Exec(r.Context(), `DELETE FROM config.auth_challenges WHERE token_hash=$1`, hashToken(req.Challenge))
		writeError(w, r, 401, "invalid_challenge", "验证已过期，请重新登录")
		return
	}
	u, err := s.loadUser(r.Context(), `id=$1`, userID)
	if err != nil || u.Disabled || u.TotpSecretEnc == nil {
		writeError(w, r, 403, "account_disabled", "账号不可用")
		return
	}
	secret, err := secure.Decrypt(s.Key, *u.TotpSecretEnc, "config.users.totp_secret_enc:"+u.ID)
	if err != nil {
		s.Log.Error("totp decrypt failed", "user_id", u.ID, "error", err)
		writeError(w, r, 500, "internal_error", "二次验证服务不可用")
		return
	}
	totpStep, codeOK := auth.VerifyTOTPStep(string(secret), req.Code, now)
	if !codeOK {
		s.loginLimiter.Fail(limitKey, now)
		attempts := challengeAttempts + 1
		if attempts >= 5 {
			_, _ = s.Store.Pool.Exec(r.Context(), `DELETE FROM config.auth_challenges WHERE token_hash=$1`, hashToken(req.Challenge))
		} else {
			_, _ = s.Store.Pool.Exec(r.Context(), `UPDATE config.auth_challenges SET attempts=$2 WHERE token_hash=$1`, hashToken(req.Challenge), attempts)
		}
		s.auditAuthEvent(r, "AUTH_LOGIN_FAILED", u.Username, u.ID, "failure", "invalid_totp")
		writeError(w, r, 401, "invalid_totp", "验证码不正确或已过期")
		return
	}
	s.loginLimiter.Reset(limitKey)
	rawSession, _ := secure.RandomToken(40)
	csrf, _ := secure.RandomToken(24)
	sessionExpires := now.Add(12 * time.Hour)
	var recoveryCodes []string
	err = s.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		ct, err := tx.Exec(r.Context(), `DELETE FROM config.auth_challenges WHERE token_hash=$1`, hashToken(req.Challenge))
		if err != nil {
			return err
		}
		if ct.RowsAffected() == 0 {
			return errTOTPChallengeUsed
		}
		stepCT, err := tx.Exec(r.Context(), `UPDATE config.users SET last_totp_step=$2 WHERE id=$1 AND last_totp_step < $2`, u.ID, totpStep)
		if err != nil {
			return err
		}
		if stepCT.RowsAffected() == 0 {
			return errTOTPReplay
		}
		if purpose == "setup_totp" {
			codes := make([]string, 0, 10)
			hashes := make([]string, 0, 10)
			for i := 0; i < 10; i++ {
				raw, err := secure.RandomToken(9)
				if err != nil {
					return err
				}
				code := strings.ToUpper(raw[:5] + "-" + raw[5:10])
				codes = append(codes, code)
				hashes = append(hashes, hashToken(code))
			}
			hashesJSON, _ := json.Marshal(hashes)
			if _, err := tx.Exec(r.Context(), `UPDATE config.users SET totp_enabled=true, recovery_codes_hash=$2::jsonb WHERE id=$1`, u.ID, string(hashesJSON)); err != nil {
				return err
			}
			recoveryCodes = codes
		}
		if _, err := tx.Exec(r.Context(), `UPDATE config.users SET last_login_at=now() WHERE id=$1`, u.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `DELETE FROM config.sessions WHERE expires_at < now()`); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO config.sessions(token_hash, user_id, csrf_token, expires_at, ip, user_agent)
			VALUES ($1,$2,$3,$4,$5,$6)`, hashToken(rawSession), u.ID, csrf, sessionExpires, clientIP(r), truncateUA(r.UserAgent())); err != nil {
			return err
		}
		ev := audit.FromPrincipal(nil, "AUTH_LOGIN_SUCCESS", "user", u.ID, "")
		ev.ActorID, ev.ActorName, ev.ActorType, ev.SourceIP, ev.RequestID = u.ID, u.Username, "user", clientIP(r), requestIDFrom(r.Context())
		ev.Params = map[string]any{"method": "password+totp", "purpose": purpose}
		return audit.Insert(r.Context(), tx, ev)
	})
	if err != nil {
		if errors.Is(err, errTOTPReplay) {
			s.auditAuthEvent(r, "AUTH_LOGIN_FAILED", u.Username, u.ID, "failure", "totp_replayed")
			writeError(w, r, 401, "invalid_totp", "验证码已使用，请等待下一个动态验证码后重试")
			return
		}
		if errors.Is(err, errTOTPChallengeUsed) {
			writeError(w, r, 401, "invalid_challenge", "验证已使用，请重新登录")
			return
		}
		writeError(w, r, 500, "internal_error", "会话创建失败")
		return
	}
	if purpose == "setup_totp" {
		u.TotpEnabled = true
	}
	s.setSessionCookie(w, r, rawSession, sessionExpires)
	writeJSON(w, 200, map[string]any{
		"user": s.publicUser(u), "csrf_token": csrf, "recovery_codes": recoveryCodes,
	})
}

func truncateUA(s string) string {
	if len(s) > 256 {
		return s[:256]
	}
	return s
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: token, Path: "/", Expires: expires, MaxAge: int(time.Until(expires).Seconds()),
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: r.TLS != nil,
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: "", Path: "/", MaxAge: -1, Expires: time.Unix(0, 0),
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: r.TLS != nil,
	})
}

func (s *Server) publicUser(u *userRecord) map[string]any {
	var groups []string
	_ = json.Unmarshal(u.ScopeGroups, &groups)
	if groups == nil {
		groups = []string{}
	}
	return map[string]any{
		"id": u.ID, "username": u.Username, "email": u.Email, "display_name": u.DisplayName,
		"role": u.Role, "scope_groups": groups, "totp_enabled": u.TotpEnabled, "disabled": u.Disabled,
	}
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	if tok := sessionToken(r); tok != "" {
		_, _ = s.Store.Pool.Exec(r.Context(), `DELETE FROM config.sessions WHERE token_hash=$1`, hashToken(tok))
	}
	if p != nil {
		ev := audit.FromPrincipal(p, "AUTH_LOGOUT", "user", p.UserID, "")
		_ = audit.Log(r.Context(), s.Store.Pool, ev)
	}
	s.clearSessionCookie(w, r)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	var perms []string
	if p.Role == "admin" && p.AuthType != "token" {
		perms = []string{"*"}
	} else {
		for k := range p.Permissions {
			perms = append(perms, k)
		}
		sort.Strings(perms)
	}
	var groups []string
	for g := range p.ScopeGroups {
		groups = append(groups, g)
	}
	sort.Strings(groups)
	if groups == nil {
		groups = []string{}
	}
	writeJSON(w, 200, map[string]any{
		"user": map[string]any{
			"id": p.UserID, "username": p.Username, "display_name": p.DisplayName,
			"role": p.Role, "scope_groups": groups,
		},
		"permissions": perms, "auth_type": p.AuthType, "csrf_token": p.CSRFToken,
	})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	if p.AuthType != "session" {
		writeError(w, r, 403, "auth.forbidden", "API Token 不允许修改密码")
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, 422, "validation_failed", "请求格式错误")
		return
	}
	u, err := s.loadUser(r.Context(), `id=$1`, p.UserID)
	if err != nil || !auth.VerifyPassword(u.PasswordHash, req.CurrentPassword) {
		writeError(w, r, 401, "invalid_credentials", "当前密码不正确")
		return
	}
	if err := auth.ValidatePasswordStrength(req.NewPassword); err != nil {
		writeError(w, r, 422, "validation_failed", err.Error())
		return
	}
	hash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		writeError(w, r, 500, "internal_error", "密码处理失败")
		return
	}
	err = s.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `UPDATE config.users SET password_hash=$2, permission_version=permission_version+1 WHERE id=$1`, u.ID, hash); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `DELETE FROM config.sessions WHERE user_id=$1 AND token_hash<>$2`, u.ID, hashToken(sessionToken(r))); err != nil {
			return err
		}
		ev := audit.FromPrincipal(p, "PASSWORD_CHANGED", "user", u.ID, "")
		return audit.Insert(r.Context(), tx, ev)
	})
	if err != nil {
		writeError(w, r, 500, "internal_error", "密码修改失败")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// unused guards to keep chi imported for future auth subroutes
var _ = chi.URLParam
var _ = sha256.Sum256
