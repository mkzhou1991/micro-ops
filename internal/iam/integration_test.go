package iam

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/audit"
	"github.com/mkzhou1991/micro-ops/internal/auth"
	"github.com/mkzhou1991/micro-ops/internal/config"
	"github.com/mkzhou1991/micro-ops/internal/secure"
	"github.com/mkzhou1991/micro-ops/internal/store"
)

type iamHarness struct {
	t      *testing.T
	router http.Handler
	store  *store.Store
	key    []byte
	cfg    config.Config
}

func (h *iamHarness) do(method, path, body string, p *auth.Principal) *httptest.ResponseRecorder {
	h.t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req = req.WithContext(auth.WithPrincipal(req.Context(), p))
	rec := httptest.NewRecorder()
	h.router.ServeHTTP(rec, req)
	return rec
}

func (h *iamHarness) expect(rec *httptest.ResponseRecorder, status int) {
	h.t.Helper()
	if rec.Code != status {
		h.t.Fatalf("status = %d, want %d; body=%s", rec.Code, status, rec.Body.String())
	}
}

func decodeResponse(t *testing.T, rec *httptest.ResponseRecorder, dst any) {
	t.Helper()
	if err := json.Unmarshal(rec.Body.Bytes(), dst); err != nil {
		t.Fatalf("decode response: %v; body=%s", err, rec.Body.String())
	}
}

func TestIAMIntegration(t *testing.T) {
	dsn := os.Getenv("MICROMGR_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("MICROMGR_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	st, err := store.Open(ctx, dsn, 4)
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate test database: %v", err)
	}
	var dirty bool
	if err := st.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM config.users)
		OR EXISTS(SELECT 1 FROM config.api_tokens)
		OR EXISTS(SELECT 1 FROM audit.audit_events)
		OR EXISTS(SELECT 1 FROM audit.anchors)`).Scan(&dirty); err != nil {
		t.Fatalf("check test database freshness: %v", err)
	}
	if dirty {
		t.Skip("MICROMGR_TEST_DATABASE_URL must point at a fresh, empty database for the IAM integration test")
	}
	key, err := secure.RandomBytes(32)
	if err != nil {
		t.Fatalf("random key: %v", err)
	}
	cfg := config.Config{PublicURL: "http://example.test", ProbeAllowedCIDR: []string{"10.0.0.0/8"}}
	srv := &api.Server{
		Cfg: cfg, Store: st, Key: key,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	svc := &service{s: srv}
	router := chi.NewRouter()
	svc.routes(router)
	h := &iamHarness{t: t, router: router, store: st, key: key, cfg: cfg}

	admin := &auth.Principal{
		UserID: "actor_root", Username: "root_actor", Role: "admin", AuthType: "session",
		Permissions: auth.PermissionSet("admin"),
	}
	viewer := &auth.Principal{
		UserID: "actor_viewer", Username: "viewer_actor", Role: "viewer", AuthType: "session",
		Permissions: auth.PermissionSet("viewer"), ScopeGroups: map[string]bool{},
	}

	// Roles are available to any logged-in account.
	rec := h.do(http.MethodGet, "/roles", "", viewer)
	h.expect(rec, http.StatusOK)
	var rolesResp struct {
		Items []roleItem `json:"items"`
	}
	decodeResponse(t, rec, &rolesResp)
	if len(rolesResp.Items) != 3 || rolesResp.Items[0].Role != "admin" {
		t.Fatalf("unexpected roles response: %s", rec.Body.String())
	}

	// Create a scoped operator.
	rec = h.do(http.MethodPost, "/users", `{
		"username":"scoped_op","email":"scoped@example.com","display_name":"Scoped Operator",
		"role":"operator","password":"StrongPass123","scope_groups":["grp_prod_core"]
	}`, admin)
	h.expect(rec, http.StatusCreated)
	if strings.Contains(rec.Body.String(), "password_hash") || strings.Contains(rec.Body.String(), "totp_secret_enc") {
		t.Fatalf("create user response leaked secret columns: %s", rec.Body.String())
	}
	var scopedCreated struct {
		User struct {
			ID          string   `json:"id"`
			Username    string   `json:"username"`
			Role        string   `json:"role"`
			TOTPEnabled bool     `json:"totp_enabled"`
			ScopeGroups []string `json:"scope_groups"`
			CreatedAt   string   `json:"created_at"`
		} `json:"user"`
		TOTPSecret string `json:"totp_secret"`
		OTPAuthURI string `json:"otpauth_uri"`
	}
	decodeResponse(t, rec, &scopedCreated)
	scopedID := scopedCreated.User.ID
	if scopedID == "" || scopedCreated.User.Role != "operator" || !scopedCreated.User.TOTPEnabled ||
		len(scopedCreated.User.ScopeGroups) != 1 || scopedCreated.User.ScopeGroups[0] != "grp_prod_core" ||
		scopedCreated.User.CreatedAt == "" || scopedCreated.TOTPSecret == "" ||
		!strings.HasPrefix(scopedCreated.OTPAuthURI, "otpauth://totp/") {
		t.Fatalf("unexpected create user response: %s", rec.Body.String())
	}
	var encSecret, hash string
	var totpEnabled bool
	if err := st.Pool.QueryRow(ctx, `SELECT totp_secret_enc, totp_enabled, password_hash FROM config.users WHERE id=$1`, scopedID).
		Scan(&encSecret, &totpEnabled, &hash); err != nil {
		t.Fatalf("load created user: %v", err)
	}
	if !totpEnabled {
		t.Error("created user should have totp_enabled=true")
	}
	plainSecret, err := secure.Decrypt(key, encSecret, totpAAD(scopedID))
	if err != nil || string(plainSecret) != scopedCreated.TOTPSecret {
		t.Fatalf("encrypted TOTP secret does not decrypt with expected AAD: err=%v", err)
	}
	if !auth.VerifyPassword(hash, "StrongPass123") {
		t.Error("stored password hash does not verify")
	}
	var createdAuditParams string
	if err := st.Pool.QueryRow(ctx, `SELECT params_json::text FROM audit.audit_events WHERE action='USER_CREATED' AND target_id=$1`, scopedID).
		Scan(&createdAuditParams); err != nil {
		t.Fatalf("load USER_CREATED audit: %v", err)
	}
	if strings.Contains(createdAuditParams, "StrongPass123") || strings.Contains(createdAuditParams, scopedCreated.TOTPSecret) {
		t.Fatalf("USER_CREATED audit leaked password or TOTP secret: %s", createdAuditParams)
	}

	// Duplicate usernames (case-insensitive) conflict; scope groups must exist.
	rec = h.do(http.MethodPost, "/users", `{
		"username":"Scoped_Op","email":"other@example.com","display_name":"Dup",
		"role":"viewer","password":"StrongPass123"
	}`, admin)
	h.expect(rec, http.StatusConflict)
	rec = h.do(http.MethodPost, "/users", `{
		"username":"bad_scope","email":"bad@example.com","display_name":"Bad Scope",
		"role":"viewer","password":"StrongPass123","scope_groups":["grp_missing"]
	}`, admin)
	h.expect(rec, http.StatusUnprocessableEntity)
	rec = h.do(http.MethodPost, "/users", `{
		"username":"bad_field","email":"bad@example.com","display_name":"Bad Field",
		"role":"viewer","password":"StrongPass123","is_admin":true
	}`, admin)
	h.expect(rec, http.StatusUnprocessableEntity)

	// List users with filters and without leaking secrets.
	rec = h.do(http.MethodGet, "/users?page=1&page_size=1&q=scoped&role=operator", "", admin)
	h.expect(rec, http.StatusOK)
	var usersResp struct {
		Items    []map[string]any `json:"items"`
		Total    int              `json:"total"`
		Page     int              `json:"page"`
		PageSize int              `json:"page_size"`
	}
	decodeResponse(t, rec, &usersResp)
	if usersResp.Total != 1 || len(usersResp.Items) != 1 || usersResp.Items[0]["username"] != "scoped_op" ||
		usersResp.Page != 1 || usersResp.PageSize != 1 {
		t.Fatalf("unexpected users list response: %s", rec.Body.String())
	}
	for _, forbidden := range []string{"password_hash", "totp_secret_enc", "totp_secret"} {
		if strings.Contains(rec.Body.String(), forbidden) {
			t.Fatalf("users list leaked %s: %s", forbidden, rec.Body.String())
		}
	}
	rec = h.do(http.MethodGet, "/users?page_size=101", "", admin)
	h.expect(rec, http.StatusUnprocessableEntity)

	// Create admins and verify last-admin / self-protection rules.
	createAdmin := func(username string) string {
		t.Helper()
		rec := h.do(http.MethodPost, "/users", fmt.Sprintf(`{
			"username":%q,"email":%q,"display_name":"Admin","role":"admin","password":"StrongPass123"
		}`, username, username+"@example.com"), admin)
		h.expect(rec, http.StatusCreated)
		var resp struct {
			User struct {
				ID string `json:"id"`
			} `json:"user"`
		}
		decodeResponse(t, rec, &resp)
		return resp.User.ID
	}
	aliceID := createAdmin("alice_admin")
	rec = h.do(http.MethodPatch, "/users/"+aliceID, `{"role":"viewer"}`, admin)
	h.expect(rec, http.StatusConflict)
	rec = h.do(http.MethodPatch, "/users/"+aliceID, `{"disabled":true}`, admin)
	h.expect(rec, http.StatusConflict)
	rec = h.do(http.MethodPatch, "/users/"+aliceID, `{"display_name":"Alice Updated"}`, admin)
	h.expect(rec, http.StatusOK)
	var permissionVersion int
	if err := st.Pool.QueryRow(ctx, `SELECT permission_version FROM config.users WHERE id=$1`, aliceID).Scan(&permissionVersion); err != nil {
		t.Fatalf("read permission_version: %v", err)
	}
	if permissionVersion != 2 {
		t.Errorf("permission_version = %d, want 2 after PATCH", permissionVersion)
	}
	bobID := createAdmin("bob_admin")
	// Demoting alice is now allowed because bob is another active admin.
	rec = h.do(http.MethodPatch, "/users/"+aliceID, `{"role":"viewer","scope_groups":[]}`, admin)
	h.expect(rec, http.StatusOK)
	// Bob is now the last active admin.
	rec = h.do(http.MethodPatch, "/users/"+bobID, `{"disabled":true}`, admin)
	h.expect(rec, http.StatusConflict)
	bobPrincipal := &auth.Principal{
		UserID: bobID, Username: "bob_admin", Role: "admin", AuthType: "session",
		Permissions: auth.PermissionSet("admin"),
	}
	rec = h.do(http.MethodPatch, "/users/"+bobID, `{"disabled":true}`, bobPrincipal)
	h.expect(rec, http.StatusConflict)
	rec = h.do(http.MethodPatch, "/users/"+bobID, `{"role":"viewer"}`, bobPrincipal)
	h.expect(rec, http.StatusConflict)
	rec = h.do(http.MethodPatch, "/users/"+scopedID, `{"password":"x"}`, admin)
	h.expect(rec, http.StatusUnprocessableEntity)

	// Password reset invalidates all target sessions and leaves other users' sessions alone.
	if _, err := st.Pool.Exec(ctx, `INSERT INTO config.sessions(token_hash, user_id, csrf_token, expires_at)
		VALUES ('sess_scoped',$1,'csrf1',now()+interval '1 hour'), ('sess_alice',$2,'csrf2',now()+interval '1 hour')`, scopedID, aliceID); err != nil {
		t.Fatalf("seed sessions: %v", err)
	}
	rec = h.do(http.MethodPost, "/users/"+scopedID+"/reset-password", `{"password":"NewStrongPass456"}`, admin)
	h.expect(rec, http.StatusOK)
	var okResult struct {
		OK bool `json:"ok"`
	}
	decodeResponse(t, rec, &okResult)
	if !okResult.OK {
		t.Fatalf("reset password response = %s", rec.Body.String())
	}
	var scopedSessions, aliceSessions int
	var newHash string
	var mustChange bool
	_ = st.Pool.QueryRow(ctx, `SELECT count(*) FROM config.sessions WHERE user_id=$1`, scopedID).Scan(&scopedSessions)
	_ = st.Pool.QueryRow(ctx, `SELECT count(*) FROM config.sessions WHERE user_id=$1`, aliceID).Scan(&aliceSessions)
	_ = st.Pool.QueryRow(ctx, `SELECT password_hash, must_change_password FROM config.users WHERE id=$1`, scopedID).Scan(&newHash, &mustChange)
	if scopedSessions != 0 || aliceSessions != 1 {
		t.Fatalf("session counts after password reset: scoped=%d alice=%d, want 0/1", scopedSessions, aliceSessions)
	}
	if !mustChange || !auth.VerifyPassword(newHash, "NewStrongPass456") || auth.VerifyPassword(newHash, "StrongPass123") {
		t.Error("password reset did not store the new hash / must_change_password")
	}
	var pwResetParams string
	if err := st.Pool.QueryRow(ctx, `SELECT params_json::text FROM audit.audit_events WHERE action='USER_PASSWORD_RESET' AND target_id=$1`, scopedID).
		Scan(&pwResetParams); err != nil {
		t.Fatalf("load USER_PASSWORD_RESET audit: %v", err)
	}
	if strings.Contains(pwResetParams, "NewStrongPass456") {
		t.Fatalf("USER_PASSWORD_RESET audit leaked password: %s", pwResetParams)
	}

	// TOTP reset rotates the encrypted secret, forces re-login and returns the secret once.
	if _, err := st.Pool.Exec(ctx, `INSERT INTO config.sessions(token_hash, user_id, csrf_token, expires_at)
		VALUES ('sess_scoped2',$1,'csrf3',now()+interval '1 hour')`, scopedID); err != nil {
		t.Fatalf("seed session for TOTP reset: %v", err)
	}
	rec = h.do(http.MethodPost, "/users/"+scopedID+"/reset-totp", `{}`, admin)
	h.expect(rec, http.StatusOK)
	var totpResp struct {
		TOTPSecret string `json:"totp_secret"`
		OTPAuthURI string `json:"otpauth_uri"`
	}
	decodeResponse(t, rec, &totpResp)
	if totpResp.TOTPSecret == "" || totpResp.TOTPSecret == scopedCreated.TOTPSecret ||
		!strings.HasPrefix(totpResp.OTPAuthURI, "otpauth://totp/") {
		t.Fatalf("unexpected reset-totp response: %s", rec.Body.String())
	}
	var newEnc string
	_ = st.Pool.QueryRow(ctx, `SELECT totp_secret_enc FROM config.users WHERE id=$1`, scopedID).Scan(&newEnc)
	decrypted, err := secure.Decrypt(key, newEnc, totpAAD(scopedID))
	if err != nil || string(decrypted) != totpResp.TOTPSecret {
		t.Fatalf("reset TOTP secret not decryptable with expected AAD: %v", err)
	}
	_ = st.Pool.QueryRow(ctx, `SELECT count(*) FROM config.sessions WHERE user_id=$1`, scopedID).Scan(&scopedSessions)
	if scopedSessions != 0 {
		t.Fatalf("sessions after TOTP reset = %d, want 0", scopedSessions)
	}
	var totpAuditParams string
	if err := st.Pool.QueryRow(ctx, `SELECT params_json::text FROM audit.audit_events WHERE action='USER_TOTP_RESET' AND target_id=$1`, scopedID).
		Scan(&totpAuditParams); err != nil {
		t.Fatalf("load USER_TOTP_RESET audit: %v", err)
	}
	if strings.Contains(totpAuditParams, totpResp.TOTPSecret) {
		t.Fatalf("USER_TOTP_RESET audit leaked TOTP secret: %s", totpAuditParams)
	}

	scopedPrincipal := &auth.Principal{
		UserID: scopedID, Username: "scoped_op", Role: "operator", AuthType: "session",
		Permissions: auth.PermissionSet("operator"), ScopeGroups: map[string]bool{"grp_prod_core": true},
	}
	alicePrincipal := &auth.Principal{
		UserID: aliceID, Username: "alice_admin", Role: "viewer", AuthType: "session",
		Permissions: auth.PermissionSet("viewer"), ScopeGroups: map[string]bool{},
	}
	bobAdminPrincipal := bobPrincipal

	// API tokens: generation, storage, visibility and revocation.
	rec = h.do(http.MethodPost, "/api-tokens", `{"name":"CI token","scopes":["hosts:read","audit:read"],"expires_in_days":30}`, scopedPrincipal)
	h.expect(rec, http.StatusCreated)
	var scopedToken struct {
		ID        string    `json:"id"`
		Token     string    `json:"token"`
		Prefix    string    `json:"prefix"`
		Scopes    []string  `json:"scopes"`
		ExpiresAt time.Time `json:"expires_at"`
		UserID    string    `json:"user_id"`
	}
	decodeResponse(t, rec, &scopedToken)
	if !apiTokenFormatRE.MatchString(scopedToken.Token) || scopedToken.Prefix != scopedToken.Token[:12] ||
		scopedToken.UserID != scopedID || scopedToken.ID == "" ||
		!scopedToken.ExpiresAt.After(time.Now().Add(29*24*time.Hour)) ||
		!scopedToken.ExpiresAt.Before(time.Now().Add(31*24*time.Hour)) {
		t.Fatalf("unexpected created token: %s", rec.Body.String())
	}
	var storedHash, storedPrefix, storedScopes string
	if err := st.Pool.QueryRow(ctx, `SELECT token_hash, prefix, scopes::text FROM config.api_tokens WHERE id=$1`, scopedToken.ID).
		Scan(&storedHash, &storedPrefix, &storedScopes); err != nil {
		t.Fatalf("read stored token: %v", err)
	}
	if storedHash != secure.SHA256Hex(scopedToken.Token) || storedPrefix != scopedToken.Prefix ||
		strings.Contains(storedScopes, "hosts:read") == false || strings.Contains(storedScopes, "audit:read") == false {
		t.Fatalf("stored token mismatch: hash=%s prefix=%s scopes=%s", storedHash, storedPrefix, storedScopes)
	}
	var tokenAuditParams string
	if err := st.Pool.QueryRow(ctx, `SELECT params_json::text FROM audit.audit_events WHERE action='API_TOKEN_CREATED' AND target_id=$1`, scopedToken.ID).
		Scan(&tokenAuditParams); err != nil {
		t.Fatalf("load API_TOKEN_CREATED audit: %v", err)
	}
	if strings.Contains(tokenAuditParams, scopedToken.Token) || strings.Contains(tokenAuditParams, storedHash) {
		t.Fatalf("API_TOKEN_CREATED audit leaked secret material: %s", tokenAuditParams)
	}

	rec = h.do(http.MethodGet, "/api-tokens?all=1", "", scopedPrincipal)
	h.expect(rec, http.StatusOK)
	var tokenList struct {
		Items []map[string]any `json:"items"`
	}
	decodeResponse(t, rec, &tokenList)
	if len(tokenList.Items) != 1 || tokenList.Items[0]["id"] != scopedToken.ID {
		t.Fatalf("scoped user token list should contain only own token: %s", rec.Body.String())
	}
	for _, forbidden := range []string{"token_hash", scopedToken.Token, storedHash} {
		if strings.Contains(rec.Body.String(), forbidden) {
			t.Fatalf("token list leaked %s: %s", forbidden, rec.Body.String())
		}
	}

	// Share a real admin identity for token management.
	rec = h.do(http.MethodPost, "/api-tokens", `{"name":"Admin token","scopes":["hosts:read"],"expires_in_days":7}`, bobPrincipal)
	h.expect(rec, http.StatusCreated)
	var adminToken struct {
		ID string `json:"id"`
	}
	decodeResponse(t, rec, &adminToken)
	// An admin-owned API token must still be limited to its scopes and cannot
	// manage tokens or administrative resources.
	adminReadToken := &auth.Principal{
		UserID: aliceID, Username: "alice_admin", Role: "admin", AuthType: "token",
		Permissions: auth.IntersectTokenPermissions("admin", []string{"hosts:read"}),
	}
	rec = h.do(http.MethodGet, "/users", "", adminReadToken)
	h.expect(rec, http.StatusForbidden)
	rec = h.do(http.MethodGet, "/api-tokens", "", adminReadToken)
	h.expect(rec, http.StatusForbidden)
	rec = h.do(http.MethodPost, "/api-tokens", `{"name":"escalate","scopes":["hosts:read"]}`, adminReadToken)
	h.expect(rec, http.StatusForbidden)
	rec = h.do(http.MethodGet, "/audit/events", "", adminReadToken)
	h.expect(rec, http.StatusForbidden)
	rec = h.do(http.MethodGet, "/timeline", "", adminReadToken)
	h.expect(rec, http.StatusForbidden)
	rec = h.do(http.MethodGet, "/settings", "", adminReadToken)
	h.expect(rec, http.StatusOK)
	var tokenSettings map[string]any
	decodeResponse(t, rec, &tokenSettings)
	if _, exists := tokenSettings["session_timeout_minutes"]; exists {
		t.Fatalf("hosts:read admin token should only see public settings: %s", rec.Body.String())
	}
	auditAdminToken := &auth.Principal{
		UserID: aliceID, Username: "alice_admin", Role: "admin", AuthType: "token",
		Permissions: auth.IntersectTokenPermissions("admin", []string{"audit:read"}),
	}
	rec = h.do(http.MethodGet, "/audit/events?page_size=5", "", auditAdminToken)
	h.expect(rec, http.StatusOK)
	rec = h.do(http.MethodGet, "/audit/events/export?format=csv", "", auditAdminToken)
	h.expect(rec, http.StatusForbidden)
	rec = h.do(http.MethodGet, "/api-tokens", "", auditAdminToken)
	h.expect(rec, http.StatusForbidden)
	rec = h.do(http.MethodGet, "/api-tokens?all=1", "", bobAdminPrincipal)
	h.expect(rec, http.StatusOK)
	decodeResponse(t, rec, &tokenList)
	if len(tokenList.Items) < 2 {
		t.Fatalf("admin all=1 should see other users' tokens: %s", rec.Body.String())
	}
	rec = h.do(http.MethodGet, "/api-tokens", "", bobAdminPrincipal)
	h.expect(rec, http.StatusOK)
	decodeResponse(t, rec, &tokenList)
	if len(tokenList.Items) != 1 || tokenList.Items[0]["id"] != adminToken.ID {
		t.Fatalf("admin without all=1 should see own tokens only: %s", rec.Body.String())
	}
	rec = h.do(http.MethodDelete, "/api-tokens/"+adminToken.ID, "", scopedPrincipal)
	h.expect(rec, http.StatusForbidden)
	rec = h.do(http.MethodDelete, "/api-tokens/"+scopedToken.ID, "", scopedPrincipal)
	h.expect(rec, http.StatusOK)
	var revokedAt *time.Time
	_ = st.Pool.QueryRow(ctx, `SELECT revoked_at FROM config.api_tokens WHERE id=$1`, scopedToken.ID).Scan(&revokedAt)
	if revokedAt == nil {
		t.Error("revoked token should have revoked_at set")
	}
	rec = h.do(http.MethodDelete, "/api-tokens/"+scopedToken.ID, "", scopedPrincipal)
	h.expect(rec, http.StatusOK)
	for _, body := range []string{
		`{"name":"bad","scopes":["ports:acl:manage"],"expires_in_days":30}`,
		`{"name":"bad","scopes":["hosts:read"],"expires_in_days":0}`,
		`{"name":"bad","scopes":["hosts:read"],"expires_in_days":366}`,
		`{"name":"","scopes":["hosts:read"]}`,
		`{"name":"bad","scopes":["hosts:read"],"unexpected":true}`,
	} {
		rec = h.do(http.MethodPost, "/api-tokens", body, scopedPrincipal)
		h.expect(rec, http.StatusUnprocessableEntity)
	}
	_ = alicePrincipal

	// Settings: public view, admin full view, range validation and restart-required CIDRs.
	rec = h.do(http.MethodGet, "/settings", "", viewer)
	h.expect(rec, http.StatusOK)
	var publicSettings map[string]any
	decodeResponse(t, rec, &publicSettings)
	if publicSettings["site_name"] != "MicroOps" {
		t.Fatalf("default site_name = %#v, want MicroOps", publicSettings["site_name"])
	}
	for _, hidden := range []string{"session_timeout_minutes", "allow_ai_external_egress", "probe_allowed_cidrs", "ai_external_egress"} {
		if _, exists := publicSettings[hidden]; exists {
			t.Errorf("non-admin settings leaked %q: %s", hidden, rec.Body.String())
		}
	}
	if strings.Contains(rec.Body.String(), "password") || strings.Contains(rec.Body.String(), "secret") ||
		strings.Contains(rec.Body.String(), "MasterKey") {
		t.Fatalf("settings response leaked secret-like content: %s", rec.Body.String())
	}
	rec = h.do(http.MethodPatch, "/settings", `{"site_name":"Hacked"}`, viewer)
	h.expect(rec, http.StatusForbidden)
	rec = h.do(http.MethodPatch, "/settings", `{"site_name":" Acme Ops ","session_timeout_minutes":60,"allow_ai_external_egress":true}`, admin)
	h.expect(rec, http.StatusOK)
	var updatedSettings map[string]any
	decodeResponse(t, rec, &updatedSettings)
	if updatedSettings["site_name"] != "Acme Ops" || updatedSettings["session_timeout_minutes"] != float64(60) ||
		updatedSettings["allow_ai_external_egress"] != true || updatedSettings["ai_external_egress"] != true {
		t.Fatalf("unexpected settings update response: %s", rec.Body.String())
	}
	var siteJSON, allowJSON string
	var minutesRaw []byte
	var minutesJSON int
	if err := st.Pool.QueryRow(ctx, `SELECT value_json::text FROM config.settings WHERE key='site_name'`).Scan(&siteJSON); err != nil {
		t.Fatalf("read site_name setting: %v", err)
	}
	if err := st.Pool.QueryRow(ctx, `SELECT value_json FROM config.settings WHERE key='session_timeout_minutes'`).Scan(&minutesRaw); err != nil {
		t.Fatalf("read timeout setting: %v", err)
	}
	if err := json.Unmarshal(minutesRaw, &minutesJSON); err != nil {
		t.Fatalf("decode timeout setting: %v", err)
	}
	if err := st.Pool.QueryRow(ctx, `SELECT value_json::text FROM config.settings WHERE key='allow_ai_external_egress'`).Scan(&allowJSON); err != nil {
		t.Fatalf("read AI egress setting: %v", err)
	}
	if siteJSON != `"Acme Ops"` || minutesJSON != 60 || allowJSON != "true" {
		t.Fatalf("stored settings mismatch: site=%q minutes=%d allow=%q", siteJSON, minutesJSON, allowJSON)
	}
	rec = h.do(http.MethodGet, "/settings", "", viewer)
	h.expect(rec, http.StatusOK)
	publicSettings = nil
	decodeResponse(t, rec, &publicSettings)
	if publicSettings["site_name"] != "Acme Ops" {
		t.Fatalf("viewer should see updated public site_name: %s", rec.Body.String())
	}
	if _, exists := publicSettings["session_timeout_minutes"]; exists {
		t.Fatalf("viewer should not see timeout: %s", rec.Body.String())
	}
	for _, body := range []string{
		`{"totp_enabled":false}`,
		`{"session_timeout_minutes":14}`,
		`{"session_timeout_minutes":721}`,
		`{"site_name":""}`,
	} {
		rec = h.do(http.MethodPatch, "/settings", body, admin)
		h.expect(rec, http.StatusUnprocessableEntity)
	}
	rec = h.do(http.MethodPatch, "/settings", `{"site_name":"Should Not Stick","probe_allowed_cidrs":["10.0.0.0/8"]}`, admin)
	h.expect(rec, http.StatusUnprocessableEntity)
	var restartErr api.ErrorBody
	decodeResponse(t, rec, &restartErr)
	if restartErr.Error.Code != "restart_required" {
		t.Fatalf("probe CIDR error code = %q, want restart_required", restartErr.Error.Code)
	}
	_ = st.Pool.QueryRow(ctx, `SELECT value_json::text FROM config.settings WHERE key='site_name'`).Scan(&siteJSON)
	if siteJSON != `"Acme Ops"` {
		t.Fatalf("rejected settings patch partially applied site_name: %s", siteJSON)
	}

	// Seed hosts and audit events for scope filtering, export and timeline.
	if _, err := st.Pool.Exec(ctx, `INSERT INTO config.hosts(id, name, group_id, status) VALUES
		('h_allowed','web-01','grp_prod_core','online'),
		('h_other','db-other','grp_staging','online')`); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}
	if err := audit.Log(ctx, st.Pool, audit.Event{
		ActorID: "u_external", ActorName: "=cmd", ActorType: "user", Action: "ACTION_DENIED",
		TargetType: "host", TargetID: "h_allowed", HostID: "h_allowed",
		Params: map[string]any{"secret": "should-not-leak", "password": "raw-password", "note": "visible"},
		Result: "denied", ResultCode: "policy_denied",
	}); err != nil {
		t.Fatalf("seed scoped audit event: %v", err)
	}
	if err := audit.Log(ctx, st.Pool, audit.Event{
		ActorID: "actor_root", ActorName: "root_actor", ActorType: "session", Action: "HOST_UPDATED",
		TargetType: "host", TargetID: "h_allowed", HostID: "h_allowed",
		Params: map[string]any{"note": "allowed"}, Result: "success",
	}); err != nil {
		t.Fatalf("seed allowed host audit event: %v", err)
	}
	if err := audit.Log(ctx, st.Pool, audit.Event{
		ActorID: "u_external2", ActorName: "bob", ActorType: "user", Action: "HOST_APPROVED",
		TargetType: "host", TargetID: "h_other", HostID: "h_other",
		Params: map[string]any{"host_name": "db-other"}, Result: "success",
	}); err != nil {
		t.Fatalf("seed out-of-scope audit event: %v", err)
	}

	// Audit event list: scope, filters, pagination and sanitized params.
	rec = h.do(http.MethodGet, "/audit/events?page_size=100", "", scopedPrincipal)
	h.expect(rec, http.StatusOK)
	var auditResp struct {
		Items    []auditEventDTO `json:"items"`
		Total    int             `json:"total"`
		Page     int             `json:"page"`
		PageSize int             `json:"page_size"`
	}
	decodeResponse(t, rec, &auditResp)
	if len(auditResp.Items) == 0 || auditResp.Total != len(auditResp.Items) {
		t.Fatalf("unexpected scoped audit total: total=%d items=%d body=%s", auditResp.Total, len(auditResp.Items), rec.Body.String())
	}
	foundDenied := false
	for i, item := range auditResp.Items {
		if item.HostID != "" && item.HostID != "h_allowed" {
			t.Fatalf("scoped audit leaked host_id %q: %s", item.HostID, rec.Body.String())
		}
		if i > 0 && item.Seq >= auditResp.Items[i-1].Seq {
			t.Fatalf("audit events not sorted by seq DESC: %d then %d", auditResp.Items[i-1].Seq, item.Seq)
		}
		if item.Action == "ACTION_DENIED" {
			foundDenied = true
			var params map[string]any
			if err := json.Unmarshal(item.ParamsJSON, &params); err != nil {
				t.Fatalf("params_json is not JSON: %v (%s)", err, string(item.ParamsJSON))
			}
			if params["secret"] != "***" || params["password"] != "***" || params["note"] != "visible" {
				t.Fatalf("audit params not sanitized as expected: %s", string(item.ParamsJSON))
			}
		}
	}
	if !foundDenied {
		t.Fatal("scoped audit list missing visible host event ACTION_DENIED")
	}
	if strings.Contains(rec.Body.String(), "raw-password") || strings.Contains(rec.Body.String(), "should-not-leak") {
		t.Fatalf("audit list leaked unsanitized params: %s", rec.Body.String())
	}
	rec = h.do(http.MethodGet, "/audit/events?action=ACTION_DENIED&actor=%3Dcmd&result=denied&page_size=10", "", scopedPrincipal)
	h.expect(rec, http.StatusOK)
	decodeResponse(t, rec, &auditResp)
	if len(auditResp.Items) != 1 || auditResp.Items[0].Action != "ACTION_DENIED" {
		t.Fatalf("filtered audit list unexpected: %s", rec.Body.String())
	}
	rec = h.do(http.MethodGet, "/audit/events?host_id=h_other", "", scopedPrincipal)
	h.expect(rec, http.StatusOK)
	decodeResponse(t, rec, &auditResp)
	if len(auditResp.Items) != 0 {
		t.Fatalf("scoped audit should not expose other host events: %s", rec.Body.String())
	}
	rec = h.do(http.MethodGet, "/audit/events?host_id=h_other", "", admin)
	h.expect(rec, http.StatusOK)
	decodeResponse(t, rec, &auditResp)
	if len(auditResp.Items) != 1 {
		t.Fatalf("admin should see h_other event, got %s", rec.Body.String())
	}
	rec = h.do(http.MethodGet, "/audit/events?page=2&page_size=5", "", scopedPrincipal)
	h.expect(rec, http.StatusOK)
	decodeResponse(t, rec, &auditResp)
	if len(auditResp.Items) > 5 || auditResp.Page != 2 || auditResp.PageSize != 5 {
		t.Fatalf("audit pagination unexpected: %s", rec.Body.String())
	}
	for _, query := range []string{
		"/audit/events?page=0", "/audit/events?page_size=101", "/audit/events?result=bogus",
		"/audit/events?from=not-a-time", "/audit/events?action=" + strings.Repeat("a", 129),
	} {
		rec = h.do(http.MethodGet, query, "", scopedPrincipal)
		h.expect(rec, http.StatusUnprocessableEntity)
	}

	// Audit export permissions, formats, headers and export audit.
	rec = h.do(http.MethodGet, "/audit/events/export?format=csv", "", viewer)
	h.expect(rec, http.StatusForbidden)
	rec = h.do(http.MethodGet, "/audit/events/export?format=csv", "", admin)
	h.expect(rec, http.StatusOK)
	if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/csv") {
		t.Errorf("CSV content type = %q", rec.Header().Get("Content-Type"))
	}
	disp := rec.Header().Get("Content-Disposition")
	today := time.Now().UTC().Format("20060102")
	if !strings.Contains(disp, "attachment") || !strings.Contains(disp, today) || !strings.Contains(disp, ".csv") {
		t.Errorf("CSV Content-Disposition = %q, want attachment + %s + .csv", disp, today)
	}
	rows, err := csv.NewReader(bytes.NewReader(rec.Body.Bytes())).ReadAll()
	if err != nil {
		t.Fatalf("exported CSV invalid: %v", err)
	}
	if len(rows) < 2 || !reflectStringSlicesEqual(rows[0], auditCSVHeader) {
		t.Fatalf("exported CSV header/rows unexpected: %d rows, header=%v", len(rows), rows[0])
	}
	foundFormula := false
	for _, row := range rows[1:] {
		if len(row) == len(auditCSVHeader) && row[2] == "'=cmd" {
			foundFormula = true
		}
	}
	if !foundFormula {
		t.Errorf("CSV export did not neutralize leading '=' in actor_name")
	}
	var exportedAudits int
	_ = st.Pool.QueryRow(ctx, `SELECT count(*) FROM audit.audit_events WHERE action='AUDIT_EXPORTED'`).Scan(&exportedAudits)
	if exportedAudits == 0 {
		t.Fatal("CSV export did not append AUDIT_EXPORTED")
	}
	var exportParams string
	if err := st.Pool.QueryRow(ctx, `SELECT params_json::text FROM audit.audit_events WHERE action='AUDIT_EXPORTED' ORDER BY seq DESC LIMIT 1`).
		Scan(&exportParams); err != nil {
		t.Fatalf("load AUDIT_EXPORTED params: %v", err)
	}
	if !strings.Contains(exportParams, `"format": "csv"`) || !strings.Contains(exportParams, `"row_count"`) {
		t.Errorf("AUDIT_EXPORTED params unexpected: %s", exportParams)
	}
	rec = h.do(http.MethodGet, "/audit/events/export?format=jsonl&action=ACTION_DENIED", "", admin)
	h.expect(rec, http.StatusOK)
	if !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/x-ndjson") {
		t.Errorf("JSONL content type = %q", rec.Header().Get("Content-Type"))
	}
	lines := strings.Split(strings.TrimSpace(rec.Body.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("filtered JSONL export lines = %d, want 1 (%s)", len(lines), rec.Body.String())
	}
	var exportedEvent auditEventDTO
	if err := json.Unmarshal([]byte(lines[0]), &exportedEvent); err != nil {
		t.Fatalf("JSONL line invalid: %v", err)
	}
	if exportedEvent.Action != "ACTION_DENIED" || strings.Contains(rec.Body.String(), "raw-password") {
		t.Fatalf("unexpected JSONL export event: %s", rec.Body.String())
	}
	rec = h.do(http.MethodGet, "/audit/events/export?format=xml", "", admin)
	h.expect(rec, http.StatusUnprocessableEntity)

	// Audit verify is read-only.
	var beforeVerify int
	_ = st.Pool.QueryRow(ctx, `SELECT count(*) FROM audit.audit_events`).Scan(&beforeVerify)
	rec = h.do(http.MethodPost, "/audit/verify", `{}`, viewer)
	h.expect(rec, http.StatusOK)
	var verifyResp map[string]any
	decodeResponse(t, rec, &verifyResp)
	if verifyResp["valid"] != true || int(verifyResp["checked"].(float64)) != beforeVerify ||
		int(verifyResp["head_seq"].(float64)) != beforeVerify {
		t.Fatalf("unexpected verify response: %s", rec.Body.String())
	}
	var afterVerify int
	_ = st.Pool.QueryRow(ctx, `SELECT count(*) FROM audit.audit_events`).Scan(&afterVerify)
	if afterVerify != beforeVerify {
		t.Fatalf("audit verify must not write audit events: before=%d after=%d", beforeVerify, afterVerify)
	}

	// Audit anchors capture the head before appending their own audit event.
	rec = h.do(http.MethodPost, "/audit/anchors", `{}`, viewer)
	h.expect(rec, http.StatusForbidden)
	var headSeqBefore int64
	var headHashBefore string
	_ = st.Pool.QueryRow(ctx, `SELECT seq, hash FROM audit.audit_events ORDER BY seq DESC LIMIT 1`).Scan(&headSeqBefore, &headHashBefore)
	rec = h.do(http.MethodPost, "/audit/anchors", `{}`, admin)
	h.expect(rec, http.StatusOK)
	var firstAnchor auditAnchorDTO
	decodeResponse(t, rec, &firstAnchor)
	if firstAnchor.Day != time.Now().UTC().Format("2006-01-02") || firstAnchor.LastSeq != headSeqBefore ||
		firstAnchor.HeadHash != headHashBefore || firstAnchor.CreatedBy != admin.UserID ||
		firstAnchor.FirstSeq != 1 || firstAnchor.BaseHash != auditGenesisHash {
		t.Fatalf("unexpected first anchor: %+v", firstAnchor)
	}
	var anchorEventCount int
	var seqAfterAnchor int64
	_ = st.Pool.QueryRow(ctx, `SELECT count(*) FROM audit.audit_events WHERE action='AUDIT_ANCHOR_CREATED'`).Scan(&anchorEventCount)
	_ = st.Pool.QueryRow(ctx, `SELECT max(seq) FROM audit.audit_events`).Scan(&seqAfterAnchor)
	if anchorEventCount != 1 || seqAfterAnchor != headSeqBefore+1 {
		t.Fatalf("anchor event count/head unexpected: count=%d max_seq=%d", anchorEventCount, seqAfterAnchor)
	}
	rec = h.do(http.MethodGet, "/audit/anchors", "", viewer)
	h.expect(rec, http.StatusOK)
	var anchorsResp struct {
		Items []auditAnchorDTO `json:"items"`
	}
	decodeResponse(t, rec, &anchorsResp)
	if len(anchorsResp.Items) != 1 || anchorsResp.Items[0].Day != firstAnchor.Day {
		t.Fatalf("unexpected anchors list: %s", rec.Body.String())
	}
	// Re-anchoring the same day preserves first_seq/base_hash and moves the head.
	rec = h.do(http.MethodPost, "/audit/anchors", `{}`, admin)
	h.expect(rec, http.StatusOK)
	var secondAnchor auditAnchorDTO
	decodeResponse(t, rec, &secondAnchor)
	if secondAnchor.FirstSeq != firstAnchor.FirstSeq || secondAnchor.BaseHash != firstAnchor.BaseHash ||
		secondAnchor.LastSeq != seqAfterAnchor {
		t.Fatalf("second anchor did not update head in place: first=%+v second=%+v", firstAnchor, secondAnchor)
	}
	var anchorCount int
	_ = st.Pool.QueryRow(ctx, `SELECT count(*) FROM audit.anchors`).Scan(&anchorCount)
	if anchorCount != 1 {
		t.Fatalf("anchor upsert created %d rows, want 1", anchorCount)
	}
	rec = h.do(http.MethodPost, "/audit/anchors", `{"unexpected":true}`, admin)
	h.expect(rec, http.StatusUnprocessableEntity)
	rec = h.do(http.MethodPost, "/audit/verify", `{}`, viewer)
	h.expect(rec, http.StatusOK)
	decodeResponse(t, rec, &verifyResp)
	if verifyResp["valid"] != true {
		t.Fatalf("audit chain invalid after anchors: %s", rec.Body.String())
	}

	// Timeline mapping, scope filtering, type filter and parameter validation.
	rec = h.do(http.MethodGet, "/timeline?range=24h&limit=500", "", scopedPrincipal)
	h.expect(rec, http.StatusOK)
	var timelineResp struct {
		Items []timelineItem `json:"items"`
	}
	decodeResponse(t, rec, &timelineResp)
	if len(timelineResp.Items) == 0 {
		t.Fatalf("scoped timeline unexpectedly empty: %s", rec.Body.String())
	}
	foundScopedHostEvent := false
	foundScopedDenied := false
	for i, item := range timelineResp.Items {
		if item.HostID != "" && item.HostID != "h_allowed" {
			t.Fatalf("timeline leaked out-of-scope host_id %q", item.HostID)
		}
		if item.HostID == "h_allowed" {
			if item.HostName != "web-01" {
				t.Errorf("timeline host_name = %q, want web-01", item.HostName)
			}
			foundScopedHostEvent = true
		}
		if item.Type == "action" && item.Title == "动作被拒绝" && item.Severity == "warning" &&
			strings.Contains(item.Summary, "policy_denied") {
			foundScopedDenied = true
		}
		if i > 0 && item.TS.After(timelineResp.Items[i-1].TS) {
			t.Fatalf("timeline not sorted newest first at %d", i)
		}
	}
	if !foundScopedHostEvent || !foundScopedDenied {
		t.Fatalf("timeline missing expected mapped events: host=%v denied=%v", foundScopedHostEvent, foundScopedDenied)
	}
	if strings.Contains(rec.Body.String(), "raw-password") || strings.Contains(rec.Body.String(), "should-not-leak") ||
		strings.Contains(rec.Body.String(), `"params_json"`) {
		t.Fatalf("timeline leaked raw audit params: %s", rec.Body.String())
	}
	rec = h.do(http.MethodGet, "/timeline?range=24h&type=host&limit=500", "", scopedPrincipal)
	h.expect(rec, http.StatusOK)
	timelineResp.Items = nil
	decodeResponse(t, rec, &timelineResp)
	if len(timelineResp.Items) == 0 {
		t.Fatalf("type=host timeline empty: %s", rec.Body.String())
	}
	for _, item := range timelineResp.Items {
		if item.Type != "host" {
			t.Fatalf("type=host filter returned %q: %s", item.Type, rec.Body.String())
		}
	}
	rec = h.do(http.MethodGet, "/timeline?range=24h&host_id=h_other&limit=500", "", scopedPrincipal)
	h.expect(rec, http.StatusOK)
	timelineResp.Items = nil
	decodeResponse(t, rec, &timelineResp)
	if len(timelineResp.Items) != 0 {
		t.Fatalf("scoped timeline exposed out-of-scope host filter: %s", rec.Body.String())
	}
	rec = h.do(http.MethodGet, "/timeline?range=24h&host_id=h_other&limit=500", "", viewer)
	h.expect(rec, http.StatusOK)
	timelineResp.Items = nil
	decodeResponse(t, rec, &timelineResp)
	if len(timelineResp.Items) != 1 || timelineResp.Items[0].HostName != "db-other" || timelineResp.Items[0].Type != "host" {
		t.Fatalf("global viewer timeline for h_other unexpected: %s", rec.Body.String())
	}
	for _, query := range []string{
		"/timeline?range=1h", "/timeline?limit=0", "/timeline?limit=501",
		"/timeline?type=alert", "/timeline?limit=abc",
	} {
		rec = h.do(http.MethodGet, query, "", scopedPrincipal)
		h.expect(rec, http.StatusUnprocessableEntity)
	}
}

func reflectStringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
