package actions

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/mkzhou1991/micro-ops/gen/agentv1"
	"github.com/mkzhou1991/micro-ops/internal/agentproxy"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/audit"
	"github.com/mkzhou1991/micro-ops/internal/auth"
	"github.com/mkzhou1991/micro-ops/internal/ids"
	"github.com/mkzhou1991/micro-ops/internal/store"
)

type fakeSentAction struct {
	HostID     string
	JobID      string
	ActionType string
	Reason     string
	Params     map[string]any
	Timeout    time.Duration
}

type fakeCommandCall struct {
	HostID  string
	Kind    string
	Args    map[string]any
	Timeout time.Duration
}

type fakeProxy struct {
	mu               sync.Mutex
	online           map[string]bool
	waiters          map[string]chan *agentv1.ActionResult
	activeWaiters    int
	maxActiveWaiters int
	sent             []fakeSentAction
	commands         []fakeCommandCall
	cancels          []string
	sendHook         func(*fakeProxy, fakeSentAction) error
	commandHook      func(hostID, kind string, args map[string]any) (json.RawMessage, error)
}

func newFakeProxy(onlineHosts ...string) *fakeProxy {
	f := &fakeProxy{online: map[string]bool{}, waiters: map[string]chan *agentv1.ActionResult{}}
	for _, h := range onlineHosts {
		f.online[h] = true
	}
	return f
}

func normalizeAnyMap(v any) map[string]any {
	raw, err := json.Marshal(v)
	if err != nil {
		return map[string]any{}
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return map[string]any{}
	}
	return out
}

func (f *fakeProxy) setOnline(hostID string, online bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if online {
		f.online[hostID] = true
	} else {
		delete(f.online, hostID)
	}
}

func (f *fakeProxy) setSendHook(h func(*fakeProxy, fakeSentAction) error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sendHook = h
}

func (f *fakeProxy) setCommandHook(h func(hostID, kind string, args map[string]any) (json.RawMessage, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.commandHook = h
}

func (f *fakeProxy) Command(_ context.Context, hostID, kind string, args any, timeout time.Duration) (json.RawMessage, error) {
	call := fakeCommandCall{HostID: hostID, Kind: kind, Args: normalizeAnyMap(args), Timeout: timeout}
	f.mu.Lock()
	f.commands = append(f.commands, call)
	hook := f.commandHook
	f.mu.Unlock()
	if hook != nil {
		return hook(hostID, kind, call.Args)
	}
	return json.RawMessage(`{"bytes_est":1048576,"files":3}`), nil
}

func (f *fakeProxy) RegisterActionWaiter(jobID string) <-chan *agentv1.ActionResult {
	ch := make(chan *agentv1.ActionResult, 4)
	f.mu.Lock()
	f.waiters[jobID] = ch
	f.activeWaiters++
	if f.activeWaiters > f.maxActiveWaiters {
		f.maxActiveWaiters = f.activeWaiters
	}
	f.mu.Unlock()
	return ch
}

func (f *fakeProxy) UnregisterActionWaiter(jobID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.waiters[jobID]; ok {
		delete(f.waiters, jobID)
		if f.activeWaiters > 0 {
			f.activeWaiters--
		}
	}
}

func (f *fakeProxy) Online(hostID string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.online[hostID]
}

func (f *fakeProxy) SendAction(_ context.Context, hostID, jobID, actionType string, params any, reason string, timeout time.Duration) error {
	a := fakeSentAction{HostID: hostID, JobID: jobID, ActionType: actionType, Params: normalizeAnyMap(params), Reason: reason, Timeout: timeout}
	f.mu.Lock()
	if !f.online[hostID] {
		f.mu.Unlock()
		return agentproxy.ErrHostOffline
	}
	f.sent = append(f.sent, a)
	hook := f.sendHook
	f.mu.Unlock()
	if hook != nil {
		return hook(f, a)
	}
	return nil
}

func (f *fakeProxy) SendActionCancel(hostID, jobID string) error {
	f.mu.Lock()
	f.cancels = append(f.cancels, hostID+"|"+jobID)
	f.mu.Unlock()
	return nil
}

func (f *fakeProxy) deliver(jobID string, res *agentv1.ActionResult) bool {
	f.mu.Lock()
	ch := f.waiters[jobID]
	f.mu.Unlock()
	if ch == nil {
		return false
	}
	select {
	case ch <- res:
		return true
	default:
		return false
	}
}

func (f *fakeProxy) sentSnapshot() []fakeSentAction {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeSentAction(nil), f.sent...)
}

func (f *fakeProxy) commandsSnapshot() []fakeCommandCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeCommandCall(nil), f.commands...)
}

func (f *fakeProxy) cancelsSnapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.cancels...)
}

func (f *fakeProxy) waiterStats() (active, maxActive int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.activeWaiters, f.maxActiveWaiters
}

func autoSuccessHook(f *fakeProxy, a fakeSentAction) error {
	body, _ := json.Marshal(map[string]any{"ok": true, "action": a.ActionType})
	f.deliver(a.JobID, &agentv1.ActionResult{JobId: a.JobID, Status: "success", ExitCode: 0, ResultJson: string(body)})
	return nil
}

func TestIntegrationActionsPipeline(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("MICROMGR_ACTIONS_TEST_DSN"))
	if dsn == "" {
		t.Skip("set MICROMGR_ACTIONS_TEST_DSN to a disposable PostgreSQL 16 DSN to run the integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	adminCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("parse admin dsn: %v", err)
	}
	adminPool, err := pgxpool.NewWithConfig(ctx, adminCfg)
	if err != nil {
		t.Fatalf("open admin pool: %v", err)
	}
	if err := adminPool.Ping(ctx); err != nil {
		t.Fatalf("ping admin dsn: %v", err)
	}
	dbName := "micromgr_actions_it_" + strings.TrimPrefix(ids.New("x"), "x_")
	quotedDB := pgx.Identifier{dbName}.Sanitize()
	if _, err := adminPool.Exec(ctx, "CREATE DATABASE "+quotedDB); err != nil {
		adminPool.Close()
		t.Fatalf("create isolated test database: %v", err)
	}
	defer func() {
		cleanupCtx, ccancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer ccancel()
		_, _ = adminPool.Exec(cleanupCtx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=$1 AND pid <> pg_backend_pid()`, dbName)
		_, _ = adminPool.Exec(cleanupCtx, "DROP DATABASE IF EXISTS "+quotedDB)
		adminPool.Close()
	}()

	testCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("parse test dsn: %v", err)
	}
	testCfg.ConnConfig.Database = dbName
	pool, err := pgxpool.NewWithConfig(ctx, testCfg)
	if err != nil {
		t.Fatalf("open test pool: %v", err)
	}
	st := &store.Store{Pool: pool}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate isolated test database: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	fp := newFakeProxy("h_test_1", "h_test_2", "h_test_4")
	apiServer := &api.Server{Store: st, Log: logger}
	svc := NewService(apiServer)
	svc.proxy = fp

	mustExec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("seed exec failed: %v\nSQL: %s", err, sql)
		}
	}
	mustExec(`INSERT INTO config.users (id, username, display_name, password_hash, role, scope_groups) VALUES
		('u_admin','admin_it','管理员IT','x','admin','[]'),
		('u_op','op_it','操作员IT','x','operator','["grp_prod_core"]'),
		('u_other','other_it','其他操作员','x','operator','["grp_qa"]'),
		('u_global','global_it','全局操作员','x','operator','[]'),
		('u_core','core_it','核心操作员','x','operator','["grp_prod_core"]')`)
	mustExec(`INSERT INTO config.hosts (id, name, group_id, env, os, ip_list, status, approved_at) VALUES
		('h_test_1','web-it-01','grp_prod_core','prod','linux','["10.0.10.11"]','online',now()),
		('h_test_2','qa-it-02','grp_qa','qa','linux','["10.0.30.12"]','online',now()),
		('h_test_3','core-it-03','grp_prod_core','prod','linux','["10.0.10.13"]','offline',now()),
		('h_test_4','core-it-04','grp_prod_core','prod','linux','["10.0.10.14"]','online',now())`)
	mustExec(`INSERT INTO config.host_capabilities (host_id, capability, enabled) VALUES
		('h_test_1','service.manage',true),('h_test_1','container.manage',true),
		('h_test_1','disk.cleanup',true),('h_test_1','port.acl',true),
		('h_test_2','service.manage',true),
		('h_test_3','service.manage',true),
		('h_test_4','service.manage',true)`)
	mustExec(`INSERT INTO config.host_ports (id, host_id, proto, bind_addr, port, process_name, pid, present) VALUES
		('port_test_1','h_test_1','tcp','0.0.0.0',18080,'demo-app',4242,true),
		('port_test_2','h_test_2','tcp','0.0.0.0',18081,'demo-app-2',4243,true)`)

	newPrincipal := func(id, role string, scopes ...string) *auth.Principal {
		p := &auth.Principal{UserID: id, Username: id, DisplayName: id, Role: role, Permissions: auth.PermissionSet(role), ScopeGroups: map[string]bool{}}
		for _, s := range scopes {
			p.ScopeGroups[s] = true
		}
		return p
	}
	adminP := newPrincipal("u_admin", "admin")
	opP := newPrincipal("u_op", "operator", "grp_prod_core")
	otherP := newPrincipal("u_other", "operator", "grp_qa")
	globalP := newPrincipal("u_global", "operator")
	coreP := newPrincipal("u_core", "operator", "grp_prod_core")
	viewerP := newPrincipal("u_viewer", "viewer", "grp_prod_core")
	noACLP := newPrincipal("u_noacl", "operator", "grp_prod_core")
	delete(noACLP.Permissions, auth.PermPortACLManage)
	adminP.ScopeGroups = map[string]bool{}
	principals := map[string]*auth.Principal{
		"admin": adminP, "op": opP, "other": otherP, "global": globalP,
		"core": coreP, "viewer": viewerP, "noacl": noACLP,
	}

	router := chi.NewRouter()
	router.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if p := principals[r.Header.Get("X-Test-User")]; p != nil {
				r = r.WithContext(auth.WithPrincipal(r.Context(), p))
			}
			next.ServeHTTP(w, r)
		})
	})
	router.Route("/api/v1", svc.routes)

	do := func(user, method, path string, headers map[string]string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var reader io.Reader
		if body != nil {
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatalf("marshal body: %v", err)
			}
			reader = bytes.NewReader(raw)
		}
		req := httptest.NewRequest(method, path, reader)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("X-Test-User", user)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}
	decodeMap := func(rec *httptest.ResponseRecorder) map[string]any {
		t.Helper()
		var m map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
			t.Fatalf("decode response JSON (status %d): %v\nbody: %s", rec.Code, err, rec.Body.String())
		}
		return m
	}
	errCodeOf := func(rec *httptest.ResponseRecorder) string {
		t.Helper()
		m := decodeMap(rec)
		if eo, ok := m["error"].(map[string]any); ok {
			code, _ := eo["code"].(string)
			return code
		}
		return ""
	}
	expectStatus := func(rec *httptest.ResponseRecorder, want int, label string) {
		t.Helper()
		if rec.Code != want {
			t.Fatalf("%s: status = %d, want %d; body=%s", label, rec.Code, want, rec.Body.String())
		}
	}
	expectErr := func(rec *httptest.ResponseRecorder, wantStatus int, wantCode, label string) {
		t.Helper()
		expectStatus(rec, wantStatus, label)
		if got := errCodeOf(rec); got != wantCode {
			t.Fatalf("%s: error.code = %q, want %q; body=%s", label, got, wantCode, rec.Body.String())
		}
	}
	queryInt := func(sql string, args ...any) int {
		t.Helper()
		var n int64
		if err := pool.QueryRow(ctx, sql, args...).Scan(&n); err != nil {
			t.Fatalf("queryInt %q failed: %v", sql, err)
		}
		return int(n)
	}
	auditCount := func(action, jobID string) int {
		t.Helper()
		if jobID == "" {
			return queryInt(`SELECT count(*) FROM audit.audit_events WHERE action=$1`, action)
		}
		return queryInt(`SELECT count(*) FROM audit.audit_events WHERE action=$1 AND job_id=$2`, action, jobID)
	}
	preview := func(user string, body map[string]any) *httptest.ResponseRecorder {
		t.Helper()
		return do(user, http.MethodPost, "/api/v1/actions/preview", nil, body)
	}
	submit := func(user, key string, body map[string]any) *httptest.ResponseRecorder {
		t.Helper()
		headers := map[string]string{}
		if key != "" {
			headers["Idempotency-Key"] = key
		}
		return do(user, http.MethodPost, "/api/v1/actions", headers, body)
	}
	previewOK := func(user string, body map[string]any) map[string]any {
		t.Helper()
		rec := preview(user, body)
		expectStatus(rec, http.StatusOK, "preview")
		return decodeMap(rec)
	}
	submitOK := func(user, key string, body map[string]any) (string, string) {
		t.Helper()
		rec := submit(user, key, body)
		expectStatus(rec, http.StatusAccepted, "submit")
		m := decodeMap(rec)
		jobID, _ := m["job_id"].(string)
		status, _ := m["status"].(string)
		if jobID == "" {
			t.Fatalf("submit response missing job_id: %v", m)
		}
		return jobID, status
	}
	runNextJob := func() string {
		t.Helper()
		jobID, ok, err := svc.claimJob(ctx)
		if err != nil {
			t.Fatalf("claimJob error: %v", err)
		}
		if !ok {
			t.Fatalf("claimJob found no queued job")
		}
		svc.runJob(ctx, jobID)
		return jobID
	}
	getJob := func(user, jobID string) (map[string]any, *httptest.ResponseRecorder) {
		t.Helper()
		rec := do(user, http.MethodGet, "/api/v1/jobs/"+jobID, nil, nil)
		if rec.Code != http.StatusOK {
			return nil, rec
		}
		return decodeMap(rec), rec
	}

	t.Run("migration and builtin runbooks", func(t *testing.T) {
		if n := queryInt(`SELECT count(*) FROM public.schema_migrations WHERE version='0012_actions.sql'`); n != 1 {
			t.Fatalf("0012_actions.sql not applied: count=%d", n)
		}
		// Columns added by 0012 must be selectable.
		_ = queryInt(`SELECT count(*) FROM jobs.jobs WHERE preview_id <> '' OR preview_id = ''`)
		_ = queryInt(`SELECT count(*) FROM jobs.job_targets WHERE cancel_requested OR NOT cancel_requested`)
		rec := do("admin", http.MethodGet, "/api/v1/runbooks", nil, nil)
		expectStatus(rec, http.StatusOK, "list runbooks")
		m := decodeMap(rec)
		items, _ := m["items"].([]any)
		if len(items) < 6 {
			t.Fatalf("expected at least 6 builtin runbooks, got %d", len(items))
		}
		byID := map[string]map[string]any{}
		for _, it := range items {
			rb, ok := it.(map[string]any)
			if !ok {
				t.Fatalf("runbook item is not an object: %#v", it)
			}
			id, _ := rb["id"].(string)
			byID[id] = rb
			if _, ok := rb["params_schema"].(map[string]any); !ok {
				t.Fatalf("runbook %s params_schema should be a JSON object", id)
			}
			if steps, ok := rb["steps"].([]any); !ok || len(steps) == 0 {
				t.Fatalf("runbook %s steps should be a non-empty JSON array", id)
			}
			if builtin, _ := rb["builtin"].(bool); !builtin {
				t.Fatalf("runbook %s should be builtin", id)
			}
			if enabled, ok := rb["enabled"].(bool); !ok || !enabled {
				t.Fatalf("runbook %s should be enabled by default", id)
			}
		}
		for _, id := range []string{"rb_diagnostic_collect", "rb_service_restart", "rb_safe_cleanup",
			"rb_container_restart", "rb_process_signal", "rb_port_acl_apply"} {
			if _, ok := byID[id]; !ok {
				t.Fatalf("builtin runbook %s missing", id)
			}
		}
	})

	t.Run("runbook patch", func(t *testing.T) {
		rec := do("op", http.MethodPatch, "/api/v1/runbooks/rb_safe_cleanup", nil, map[string]any{"enabled": false})
		expectStatus(rec, http.StatusOK, "patch runbook")
		rb := decodeMap(rec)
		if enabled, _ := rb["enabled"].(bool); enabled {
			t.Fatalf("runbook should be disabled after PATCH: %v", rb)
		}
		if n := queryInt(`SELECT count(*) FROM config.runbooks WHERE id='rb_safe_cleanup' AND enabled=false AND name='安全清理（journald / 包缓存）'`); n != 1 {
			t.Fatalf("runbook state not persisted or name changed unexpectedly")
		}
		rec = do("op", http.MethodPatch, "/api/v1/runbooks/rb_safe_cleanup", nil, map[string]any{"name": "hacked"})
		expectStatus(rec, http.StatusUnprocessableEntity, "patch runbook name must be rejected")
		if n := queryInt(`SELECT count(*) FROM config.runbooks WHERE id='rb_safe_cleanup' AND name='安全清理（journald / 包缓存）'`); n != 1 {
			t.Fatalf("runbook name must not be modifiable")
		}
		rec = do("op", http.MethodPatch, "/api/v1/runbooks/rb_safe_cleanup", nil, map[string]any{"enabled": true})
		expectStatus(rec, http.StatusOK, "restore runbook")
		rec = do("op", http.MethodPatch, "/api/v1/runbooks/rb_missing", nil, map[string]any{"enabled": false})
		expectStatus(rec, http.StatusNotFound, "patch missing runbook")
		rec = do("viewer", http.MethodPatch, "/api/v1/runbooks/rb_safe_cleanup", nil, map[string]any{"enabled": false})
		expectErr(rec, http.StatusForbidden, "auth.forbidden", "viewer patch runbook")
		if n := queryInt(`SELECT count(*) FROM audit.audit_events WHERE action='RUNBOOK_UPDATED' AND target_id='rb_safe_cleanup'`); n < 2 {
			t.Fatalf("RUNBOOK_UPDATED audit count = %d, want >= 2", n)
		}
		if n := queryInt(`SELECT count(*) FROM audit.audit_events WHERE action='ACCESS_DENIED' AND actor_id='u_viewer'`); n < 1 {
			t.Fatalf("expected ACCESS_DENIED audit for viewer runbook patch")
		}
	})

	t.Run("preview offline and diagnostics job lifecycle", func(t *testing.T) {
		fp.setOnline("h_test_1", false)
		rec := preview("op", map[string]any{"action_type": "diagnostics.collect", "targets": []string{"h_test_1"}, "params": map[string]any{}})
		expectErr(rec, http.StatusConflict, "host_offline", "offline diagnostics preview")
		m := decodeMap(rec)
		if errs, _ := m["errors"].([]any); len(errs) != 1 {
			t.Fatalf("expected one offline error entry, got %v", m["errors"])
		}
		if n := queryInt(`SELECT count(*) FROM jobs.preview_tokens`); n != 0 {
			t.Fatalf("offline preview must not create preview rows, count=%d", n)
		}
		if auditCount("ACTION_DENIED", "") < 1 {
			t.Fatalf("offline preview must write ACTION_DENIED")
		}
		fp.setOnline("h_test_1", true)

		pv := previewOK("op", map[string]any{
			"action_type": "diagnostics.collect", "targets": []string{"h_test_1", "h_test_1"}, "params": map[string]any{},
		})
		previewID, _ := pv["preview_id"].(string)
		if !strings.HasPrefix(previewID, "prev_") {
			t.Fatalf("preview_id missing/invalid: %v", pv)
		}
		if pv["action_type"] != "diagnostics.collect" || pv["risk_level"] != RiskL1 || pv["reason"] != "只读诊断" {
			t.Fatalf("diagnostics preview metadata wrong: %v", pv)
		}
		targets, _ := pv["targets"].([]any)
		if len(targets) != 1 {
			t.Fatalf("duplicate targets should be deduped, got %v", pv["targets"])
		}
		if tm, _ := targets[0].(map[string]any); tm["state"] != "ok" || tm["host_name"] != "web-it-01" {
			t.Fatalf("preview target wrong: %#v", targets[0])
		}
		rc, _ := pv["required_confirmation"].(map[string]any)
		if rc["kind"] != "checkbox" {
			t.Fatalf("required_confirmation.kind = %v, want checkbox", rc["kind"])
		}
		if phrase, exists := rc["phrase"]; !exists || phrase != nil {
			t.Fatalf("required_confirmation.phrase must be present and null, got %#v", rc["phrase"])
		}
		summary, _ := pv["summary"].(string)
		if !strings.Contains(summary, "只读诊断") {
			t.Fatalf("diagnostics summary unexpected: %q", summary)
		}
		expiresStr, _ := pv["expires_at"].(string)
		expiresAt, err := time.Parse(time.RFC3339Nano, expiresStr)
		if err != nil {
			t.Fatalf("expires_at not RFC3339: %v (%q)", err, expiresStr)
		}
		if d := time.Until(expiresAt); d < 9*time.Minute || d > 11*time.Minute {
			t.Fatalf("expires_at should be about now+10m, got delta %s", d)
		}
		if n := queryInt(`SELECT count(*) FROM jobs.preview_tokens WHERE id=$1 AND length(params_hash)=64 AND used_at IS NULL`, previewID); n != 1 {
			t.Fatalf("preview token row missing or params_hash malformed")
		}
		if n := queryInt(`SELECT count(*) FROM config.users WHERE id='u_op'`); n != 1 {
			t.Fatalf("seed user missing")
		}

		// Idempotency-Key validation and confirmation.
		rec = submit("op", "", map[string]any{"preview_id": previewID, "confirmed": true})
		expectStatus(rec, http.StatusUnprocessableEntity, "missing idempotency key")
		rec = submit("op", "short", map[string]any{"preview_id": previewID, "confirmed": true})
		expectStatus(rec, http.StatusUnprocessableEntity, "short idempotency key")
		rec = submit("op", "idem-diag-0001", map[string]any{"preview_id": previewID, "confirmed": false})
		expectErr(rec, http.StatusUnprocessableEntity, "confirmation_required", "unconfirmed submit")
		if n := queryInt(`SELECT count(*) FROM jobs.jobs`); n != 0 {
			t.Fatalf("rejected submits must not create jobs, count=%d", n)
		}

		const diagKey = "idem-diag-0001"
		diagJobID, status := submitOK("op", diagKey, map[string]any{"preview_id": previewID, "confirmed": true})
		if status != JobQueued {
			t.Fatalf("submit status = %q, want queued", status)
		}
		if n := queryInt(`SELECT count(*) FROM jobs.jobs WHERE id=$1 AND preview_id=$2 AND status='queued' AND reason='只读诊断'`, diagJobID, previewID); n != 1 {
			t.Fatalf("job row missing preview binding")
		}
		if n := queryInt(`SELECT count(*) FROM jobs.job_targets WHERE job_id=$1 AND status='queued'`, diagJobID); n != 1 {
			t.Fatalf("job target row missing")
		}
		if n := queryInt(`SELECT count(*) FROM jobs.preview_tokens WHERE id=$1 AND used_at IS NOT NULL`, previewID); n != 1 {
			t.Fatalf("preview should be marked used")
		}
		if n := auditCount("ACTION_EXECUTE", diagJobID); n != 1 {
			t.Fatalf("ACTION_EXECUTE audit count = %d, want 1", n)
		}
		// Replay same key + same preview -> same job, no duplicate audits.
		rec = submit("op", diagKey, map[string]any{"preview_id": previewID, "confirmed": true})
		expectStatus(rec, http.StatusAccepted, "idempotent replay")
		m = decodeMap(rec)
		if m["job_id"] != diagJobID {
			t.Fatalf("replay returned job_id %v, want %s", m["job_id"], diagJobID)
		}
		if n := queryInt(`SELECT count(*) FROM jobs.jobs`); n != 1 {
			t.Fatalf("replay must not create jobs, count=%d", n)
		}
		if n := auditCount("ACTION_EXECUTE", diagJobID); n != 1 {
			t.Fatalf("replay must not add ACTION_EXECUTE audit, count=%d", n)
		}
		// Same key + different preview -> conflict; different key + used preview -> preview_used.
		rec = submit("op", diagKey, map[string]any{"preview_id": "prev_different", "confirmed": true})
		expectErr(rec, http.StatusConflict, "idempotency_conflict", "idempotency conflict")
		if n := queryInt(`SELECT count(*) FROM jobs.jobs`); n != 1 {
			t.Fatalf("idempotency conflict must not create jobs")
		}
		rec = submit("op", "idem-diag-0002", map[string]any{"preview_id": previewID, "confirmed": true})
		expectErr(rec, http.StatusConflict, "preview_used", "used preview with new key")

		// Execute the queued job with the worker internals.
		fp.setSendHook(autoSuccessHook)
		if ran := runNextJob(); ran != diagJobID {
			t.Fatalf("worker ran %s, want %s", ran, diagJobID)
		}
		fp.setSendHook(nil)
		if n := queryInt(`SELECT count(*) FROM jobs.jobs WHERE id=$1 AND status='success' AND success_count=1 AND failed_count=0 AND finished_at IS NOT NULL`, diagJobID); n != 1 {
			t.Fatalf("job did not reach success with counts/finished_at")
		}
		if n := queryInt(`SELECT count(*) FROM jobs.job_targets WHERE job_id=$1 AND host_id='h_test_1' AND status='success' AND attempt=1 AND exit_code=0 AND result_json->>'ok'='true'`, diagJobID); n != 1 {
			t.Fatalf("target result not persisted correctly")
		}
		if n := queryInt(`SELECT count(*) FROM jobs.job_target_outputs WHERE job_id=$1 AND host_id='h_test_1' AND stream='stdout' AND chunk LIKE '%"ok":true%'`, diagJobID); n < 1 {
			t.Fatalf("target output row missing")
		}
		if n := auditCount("JOB_RESULT", diagJobID); n != 1 {
			t.Fatalf("JOB_RESULT audit count = %d, want 1", n)
		}
		if n := queryInt(`SELECT count(*) FROM audit.audit_events WHERE action='JOB_RESULT' AND job_id=$1 AND result='success' AND host_id='h_test_1'`, diagJobID); n != 1 {
			t.Fatalf("JOB_RESULT audit content wrong")
		}
		sent := fp.sentSnapshot()
		if len(sent) != 1 {
			t.Fatalf("expected exactly 1 SendAction, got %d", len(sent))
		}
		if sent[0].HostID != "h_test_1" || sent[0].JobID != diagJobID || sent[0].ActionType != "diagnostics.collect" || sent[0].Reason != "只读诊断" || len(sent[0].Params) != 0 {
			t.Fatalf("unexpected SendAction payload: %+v", sent[0])
		}
		if active, maxActive := fp.waiterStats(); active != 0 || maxActive != 1 {
			t.Fatalf("action waiter lifecycle wrong: active=%d max=%d", active, maxActive)
		}

		detail, rec := getJob("op", diagJobID)
		expectStatus(rec, http.StatusOK, "job detail")
		jobObj, _ := detail["job"].(map[string]any)
		if jobObj["id"] != diagJobID || jobObj["status"] != JobSuccess || jobObj["requested_by_name"] != "操作员IT" ||
			jobObj["target_count"] != float64(1) || jobObj["success_count"] != float64(1) {
			t.Fatalf("job detail wrong: %v", jobObj)
		}
		tgts, _ := detail["targets"].([]any)
		if len(tgts) != 1 {
			t.Fatalf("job detail targets len = %d", len(tgts))
		}
		tgtMap, _ := tgts[0].(map[string]any)
		if tgtMap["host_id"] != "h_test_1" || tgtMap["host_name"] != "web-it-01" || tgtMap["status"] != "success" {
			t.Fatalf("job target detail wrong: %v", tgtMap)
		}
		outs, _ := tgtMap["outputs"].([]any)
		if len(outs) < 1 {
			t.Fatalf("job target outputs empty")
		}
		if audits, _ := detail["audit_events"].([]any); len(audits) < 2 {
			t.Fatalf("job detail audit_events missing: %v", audits)
		}

		// Visibility: out-of-scope non-owner cannot list or read; global operator can.
		rec = do("other", http.MethodGet, "/api/v1/jobs", nil, nil)
		expectStatus(rec, http.StatusOK, "other list jobs")
		if total := decodeMap(rec)["total"]; total != float64(0) {
			t.Fatalf("out-of-scope user must not see job, total=%v", total)
		}
		rec = do("other", http.MethodGet, "/api/v1/jobs/"+diagJobID, nil, nil)
		expectStatus(rec, http.StatusNotFound, "out-of-scope job detail")
		rec = do("global", http.MethodGet, "/api/v1/jobs", nil, nil)
		expectStatus(rec, http.StatusOK, "global operator list jobs")
		if total, _ := decodeMap(rec)["total"].(float64); total < 1 {
			t.Fatalf("global operator should see jobs, total=%v", total)
		}
		rec = do("core", http.MethodGet, "/api/v1/jobs", nil, nil)
		expectStatus(rec, http.StatusOK, "in-scope non-owner list jobs")
		if total, _ := decodeMap(rec)["total"].(float64); total < 1 {
			t.Fatalf("in-scope non-owner should see job, total=%v", total)
		}
		rec = do("viewer", http.MethodGet, "/api/v1/jobs", nil, nil)
		expectStatus(rec, http.StatusOK, "viewer list jobs")
		rec = do("viewer", http.MethodGet, "/api/v1/jobs/"+diagJobID, nil, nil)
		expectStatus(rec, http.StatusOK, "viewer in-scope job detail")

		// List filters and pagination.
		rec = do("op", http.MethodGet, "/api/v1/jobs?status=success&type=diagnostics.collect&page=1&page_size=1", nil, nil)
		expectStatus(rec, http.StatusOK, "filtered jobs list")
		m = decodeMap(rec)
		if m["total"] != float64(1) || m["page"] != float64(1) || m["page_size"] != float64(1) {
			t.Fatalf("filtered list pagination wrong: %v", m)
		}
		rec = do("op", http.MethodGet, "/api/v1/jobs?status=failed", nil, nil)
		if total := decodeMap(rec)["total"]; total != float64(0) {
			t.Fatalf("status filter failed wrong: total=%v", total)
		}
	})

	t.Run("target scope, offline batch, capability and helper errors", func(t *testing.T) {
		before := queryInt(`SELECT count(*) FROM jobs.preview_tokens`)
		rec := preview("op", map[string]any{"action_type": "service.restart", "targets": []string{"h_test_2"}, "params": map[string]any{"unit": "nginx.service"}, "reason": "跨范围测试"})
		expectErr(rec, http.StatusForbidden, "auth.forbidden", "out-of-scope target")
		if n := queryInt(`SELECT count(*) FROM jobs.preview_tokens`); n != before {
			t.Fatalf("rejected preview must not create preview rows")
		}
		rec = preview("op", map[string]any{"action_type": "diagnostics.collect", "targets": []string{"h_test_3"}, "params": map[string]any{}})
		expectErr(rec, http.StatusConflict, "host_offline", "DB offline host")
		rec = preview("op", map[string]any{"action_type": "service.restart", "targets": []string{"h_test_1", "h_test_3"}, "params": map[string]any{"unit": "nginx.service"}, "reason": "批量离线测试"})
		expectErr(rec, http.StatusConflict, "host_offline", "batch containing offline host")
		m := decodeMap(rec)
		errs, _ := m["errors"].([]any)
		if len(errs) != 1 {
			t.Fatalf("batch offline errors = %v, want 1", m["errors"])
		}
		if em, _ := errs[0].(map[string]any); em["host_id"] != "h_test_3" || em["code"] != "host_offline" {
			t.Fatalf("batch offline error entry wrong: %v", errs[0])
		}
		if tgts, _ := m["targets"].([]any); len(tgts) != 2 {
			t.Fatalf("batch error response must list all targets, got %v", m["targets"])
		}
		if n := queryInt(`SELECT count(*) FROM jobs.preview_tokens`); n != before {
			t.Fatalf("offline batch must not create preview rows")
		}
		if n := queryInt(`SELECT count(*) FROM jobs.jobs`); n != 1 {
			t.Fatalf("offline batch must not create jobs, count=%d", n)
		}

		// Capability disabled.
		mustExec(`UPDATE config.host_capabilities SET enabled=false WHERE host_id='h_test_1' AND capability='disk.cleanup'`)
		rec = preview("op", map[string]any{"action_type": "safe_cleanup", "targets": []string{"h_test_1"}, "params": map[string]any{"kind": "journald"}, "reason": "清理日志"})
		expectErr(rec, http.StatusForbidden, "capability_disabled", "disabled capability")
		mustExec(`UPDATE config.host_capabilities SET enabled=true WHERE host_id='h_test_1' AND capability='disk.cleanup'`)

		// Helper unavailable -> 503, no preview, no fabricated numbers.
		fp.setCommandHook(func(hostID, kind string, args map[string]any) (json.RawMessage, error) {
			return nil, &agentproxy.RemoteError{Code: "helper_unavailable", Message: "helper is not running on this host"}
		})
		rec = preview("op", map[string]any{"action_type": "safe_cleanup", "targets": []string{"h_test_1"}, "params": map[string]any{"kind": "journald"}, "reason": "清理日志"})
		expectErr(rec, http.StatusServiceUnavailable, "helper_unavailable", "helper unavailable preview")
		if n := queryInt(`SELECT count(*) FROM jobs.preview_tokens`); n != before {
			t.Fatalf("helper-unavailable preview must not create preview rows")
		}
		if n := queryInt(`SELECT count(*) FROM audit.audit_events WHERE action='ACTION_DENIED' AND result_code='helper_unavailable'`); n < 1 {
			t.Fatalf("helper-unavailable denial not audited")
		}
		// Malformed helper preview (no bytes_est) must fail, not invent a number.
		fp.setCommandHook(func(hostID, kind string, args map[string]any) (json.RawMessage, error) {
			return json.RawMessage(`{"files":2}`), nil
		})
		rec = preview("op", map[string]any{"action_type": "safe_cleanup", "targets": []string{"h_test_1"}, "params": map[string]any{"kind": "journald"}, "reason": "清理日志"})
		expectErr(rec, http.StatusBadGateway, "helper_error", "helper preview without bytes_est")
		if n := queryInt(`SELECT count(*) FROM jobs.preview_tokens`); n != before {
			t.Fatalf("invalid helper preview must not create preview rows")
		}
		fp.setCommandHook(nil)

		pv := previewOK("op", map[string]any{"action_type": "safe_cleanup", "targets": []string{"h_test_1"}, "params": map[string]any{"kind": "journald", "days": 15}, "reason": "清理日志"})
		summary, _ := pv["summary"].(string)
		if !strings.Contains(summary, "1048576") || !strings.Contains(summary, "1.00 MiB") {
			t.Fatalf("safe_cleanup summary must include helper bytes_est: %q", summary)
		}
		if _, hasDiff := pv["diff"]; hasDiff {
			t.Fatalf("safe_cleanup preview should not include a diff")
		}
		pvParams, _ := pv["params"].(map[string]any)
		if pvParams["kind"] != "journald" || pvParams["days"] != float64(15) {
			t.Fatalf("safe_cleanup normalized params wrong: %v", pvParams)
		}
		cmds := fp.commandsSnapshot()
		if len(cmds) != 3 {
			t.Fatalf("expected 3 helper preview command calls (503, malformed, ok), got %d", len(cmds))
		}
		lastCmd := cmds[len(cmds)-1]
		if lastCmd.Kind != "safe_cleanup.preview" || lastCmd.HostID != "h_test_1" || lastCmd.Args["kind"] != "journald" || lastCmd.Args["days"] != float64(15) || lastCmd.Timeout != 15*time.Second {
			t.Fatalf("helper preview command args wrong: %+v", lastCmd)
		}
		// Default days = 7 without extra args.
		pvDefault := previewOK("op", map[string]any{"action_type": "safe_cleanup", "targets": []string{"h_test_1"}, "params": map[string]any{"kind": "apt_cache"}, "reason": "清理缓存"})
		if pp, _ := pvDefault["params"].(map[string]any); pp["days"] != float64(7) {
			t.Fatalf("safe_cleanup default days should be 7, got %v", pp)
		}
		jobID, _ := submitOK("op", "idem-cleanup-0001", map[string]any{"preview_id": pvDefault["preview_id"], "confirmed": true})
		fp.setSendHook(autoSuccessHook)
		if runNextJob() != jobID {
			t.Fatalf("worker did not run cleanup job %s", jobID)
		}
		fp.setSendHook(nil)
		sent := fp.sentSnapshot()
		last := sent[len(sent)-1]
		if last.ActionType != "safe_cleanup" || last.Params["kind"] != "apt_cache" || last.Params["days"] != float64(7) || last.Reason != "清理缓存" || last.Timeout != 120*time.Second {
			t.Fatalf("safe_cleanup action payload wrong: %+v", last)
		}
		if n := queryInt(`SELECT count(*) FROM jobs.jobs WHERE id=$1 AND status='success'`, jobID); n != 1 {
			t.Fatalf("cleanup job did not succeed")
		}
	})

	t.Run("process signal and service restart", func(t *testing.T) {
		before := queryInt(`SELECT count(*) FROM jobs.preview_tokens`)
		rec := preview("op", map[string]any{"action_type": "process.signal", "targets": []string{"h_test_1"}, "params": map[string]any{"pid": 1234, "start_time": 5678, "signal": "SIGTERM"}, "reason": "处理异常进程"})
		expectErr(rec, http.StatusUnprocessableEntity, "validation_failed", "process.signal with signal field")
		if n := queryInt(`SELECT count(*) FROM jobs.preview_tokens`); n != before {
			t.Fatalf("rejected process.signal must not create preview")
		}
		pv := previewOK("op", map[string]any{"action_type": "process.signal", "targets": []string{"h_test_1"}, "params": map[string]any{"pid": 1234, "start_time": 5678}, "reason": "处理异常进程"})
		summary, _ := pv["summary"].(string)
		for _, want := range []string{"SIGTERM", "PID", "保护名单"} {
			if !strings.Contains(summary, want) {
				t.Fatalf("process.signal summary missing %q: %q", want, summary)
			}
		}
		jobID, _ := submitOK("op", "idem-proc-0001", map[string]any{"preview_id": pv["preview_id"], "confirmed": true})
		fp.setSendHook(autoSuccessHook)
		runNextJob()
		fp.setSendHook(nil)
		sent := fp.sentSnapshot()
		last := sent[len(sent)-1]
		if last.ActionType != "process.signal" || last.Params["pid"] != float64(1234) || last.Params["start_time"] != float64(5678) || len(last.Params) != 2 || last.Reason != "处理异常进程" || last.Timeout != 30*time.Second {
			t.Fatalf("process.signal payload wrong: %+v", last)
		}
		for _, s := range sent {
			if s.JobID == jobID && s.ActionType != "process.signal" {
				t.Fatalf("unexpected action for process job: %+v", s)
			}
		}

		// service.restart preview succeeds, then host goes offline before submit -> 409, no job, preview unused.
		pv = previewOK("op", map[string]any{"action_type": "service.restart", "targets": []string{"h_test_1"}, "params": map[string]any{"unit": "nginx.service"}, "reason": "发布后重启"})
		summary, _ = pv["summary"].(string)
		if !strings.Contains(summary, "影响") || !strings.Contains(summary, "当前服务状态") {
			t.Fatalf("service.restart summary missing impact/current status: %q", summary)
		}
		previewID, _ := pv["preview_id"].(string)
		fp.setOnline("h_test_1", false)
		rec = submit("op", "idem-svc-0001", map[string]any{"preview_id": previewID, "confirmed": true})
		expectErr(rec, http.StatusConflict, "host_offline", "submit when host offline")
		if n := queryInt(`SELECT count(*) FROM jobs.job_targets WHERE host_id='h_test_1' AND status='queued'`); n != 0 {
			t.Fatalf("offline submit must not enqueue a target")
		}
		if n := queryInt(`SELECT count(*) FROM jobs.preview_tokens WHERE id=$1 AND used_at IS NULL`, previewID); n != 1 {
			t.Fatalf("failed submit must leave preview unused")
		}
		fp.setOnline("h_test_1", true)
		svcJobID, _ := submitOK("op", "idem-svc-0001", map[string]any{"preview_id": previewID, "confirmed": true})
		fp.setSendHook(autoSuccessHook)
		runNextJob()
		fp.setSendHook(nil)
		sent = fp.sentSnapshot()
		last = sent[len(sent)-1]
		if last.ActionType != "service.restart" || last.Params["unit"] != "nginx.service" || last.Reason != "发布后重启" || last.HostID != "h_test_1" || last.JobID != svcJobID {
			t.Fatalf("service.restart payload wrong: %+v", last)
		}
		if n := queryInt(`SELECT count(*) FROM jobs.jobs WHERE id=$1 AND status='success'`, svcJobID); n != 1 {
			t.Fatalf("service.restart job did not succeed")
		}

		// Definitive worker failure -> failed job with helper error code.
		pv = previewOK("op", map[string]any{"action_type": "container.restart", "targets": []string{"h_test_1"}, "params": map[string]any{"container_id": "0123456789ab"}, "reason": "容器故障恢复"})
		containerJob, _ := submitOK("op", "idem-cont-0001", map[string]any{"preview_id": pv["preview_id"], "confirmed": true})
		fp.setSendHook(func(f *fakeProxy, a fakeSentAction) error {
			f.deliver(a.JobID, &agentv1.ActionResult{JobId: a.JobID, Status: "failed", ExitCode: 1, ErrorCode: "container_not_found", Message: "no such container"})
			return nil
		})
		runNextJob()
		fp.setSendHook(nil)
		if n := queryInt(`SELECT count(*) FROM jobs.jobs WHERE id=$1 AND status='failed' AND success_count=0 AND failed_count=1`, containerJob); n != 1 {
			t.Fatalf("failed container job status/counts wrong")
		}
		if n := queryInt(`SELECT count(*) FROM jobs.job_targets WHERE job_id=$1 AND status='failed' AND exit_code=1 AND error_code='container_not_found' AND error_message='no such container'`, containerJob); n != 1 {
			t.Fatalf("failed container target fields wrong")
		}
		if n := queryInt(`SELECT count(*) FROM audit.audit_events WHERE action='JOB_RESULT' AND job_id=$1 AND result='failure' AND result_code='container_not_found'`, containerJob); n != 1 {
			t.Fatalf("failed container JOB_RESULT audit wrong")
		}
		if n := queryInt(`SELECT count(*) FROM jobs.job_target_outputs WHERE job_id=$1 AND stream='stderr' AND chunk='no such container'`, containerJob); n != 1 {
			t.Fatalf("failed container stderr output missing")
		}

		// Multi-target job: sequential per-target execution, same jobID, partial failure.
		pv = previewOK("op", map[string]any{"action_type": "service.restart", "targets": []string{"h_test_1", "h_test_4"}, "params": map[string]any{"unit": "nginx.service"}, "reason": "批量重启"})
		if tgts, _ := pv["targets"].([]any); len(tgts) != 2 {
			t.Fatalf("multi-target preview targets len=%d", len(tgts))
		}
		batchJob, _ := submitOK("op", "idem-batch-0001", map[string]any{"preview_id": pv["preview_id"], "confirmed": true})
		fp.setSendHook(func(f *fakeProxy, a fakeSentAction) error {
			if a.HostID == "h_test_4" {
				f.deliver(a.JobID, &agentv1.ActionResult{JobId: a.JobID, Status: "failed", ExitCode: 1, ErrorCode: "unit_not_found", Message: "unit not found"})
				return nil
			}
			return autoSuccessHook(f, a)
		})
		runNextJob()
		fp.setSendHook(nil)
		if n := queryInt(`SELECT count(*) FROM jobs.jobs WHERE id=$1 AND status='partial_failed' AND success_count=1 AND failed_count=1 AND target_count=2`, batchJob); n != 1 {
			t.Fatalf("partial failure parent status/counts wrong")
		}
		sent = fp.sentSnapshot()
		batchSends := make([]fakeSentAction, 0, 2)
		for _, s := range sent {
			if s.JobID == batchJob {
				batchSends = append(batchSends, s)
			}
		}
		if len(batchSends) != 2 {
			t.Fatalf("expected 2 sequential sends for batch job, got %d", len(batchSends))
		}
		for _, s := range batchSends {
			if s.ActionType != "service.restart" || s.Params["unit"] != "nginx.service" || s.Reason != "批量重启" {
				t.Fatalf("batch send payload wrong: %+v", s)
			}
		}
		if batchSends[0].HostID != "h_test_1" || batchSends[1].HostID != "h_test_4" {
			t.Fatalf("batch sends should follow ordered per-target execution: %+v", batchSends)
		}
		if _, maxActive := fp.waiterStats(); maxActive != 1 {
			t.Fatalf("per-job action waiter must be registered for one target at a time, maxActive=%d", maxActive)
		}
		if n := auditCount("JOB_RESULT", batchJob); n != 2 {
			t.Fatalf("batch JOB_RESULT audit count = %d, want 2", n)
		}
		if n := queryInt(`SELECT count(*) FROM audit.audit_events WHERE action='JOB_RESULT' AND job_id=$1 AND result='failure' AND host_id='h_test_4'`, batchJob); n != 1 {
			t.Fatalf("batch failure JOB_RESULT audit missing")
		}
	})

	t.Run("port acl preview confirm and job", func(t *testing.T) {
		before := queryInt(`SELECT count(*) FROM jobs.preview_tokens`)
		rec := preview("noacl", map[string]any{
			"action_type": "port.acl.apply", "targets": []string{"h_test_1"},
			"params": map[string]any{"port_id": "port_test_1", "mode": "open", "reason": "恢复访问"},
		})
		expectErr(rec, http.StatusForbidden, "auth.forbidden", "operator without ports.acl.manage")
		if n := queryInt(`SELECT count(*) FROM audit.audit_events WHERE action='ACCESS_DENIED' AND actor_id='u_noacl'`); n < 1 {
			t.Fatalf("ACL permission denial not audited")
		}
		if n := queryInt(`SELECT count(*) FROM jobs.preview_tokens`); n != before {
			t.Fatalf("ACL permission denial must not create preview")
		}

		params := map[string]any{
			"port_id": "port_test_1", "mode": "allowlist",
			"allow_group_ids": []string{"acl_ops_workstation", "acl_office", "acl_ops_workstation"},
			"deny_group_ids":  []string{"acl_partner", "acl_partner"},
			"reason":          "仅允许办公网访问",
		}
		pv := previewOK("op", map[string]any{"action_type": "port.acl.apply", "targets": []string{"h_test_1"}, "params": params})
		summary, _ := pv["summary"].(string)
		diff, _ := pv["diff"].(string)
		if diff == "" {
			t.Fatalf("port.acl.apply preview must include diff")
		}
		for _, text := range []string{summary, diff} {
			if strings.Contains(strings.ToLower(text), "accept") {
				t.Fatalf("ACL preview summary/diff must not contain allow-verdict keyword:\n%s", text)
			}
			for _, want := range []string{"IPv4", "IPv6", "inet micromgr_port_acl"} {
				if !strings.Contains(text, want) {
					t.Fatalf("ACL preview missing %q:\n%s", want, text)
				}
			}
		}
		for _, want := range []string{
			`iifname "lo" return`,
			`meta nfproto ipv4 tcp dport 18080 ip saddr { 203.0.113.0/24 } drop`,
			`meta nfproto ipv4 tcp dport 18080 ip saddr != { 10.0.10.0/24, 10.20.0.0/16 } drop`,
			`meta nfproto ipv6 tcp dport 18080 drop`,
		} {
			if !strings.Contains(diff, want) {
				t.Fatalf("ACL diff missing %q:\n%s", want, diff)
			}
		}
		for _, line := range addRuleLines(diff) {
			if !strings.HasSuffix(strings.TrimSpace(line), " return") && !strings.HasSuffix(strings.TrimSpace(line), " drop") {
				t.Fatalf("ACL diff rule is not drop/lo-return: %s", line)
			}
		}
		pvParams, _ := pv["params"].(map[string]any)
		allow, _ := pvParams["allow_group_ids"].([]any)
		deny, _ := pvParams["deny_group_ids"].([]any)
		if len(allow) != 2 || allow[0] != "acl_ops_workstation" || allow[1] != "acl_office" || len(deny) != 1 || deny[0] != "acl_partner" {
			t.Fatalf("ACL group IDs not normalized/deduped: %v / %v", allow, deny)
		}
		if pv["reason"] != "仅允许办公网访问" {
			t.Fatalf("ACL effective reason = %v, want params.reason", pv["reason"])
		}
		aclPreviewID, _ := pv["preview_id"].(string)
		afterPreview := queryInt(`SELECT count(*) FROM jobs.preview_tokens`)

		// Negative ACL previews must not create tokens.
		badCases := []struct {
			name     string
			body     map[string]any
			wantCode string
		}{
			{"reason mismatch", map[string]any{"action_type": "port.acl.apply", "targets": []string{"h_test_1"}, "params": params, "reason": "不一致"}, "reason_mismatch"},
			{"empty allowlist", map[string]any{"action_type": "port.acl.apply", "targets": []string{"h_test_1"}, "params": map[string]any{"port_id": "port_test_1", "mode": "allowlist", "allow_group_ids": []string{}, "reason": "空名单"}}, "validation_failed"},
			{"empty denylist", map[string]any{"action_type": "port.acl.apply", "targets": []string{"h_test_1"}, "params": map[string]any{"port_id": "port_test_1", "mode": "denylist", "deny_group_ids": []string{}, "reason": "空名单"}}, "validation_failed"},
			{"unknown field", map[string]any{"action_type": "port.acl.apply", "targets": []string{"h_test_1"}, "params": map[string]any{"port_id": "port_test_1", "mode": "open", "reason": "测试", "nft_script": "flush ruleset"}}, "validation_failed"},
			{"missing group", map[string]any{"action_type": "port.acl.apply", "targets": []string{"h_test_1"}, "params": map[string]any{"port_id": "port_test_1", "mode": "allowlist", "allow_group_ids": []string{"acl_nonexistent"}, "reason": "缺失组"}}, "validation_failed"},
			{"port belongs to other host", map[string]any{"action_type": "port.acl.apply", "targets": []string{"h_test_1"}, "params": map[string]any{"port_id": "port_test_2", "mode": "open", "reason": "跨主机端口"}}, "validation_failed"},
			{"multiple targets", map[string]any{"action_type": "port.acl.apply", "targets": []string{"h_test_1", "h_test_4"}, "params": map[string]any{"port_id": "port_test_1", "mode": "open", "reason": "多目标"}}, "validation_failed"},
		}
		for _, tc := range badCases {
			rec = preview("op", tc.body)
			expectErr(rec, http.StatusUnprocessableEntity, tc.wantCode, "ACL rejected case: "+tc.name)
		}
		if n := queryInt(`SELECT count(*) FROM jobs.preview_tokens`); n != afterPreview {
			t.Fatalf("rejected ACL previews must not create tokens: before=%d after=%d", afterPreview, n)
		}

		aclJob, status := submitOK("op", "idem-acl-0001", map[string]any{"preview_id": aclPreviewID, "confirmed": true, "reason": "仅允许办公网访问"})
		if status != JobQueued {
			t.Fatalf("ACL submit status = %q", status)
		}
		rec = submit("op", "idem-acl-0001", map[string]any{"preview_id": aclPreviewID, "confirmed": true})
		expectStatus(rec, http.StatusAccepted, "ACL idempotent replay")
		if got := decodeMap(rec)["job_id"]; got != aclJob {
			t.Fatalf("ACL replay job_id = %v, want %s", got, aclJob)
		}
		fp.setSendHook(autoSuccessHook)
		if runNextJob() != aclJob {
			t.Fatalf("worker did not run ACL job")
		}
		fp.setSendHook(nil)
		sent := fp.sentSnapshot()
		last := sent[len(sent)-1]
		if last.ActionType != "port.acl.apply" || last.Reason != "仅允许办公网访问" || last.Timeout != 30*time.Second {
			t.Fatalf("ACL SendAction metadata wrong: %+v", last)
		}
		allowedKeys := map[string]bool{"port_id": true, "mode": true, "allow_group_ids": true, "deny_group_ids": true, "reason": true}
		for k := range last.Params {
			if !allowedKeys[k] {
				t.Fatalf("ACL params sent to agent include non-whitelisted field %q", k)
			}
		}
		if last.Params["port_id"] != "port_test_1" || last.Params["mode"] != "allowlist" || last.Params["reason"] != "仅允许办公网访问" {
			t.Fatalf("ACL params sent wrong: %+v", last.Params)
		}
		if n := queryInt(`SELECT count(*) FROM jobs.jobs WHERE id=$1 AND status='success'`, aclJob); n != 1 {
			t.Fatalf("ACL job did not succeed")
		}
		if n := queryInt(`SELECT count(*) FROM config.port_acl_policies`); n != 0 {
			t.Fatalf("actions module must not write port_acl_policies directly")
		}

		// open mode ignores group lists and renders only the loopback return rule.
		pv = previewOK("op", map[string]any{
			"action_type": "port.acl.apply", "targets": []string{"h_test_1"},
			"params": map[string]any{
				"port_id": "port_test_1", "mode": "open",
				"allow_group_ids": []string{"acl_ops_workstation"}, "deny_group_ids": []string{"acl_partner"},
				"reason": "恢复不限制",
			},
		})
		openDiff, _ := pv["diff"].(string)
		openSummary, _ := pv["summary"].(string)
		if strings.Contains(strings.ToLower(openDiff), "accept") || strings.Contains(strings.ToLower(openSummary), "accept") {
			t.Fatalf("open ACL preview must not contain allow-verdict keyword")
		}
		openRules := addRuleLines(openDiff)
		if len(openRules) != 1 || !strings.HasSuffix(openRules[0], " return") {
			t.Fatalf("open ACL diff must only render loopback return, got %v", openRules)
		}
		openParams, _ := pv["params"].(map[string]any)
		if l, _ := openParams["allow_group_ids"].([]any); len(l) != 0 {
			t.Fatalf("open mode must ignore allow groups: %v", openParams)
		}
		if l, _ := openParams["deny_group_ids"].([]any); len(l) != 0 {
			t.Fatalf("open mode must ignore deny groups: %v", openParams)
		}
		// Submit reason mismatch with preview.
		beforeJobs := queryInt(`SELECT count(*) FROM jobs.jobs`)
		rec = submit("op", "idem-acl-0002", map[string]any{"preview_id": pv["preview_id"], "confirmed": true, "reason": "与预览不一致的原因"})
		expectErr(rec, http.StatusUnprocessableEntity, "validation_failed", "ACL submit reason mismatch")
		if n := queryInt(`SELECT count(*) FROM jobs.jobs`); n != beforeJobs {
			t.Fatalf("reason-mismatch submit must not create a job")
		}
	})

	t.Run("preview tamper detection", func(t *testing.T) {
		pv := previewOK("op", map[string]any{"action_type": "diagnostics.collect", "targets": []string{"h_test_1"}, "params": map[string]any{}})
		previewID, _ := pv["preview_id"].(string)
		mustExec(`UPDATE jobs.preview_tokens SET summary='tampered summary' WHERE id=$1`, previewID)
		beforeJobs := queryInt(`SELECT count(*) FROM jobs.jobs`)
		rec := submit("op", "idem-tamper-0001", map[string]any{"preview_id": previewID, "confirmed": true})
		expectErr(rec, http.StatusConflict, "preview_invalid", "tampered preview")
		if n := queryInt(`SELECT count(*) FROM jobs.jobs`); n != beforeJobs {
			t.Fatalf("tampered preview must not create a job")
		}
		if n := queryInt(`SELECT count(*) FROM jobs.preview_tokens WHERE id=$1 AND used_at IS NULL`, previewID); n != 1 {
			t.Fatalf("tampered preview must remain unused")
		}
	})

	t.Run("cancel and recovery semantics", func(t *testing.T) {
		// Queued job cancel.
		pv := previewOK("op", map[string]any{"action_type": "diagnostics.collect", "targets": []string{"h_test_1"}, "params": map[string]any{}})
		queuedJob, _ := submitOK("op", "idem-cancel-q1", map[string]any{"preview_id": pv["preview_id"], "confirmed": true})
		rec := do("op", http.MethodPost, "/api/v1/jobs/"+queuedJob+"/cancel", nil, nil)
		expectStatus(rec, http.StatusOK, "cancel queued job")
		if n := queryInt(`SELECT count(*) FROM jobs.jobs WHERE id=$1 AND status='cancelled' AND finished_at IS NOT NULL`, queuedJob); n != 1 {
			t.Fatalf("queued job not cancelled correctly")
		}
		if n := queryInt(`SELECT count(*) FROM jobs.job_targets WHERE job_id=$1 AND status='cancelled' AND error_code='cancelled'`, queuedJob); n != 1 {
			t.Fatalf("queued target not cancelled correctly")
		}
		if n := auditCount("JOB_CANCELLED", queuedJob); n != 1 {
			t.Fatalf("JOB_CANCELLED audit count = %d", n)
		}
		rec = do("op", http.MethodPost, "/api/v1/jobs/"+queuedJob+"/cancel", nil, nil)
		expectErr(rec, http.StatusConflict, "job_not_cancellable", "cancel finished job")
		if _, ok, err := svc.claimJob(ctx); err != nil || ok {
			t.Fatalf("cancelled job must not be claimed: ok=%v err=%v", ok, err)
		}

		// Non-owner in-scope user cannot cancel (but can view).
		pv = previewOK("op", map[string]any{"action_type": "diagnostics.collect", "targets": []string{"h_test_1"}, "params": map[string]any{}})
		otherUsersJob, _ := submitOK("op", "idem-cancel-o1", map[string]any{"preview_id": pv["preview_id"], "confirmed": true})
		rec = do("core", http.MethodPost, "/api/v1/jobs/"+otherUsersJob+"/cancel", nil, nil)
		expectErr(rec, http.StatusForbidden, "auth.forbidden", "non-owner cancel")
		if n := queryInt(`SELECT count(*) FROM audit.audit_events WHERE action='ACCESS_DENIED' AND actor_id='u_core'`); n < 1 {
			t.Fatalf("non-owner cancel denial not audited")
		}
		rec = do("op", http.MethodPost, "/api/v1/jobs/"+otherUsersJob+"/cancel", nil, nil)
		expectStatus(rec, http.StatusOK, "owner cancels leftover job")

		// Running job cancel: failed result after cancel_requested becomes cancelled.
		failedResult := &agentv1.ActionResult{Status: "failed", ExitCode: 1, ErrorCode: "cancelled", Message: "canceled by request"}
		runningJob, cancelled := startRunningCancelledJob(t, ctx, svc, fp, "idem-cancel-r1", failedResult)
		if runningJob == "" {
			t.Fatalf("failed to start running cancel scenario")
		}
		_ = cancelled
		if n := queryInt(`SELECT count(*) FROM jobs.jobs WHERE id=$1 AND status='cancelled' AND finished_at IS NOT NULL`, runningJob); n != 1 {
			t.Fatalf("running job cancelled after failed result should be cancelled")
		}
		if n := queryInt(`SELECT count(*) FROM jobs.job_targets WHERE job_id=$1 AND status='cancelled' AND error_code='cancelled' AND cancel_requested=true`, runningJob); n != 1 {
			t.Fatalf("running target should become cancelled after cancel request")
		}
		if n := auditCount("JOB_CANCELLED", runningJob); n != 1 {
			t.Fatalf("running cancel JOB_CANCELLED audit count = %d", n)
		}

		// Cancel requested but target returns success -> success is preserved.
		successResult := &agentv1.ActionResult{Status: "success", ExitCode: 0, ResultJson: `{"ok":true}`}
		successJob, ok := startRunningCancelledJob(t, ctx, svc, fp, "idem-cancel-r2", successResult)
		if !ok {
			t.Fatalf("failed to start running success-after-cancel scenario")
		}
		if n := queryInt(`SELECT count(*) FROM jobs.jobs WHERE id=$1 AND status='success' AND success_count=1 AND failed_count=0`, successJob); n != 1 {
			t.Fatalf("successful target must not be downgraded to cancelled after cancel request")
		}
		if n := queryInt(`SELECT count(*) FROM jobs.job_targets WHERE job_id=$1 AND status='success'`, successJob); n != 1 {
			t.Fatalf("successful target status must remain success")
		}

		// Recovery: running target -> unknown, queued target -> cancelled, parent -> unknown, audit once.
		const recoverID = "job_recover_it"
		const recoverKey = "recover-it-0001"
		mustExec(`INSERT INTO jobs.jobs (id, type, title, risk_level, requested_by, idempotency_key, params_json, params_hash, reason, status, target_count, preview_id)
			VALUES ($1,'diagnostics.collect','只读诊断采集','L1','u_op',$2,'{}'::jsonb,'','只读诊断','running',2,'')`, recoverID, recoverKey)
		mustExec(`INSERT INTO jobs.job_targets (job_id, host_id, status, attempt, dispatched_at, started_at) VALUES
			($1,'h_test_1','running',1,now(),now()), ($1,'h_test_2','queued',0,NULL,NULL)`, recoverID)
		if err := svc.recoverUnknown(ctx); err != nil {
			t.Fatalf("recoverUnknown failed: %v", err)
		}
		if n := queryInt(`SELECT count(*) FROM jobs.job_targets WHERE job_id=$1 AND host_id='h_test_1' AND status='unknown' AND error_code='result_unknown'`, recoverID); n != 1 {
			t.Fatalf("recovered running target must be unknown/result_unknown")
		}
		if n := queryInt(`SELECT count(*) FROM jobs.job_targets WHERE job_id=$1 AND host_id='h_test_2' AND status='cancelled' AND error_code='not_dispatched'`, recoverID); n != 1 {
			t.Fatalf("recovered queued target must be cancelled/not_dispatched")
		}
		if n := queryInt(`SELECT count(*) FROM jobs.jobs WHERE id=$1 AND status='unknown' AND finished_at IS NOT NULL`, recoverID); n != 1 {
			t.Fatalf("recovered job must be unknown with finished_at")
		}
		if n := queryInt(`SELECT count(*) FROM audit.audit_events WHERE action='JOB_RECOVERED_UNKNOWN' AND job_id=$1 AND actor_type='system'`, recoverID); n != 1 {
			t.Fatalf("JOB_RECOVERED_UNKNOWN audit count = %d, want 1", n)
		}
		if err := svc.recoverUnknown(ctx); err != nil {
			t.Fatalf("second recoverUnknown failed: %v", err)
		}
		if n := queryInt(`SELECT count(*) FROM audit.audit_events WHERE action='JOB_RECOVERED_UNKNOWN' AND job_id=$1`, recoverID); n != 1 {
			t.Fatalf("recovery must not duplicate audit on second run")
		}
		if n := auditCount("ACTION_EXECUTE", recoverID); n != 0 {
			t.Fatalf("recovery must not create ACTION_EXECUTE")
		}
		if _, ok, err := svc.claimJob(ctx); err != nil || ok {
			t.Fatalf("recovered job must never be auto-replayed: ok=%v err=%v", ok, err)
		}
		// Recovery of a running job whose targets all succeeded -> success (no replay).
		const recoverOK = "job_recover_ok"
		mustExec(`INSERT INTO jobs.jobs (id, type, title, risk_level, requested_by, idempotency_key, params_json, params_hash, reason, status, target_count, preview_id)
			VALUES ($1,'diagnostics.collect','只读诊断采集','L1','u_op','recover-it-0002','{}'::jsonb,'','只读诊断','running',1,'')`, recoverOK)
		mustExec(`INSERT INTO jobs.job_targets (job_id, host_id, status, attempt, exit_code, result_json) VALUES ($1,'h_test_1','success',1,0,'{}'::jsonb)`, recoverOK)
		if err := svc.recoverUnknown(ctx); err != nil {
			t.Fatalf("recoverUnknown (all success) failed: %v", err)
		}
		if n := queryInt(`SELECT count(*) FROM jobs.jobs WHERE id=$1 AND status='success'`, recoverOK); n != 1 {
			t.Fatalf("running job with all-success targets should recover to success")
		}
		if n := auditCount("JOB_RECOVERED_UNKNOWN", recoverOK); n != 1 {
			t.Fatalf("JOB_RECOVERED_UNKNOWN audit missing for recovered success job")
		}

		// Worker ctx cancellation leaves the in-flight target unknown, not retried.
		const ctxJob = "job_ctx_cancel_it"
		mustExec(`INSERT INTO jobs.jobs (id, type, title, risk_level, requested_by, idempotency_key, params_json, params_hash, reason, status, target_count, preview_id)
			VALUES ($1,'diagnostics.collect','只读诊断采集','L1','u_op','ctx-cancel-it-0001','{}'::jsonb,'','只读诊断','running',1,'')`, ctxJob)
		mustExec(`INSERT INTO jobs.job_targets (job_id, host_id, status) VALUES ($1,'h_test_1','queued')`, ctxJob)
		def, _ := LookupAction("diagnostics.collect")
		octx, ocancel := context.WithTimeout(ctx, 150*time.Millisecond)
		out := svc.executeTarget(octx, ctxJob, "h_test_1", def, map[string]any{}, "只读诊断")
		ocancel()
		fp.setSendHook(nil)
		if out.Status != TargetUnknown || out.ErrorCode != "result_unknown" || !out.AbortJob {
			t.Fatalf("ctx cancellation outcome wrong: %+v", out)
		}
		if active, _ := fp.waiterStats(); active != 0 {
			t.Fatalf("waiter leaked after ctx cancellation: active=%d", active)
		}
		mustExec(`DELETE FROM jobs.jobs WHERE id=$1`, ctxJob)
	})

	t.Run("same host job exclusivity", func(t *testing.T) {
		const busyJob = "job_busy_running_it"
		const queuedJob = "job_busy_queued_it"
		mustExec(`INSERT INTO jobs.jobs (id, type, title, risk_level, requested_by, idempotency_key, params_json, params_hash, reason, status, target_count, started_at, preview_id)
			VALUES ($1,'diagnostics.collect','只读诊断采集','L1','u_op','busy-running-it-0001','{}'::jsonb,'','只读诊断','running',1,now(),'')`, busyJob)
		mustExec(`INSERT INTO jobs.job_targets (job_id, host_id, status, attempt, started_at, dispatched_at)
			VALUES ($1,'h_test_1','running',1,now(),now())`, busyJob)
		mustExec(`INSERT INTO jobs.jobs (id, type, title, risk_level, requested_by, idempotency_key, params_json, params_hash, reason, status, target_count, preview_id)
			VALUES ($1,'diagnostics.collect','只读诊断采集','L1','u_op','busy-queued-it-0001','{}'::jsonb,'','只读诊断','queued',1,'')`, queuedJob)
		mustExec(`INSERT INTO jobs.job_targets (job_id, host_id, status) VALUES ($1,'h_test_1','queued')`, queuedJob)
		if got, ok, err := svc.claimJob(ctx); err != nil || ok {
			t.Fatalf("queued job sharing a host with a running job must wait: got=%q ok=%v err=%v", got, ok, err)
		}
		if n := queryInt(`SELECT count(*) FROM jobs.jobs WHERE id=$1 AND status='queued'`, queuedJob); n != 1 {
			t.Fatalf("blocked job must remain queued")
		}
		mustExec(`UPDATE jobs.jobs SET status='success', success_count=1, finished_at=now() WHERE id=$1`, busyJob)
		mustExec(`UPDATE jobs.job_targets SET status='success', exit_code=0, finished_at=now() WHERE job_id=$1`, busyJob)
		got, ok, err := svc.claimJob(ctx)
		if err != nil || !ok || got != queuedJob {
			t.Fatalf("queued job should be claimed after host frees up: got=%q ok=%v err=%v", got, ok, err)
		}
		fp.setSendHook(autoSuccessHook)
		svc.runJob(ctx, got)
		fp.setSendHook(nil)
		if n := queryInt(`SELECT count(*) FROM jobs.jobs WHERE id=$1 AND status='success'`, queuedJob); n != 1 {
			t.Fatalf("previously blocked job did not complete successfully")
		}
	})

	t.Run("job sse stream", func(t *testing.T) {
		pv := previewOK("op", map[string]any{"action_type": "diagnostics.collect", "targets": []string{"h_test_1"}, "params": map[string]any{}})
		streamJobID, _ := submitOK("op", "idem-sse-0001", map[string]any{"preview_id": pv["preview_id"], "confirmed": true})
		// Out-of-scope user gets 404 before SSE upgrade.
		req := httptest.NewRequest(http.MethodGet, "/api/v1/jobs/"+streamJobID+"/stream", nil)
		req.Header.Set("X-Test-User", "other")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		expectStatus(rec, http.StatusNotFound, "out-of-scope job stream")
		// topics validation.
		rec = do("op", http.MethodGet, "/api/v1/events/stream?topics=alerts", nil, nil)
		expectStatus(rec, http.StatusBadRequest, "events stream unsupported topic")

		sseCtx, sseCancel := context.WithCancel(ctx)
		defer sseCancel()
		req = httptest.NewRequest(http.MethodGet, "/api/v1/jobs/"+streamJobID+"/stream", nil).WithContext(sseCtx)
		req.Header.Set("X-Test-User", "op")
		w := newSSETestWriter()
		done := make(chan struct{})
		go func() {
			defer close(done)
			router.ServeHTTP(w, req)
		}()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && !strings.Contains(w.bodyString(), ": connected") {
			time.Sleep(5 * time.Millisecond)
		}
		if !strings.Contains(w.bodyString(), ": connected") {
			t.Fatalf("timed out waiting for SSE initial connected comment: status=%d body=%q content_type=%q", w.statusCode(), w.bodyString(), w.headerValue("Content-Type"))
		}
		if ct := w.headerValue("Content-Type"); ct != "text/event-stream" {
			t.Fatalf("SSE Content-Type = %q, want text/event-stream", ct)
		}
		meta := eventMeta{RequestedBy: "u_op", TargetGroups: []string{"grp_prod_core"}}
		svc.publish("job.progress", streamJobID, JobRunning, meta, map[string]any{"message": "hi"})
		waitFor(t, 2*time.Second, func() bool {
			body := w.bodyString()
			return strings.Contains(body, "event: job.progress") && strings.Contains(body, `"job_id":"`+streamJobID+`"`)
		}, "SSE job.progress event")
		if n := svc.hub.SubscriberCount(); n != 1 {
			t.Fatalf("SSE subscriber count = %d, want 1", n)
		}
		sseCancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("SSE handler did not exit after client disconnect")
		}
		waitFor(t, time.Second, func() bool { return svc.hub.SubscriberCount() == 0 }, "SSE subscriber cleanup")
	})

	verify, err := audit.Verify(ctx, pool)
	if err != nil || !verify.Valid {
		t.Fatalf("audit hash chain verification failed after integration flow: %+v err=%v", verify, err)
	}
	if verify.Checked == 0 {
		t.Fatalf("expected audit events to be verified")
	}
}

// startRunningCancelledJob creates a service.restart job, starts runJob in a
// goroutine with SendAction blocked, cancels it through the API, then releases
// the supplied Agent result. It returns the job ID and whether the final state
// matches the expected success/cancel behavior assertions in the caller.
func startRunningCancelledJob(t *testing.T, ctx context.Context, svc *Service, fp *fakeProxy, key string, result *agentv1.ActionResult) (string, bool) {
	t.Helper()
	rec := previewForTest(t, svc, "op", map[string]any{
		"action_type": "service.restart", "targets": []string{"h_test_1"},
		"params": map[string]any{"unit": "nginx.service"}, "reason": "取消测试",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("preview for cancel test failed: %d %s", rec.Code, rec.Body.String())
	}
	var pv map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &pv); err != nil {
		t.Fatalf("decode preview: %v", err)
	}
	// Create the job through the same service/DB path but without the test
	// router closure: reuse the production handler with a principal context.
	submitBody, _ := json.Marshal(map[string]any{"preview_id": pv["preview_id"], "confirmed": true})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/actions", bytes.NewReader(submitBody))
	req = req.WithContext(auth.WithPrincipal(req.Context(), testOperatorPrincipal()))
	req.Header.Set("Idempotency-Key", key)
	subRec := httptest.NewRecorder()
	svc.handleSubmit(subRec, req)
	if subRec.Code != http.StatusAccepted {
		t.Fatalf("submit for cancel test failed: %d %s", subRec.Code, subRec.Body.String())
	}
	var subResp map[string]any
	_ = json.Unmarshal(subRec.Body.Bytes(), &subResp)
	jobID, _ := subResp["job_id"].(string)
	job, ok, err := svc.claimJob(ctx)
	if err != nil || !ok || job != jobID {
		t.Fatalf("claim job for cancel test failed: job=%q want=%q ok=%v err=%v", job, jobID, ok, err)
	}

	started := make(chan struct{})
	release := make(chan *agentv1.ActionResult, 1)
	var once sync.Once
	fp.setSendHook(func(f *fakeProxy, a fakeSentAction) error {
		once.Do(func() { close(started) })
		res := <-release
		f.deliver(a.JobID, res)
		return nil
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.runJob(ctx, jobID)
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatalf("SendAction hook did not start")
	}
	// Cancel through the production handler.
	cancelReq := httptest.NewRequest(http.MethodPost, "/api/v1/jobs/"+jobID+"/cancel", nil)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", jobID)
	cancelReq = cancelReq.WithContext(context.WithValue(auth.WithPrincipal(cancelReq.Context(), testOperatorPrincipal()), chi.RouteCtxKey, rctx))
	cancelRec := httptest.NewRecorder()
	svc.handleCancelJob(cancelRec, cancelReq)
	if cancelRec.Code != http.StatusOK {
		close(release)
		<-done
		fp.setSendHook(nil)
		t.Fatalf("cancel running job failed: %d %s", cancelRec.Code, cancelRec.Body.String())
	}
	var pool = svc.srv.Store.Pool
	if n := queryCount(t, ctx, pool, `SELECT count(*) FROM jobs.jobs WHERE id=$1 AND status='cancelled' AND cancel_requested=true`, jobID); n != 1 {
		close(release)
		<-done
		fp.setSendHook(nil)
		t.Fatalf("job status should be cancelled immediately while target still running")
	}
	if n := queryCount(t, ctx, pool, `SELECT count(*) FROM jobs.job_targets WHERE job_id=$1 AND status='running' AND cancel_requested=true`, jobID); n != 1 {
		close(release)
		<-done
		fp.setSendHook(nil)
		t.Fatalf("running target should have cancel_requested=true")
	}
	cancels := fp.cancelsSnapshot()
	foundCancel := false
	for _, c := range cancels {
		if c == "h_test_1|"+jobID {
			foundCancel = true
		}
	}
	if !foundCancel {
		close(release)
		<-done
		fp.setSendHook(nil)
		t.Fatalf("SendActionCancel was not sent to the online host: %v", cancels)
	}
	release <- result
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("runJob did not finish after releasing result")
	}
	fp.setSendHook(nil)
	if n := queryCount(t, ctx, pool, `SELECT count(*) FROM jobs.jobs WHERE id=$1 AND finished_at IS NOT NULL`, jobID); n != 1 {
		t.Fatalf("cancelled running job should have finished_at after worker finalizes")
	}
	return jobID, result.Status == "success"
}

func queryCount(t *testing.T, ctx context.Context, pool *pgxpool.Pool, sql string, args ...any) int {
	t.Helper()
	var n int64
	if err := pool.QueryRow(ctx, sql, args...).Scan(&n); err != nil {
		t.Fatalf("queryCount %q failed: %v", sql, err)
	}
	return int(n)
}

func previewForTest(t *testing.T, svc *Service, user string, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/actions/preview", bytes.NewReader(raw))
	req = req.WithContext(auth.WithPrincipal(req.Context(), testOperatorPrincipal()))
	rec := httptest.NewRecorder()
	svc.handlePreview(rec, req)
	return rec
}

func testOperatorPrincipal() *auth.Principal {
	all := auth.PermissionSet("operator")
	return &auth.Principal{
		UserID: "u_op", Username: "op_it", DisplayName: "操作员IT", Role: "operator",
		Permissions: all, ScopeGroups: map[string]bool{"grp_prod_core": true}, AuthType: "session",
	}
}

type sseTestWriter struct {
	mu      sync.Mutex
	header  http.Header
	status  int
	buf     bytes.Buffer
	flushes int
}

func newSSETestWriter() *sseTestWriter {
	return &sseTestWriter{header: make(http.Header)}
}

func (w *sseTestWriter) Header() http.Header { return w.header }

func (w *sseTestWriter) WriteHeader(code int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.status == 0 {
		w.status = code
	}
}

func (w *sseTestWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.buf.Write(p)
}

func (w *sseTestWriter) Flush() {
	w.mu.Lock()
	w.flushes++
	w.mu.Unlock()
}

func (w *sseTestWriter) bodyString() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func (w *sseTestWriter) statusCode() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.status
}

func (w *sseTestWriter) headerValue(name string) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.header.Get(name)
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool, label string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", label)
}
