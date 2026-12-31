package ai

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/audit"
	"github.com/mkzhou1991/micro-ops/internal/config"
	"github.com/mkzhou1991/micro-ops/internal/store"
	"github.com/mkzhou1991/micro-ops/internal/vmetrics"
)

// TestAIIntegration runs full end-to-end checks against an isolated, freshly
// created database when MICROMGR_TEST_POSTGRES_ADMIN_URL is set. It is skipped
// in normal unit test runs.
func TestAIIntegration(t *testing.T) {
	adminURL := os.Getenv("MICROMGR_TEST_POSTGRES_ADMIN_URL")
	if adminURL == "" {
		t.Skip("MICROMGR_TEST_POSTGRES_ADMIN_URL is not set")
	}
	ctx := context.Background()
	adminConn, err := pgx.Connect(ctx, adminURL)
	if err != nil {
		t.Fatalf("connect admin db: %v", err)
	}
	defer adminConn.Close(ctx)
	dbName := fmt.Sprintf("micromgr_ai_it_%d", time.Now().UnixNano())
	if _, err := adminConn.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{dbName}.Sanitize()); err != nil {
		t.Fatalf("create temp database: %v", err)
	}
	u, err := url.Parse(adminURL)
	if err != nil {
		t.Fatalf("parse admin url: %v", err)
	}
	u.Path = "/" + dbName
	dsn := u.String()
	defer func() {
		_, _ = adminConn.Exec(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=$1 AND pid<>pg_backend_pid()`, dbName)
		_, _ = adminConn.Exec(ctx, "DROP DATABASE IF EXISTS "+pgx.Identifier{dbName}.Sanitize())
	}()

	st, err := store.Open(ctx, dsn, 4)
	if err != nil {
		t.Fatalf("open temp db: %v", err)
	}
	if err := st.Migrate(ctx); err != nil {
		st.Close()
		t.Fatalf("migrate temp db: %v", err)
	}
	defer st.Close()

	// Fake VictoriaMetrics used by query_metrics.
	vmServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/query_range" {
			http.NotFound(w, r)
			return
		}
		start := r.URL.Query().Get("start")
		end := r.URL.Query().Get("end")
		if start == "" {
			start = fmt.Sprintf("%d", time.Now().Add(-time.Hour).Unix())
		}
		if end == "" {
			end = fmt.Sprintf("%d", time.Now().Unix())
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"host_id":"h_web01"},"values":[["%s","40"],["%s","90"]]}]}}`, start, end)
	}))
	defer vmServer.Close()

	key := []byte("0123456789abcdef0123456789abcdef")
	srv := &api.Server{
		Cfg: config.Config{PublicURL: "http://test", AIEnabled: false}, Store: st, Key: key,
		VM: vmetrics.New(vmServer.URL), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	Register(srv)
	router := srv.Router()

	hashSession := func(tok string) string {
		sum := sha256.Sum256([]byte(tok))
		return hex.EncodeToString(sum[:])
	}
	type session struct {
		cookie string
		csrf   string
	}
	makeSession := func(userID, username, role string, groups []string) session {
		rawGroups, _ := json.Marshal(groups)
		if _, err := st.Pool.Exec(ctx, `INSERT INTO config.users (id, username, display_name, password_hash, role, scope_groups)
			VALUES ($1,$2,$3,'x',$4,$5::jsonb) ON CONFLICT (id) DO NOTHING`, userID, username, username, role, string(rawGroups)); err != nil {
			t.Fatalf("insert user %s: %v", username, err)
		}
		tok := "test_session_" + userID
		csrf := "test_csrf_" + userID
		if _, err := st.Pool.Exec(ctx, `INSERT INTO config.sessions (token_hash, user_id, csrf_token, expires_at)
			VALUES ($1,$2,$3,now()+interval '2 hours') ON CONFLICT (token_hash) DO UPDATE SET csrf_token=EXCLUDED.csrf_token, expires_at=EXCLUDED.expires_at`,
			hashSession(tok), userID, csrf); err != nil {
			t.Fatalf("insert session: %v", err)
		}
		return session{cookie: tok, csrf: csrf}
	}
	adminSess := makeSession("u_admin_it", "it_admin", "admin", nil)
	viewerSess := makeSession("u_viewer_it", "it_viewer", "viewer", []string{"grp_prod_app"})
	operatorSess := makeSession("u_op_it", "it_op", "operator", []string{"grp_prod_app"})

	// Seed hosts/metrics/alerts/audit.
	for _, h := range []struct {
		id, name, group, display string
	}{
		{"h_web01", "web-01", "grp_prod_app", "Web 01"},
		{"h_db01", "db-01", "grp_prod_data", "DB 01"},
	} {
		if _, err := st.Pool.Exec(ctx, `INSERT INTO config.hosts (id, name, display_name, group_id, env, os, status, ip_list)
			VALUES ($1,$2,$3,$4,'prod','linux','online','["10.0.0.5"]'::jsonb)`, h.id, h.name, h.display, h.group); err != nil {
			t.Fatalf("insert host: %v", err)
		}
	}
	if _, err := st.Pool.Exec(ctx, `INSERT INTO config.host_metrics_latest
		(host_id, cpu_percent, memory_percent, disk_percent, load1, sampled_at)
		VALUES ('h_web01', 90, 80, 85, 1.2, now())`); err != nil {
		t.Fatalf("insert metrics: %v", err)
	}
	if _, err := st.Pool.Exec(ctx, `INSERT INTO config.alert_instances
		(id, rule_id, host_id, status, severity, summary, value, threshold, started_at)
		VALUES ('al_web01','rule_cpu_high','h_web01','firing','critical','CPU 持续过高',90,85,now()),
		       ('al_db01','rule_cpu_high','h_db01','firing','warning','DB CPU 高',88,85,now())`); err != nil {
		t.Fatalf("insert alerts: %v", err)
	}
	if err := audit.Log(ctx, st.Pool, audit.Event{
		ActorID: "u_admin_it", ActorName: "it_admin", ActorType: "user", Action: "HOST_MAINTENANCE",
		TargetType: "host", TargetID: "h_web01", HostID: "h_web01", Params: map[string]any{"minutes": 10}, Result: "success",
	}); err != nil {
		t.Fatalf("insert audit: %v", err)
	}

	do := func(method, path, body string, sess session) *httptest.ResponseRecorder {
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, path, rd)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		req.AddCookie(&http.Cookie{Name: "micromgr_session", Value: sess.cookie})
		if method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions {
			req.Header.Set("X-CSRF-Token", sess.csrf)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}
	expect := func(rec *httptest.ResponseRecorder, status int) {
		t.Helper()
		if rec.Code != status {
			t.Fatalf("status=%d want %d; body=%s", rec.Code, status, rec.Body.String())
		}
	}
	parse := func(rec *httptest.ResponseRecorder) map[string]any {
		t.Helper()
		var m map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
			t.Fatalf("decode json: %v; body=%s", err, rec.Body.String())
		}
		return m
	}

	// ---- settings ----
	rec := do(http.MethodGet, "/api/v1/ai/settings", "", viewerSess)
	expect(rec, 200)
	m := parse(rec)
	if m["enabled"] != false {
		t.Fatalf("AI must default disabled: %v", m)
	}
	if _, ok := m["providers"]; ok {
		t.Fatalf("non-admin settings must not include providers list")
	}
	if rec := do(http.MethodPatch, "/api/v1/ai/settings", `{"enabled":true}`, viewerSess); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer PATCH settings should be 403, got %d", rec.Code)
	}
	rec = do(http.MethodPatch, "/api/v1/ai/settings", `{"enabled":true,"ai_external_egress":false}`, adminSess)
	expect(rec, 200)
	m = parse(rec)
	if m["enabled"] != true || m["ai_external_egress"] != false || m["external_egress_enabled"] != false {
		t.Fatalf("settings patch/aliases wrong: %v", m)
	}
	var iamVal bool
	if err := st.Pool.QueryRow(ctx, `SELECT (value_json)::text::boolean FROM config.settings WHERE key='allow_ai_external_egress'`).Scan(&iamVal); err != nil || iamVal {
		t.Fatalf("IAM alias row not written/parsed: %v %v", iamVal, err)
	}
	rec = do(http.MethodPatch, "/api/v1/ai/settings", `{"ai_external_egress":true}`, adminSess)
	expect(rec, 200)
	m = parse(rec)
	if m["external_egress_enabled"] != true || m["ai_external_egress"] != true {
		t.Fatalf("alias true not reflected: %v", m)
	}

	// ---- providers ----
	rec = do(http.MethodPost, "/api/v1/ai/providers", `{"name":"bad","base_url":"http://127.0.0.1:9","model":"m"}`, adminSess)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("provider without egress_class should be 422, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = do(http.MethodPost, "/api/v1/ai/providers", `{"name":"bad","base_url":"http://169.254.169.254","model":"m","egress_class":"internal"}`, adminSess)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("internal metadata provider should be 422, got %d: %s", rec.Code, rec.Body.String())
	}

	// Mock OpenAI-compatible Provider for connection test + streaming tool loop.
	var mockProviderCalls int
	mockProvider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat/completions" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer sk-mock-secret" {
			http.Error(w, "bad key", http.StatusUnauthorized)
			return
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 2<<20))
		var reqBody struct {
			Stream   bool  `json:"stream"`
			Tools    []any `json:"tools"`
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(raw, &reqBody)
		mockProviderCalls++
		if !reqBody.Stream {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"model":"mock-model","choices":[{"message":{"content":"pong"}}]}`)
			return
		}
		hasTool := false
		lastUser := ""
		for _, msg := range reqBody.Messages {
			if msg.Role == "tool" {
				hasTool = true
			}
			if msg.Role == "user" {
				lastUser = msg.Content
			}
		}
		w.Header().Set("Content-Type", "text/event-stream")
		if !hasTool && strings.Contains(lastUser, "探针") {
			calls := []map[string]any{
				{"index": 0, "id": "call_it_probe", "type": "function", "function": map[string]any{"name": "query_probes", "arguments": "{}"}},
				{"index": 1, "id": "call_it_jobs", "type": "function", "function": map[string]any{"name": "list_jobs", "arguments": "{}"}},
				{"index": 2, "id": "call_it_backup", "type": "function", "function": map[string]any{"name": "get_backup_status", "arguments": "{}"}},
				{"index": 3, "id": "call_it_kb", "type": "function", "function": map[string]any{"name": "search_knowledge", "arguments": `{"query":"只读安全边界","top_k":3}`}},
			}
			chunk, _ := json.Marshal(map[string]any{
				"model":   "mock-model",
				"choices": []any{map[string]any{"delta": map[string]any{"tool_calls": calls}}},
			})
			fmt.Fprintf(w, "data: %s\n\n", chunk)
			fmt.Fprint(w, "data: {\"choices\":[{\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":14,\"completion_tokens\":4}}\n\n")
			fmt.Fprint(w, "data: [DONE]\n\n")
			return
		}
		if hasTool {
			fmt.Fprint(w, "data: {\"model\":\"mock-model\",\"choices\":[{\"delta\":{\"content\":\"根据工具数据 [1]，主机状态与指标见引用。\"}}]}\n\n")
			fmt.Fprint(w, "data: {\"choices\":[{\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":20,\"completion_tokens\":8}}\n\n")
			fmt.Fprint(w, "data: [DONE]\n\n")
			return
		}
		fmt.Fprint(w, "data: {\"model\":\"mock-model\",\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_it_1\",\"type\":\"function\",\"function\":{\"name\":\"get_host\",\"arguments\":\"{\\\"host_id\\\":\\\"h_web01\\\"}\"}}]}}]}\n\n")
		fmt.Fprint(w, "data: {\"choices\":[{\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":3}}\n\n")
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer mockProvider.Close()

	rec = do(http.MethodPost, "/api/v1/ai/providers", fmt.Sprintf(`{"name":"mock","base_url":"%s","model":"mock-model","api_key":"sk-mock-secret","egress_class":"internal","timeout_seconds":10}`, mockProvider.URL), adminSess)
	expect(rec, http.StatusCreated)
	m = parse(rec)
	provID, _ := m["id"].(string)
	if provID == "" || m["has_api_key"] != true || m["base_url"] != mockProvider.URL {
		t.Fatalf("provider create view wrong: %v", m)
	}
	if _, leaked := m["api_key"]; leaked {
		t.Fatalf("provider create leaked api_key field")
	}
	if strings.Contains(rec.Body.String(), "sk-mock-secret") || strings.Contains(rec.Body.String(), "api_key_enc") {
		t.Fatalf("provider response leaked secret: %s", rec.Body.String())
	}
	var encKey string
	if err := st.Pool.QueryRow(ctx, `SELECT api_key_enc FROM ai.providers WHERE id=$1`, provID).Scan(&encKey); err != nil {
		t.Fatalf("read provider key enc: %v", err)
	}
	if !strings.HasPrefix(encKey, "v1:") || strings.Contains(encKey, "sk-mock") {
		t.Fatalf("provider api key not encrypted: %q", encKey)
	}
	var activeID string
	rec = do(http.MethodGet, "/api/v1/ai/settings", "", adminSess)
	expect(rec, 200)
	m = parse(rec)
	activeID, _ = m["active_provider_id"].(string)
	if activeID != provID {
		t.Fatalf("first provider should be auto-active: %v", m)
	}
	if pv, ok := m["provider"].(map[string]any); !ok || pv["has_api_key"] != true || pv["base_url"] != nil {
		t.Fatalf("provider summary wrong: %v", m["provider"])
	}
	rec = do(http.MethodGet, "/api/v1/ai/providers", "", adminSess)
	expect(rec, 200)
	if strings.Contains(rec.Body.String(), "sk-mock-secret") || strings.Contains(rec.Body.String(), "api_key_enc") {
		t.Fatalf("provider list leaked secret: %s", rec.Body.String())
	}
	rec = do(http.MethodPost, "/api/v1/ai/providers/"+provID+"/test", "", adminSess)
	expect(rec, 200)
	m = parse(rec)
	if m["ok"] != true {
		t.Fatalf("provider test failed: %v", m)
	}
	// PUT update with api_key omitted keeps the key; empty clears it.
	rec = do(http.MethodPut, "/api/v1/ai/providers/"+provID, `{"name":"mock2","base_url":"`+mockProvider.URL+`","model":"mock-model","egress_class":"internal","timeout_seconds":10}`, adminSess)
	expect(rec, 200)
	m = parse(rec)
	if m["name"] != "mock2" || m["has_api_key"] != true {
		t.Fatalf("provider update should keep key: %v", m)
	}
	rec = do(http.MethodPut, "/api/v1/ai/providers/"+provID, `{"api_key":""}`, adminSess)
	expect(rec, 200)
	if parse(rec)["has_api_key"] != false {
		t.Fatalf("empty api_key should clear it")
	}
	// restore key for provider streaming test
	rec = do(http.MethodPut, "/api/v1/ai/providers/"+provID, `{"api_key":"sk-mock-secret"}`, adminSess)
	expect(rec, 200)

	// ---- conversations: local-rules mode (temporarily disable provider / select local) ----
	rec = do(http.MethodPatch, "/api/v1/ai/settings", `{"enabled":true}`, adminSess)
	expect(rec, 200)
	// Put provider to disabled so local-rules mode is selected.
	rec = do(http.MethodPut, "/api/v1/ai/providers/"+provID, `{"enabled":false}`, adminSess)
	expect(rec, 200)

	rec = do(http.MethodPost, "/api/v1/ai/conversations", `{"title":"生产排查","context_type":"chat"}`, viewerSess)
	expect(rec, http.StatusCreated)
	m = parse(rec)
	convID, _ := m["id"].(string)
	if convID == "" || m["title"] != "生产排查" {
		t.Fatalf("conversation create wrong: %v", m)
	}
	var storedTitle string
	if err := st.Pool.QueryRow(ctx, `SELECT title FROM ai.conversations WHERE id=$1`, convID).Scan(&storedTitle); err != nil {
		t.Fatalf("read stored title: %v", err)
	}
	if storedTitle == "生产排查" || !strings.HasPrefix(storedTitle, "v1:") {
		t.Fatalf("conversation title must be encrypted at rest: %q", storedTitle)
	}
	rec = do(http.MethodGet, "/api/v1/ai/conversations", "", viewerSess)
	expect(rec, 200)
	if !strings.Contains(rec.Body.String(), "生产排查") ||
		!strings.Contains(rec.Body.String(), `"context_type":"chat"`) {
		t.Fatalf("conversation list wrong: %s", rec.Body.String())
	}

	rec = do(http.MethodPost, "/api/v1/ai/conversations/"+convID+"/messages", `{"content":"web-01 的 CPU 和告警怎么样"}`, viewerSess)
	expect(rec, 200)
	if ct := rec.Header().Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("message response content-type = %q", ct)
	}
	events, err := decodeSSE(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("decode local SSE: %v", err)
	}
	var seenToolCall, seenToolResult, seenDelta, seenDone bool
	var localContent string
	var localCitations []Citation
	for _, ev := range events {
		switch ev.Event {
		case "tool_call":
			seenToolCall = true
		case "tool_result":
			seenToolResult = true
		case "delta":
			seenDelta = true
			var payload struct {
				Text string `json:"text"`
			}
			_ = json.Unmarshal([]byte(ev.Data), &payload)
			localContent += payload.Text
		case "done":
			seenDone = true
			var payload struct {
				Message MessageView `json:"message"`
				Model   string      `json:"model"`
			}
			if err := json.Unmarshal([]byte(ev.Data), &payload); err != nil {
				t.Fatalf("decode done: %v; data=%s", err, ev.Data)
			}
			if payload.Model != "local-rules" {
				t.Fatalf("local done model = %q", payload.Model)
			}
			if payload.Message.Content == "" || payload.Message.ErrorCode != "" {
				t.Fatalf("local assistant message wrong: %+v", payload.Message)
			}
			localCitations = payload.Message.Citations
		case "error":
			t.Fatalf("local mode returned SSE error: %s", ev.Data)
		}
	}
	if !seenToolCall || !seenToolResult || !seenDelta || !seenDone {
		t.Fatalf("local SSE missing events: call=%v result=%v delta=%v done=%v", seenToolCall, seenToolResult, seenDelta, seenDone)
	}
	if !strings.Contains(localContent, "本地只读规则诊断（非大模型），仅基于工具数据") || !strings.Contains(localContent, "92.5") && !strings.Contains(localContent, "90.0%") {
		t.Fatalf("local content unexpected: %s", localContent)
	}
	if !strings.Contains(localContent, "CPU 使用率") || len(localCitations) == 0 {
		t.Fatalf("local answer missing metric/citations: %s / %+v", localContent, localCitations)
	}

	rec = do(http.MethodGet, "/api/v1/ai/conversations/"+convID, "", viewerSess)
	expect(rec, 200)
	m = parse(rec)
	convObj, _ := m["conversation"].(map[string]any)
	if convObj["model"] != "local-rules" || convObj["title"] != "生产排查" {
		t.Fatalf("conversation after local message wrong: %v", convObj)
	}
	msgs, _ := m["messages"].([]any)
	if len(msgs) != 2 {
		t.Fatalf("expected 2 messages, got %d: %v", len(msgs), m)
	}
	assistant, _ := msgs[1].(map[string]any)
	if assistant["role"] != "assistant" || assistant["content"] == "" || assistant["error_code"] != "" {
		t.Fatalf("assistant message wrong: %v", assistant)
	}
	tcs, _ := assistant["tool_calls"].([]any)
	if len(tcs) < 4 {
		t.Fatalf("expected >=4 persisted tool calls, got %d: %v", len(tcs), assistant["tool_calls"])
	}
	if len(localCitations) == 0 {
		t.Fatalf("assistant citations empty")
	}
	assistantID, _ := assistant["id"].(string)
	if assistantID == "" {
		t.Fatalf("assistant message id missing")
	}

	// Privacy: other user denied; admin can read but cannot post.
	expect(do(http.MethodGet, "/api/v1/ai/conversations/"+convID, "", operatorSess), http.StatusForbidden)
	expect(do(http.MethodGet, "/api/v1/ai/conversations/"+convID, "", adminSess), http.StatusOK)
	expect(do(http.MethodPost, "/api/v1/ai/conversations/"+convID+"/messages", `{"content":"hi"}`, adminSess), http.StatusForbidden)

	// Feedback owner-only; comment encrypted.
	rec = do(http.MethodPost, "/api/v1/ai/feedback", fmt.Sprintf(`{"message_id":"%s","rating":"helpful","comment":"分析准确"}`, assistantID), viewerSess)
	expect(rec, 200)
	var storedComment string
	if err := st.Pool.QueryRow(ctx, `SELECT comment FROM ai.feedback WHERE message_id=$1`, assistantID).Scan(&storedComment); err != nil {
		t.Fatalf("read feedback comment: %v", err)
	}
	if storedComment == "分析准确" || !strings.HasPrefix(storedComment, "v1:") {
		t.Fatalf("feedback comment must be encrypted: %q", storedComment)
	}
	expect(do(http.MethodPost, "/api/v1/ai/feedback", fmt.Sprintf(`{"message_id":"%s","rating":"wrong"}`, assistantID), operatorSess), http.StatusForbidden)

	// ---- provider streaming tool loop ----
	rec = do(http.MethodPut, "/api/v1/ai/providers/"+provID, `{"enabled":true}`, adminSess)
	expect(rec, 200)
	rec = do(http.MethodPost, "/api/v1/ai/conversations", `{}`, viewerSess)
	expect(rec, http.StatusCreated)
	m = parse(rec)
	conv2, _ := m["id"].(string)
	if m["title"] != "新会话" || conv2 == "" {
		t.Fatalf("default conversation wrong: %v", m)
	}
	rec = do(http.MethodPost, "/api/v1/ai/conversations/"+conv2+"/messages", `{"content":"请介绍 web-01"}`, viewerSess)
	expect(rec, 200)
	events, err = decodeSSE(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("decode provider SSE: %v", err)
	}
	var providerContent string
	var providerCitations []Citation
	var providerTCs int
	var seenProviderToolCall, seenProviderDone bool
	for _, ev := range events {
		switch ev.Event {
		case "tool_call":
			seenProviderToolCall = true
		case "delta":
			var payload struct {
				Text string `json:"text"`
			}
			_ = json.Unmarshal([]byte(ev.Data), &payload)
			providerContent += payload.Text
		case "done":
			seenProviderDone = true
			var payload struct {
				Message MessageView `json:"message"`
				Model   string      `json:"model"`
			}
			_ = json.Unmarshal([]byte(ev.Data), &payload)
			if payload.Model != "mock-model" {
				t.Fatalf("provider done model = %q", payload.Model)
			}
			if payload.Message.TokenIn <= 0 || payload.Message.TokenOut <= 0 {
				t.Fatalf("provider token usage not recorded: %+v", payload.Message)
			}
			providerCitations = payload.Message.Citations
			providerTCs = len(payload.Message.ToolCalls)
		case "error":
			t.Fatalf("provider SSE error: %s", ev.Data)
		}
	}
	if !seenProviderToolCall || !seenProviderDone || providerContent == "" || len(providerCitations) == 0 || providerTCs == 0 {
		t.Fatalf("provider streaming result incomplete: call=%v done=%v content=%q citations=%d tools=%d",
			seenProviderToolCall, seenProviderDone, providerContent, len(providerCitations), providerTCs)
	}
	if mockProviderCalls < 2 {
		t.Fatalf("expected provider tool loop with >=2 upstream calls, got %d", mockProviderCalls)
	}
	var usageReq int
	var tokensIn int64
	if err := st.Pool.QueryRow(ctx, `SELECT COALESCE(SUM(requests),0), COALESCE(SUM(tokens_in),0) FROM ai.usage_daily WHERE user_id='u_viewer_it' AND model='mock-model'`).Scan(&usageReq, &tokensIn); err != nil || usageReq < 1 || tokensIn <= 0 {
		t.Fatalf("usage_daily not recorded: req=%d in=%d err=%v", usageReq, tokensIn, err)
	}
	// Provider messages persisted encrypted and decryptable.
	var encAssistant string
	if err := st.Pool.QueryRow(ctx, `SELECT content_enc FROM ai.messages WHERE conversation_id=$1 AND role='assistant' ORDER BY seq DESC LIMIT 1`, conv2).Scan(&encAssistant); err != nil {
		t.Fatalf("read provider assistant message: %v", err)
	}
	if encAssistant == providerContent || !strings.HasPrefix(encAssistant, "v1:") {
		t.Fatalf("provider assistant content must be encrypted at rest")
	}

	// ---- knowledge docs ----
	rec = do(http.MethodGet, "/api/v1/ai/knowledge-docs", "", viewerSess)
	expect(rec, 200)
	m = parse(rec)
	items, _ := m["items"].([]any)
	if len(items) < 5 {
		t.Fatalf("builtin knowledge docs not seeded: %d", len(items))
	}
	rec = do(http.MethodPost, "/api/v1/ai/knowledge-docs", fmt.Sprintf(`{"title":"测试文档","content":"%s"}`, strings.Repeat("知识内容测试", 110)), adminSess)
	expect(rec, http.StatusCreated)
	m = parse(rec)
	docID, _ := m["id"].(string)
	if !strings.HasPrefix(docID, "kn_") || len(m["checksum"].(string)) != 64 {
		t.Fatalf("knowledge doc create wrong: %v", m)
	}
	var chunkCount int
	_ = st.Pool.QueryRow(ctx, `SELECT count(*) FROM ai.knowledge_chunks WHERE doc_id=$1`, docID).Scan(&chunkCount)
	if chunkCount < 2 {
		t.Fatalf("expected >=2 chunks for long doc, got %d", chunkCount)
	}
	expect(do(http.MethodDelete, "/api/v1/ai/knowledge-docs/kn_builtin_readonly", "", adminSess), http.StatusForbidden)
	expect(do(http.MethodPatch, "/api/v1/ai/knowledge-docs/"+docID, `{"enabled":false}`, adminSess), http.StatusOK)
	expect(do(http.MethodDelete, "/api/v1/ai/knowledge-docs/"+docID, "", adminSess), http.StatusOK)
	// Builtin docs still forbidden even though listing worked; seeded count check via search SQL.
	var seeded int
	if err := st.Pool.QueryRow(ctx, `SELECT count(*) FROM ai.knowledge_docs WHERE source_type='builtin'`).Scan(&seeded); err != nil || seeded != 5 {
		t.Fatalf("expected 5 builtin docs, got %d err=%v", seeded, err)
	}

	// ---- evals ----
	rec = do(http.MethodPost, "/api/v1/ai/evals/run", "", adminSess)
	expect(rec, 200)
	m = parse(rec)
	if m["passed"] != true {
		t.Fatalf("eval run failed: %v", m)
	}
	expect(do(http.MethodGet, "/api/v1/ai/evals", "", adminSess), http.StatusOK)

	// ---- multi-tool provider loop covering probes/jobs/backup/knowledge SQL ----
	rec = do(http.MethodPost, "/api/v1/ai/conversations", `{"title":"多工具检查"}`, viewerSess)
	expect(rec, http.StatusCreated)
	multiConv, _ := parse(rec)["id"].(string)
	rec = do(http.MethodPost, "/api/v1/ai/conversations/"+multiConv+"/messages", `{"content":"请检查探针、任务、备份与知识库"}`, viewerSess)
	expect(rec, 200)
	multiEvents, err := decodeSSE(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("decode multi-tool SSE: %v", err)
	}
	var multiTCNames []string
	var multiHadKnowledgeCitation bool
	multiDone := false
	for _, ev := range multiEvents {
		if ev.Event == "error" {
			t.Fatalf("multi-tool SSE error: %s", ev.Data)
		}
		if ev.Event == "done" {
			multiDone = true
			var payload struct {
				Message MessageView `json:"message"`
			}
			if err := json.Unmarshal([]byte(ev.Data), &payload); err != nil {
				t.Fatalf("decode multi done: %v", err)
			}
			for _, tc := range payload.Message.ToolCalls {
				multiTCNames = append(multiTCNames, tc.ToolName)
				if meta, ok := tc.ResultMetaJSON.(map[string]any); ok {
					if ec, bad := meta["error_code"]; bad && ec != "" {
						t.Fatalf("multi-tool %s failed: %v", tc.ToolName, meta)
					}
				}
			}
			for _, c := range payload.Message.Citations {
				if c.Type == "knowledge" {
					multiHadKnowledgeCitation = true
				}
			}
		}
	}
	if !multiDone {
		t.Fatalf("multi-tool conversation did not finish")
	}
	joinedTC := strings.Join(multiTCNames, ",")
	for _, want := range []string{"query_probes", "list_jobs", "get_backup_status", "search_knowledge"} {
		if !strings.Contains(joinedTC, want) {
			t.Fatalf("multi-tool conversation missing %s: %v", want, multiTCNames)
		}
	}
	if !multiHadKnowledgeCitation {
		t.Fatalf("search_knowledge did not yield a knowledge citation")
	}

	// ---- alert / host JSON analysis endpoints ----
	// Disable the mock Provider so these exercise local-rules JSON analysis.
	expect(do(http.MethodPut, "/api/v1/ai/providers/"+provID, `{"enabled":false}`, adminSess), http.StatusOK)
	rec = do(http.MethodPost, "/api/v1/alerts/al_web01/ai-analysis", `{}`, viewerSess)
	expect(rec, 200)
	m = parse(rec)
	if m["alert_id"] != "al_web01" || m["content"] == "" || m["model"] != "local-rules" {
		t.Fatalf("alert analysis wrong: %v", m)
	}
	if cs, _ := m["citations"].([]any); len(cs) == 0 {
		t.Fatalf("alert analysis citations empty")
	}
	if tcs, _ := m["tool_calls"].([]any); len(tcs) == 0 {
		t.Fatalf("alert analysis tool_calls empty")
	}
	expect(do(http.MethodPost, "/api/v1/alerts/al_db01/ai-analysis", `{}`, viewerSess), http.StatusForbidden)
	rec = do(http.MethodPost, "/api/v1/hosts/h_web01/ai-diagnosis", `{}`, viewerSess)
	expect(rec, 200)
	m = parse(rec)
	if m["host_id"] != "h_web01" || m["content"] == "" || m["model"] != "local-rules" {
		t.Fatalf("host diagnosis wrong: %v", m)
	}
	expect(do(http.MethodPost, "/api/v1/hosts/h_db01/ai-diagnosis", `{}`, viewerSess), http.StatusForbidden)
	var alertAudit int
	if err := st.Pool.QueryRow(ctx, `SELECT count(*) FROM audit.audit_events WHERE action='AI_ALERT_ANALYSIS' AND target_id='al_web01'`).Scan(&alertAudit); err != nil || alertAudit == 0 {
		t.Fatalf("AI_ALERT_ANALYSIS audit missing: %d err=%v", alertAudit, err)
	}
	var toolAudit int
	if err := st.Pool.QueryRow(ctx, `SELECT count(*) FROM audit.audit_events WHERE action='AI_TOOL_CALL'`).Scan(&toolAudit); err != nil || toolAudit == 0 {
		t.Fatalf("AI_TOOL_CALL audit missing: %d err=%v", toolAudit, err)
	}

	// ---- delete conversation soft delete + audit ----
	rec = do(http.MethodPost, "/api/v1/ai/conversations", `{"title":"待删除"}`, viewerSess)
	expect(rec, http.StatusCreated)
	delID, _ := parse(rec)["id"].(string)
	expect(do(http.MethodDelete, "/api/v1/ai/conversations/"+delID, "", viewerSess), http.StatusOK)
	expect(do(http.MethodGet, "/api/v1/ai/conversations/"+delID, "", viewerSess), http.StatusNotFound)
	var deletedAudit int
	_ = st.Pool.QueryRow(ctx, `SELECT count(*) FROM audit.audit_events WHERE action='AI_CONVERSATION_DELETED' AND target_id=$1`, delID).Scan(&deletedAudit)
	if deletedAudit == 0 {
		t.Fatalf("AI_CONVERSATION_DELETED audit missing")
	}

	// ---- AI disabled -> JSON 403 ai_disabled ----
	expect(do(http.MethodPatch, "/api/v1/ai/settings", `{"enabled":false}`, adminSess), http.StatusOK)
	rec = do(http.MethodPost, "/api/v1/ai/conversations/"+conv2+"/messages", `{"content":"hello"}`, viewerSess)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"ai_disabled"`) {
		t.Fatalf("AI disabled should return JSON 403 ai_disabled, got %d: %s", rec.Code, rec.Body.String())
	}
	// Provider deletion clears active id.
	expect(do(http.MethodDelete, "/api/v1/ai/providers/"+provID, "", adminSess), http.StatusOK)
	rec = do(http.MethodGet, "/api/v1/ai/settings", "", adminSess)
	expect(rec, 200)
	if parse(rec)["active_provider_id"] != "" {
		t.Fatalf("deleting active provider should clear active_provider_id")
	}

	// Keep bytes import used for request bodies in future additions.
	_ = bytes.MinRead
}
