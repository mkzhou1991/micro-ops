package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/audit"
	"github.com/mkzhou1991/micro-ops/internal/auth"
	"github.com/mkzhou1991/micro-ops/internal/config"
	"github.com/mkzhou1991/micro-ops/internal/pki"
	"github.com/mkzhou1991/micro-ops/internal/secure"
	"github.com/mkzhou1991/micro-ops/internal/store"
)

// TestIntegrationBackupAndDrillAgainstPostgres is an opt-in end-to-end test.
// It requires MICROOPS_TEST_DATABASE_URL to point at an empty PostgreSQL 16
// database and pg_dump/pg_restore to be available (for example inside the
// postgres:16-alpine image). It is skipped in normal unit test runs.
func TestIntegrationBackupAndDrillAgainstPostgres(t *testing.T) {
	dbURL := os.Getenv("MICROOPS_TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("MICROOPS_TEST_DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	st, err := store.Open(ctx, dbURL, 4)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("store.Migrate: %v", err)
	}

	const passphrase = "integration-passphrase-123"
	pass := []byte(passphrase)
	key := bytes.Repeat([]byte{0x5a}, 32)
	dataDir := t.TempDir()
	if _, err := pki.LoadOrCreate(dataDir, []string{"localhost"}); err != nil {
		t.Fatalf("pki.LoadOrCreate: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "keys", "master.key"),
		[]byte(base64.StdEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "anchors"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "anchors", "latest.json"),
		[]byte(`{"day":"2026-12-31","last_seq":3}`), 0o600); err != nil {
		t.Fatal(err)
	}

	const userID = "u_it_admin"
	totpEnc, err := secure.Encrypt(key, []byte("JBSWY3DPEHPK3PXP"), "config.users.totp_secret_enc:"+userID)
	if err != nil {
		t.Fatalf("encrypt TOTP secret: %v", err)
	}
	if _, err := st.Pool.Exec(ctx, `INSERT INTO config.users
		(id, username, password_hash, role, totp_secret_enc, totp_enabled)
		VALUES ($1, 'it_admin', 'x', 'admin', $2, true)
		ON CONFLICT (id) DO UPDATE SET totp_secret_enc = EXCLUDED.totp_secret_enc`,
		userID, totpEnc); err != nil {
		t.Fatalf("insert test user: %v", err)
	}
	const hostID = "h_it_host"
	const certFP = "abababababababababababababababababababababababababababababababab"
	if _, err := st.Pool.Exec(ctx, `INSERT INTO config.hosts
		(id, name, group_id, status, cert_fingerprint)
		VALUES ($1, 'it-host', 'grp_prod_core', 'online', $2)
		ON CONFLICT (id) DO UPDATE SET cert_fingerprint = EXCLUDED.cert_fingerprint`,
		hostID, certFP); err != nil {
		t.Fatalf("insert test host: %v", err)
	}
	if _, err := st.Pool.Exec(ctx, `INSERT INTO config.agent_certs
		(id, host_id, serial, fingerprint, not_before, not_after)
		VALUES ('cert_it_1', $1, 'serial-it-1', $2, now(), now() + interval '90 days')
		ON CONFLICT (id) DO NOTHING`, hostID, certFP); err != nil {
		t.Fatalf("insert test agent cert: %v", err)
	}
	for i := 0; i < 3; i++ {
		if err := audit.Log(ctx, st.Pool, audit.Event{
			ActorID: userID, ActorName: "it_admin", ActorType: "user",
			Action: "IT_SEED_EVENT", TargetType: "system", TargetID: "it",
			Params: map[string]any{"n": i}, Result: "success",
		}); err != nil {
			t.Fatalf("seed audit event: %v", err)
		}
	}

	vmPayload := []byte("native-vm-export-integration-payload-\x00\x01")
	vmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/export/native" ||
			r.URL.Query().Get("match[]") != `{__name__!=""}` || r.URL.Query().Get("start") != "0" {
			http.Error(w, "bad export request", http.StatusBadRequest)
			return
		}
		_, _ = w.Write(vmPayload)
	}))
	defer vmSrv.Close()

	cfg := config.Config{
		DataDir:          dataDir,
		BackupDir:        filepath.Join(dataDir, "backups"),
		DatabaseURL:      dbURL,
		VMURL:            vmSrv.URL,
		ScrapeInterval:   15 * time.Second,
		HeartbeatTimeout: 60 * time.Second,
		EvalInterval:     5 * time.Second,
		ProbeTick:        5 * time.Second,
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := &api.Server{Cfg: cfg, Store: st, Key: key, Log: log}
	engine := &Engine{s: srv, log: log}
	principal := &auth.Principal{
		UserID: userID, Username: "it_admin", Role: "admin", AuthType: "session",
		Permissions: map[string]bool{"*": true},
	}
	pctx := auth.WithPrincipal(ctx, principal)

	started := time.Now().UTC()
	artifact, cerr := executeBackup(ctx, BackupOptions{
		DataDir: cfg.DataDir, BackupDir: cfg.BackupDir, DatabaseURL: cfg.DatabaseURL, VMURL: cfg.VMURL,
		MasterKey: key, AppVersion: "it", ScrapeInterval: cfg.ScrapeInterval,
		HeartbeatTimeout: cfg.HeartbeatTimeout, EvalInterval: cfg.EvalInterval, ProbeTick: cfg.ProbeTick,
		Pool: st.Pool, Passphrase: pass, CreatedBy: "it_admin", StartedAt: started, ID: "bk_it_direct",
	})
	if cerr != nil {
		t.Fatalf("executeBackup: %s (code=%s detail=%s)", cerr.Message, cerr.Code, cerr.Detail)
	}
	if artifact.Manifest == nil || artifact.Manifest.Format != ManifestFormat || artifact.Manifest.Version != ManifestVersion {
		t.Fatalf("unexpected manifest: %+v", artifact.Manifest)
	}
	if len(artifact.Manifest.Entries) != 7 {
		t.Fatalf("manifest entries = %d, want 7", len(artifact.Manifest.Entries))
	}
	if !artifact.Manifest.Include.PgDump || !artifact.Manifest.Include.VMExport ||
		!artifact.Manifest.Include.PKI || !artifact.Manifest.Include.MasterKey || !artifact.Manifest.Include.Anchors {
		t.Fatalf("unexpected include flags: %+v", artifact.Manifest.Include)
	}
	if artifact.Manifest.VM.ExportBytes != int64(len(vmPayload)) {
		t.Fatalf("vm.export_bytes = %d", artifact.Manifest.VM.ExportBytes)
	}
	if artifact.Manifest.DB.SchemaMigrationCount == 0 {
		t.Fatal("manifest missing schema migrations")
	}
	if artifact.Manifest.DB.Counts["config.users"] != 1 {
		t.Fatalf("manifest user count = %d", artifact.Manifest.DB.Counts["config.users"])
	}
	blob, err := os.ReadFile(filepath.Join(cfg.BackupDir, artifact.FileName))
	if err != nil {
		t.Fatalf("read backup file: %v", err)
	}
	if int64(len(blob)) != artifact.SizeBytes {
		t.Fatalf("backup size = %d, artifact.SizeBytes = %d", len(blob), artifact.SizeBytes)
	}
	sum := sha256.Sum256(blob)
	if hex.EncodeToString(sum[:]) != artifact.SHA256 {
		t.Fatal("artifact SHA-256 mismatch")
	}
	for _, leaked := range []string{passphrase, "itsecretpass", "BEGIN CERTIFICATE", "JBSWY3DPEHPK3PXP"} {
		if bytes.Contains(blob, []byte(leaked)) {
			t.Fatalf("encrypted backup contains plaintext %q", leaked)
		}
	}

	rec, err := engine.recordBackupSuccess(ctx, principal, artifact)
	if err != nil {
		t.Fatalf("recordBackupSuccess: %v", err)
	}
	loaded, err := engine.getBackup(ctx, rec.ID)
	if err != nil {
		t.Fatalf("getBackup: %v", err)
	}
	if loaded.StoragePath != artifact.FileName || loaded.Status != "success" || !loaded.Encrypted {
		t.Fatalf("loaded backup record unexpected: %+v", loaded)
	}
	recJSON, _ := json.Marshal(loaded)
	if bytes.Contains(recJSON, []byte(`"storage_path"`)) || bytes.Contains(recJSON, []byte(passphrase)) {
		t.Fatalf("backup record JSON leaked storage_path or passphrase: %s", recJSON)
	}
	if vr, err := audit.Verify(ctx, st.Pool); err != nil || !vr.Valid {
		t.Fatalf("audit.Verify after backup record: %+v err=%v", vr, err)
	}

	steps, notes := performDrill(ctx, srv, loaded, pass, cfg.BackupDir)
	for _, step := range steps {
		t.Logf("direct drill step %s [%s]: %s", step.Name, step.Status, step.Detail)
	}
	if got := statusFromSteps(steps); got != "success" {
		t.Fatalf("direct drill status = %s, notes=%s", got, notes)
	}
	wantPassed := map[string]bool{
		"backup_decrypt": true, "archive_verify": true, "pg_restore_available": true,
		"temp_database_create": true, "pg_restore": true, "core_tables": true,
		"audit_chain": true, "master_key_and_ciphertext": true,
		"ca_and_agent_certs": true, "vm_export": true, "cleanup": true,
	}
	for _, step := range steps {
		if step.Status != StepPassed {
			t.Fatalf("direct drill step %s status = %s (%s), want passed", step.Name, step.Status, step.Detail)
		}
		delete(wantPassed, step.Name)
	}
	if len(wantPassed) != 0 {
		t.Fatalf("direct drill missing steps: %v", wantPassed)
	}
	assertNoTempDBs(t, ctx, st)

	finished := time.Now().UTC()
	if err := engine.recordDrill(ctx, principal, &drillRecord{
		ID: "rd_it_direct", BackupID: rec.ID, Status: "success", StartedAt: started,
		FinishedAt: &finished, Steps: steps, PerformedBy: "it_admin", Notes: notes,
	}); err != nil {
		t.Fatalf("recordDrill: %v", err)
	}

	// API handler: missing passphrase -> 422 backup_passphrase_required.
	t.Setenv("MICROMGR_BACKUP_PASSPHRASE", "")
	w := callRunBackup(engine, pctx, `{}`)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("missing passphrase status = %d body=%s", w.Code, w.Body.String())
	}
	var errBody api.ErrorBody
	if err := json.Unmarshal(w.Body.Bytes(), &errBody); err != nil || errBody.Error.Code != "backup_passphrase_required" {
		t.Fatalf("missing passphrase error = %s", w.Body.String())
	}

	// API handler: successful synchronous backup.
	w = callRunBackup(engine, pctx, fmt.Sprintf(`{"passphrase":%q}`, passphrase))
	if w.Code != http.StatusCreated {
		t.Fatalf("run backup status = %d body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), passphrase) || strings.Contains(w.Body.String(), `"storage_path"`) ||
		strings.Contains(w.Body.String(), cfg.BackupDir) {
		t.Fatalf("run backup response leaked sensitive data: %s", w.Body.String())
	}
	var runResp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &runResp); err != nil {
		t.Fatalf("decode run response: %v", err)
	}
	for _, key := range []string{"id", "status", "size_bytes", "sha256", "encrypted", "manifest_json", "started_at", "finished_at"} {
		if _, ok := runResp[key]; !ok {
			t.Fatalf("run response missing %q: %s", key, w.Body.String())
		}
	}
	if runResp["status"] != "success" || runResp["encrypted"] != true {
		t.Fatalf("unexpected run response: %s", w.Body.String())
	}
	if _, ok := runResp["manifest_json"].(map[string]any); !ok {
		t.Fatalf("manifest_json is not an object: %T", runResp["manifest_json"])
	}
	apiBackupID, _ := runResp["id"].(string)
	if apiBackupID == "" {
		t.Fatal("run response missing id")
	}

	// List and get handlers.
	listReq := httptest.NewRequest(http.MethodGet, "/api/v1/backups?page=1&page_size=10", nil).
		WithContext(auth.WithPrincipal(context.Background(), principal))
	listW := httptest.NewRecorder()
	engine.handleListBackups(listW, listReq)
	if listW.Code != http.StatusOK {
		t.Fatalf("list backups status = %d body=%s", listW.Code, listW.Body.String())
	}
	if strings.Contains(listW.Body.String(), `"storage_path"`) || strings.Contains(listW.Body.String(), passphrase) ||
		strings.Contains(listW.Body.String(), cfg.BackupDir) {
		t.Fatalf("list backups leaked sensitive data: %s", listW.Body.String())
	}
	var listResp struct {
		Items    []map[string]any `json:"items"`
		Total    int              `json:"total"`
		Page     int              `json:"page"`
		PageSize int              `json:"page_size"`
	}
	if err := json.Unmarshal(listW.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode list response: %v", err)
	}
	if listResp.Total < 2 || len(listResp.Items) < 2 || listResp.Page != 1 || listResp.PageSize != 10 {
		t.Fatalf("unexpected list response: %+v", listResp)
	}
	getReq := withURLParam(httptest.NewRequest(http.MethodGet, "/api/v1/backups/"+apiBackupID, nil).
		WithContext(auth.WithPrincipal(context.Background(), principal)), "id", apiBackupID)
	getW := httptest.NewRecorder()
	engine.handleGetBackup(getW, getReq)
	if getW.Code != http.StatusOK {
		t.Fatalf("get backup status = %d body=%s", getW.Code, getW.Body.String())
	}

	// Drill handler with env passphrase and empty JSON body.
	t.Setenv("MICROMGR_BACKUP_PASSPHRASE", passphrase)
	drillReq := withURLParam(httptest.NewRequest(http.MethodPost, "/api/v1/backups/"+apiBackupID+"/drill", strings.NewReader(`{}`)).
		WithContext(auth.WithPrincipal(context.Background(), principal)), "id", apiBackupID)
	drillW := httptest.NewRecorder()
	engine.handleDrill(drillW, drillReq)
	if drillW.Code != http.StatusCreated {
		t.Fatalf("drill handler status = %d body=%s", drillW.Code, drillW.Body.String())
	}
	if strings.Contains(drillW.Body.String(), passphrase) {
		t.Fatal("drill response leaked passphrase")
	}
	var drillResp drillRecord
	if err := json.Unmarshal(drillW.Body.Bytes(), &drillResp); err != nil {
		t.Fatalf("decode drill response: %v", err)
	}
	if drillResp.Status != "success" || drillResp.BackupID != apiBackupID || len(drillResp.Steps) == 0 ||
		drillResp.PerformedBy != "it_admin" || drillResp.FinishedAt == nil || drillResp.Notes == "" {
		t.Fatalf("unexpected drill response: %+v", drillResp)
	}
	for _, step := range drillResp.Steps {
		if step.Status != StepPassed {
			t.Fatalf("handler drill step %s = %s (%s)", step.Name, step.Status, step.Detail)
		}
	}
	assertNoTempDBs(t, ctx, st)

	// Drills list handler.
	drillsReq := withURLParam(httptest.NewRequest(http.MethodGet, "/api/v1/backups/"+apiBackupID+"/drills", nil).
		WithContext(auth.WithPrincipal(context.Background(), principal)), "id", apiBackupID)
	drillsW := httptest.NewRecorder()
	engine.handleListDrills(drillsW, drillsReq)
	if drillsW.Code != http.StatusOK {
		t.Fatalf("list drills status = %d body=%s", drillsW.Code, drillsW.Body.String())
	}
	var drillsResp struct {
		Items []drillRecord `json:"items"`
	}
	if err := json.Unmarshal(drillsW.Body.Bytes(), &drillsResp); err != nil || len(drillsResp.Items) != 1 {
		t.Fatalf("unexpected drills list: %s err=%v", drillsW.Body.String(), err)
	}

	// Wrong passphrase via handler -> 201 with failed drill and failure audit.
	wrongReq := withURLParam(httptest.NewRequest(http.MethodPost, "/api/v1/backups/"+apiBackupID+"/drill",
		strings.NewReader(`{"passphrase":"wrong-passphrase-xyz"}`)).
		WithContext(auth.WithPrincipal(context.Background(), principal)), "id", apiBackupID)
	wrongW := httptest.NewRecorder()
	engine.handleDrill(wrongW, wrongReq)
	if wrongW.Code != http.StatusCreated {
		t.Fatalf("wrong passphrase drill status = %d body=%s", wrongW.Code, wrongW.Body.String())
	}
	var wrongDrill drillRecord
	if err := json.Unmarshal(wrongW.Body.Bytes(), &wrongDrill); err != nil {
		t.Fatalf("decode wrong drill response: %v", err)
	}
	if wrongDrill.Status != "failed" {
		t.Fatalf("wrong passphrase drill status = %s", wrongDrill.Status)
	}
	var sawDecryptFail, sawCleanup bool
	for _, step := range wrongDrill.Steps {
		if step.Name == "backup_decrypt" && step.Status == StepFailed {
			sawDecryptFail = true
			if !strings.Contains(step.Detail, "口令错误") {
				t.Fatalf("decrypt failure detail = %s", step.Detail)
			}
		}
		if step.Name == "cleanup" && step.Status == StepPassed {
			sawCleanup = true
		}
	}
	if !sawDecryptFail || !sawCleanup {
		t.Fatalf("wrong passphrase steps unexpected: %+v", wrongDrill.Steps)
	}
	var auditResult string
	if err := st.Pool.QueryRow(ctx, `SELECT result FROM audit.audit_events
		WHERE action='RESTORE_DRILL' ORDER BY seq DESC LIMIT 1`).Scan(&auditResult); err != nil || auditResult != "failure" {
		t.Fatalf("latest RESTORE_DRILL audit result = %q err=%v", auditResult, err)
	}
	assertNoTempDBs(t, ctx, st)

	// pg_dump unavailable -> 503 pg_dump_unavailable, failed row + failure audit.
	origDump := os.Getenv("MICROMGR_PG_DUMP")
	if err := os.Setenv("MICROMGR_PG_DUMP", "microops-missing-pg_dump-binary"); err != nil {
		t.Fatal(err)
	}
	w = callRunBackup(engine, pctx, fmt.Sprintf(`{"passphrase":%q}`, passphrase))
	_ = os.Setenv("MICROMGR_PG_DUMP", origDump)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("pg_dump unavailable status = %d body=%s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &errBody); err != nil || errBody.Error.Code != "pg_dump_unavailable" {
		t.Fatalf("pg_dump unavailable error = %s", w.Body.String())
	}
	var failStatus, failError string
	if err := st.Pool.QueryRow(ctx, `SELECT status, error FROM config.backup_runs
		WHERE status='failed' ORDER BY started_at DESC, id DESC LIMIT 1`).Scan(&failStatus, &failError); err != nil {
		t.Fatalf("query failed backup run: %v", err)
	}
	if failStatus != "failed" || !strings.Contains(failError, "pg_dump") ||
		strings.Contains(failError, passphrase) || strings.Contains(failError, "itsecretpass") {
		t.Fatalf("unexpected failed backup row: status=%s error=%s", failStatus, failError)
	}
	if err := st.Pool.QueryRow(ctx, `SELECT result FROM audit.audit_events
		WHERE action='BACKUP_FAILED' ORDER BY seq DESC LIMIT 1`).Scan(&auditResult); err != nil || auditResult != "failure" {
		t.Fatalf("BACKUP_FAILED audit result = %q err=%v", auditResult, err)
	}

	// Production audit chain must remain valid and no restore temp dirs remain.
	if vr, err := audit.Verify(ctx, st.Pool); err != nil || !vr.Valid {
		t.Fatalf("final audit.Verify: %+v err=%v", vr, err)
	}
	if leftovers, _ := filepath.Glob(filepath.Join(os.TempDir(), "micromgr-restore-*")); len(leftovers) != 0 {
		t.Fatalf("leftover restore temp dirs: %v", leftovers)
	}
}

func callRunBackup(engine *Engine, ctx context.Context, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/backups/run", strings.NewReader(body)).WithContext(ctx)
	w := httptest.NewRecorder()
	engine.handleRunBackup(w, req)
	return w
}

func withURLParam(req *http.Request, key, value string) *http.Request {
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add(key, value)
	return req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
}

func assertNoTempDBs(t *testing.T, ctx context.Context, st *store.Store) {
	t.Helper()
	var leftovers int
	if err := st.Pool.QueryRow(ctx, `SELECT count(*) FROM pg_database WHERE datname LIKE 'micromgr_restore_%'`).Scan(&leftovers); err != nil {
		t.Fatalf("query leftover temp databases: %v", err)
	}
	if leftovers != 0 {
		t.Fatalf("found %d leftover micromgr_restore_* databases", leftovers)
	}
}
