package probes

import (
	"context"
	"crypto/x509"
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

	"github.com/go-chi/chi/v5"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/auth"
	"github.com/mkzhou1991/micro-ops/internal/config"
	"github.com/mkzhou1991/micro-ops/internal/ids"
	"github.com/mkzhou1991/micro-ops/internal/store"
)

func integrationCall(t *testing.T, method, target, id, body string, fn http.HandlerFunc) *httptest.ResponseRecorder {
	t.Helper()
	var r *http.Request
	if body != "" {
		r = httptest.NewRequest(method, target, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
	} else {
		r = httptest.NewRequest(method, target, nil)
	}
	rctx := chi.NewRouteContext()
	if id != "" {
		rctx.URLParams.Add("id", id)
	}
	ctx := context.WithValue(r.Context(), chi.RouteCtxKey, rctx)
	principal := &auth.Principal{
		UserID: "u_probes_it", Username: "probes_it", Role: "admin", AuthType: "session",
		Permissions: auth.PermissionSet("admin"), SourceIP: "127.0.0.1", RequestID: "req_probes_it",
	}
	ctx = auth.WithPrincipal(ctx, principal)
	r = r.WithContext(ctx)
	w := httptest.NewRecorder()
	fn(w, r)
	return w
}

// TestIntegrationProbesAPI runs the real SQL and handlers against PostgreSQL.
// It is skipped unless PROBES_TEST_DATABASE_URL points at a migrated database.
func TestIntegrationProbesAPI(t *testing.T) {
	dsn := os.Getenv("PROBES_TEST_DATABASE_URL")
	if strings.TrimSpace(dsn) == "" {
		t.Skip("set PROBES_TEST_DATABASE_URL to run PostgreSQL integration test")
	}
	ctx := context.Background()
	st, err := store.Open(ctx, dsn, 4)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	srv := &api.Server{
		Store: st,
		Cfg:   config.Config{ProbeAllowedCIDR: []string{"127.0.0.1"}, ProbeTick: time.Second},
		Log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	svc := NewService(srv)
	if len(svc.allowed) != 1 {
		t.Fatalf("allowlist not parsed: %v", svc.allowed)
	}
	var createdIDs []string
	defer func() {
		if len(createdIDs) > 0 {
			_, _ = st.Pool.Exec(context.Background(), `DELETE FROM config.probes WHERE id = ANY($1)`, createdIDs)
		}
	}()

	suffix := ids.New("it")
	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("integration microops ok"))
	}))
	defer plainSrv.Close()

	// --- create ---
	createBody := fmt.Sprintf(`{"name":"it probe %s","type":"http","target":%q,"interval_seconds":30,"timeout_seconds":3,"config":{"method":"GET","expected_status":[200],"keyword":"microops"}}`,
		suffix, plainSrv.URL+"/health")
	w := integrationCall(t, http.MethodPost, "/probes", "", createBody, svc.handleCreateProbe)
	if w.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", w.Code, w.Body.String())
	}
	var created ProbeListItem
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create response: %v body=%s", err, w.Body.String())
	}
	if created.ID == "" || created.Name != "it probe "+suffix || created.Type != TypeHTTP ||
		created.IntervalSeconds != 30 || created.TimeoutSeconds != 3 || !created.Enabled {
		t.Fatalf("unexpected created probe: %+v", created)
	}
	if string(created.ConfigRaw) == "" || !strings.Contains(string(created.ConfigRaw), `"expected_status":200`) {
		t.Fatalf("config_json not returned as an object: %s", created.ConfigRaw)
	}
	if created.LastResult != nil {
		t.Fatalf("new probe should have no last_result: %+v", created.LastResult)
	}
	probeID := created.ID
	createdIDs = append(createdIDs, probeID)

	// Invalid create payloads return 422 without creating rows.
	badBody := fmt.Sprintf(`{"name":"bad","type":"http","target":"http://10.0.0.1/","interval_seconds":30,"timeout_seconds":3,"config":{}}`)
	w = integrationCall(t, http.MethodPost, "/probes", "", badBody, svc.handleCreateProbe)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("private target create status=%d body=%s", w.Code, w.Body.String())
	}
	badBody = fmt.Sprintf(`{"name":"bad","type":"http","target":%q,"interval_seconds":29,"timeout_seconds":3,"config":{}}`, plainSrv.URL)
	w = integrationCall(t, http.MethodPost, "/probes", "", badBody, svc.handleCreateProbe)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("short interval create status=%d body=%s", w.Code, w.Body.String())
	}
	badBody = fmt.Sprintf(`{"name":"bad","type":"http","target":%q,"interval_seconds":30,"timeout_seconds":11,"config":{}}`, plainSrv.URL)
	w = integrationCall(t, http.MethodPost, "/probes", "", badBody, svc.handleCreateProbe)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("long timeout create status=%d body=%s", w.Code, w.Body.String())
	}

	// --- list + filters + LATERAL latest result ---
	w = integrationCall(t, http.MethodGet, "/probes?type=http&enabled=true&q="+url.QueryEscape("it probe "+suffix), "", "", svc.handleListProbes)
	if w.Code != http.StatusOK {
		t.Fatalf("list status=%d body=%s", w.Code, w.Body.String())
	}
	var listResp struct {
		Items []ProbeListItem `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(listResp.Items) != 1 || listResp.Items[0].ID != probeID {
		t.Fatalf("filtered list = %+v", listResp.Items)
	}
	w = integrationCall(t, http.MethodGet, "/probes?enabled=false&q="+url.QueryEscape("it probe "+suffix), "", "", svc.handleListProbes)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Fatalf("enabled=false list status=%d body=%s", w.Code, w.Body.String())
	}
	w = integrationCall(t, http.MethodGet, "/probes?q=%25_%5C", "", "", svc.handleListProbes)
	if w.Code != http.StatusOK {
		t.Fatalf("like escape query status=%d body=%s", w.Code, w.Body.String())
	}

	// --- update ---
	w = integrationCall(t, http.MethodPatch, "/probes/"+probeID, probeID,
		`{"name":"it probe updated `+suffix+`","interval_seconds":45,"timeout_seconds":4}`, svc.handleUpdateProbe)
	if w.Code != http.StatusOK {
		t.Fatalf("update status=%d body=%s", w.Code, w.Body.String())
	}
	var updated ProbeListItem
	_ = json.Unmarshal(w.Body.Bytes(), &updated)
	if updated.Name != "it probe updated "+suffix || updated.IntervalSeconds != 45 || updated.TimeoutSeconds != 4 {
		t.Fatalf("unexpected updated probe: %+v", updated)
	}
	w = integrationCall(t, http.MethodPatch, "/probes/"+probeID, probeID, `{"interval_seconds":10}`, svc.handleUpdateProbe)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid update status=%d body=%s", w.Code, w.Body.String())
	}
	w = integrationCall(t, http.MethodPatch, "/probes/"+probeID, probeID, `{"target":"http://127.0.0.1:1/","type":"tcp"}`, svc.handleUpdateProbe)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("type/target mismatch update status=%d body=%s", w.Code, w.Body.String())
	}

	// --- synchronous test endpoint writes results ---
	w = integrationCall(t, http.MethodPost, "/probes/"+probeID+"/test", probeID, "", svc.handleTestProbe)
	if w.Code != http.StatusOK {
		t.Fatalf("probe test status=%d body=%s", w.Code, w.Body.String())
	}
	var testResp struct {
		Success    bool    `json:"success"`
		LatencyMS  float64 `json:"latency_ms"`
		StatusCode *int    `json:"status_code"`
		Message    string  `json:"message"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &testResp); err != nil {
		t.Fatalf("decode test response: %v", err)
	}
	if !testResp.Success || testResp.StatusCode == nil || *testResp.StatusCode != 200 || !strings.Contains(testResp.Message, "关键字") {
		t.Fatalf("unexpected test response: %+v", testResp)
	}

	w = integrationCall(t, http.MethodGet, "/probes/"+probeID+"/results?limit=1", probeID, "", svc.handleListResults)
	if w.Code != http.StatusOK {
		t.Fatalf("results status=%d body=%s", w.Code, w.Body.String())
	}
	var resultsResp struct {
		Items []ResultItem `json:"items"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &resultsResp)
	if len(resultsResp.Items) != 1 || !resultsResp.Items[0].Success || resultsResp.Items[0].StatusCode == nil || *resultsResp.Items[0].StatusCode != 200 {
		t.Fatalf("unexpected results: %+v", resultsResp.Items)
	}
	if resultsResp.Items[0].CheckedAt.Location() != time.UTC {
		t.Errorf("checked_at is not UTC: %v", resultsResp.Items[0].CheckedAt)
	}

	w = integrationCall(t, http.MethodGet, "/probes?type=http&enabled=true&q="+url.QueryEscape("it probe updated "+suffix), "", "", svc.handleListProbes)
	_ = json.Unmarshal(w.Body.Bytes(), &listResp)
	if len(listResp.Items) != 1 || listResp.Items[0].LastResult == nil || !listResp.Items[0].LastResult.Success ||
		listResp.Items[0].LastSuccess == nil || !*listResp.Items[0].LastSuccess ||
		listResp.Items[0].LastStatusCode == nil || *listResp.Items[0].LastStatusCode != 200 ||
		listResp.Items[0].LastCheckedAt == nil {
		t.Fatalf("list item missing latest result: %+v", listResp.Items)
	}

	// --- HTTPS probe extracts certificate into certificate center ---
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("secure integration ok"))
	}))
	defer tlsSrv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(tlsSrv.Certificate())
	svc.rootCAs = roots // test-only injection; production uses system roots
	tlsCreateBody := fmt.Sprintf(`{"name":"it tls probe %s","type":"http","target":%q,"interval_seconds":60,"timeout_seconds":3,"config":{"keyword":"secure"}}`,
		suffix, tlsSrv.URL)
	w = integrationCall(t, http.MethodPost, "/probes", "", tlsCreateBody, svc.handleCreateProbe)
	if w.Code != http.StatusCreated {
		t.Fatalf("create tls probe status=%d body=%s", w.Code, w.Body.String())
	}
	var tlsCreated ProbeListItem
	_ = json.Unmarshal(w.Body.Bytes(), &tlsCreated)
	tlsID := tlsCreated.ID
	createdIDs = append(createdIDs, tlsID)
	w = integrationCall(t, http.MethodPost, "/probes/"+tlsID+"/test", tlsID, "", svc.handleTestProbe)
	if w.Code != http.StatusOK {
		t.Fatalf("tls probe test status=%d body=%s", w.Code, w.Body.String())
	}
	var tlsResp struct {
		Success         bool    `json:"success"`
		Message         string  `json:"message"`
		CertNotAfter    *string `json:"cert_not_after"`
		CertFingerprint string  `json:"cert_fingerprint"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &tlsResp)
	if !tlsResp.Success || tlsResp.CertFingerprint == "" || tlsResp.CertNotAfter == nil {
		t.Fatalf("tls probe did not return certificate info: %+v body=%s", tlsResp, w.Body.String())
	}
	wantFP := sha256Hex(tlsSrv.Certificate().Raw)
	if tlsResp.CertFingerprint != wantFP {
		t.Errorf("cert_fingerprint = %q, want %q", tlsResp.CertFingerprint, wantFP)
	}
	var certSource string
	var hostIDNull bool
	var issuer string
	if err := st.Pool.QueryRow(ctx, `SELECT source, host_id IS NULL, issuer FROM config.certificates WHERE probe_id=$1`, tlsID).Scan(&certSource, &hostIDNull, &issuer); err != nil {
		t.Fatalf("certificate row missing: %v", err)
	}
	if certSource != "probe" || !hostIDNull || issuer != tlsSrv.Certificate().Issuer.String() {
		t.Errorf("unexpected certificate row: source=%q hostIDNull=%v issuer=%q", certSource, hostIDNull, issuer)
	}

	w = integrationCall(t, http.MethodGet, "/certificates", "", "", svc.handleListCertificates)
	if w.Code != http.StatusOK {
		t.Fatalf("certificates status=%d body=%s", w.Code, w.Body.String())
	}
	var certResp struct {
		Items []CertificateItem `json:"items"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &certResp)
	foundCert := false
	for i, item := range certResp.Items {
		if item.ProbeID != tlsID {
			continue
		}
		foundCert = true
		if item.ProbeName != "it tls probe "+suffix || item.Domain != "127.0.0.1" || item.Issuer != tlsSrv.Certificate().Issuer.String() ||
			item.Fingerprint != wantFP || item.NotAfter == nil || item.DaysLeft < 0 || item.Status == "" {
			t.Errorf("unexpected certificate item: %+v", item)
		}
		if i > 0 && certResp.Items[i-1].DaysLeft > item.DaysLeft {
			t.Errorf("certificates not sorted ascending by days_left: %d before %d", certResp.Items[i-1].DaysLeft, item.DaysLeft)
		}
	}
	if !foundCert {
		t.Fatalf("certificate for probe %s not listed: %+v", tlsID, certResp.Items)
	}

	// --- scheduler due query ---
	due, err := svc.fetchDueProbes(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("fetchDueProbes(now): %v", err)
	}
	for _, p := range due {
		if p.ID == probeID || p.ID == tlsID {
			t.Errorf("probe %s should not be due immediately after a fresh result", p.ID)
		}
	}
	dueLater, err := svc.fetchDueProbes(ctx, time.Now().UTC().Add(62*time.Second))
	if err != nil {
		t.Fatalf("fetchDueProbes(later): %v", err)
	}
	dueSet := map[string]bool{}
	for _, p := range dueLater {
		dueSet[p.ID] = true
	}
	if !dueSet[probeID] || !dueSet[tlsID] {
		t.Errorf("probes should be due 62s later: %v", dueSet)
	}

	// --- delete + cascade + audit ---
	w = integrationCall(t, http.MethodDelete, "/probes/"+probeID, probeID, "", svc.handleDeleteProbe)
	if w.Code != http.StatusOK {
		t.Fatalf("delete status=%d body=%s", w.Code, w.Body.String())
	}
	w = integrationCall(t, http.MethodDelete, "/probes/"+probeID, probeID, "", svc.handleDeleteProbe)
	if w.Code != http.StatusNotFound {
		t.Fatalf("second delete status=%d body=%s", w.Code, w.Body.String())
	}
	var remaining int
	_ = st.Pool.QueryRow(ctx, `SELECT count(*) FROM config.probe_results WHERE probe_id=$1`, probeID).Scan(&remaining)
	if remaining != 0 {
		t.Errorf("probe_results not cascaded: %d rows remain", remaining)
	}
	var auditActions []string
	rows, err := st.Pool.Query(ctx, `SELECT action FROM audit.audit_events WHERE target_id=$1 ORDER BY seq`, probeID)
	if err != nil {
		t.Fatalf("query audit events: %v", err)
	}
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err == nil {
			auditActions = append(auditActions, a)
		}
	}
	rows.Close()
	wantActions := []string{"PROBE_CREATED", "PROBE_UPDATED", "PROBE_TESTED", "PROBE_DELETED"}
	if strings.Join(auditActions, ",") != strings.Join(wantActions, ",") {
		t.Errorf("audit actions = %v, want %v", auditActions, wantActions)
	}

	// delete the TLS probe too (also verifies cert cascade)
	w = integrationCall(t, http.MethodDelete, "/probes/"+tlsID, tlsID, "", svc.handleDeleteProbe)
	if w.Code != http.StatusOK {
		t.Fatalf("delete tls probe status=%d body=%s", w.Code, w.Body.String())
	}
	_ = st.Pool.QueryRow(ctx, `SELECT count(*) FROM config.certificates WHERE probe_id=$1`, tlsID).Scan(&remaining)
	if remaining != 0 {
		t.Errorf("certificates not cascaded: %d rows remain", remaining)
	}
	createdIDs = nil
}
