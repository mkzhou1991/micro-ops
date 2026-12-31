package dashboard

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/agentproxy"
)

func TestCAInfoFromPEM(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	notAfter := time.Date(2036, 5, 6, 7, 8, 9, 0, time.UTC)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "MicroOps Test CA"},
		NotBefore:             notAfter.AddDate(-10, 0, 0),
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	fp, na := caInfoFromPEM(pemBytes)
	sum := sha256.Sum256(der)
	if want := hex.EncodeToString(sum[:]); fp != want {
		t.Fatalf("fingerprint = %q, want sha256(DER) %q", fp, want)
	}
	if na == nil || !na.Equal(notAfter) {
		t.Fatalf("not_after = %v, want %v", na, notAfter)
	}

	if fp, na := caInfoFromPEM([]byte("not a pem")); fp != "" || na != nil {
		t.Fatalf("invalid PEM = %q, %v; want empty", fp, na)
	}
	// A valid PEM block that is not a certificate still yields its DER hash.
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not-a-cert")})
	sum = sha256.Sum256([]byte("not-a-cert"))
	fp, na = caInfoFromPEM(block)
	if fp != hex.EncodeToString(sum[:]) || na != nil {
		t.Fatalf("non-cert PEM = %q, %v", fp, na)
	}
}

func TestParseLogQuery(t *testing.T) {
	q, err := parseLogQuery("", "", "", "")
	if err != nil || q.Source != "system" || q.Lines != 100 || q.Unit != "" || q.ContainerID != "" {
		t.Fatalf("defaults = %+v, err=%v", q, err)
	}
	q, err = parseLogQuery("service", "nginx.service", "", "500")
	if err != nil || q.Source != "service" || q.Unit != "nginx.service" || q.Lines != 500 {
		t.Fatalf("service query = %+v, err=%v", q, err)
	}
	q, err = parseLogQuery("container", "", "abcdef012345", "1")
	if err != nil || q.Source != "container" || q.ContainerID != "abcdef012345" || q.Lines != 1 {
		t.Fatalf("container query = %+v, err=%v", q, err)
	}
	args := q.helperArgs()
	if args["source"] != "container" || args["container_id"] != "abcdef012345" || args["lines"] != 1 || args["unit"] != "" {
		t.Fatalf("helperArgs = %#v", args)
	}

	bad := []struct {
		source, unit, container, lines string
	}{
		{"bogus", "", "", ""},
		{"system", "", "", "0"},
		{"system", "", "", "501"},
		{"system", "", "", "-1"},
		{"system", "", "", "abc"},
		{"system", "bad unit", "", ""},
		{"service", "unit;rm -rf /", "", ""},
		{"container", "", "", ""},
		{"container", "", "XYZ", ""},
		{"container", "", "abc", ""},
	}
	for _, tc := range bad {
		if got, err := parseLogQuery(tc.source, tc.unit, tc.container, tc.lines); err == nil {
			t.Fatalf("parseLogQuery(%q,%q,%q,%q) = %+v, want error", tc.source, tc.unit, tc.container, tc.lines, got)
		}
	}
}

func TestWriteHelperErrorMapping(t *testing.T) {
	cases := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
	}{
		{"remote code preserved", &agentproxy.RemoteError{Code: "logs_unavailable", Message: "journalctl failed"}, http.StatusServiceUnavailable, "logs_unavailable"},
		{"remote empty code", &agentproxy.RemoteError{Message: "boom"}, http.StatusServiceUnavailable, "helper_unavailable"},
		{"offline", agentproxy.ErrHostOffline, http.StatusConflict, "host_offline"},
		{"pending", agentproxy.ErrHostPending, http.StatusConflict, "host_offline"},
		{"timeout", context.DeadlineExceeded, http.StatusServiceUnavailable, "helper_timeout"},
		{"other", errors.New("transport down"), http.StatusServiceUnavailable, "helper_unavailable"},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/hosts/h_1/logs", nil)
		writeHelperError(rec, req, tc.err)
		if rec.Code != tc.wantStatus {
			t.Fatalf("%s: status = %d, want %d", tc.name, rec.Code, tc.wantStatus)
		}
		var body struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s: invalid JSON error body: %v (%s)", tc.name, err, rec.Body.String())
		}
		if body.Error.Code != tc.wantCode {
			t.Fatalf("%s: code = %q, want %q", tc.name, body.Error.Code, tc.wantCode)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("%s: content type = %q", tc.name, ct)
		}
	}
}

func TestSplitLogLines(t *testing.T) {
	got := splitLogLines("line one\r\n\r\n  line two  \n   \nline three\r\n")
	want := []string{"line one", "  line two  ", "line three"}
	if len(got) != len(want) {
		t.Fatalf("splitLogLines = %#v, want %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("splitLogLines = %#v, want %#v", got, want)
		}
	}
	if empty := splitLogLines("  \n\r\n"); empty == nil || len(empty) != 0 {
		t.Fatalf("splitLogLines(blank) = %#v, want non-nil empty slice", empty)
	}
}

func TestMetricKeyGeneration(t *testing.T) {
	// Direct selector for gauges.
	q, def, err := buildHostMetricQuery("cpu_percent", "h_abc-123")
	if err != nil || q != `micromgr_cpu_usage_percent{host_id="h_abc-123"}` || def.Unit != "%" {
		t.Fatalf("cpu query = %q def=%+v err=%v", q, def, err)
	}
	q, _, err = buildHostMetricQuery("disk_percent", "h1")
	if err != nil || q != `micromgr_filesystem_used_percent{host_id="h1"}` {
		t.Fatalf("disk query = %q err=%v", q, err)
	}
	q, _, err = buildHostMetricQuery("inode_percent", "h1")
	if err != nil || !strings.Contains(q, "micromgr_filesystem_inode_used_percent") || strings.HasPrefix(q, "sum(") {
		t.Fatalf("inode query = %q err=%v", q, err)
	}
	q, _, err = buildHostMetricQuery("tcp_connections", "h1")
	if err != nil || q != `micromgr_tcp_connections{host_id="h1"}` {
		t.Fatalf("tcp query = %q err=%v", q, err)
	}
	q, _, err = buildHostMetricQuery("uptime_seconds", "h1")
	if err != nil || q != `micromgr_uptime_seconds{host_id="h1"}` {
		t.Fatalf("uptime query = %q err=%v", q, err)
	}
	for _, key := range []string{"net_rx_bps", "net_tx_bps", "net_rx_pps", "net_tx_pps", "net_rx_errors", "net_tx_errors"} {
		q, _, err := buildHostMetricQuery(key, "h1")
		if err != nil || !strings.HasPrefix(q, "sum(") || !strings.HasSuffix(q, `{host_id="h1"})`) {
			t.Fatalf("%s query = %q err=%v", key, q, err)
		}
	}
}

func TestBuildHostMetricQueryRejectsInjectionAndUnknown(t *testing.T) {
	for _, id := range []string{`h1"} or up`, `h1",host_id=~".*`, `h1}`, `h1)`, `../h1`, ``, `h 1`, `h1|h2`} {
		if q, _, err := buildHostMetricQuery("cpu_percent", id); !errors.Is(err, errHostIDInvalid) || q != "" {
			t.Fatalf("host id %q: query=%q err=%v, want errHostIDInvalid", id, q, err)
		}
	}
	for _, key := range []string{"", "cpu", "micromgr_cpu_usage_percent", "up", "cpu_percent) or vector(1)"} {
		if q, _, err := buildHostMetricQuery(key, "h1"); !errors.Is(err, errUnknownMetric) || q != "" {
			t.Fatalf("metric key %q: query=%q err=%v, want errUnknownMetric", key, q, err)
		}
	}
}

func TestParseMetricKeys(t *testing.T) {
	keys, err := parseMetricKeys(nil)
	if err != nil || len(keys) != 5 || keys[0] != "cpu_percent" || keys[4] != "net_tx_bps" {
		t.Fatalf("default keys = %v err=%v", keys, err)
	}
	keys, err = parseMetricKeys([]string{"cpu_percent, memory_percent", "cpu_percent", "", "net_rx_bps"})
	if err != nil {
		t.Fatalf("parseMetricKeys error: %v", err)
	}
	want := []string{"cpu_percent", "memory_percent", "net_rx_bps"}
	if len(keys) != len(want) {
		t.Fatalf("keys = %v, want %v", keys, want)
	}
	for i := range want {
		if keys[i] != want[i] {
			t.Fatalf("keys = %v, want %v", keys, want)
		}
	}
	if _, err := parseMetricKeys([]string{"cpu_percent,up"}); !errors.Is(err, errUnknownMetric) {
		t.Fatalf("unknown key error = %v, want errUnknownMetric", err)
	}
	if _, err := parseMetricKeys([]string{"micromgr_cpu_usage_percent"}); !errors.Is(err, errUnknownMetric) {
		t.Fatalf("raw metric name must not be accepted as a key: %v", err)
	}
}

func TestSeriesHelpers(t *testing.T) {
	labels := cleanSeriesLabels(map[string]string{
		"__name__": "micromgr_filesystem_used_percent", "host_id": "h1", "host_name": "web-01",
		"instance": "web-01", "mountpoint": "/", "device": "/dev/sda1",
	})
	if len(labels) != 2 || labels["mountpoint"] != "/" || labels["device"] != "/dev/sda1" {
		t.Fatalf("cleanSeriesLabels = %v", labels)
	}
	if key := seriesKey("disk_percent", labels); key != "disk_percent{device=/dev/sda1,mountpoint=/}" {
		t.Fatalf("seriesKey = %q", key)
	}
	if key := seriesKey("cpu_percent", map[string]string{}); key != "cpu_percent" {
		t.Fatalf("seriesKey(empty) = %q", key)
	}
	if labels := cleanSeriesLabels(nil); labels == nil || len(labels) != 0 {
		t.Fatalf("cleanSeriesLabels(nil) must be a non-nil empty map")
	}
}
