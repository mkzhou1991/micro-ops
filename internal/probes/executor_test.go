package probes

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newTestProbe(typ, target, cfg string) Probe {
	if strings.TrimSpace(cfg) == "" {
		cfg = "{}"
	}
	return Probe{
		ID: "probe_test", Name: "test", Type: typ, Target: target,
		IntervalSeconds: 60, TimeoutSeconds: 5, ConfigRaw: json.RawMessage(cfg), Enabled: true,
	}
}

func runProbeNow(typ, target, cfg string, opts ExecOptions) Result {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return executeProbe(context.Background(), newTestProbe(typ, target, cfg), opts)
}

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func TestHTTPProbeExecution(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("hello microops world"))
	})
	mux.HandleFunc("/json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"msg":"needle-42"}`))
	})
	mux.HandleFunc("/binary", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte("needle-42"))
	})
	mux.HandleFunc("/500", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("internal failure"))
	})
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/ok", http.StatusFound)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	cases := []struct {
		name        string
		path        string
		cfg         string
		wantSuccess bool
		wantStatus  int
		wantMsg     string
	}{
		{"default 200", "/ok", `{}`, true, 200, "HTTP 200"},
		{"expected status and keyword", "/ok", `{"expected_status":[200,201],"keyword":"microops"}`, true, 200, "关键字"},
		{"keyword missing", "/ok", `{"keyword":"definitely-absent"}`, false, 200, "关键字"},
		{"json keyword", "/json", `{"keyword":"needle-42"}`, true, 200, "关键字"},
		{"binary keyword skipped", "/binary", `{"keyword":"needle-42"}`, false, 200, "非文本"},
		{"500 default fails", "/500", `{}`, false, 500, "不符合期望"},
		{"500 expected succeeds", "/500", `{"expected_status":500}`, true, 500, ""},
		{"status list mismatch", "/ok", `{"expected_status":[201,202]}`, false, 200, "不符合期望"},
		{"redirect not followed by default", "/redirect", `{}`, true, 302, "HTTP 302"},
		{"redirect followed when enabled", "/redirect", `{"follow_redirects":true}`, true, 200, "HTTP 200"},
		{"head method", "/ok", `{"method":"HEAD"}`, true, 200, "HTTP 200"},
	}
	opts := ExecOptions{Allowed: mustAllowed(t, "127.0.0.1")}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := runProbeNow(TypeHTTP, ts.URL+tc.path, tc.cfg, opts)
			if res.Success != tc.wantSuccess {
				t.Fatalf("success = %v, want %v (message=%q)", res.Success, tc.wantSuccess, res.Message)
			}
			if res.StatusCode == nil || *res.StatusCode != tc.wantStatus {
				t.Fatalf("status_code = %v, want %d", res.StatusCode, tc.wantStatus)
			}
			if tc.wantMsg != "" && !strings.Contains(res.Message, tc.wantMsg) {
				t.Errorf("message %q does not contain %q", res.Message, tc.wantMsg)
			}
			if res.CheckedAt.IsZero() || res.CheckedAt.Location() != time.UTC {
				t.Errorf("checked_at must be non-zero UTC: %v", res.CheckedAt)
			}
			if res.LatencyMS < 0 {
				t.Errorf("latency must be non-negative: %v", res.LatencyMS)
			}
			if strings.Contains(res.Message, "hello microops world") || strings.Contains(res.Message, "internal failure") {
				t.Errorf("response body must never leak into message: %q", res.Message)
			}
		})
	}
}

func TestHTTPProbeHeadersAndRejectedHeaderConfig(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/check", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") == "custom-ua/2.0" &&
			r.Header.Get("X-Request-Id") == "req-123" &&
			r.Header.Get("Accept") == "text/plain" &&
			r.Header.Get("Authorization") == "Bearer test-token" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
	})
	mux.HandleFunc("/default-ua", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") == UserAgent {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	opts := ExecOptions{Allowed: mustAllowed(t, "127.0.0.1")}

	res := runProbeNow(TypeHTTP, ts.URL+"/default-ua", `{}`, opts)
	if !res.Success {
		t.Fatalf("default User-Agent should be %q: %s", UserAgent, res.Message)
	}
	cfg := `{"headers":{"user-agent":"custom-ua/2.0","x-request-id":"req-123","accept":"text/plain","authorization":"Bearer test-token"}}`
	res = runProbeNow(TypeHTTP, ts.URL+"/check", cfg, opts)
	if !res.Success {
		t.Fatalf("allowlisted headers were not applied: %s", res.Message)
	}
	// A tampered config in the DB must still be rejected at execution time.
	res = runProbeNow(TypeHTTP, ts.URL+"/default-ua", `{"headers":{"Host":"evil.example"}}`, opts)
	if res.Success || !strings.Contains(res.Message, "配置无效") {
		t.Fatalf("Host header must be rejected at execution: success=%v message=%q", res.Success, res.Message)
	}
	res = runProbeNow(TypeHTTP, ts.URL+"/default-ua", `{"headers":{"Connection":"close"}}`, opts)
	if res.Success || !strings.Contains(res.Message, "配置无效") {
		t.Fatalf("Connection header must be rejected at execution: success=%v message=%q", res.Success, res.Message)
	}
}

func TestHTTPProbeRedirectGuard(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("127.0.0.2 loopback listener unavailable: %v", err)
	}
	var privateReached atomic.Bool
	privateSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		privateReached.Store(true)
		_, _ = w.Write([]byte("private secret"))
	})}
	go func() { _ = privateSrv.Serve(ln) }()
	defer privateSrv.Close()
	privateURL := "http://" + ln.Addr().String() + "/secret"

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/to-private":
			http.Redirect(w, r, privateURL, http.StatusFound)
		case "/to-metadata":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer redirector.Close()

	onlyLoopback := ExecOptions{Allowed: mustAllowed(t, "127.0.0.1")}
	res := runProbeNow(TypeHTTP, redirector.URL+"/to-private", `{"follow_redirects":true}`, onlyLoopback)
	if res.Success {
		t.Fatalf("redirect to 127.0.0.2 must be blocked, got success status=%v msg=%q", res.StatusCode, res.Message)
	}
	if privateReached.Load() {
		t.Fatal("blocked redirect target was actually reached")
	}
	if !strings.Contains(res.Message, "blocked") && !strings.Contains(res.Message, "127.0.0.2") {
		t.Errorf("unexpected redirect block message: %q", res.Message)
	}

	// Default (follow_redirects=false) must not follow at all and succeeds on 302.
	res = runProbeNow(TypeHTTP, redirector.URL+"/to-private", `{}`, onlyLoopback)
	if !res.Success || res.StatusCode == nil || *res.StatusCode != 302 {
		t.Fatalf("redirect should not be followed by default: success=%v status=%v msg=%q", res.Success, res.StatusCode, res.Message)
	}
	if privateReached.Load() {
		t.Fatal("redirect target reached despite follow_redirects=false")
	}

	res = runProbeNow(TypeHTTP, redirector.URL+"/to-metadata", `{"follow_redirects":true}`, onlyLoopback)
	if res.Success {
		t.Fatalf("redirect to metadata endpoint must be blocked: %q", res.Message)
	}

	// When the redirect target is explicitly allowlisted, following is allowed.
	both := ExecOptions{Allowed: mustAllowed(t, "127.0.0.1", "127.0.0.2")}
	res = runProbeNow(TypeHTTP, redirector.URL+"/to-private", `{"follow_redirects":true}`, both)
	if !res.Success || res.StatusCode == nil || *res.StatusCode != 200 {
		t.Fatalf("allowlisted redirect target should succeed: success=%v status=%v msg=%q", res.Success, res.StatusCode, res.Message)
	}
	if !privateReached.Load() {
		t.Fatal("allowlisted redirect target should have been reached")
	}
}

func TestHTTPProbeRevalidatesTargetOnEveryRun(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer ts.Close()

	res := runProbeNow(TypeHTTP, ts.URL, `{}`, ExecOptions{})
	if res.Success {
		t.Fatal("loopback target must be blocked when allowlist is empty")
	}
	if !strings.Contains(res.Message, "目标校验失败") && !strings.Contains(res.Message, "blocked") {
		t.Errorf("unexpected SSRF block message: %q", res.Message)
	}
	if res.StatusCode != nil {
		t.Errorf("status_code should be nil when request never completes: %v", *res.StatusCode)
	}
	res = runProbeNow(TypeHTTP, ts.URL, `{}`, ExecOptions{Allowed: mustAllowed(t, "127.0.0.1")})
	if !res.Success {
		t.Fatalf("allowlisted target should succeed: %s", res.Message)
	}
}

func TestTCPProbe(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	addr := ln.Addr().String()
	opts := ExecOptions{Allowed: mustAllowed(t, "127.0.0.1")}

	res := runProbeNow(TypeTCP, addr, `{}`, opts)
	if !res.Success || res.Message != "TCP 连接成功" {
		t.Fatalf("tcp connect failed: success=%v msg=%q", res.Success, res.Message)
	}
	if res.StatusCode != nil || res.Cert != nil || res.CertFingerprint != "" {
		t.Fatalf("tcp probe should not report status/cert: %+v", res)
	}
	res = runProbeNow(TypeTCP, "tcp://"+addr, `{}`, opts)
	if !res.Success {
		t.Fatalf("tcp:// scheme target failed: %s", res.Message)
	}
	// Without allowlist the loopback target is blocked before dialing.
	res = runProbeNow(TypeTCP, addr, `{}`, ExecOptions{})
	if res.Success || (!strings.Contains(res.Message, "目标校验失败") && !strings.Contains(res.Message, "blocked")) {
		t.Fatalf("tcp target should be SSRF-blocked without allowlist: %+v", res)
	}
	// Closed port -> connection failure result (not an API error).
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := ln2.Addr().String()
	_ = ln2.Close()
	res = runProbeNow(TypeTCP, closedAddr, `{}`, opts)
	if res.Success || !strings.Contains(res.Message, "TCP 连接失败") {
		t.Fatalf("closed tcp port should fail: success=%v msg=%q", res.Success, res.Message)
	}
	// Invalid config is rejected at execution time as well.
	res = runProbeNow(TypeTCP, addr, `{"keyword":"x"}`, opts)
	if res.Success || !strings.Contains(res.Message, "配置无效") {
		t.Fatalf("tcp config with keyword must be invalid: success=%v msg=%q", res.Success, res.Message)
	}
	res = runProbeNow(TypeTCP, addr, `{"insecure":true}`, opts)
	if res.Success || !strings.Contains(res.Message, "配置无效") {
		t.Fatalf("insecure option must be invalid: success=%v msg=%q", res.Success, res.Message)
	}
}

func TestTLSProbeSelfSigned(t *testing.T) {
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.StartTLS()
	defer ts.Close()
	cert := ts.Certificate()
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	addr := ts.Listener.Addr().String()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(portStr)
	allowed := mustAllowed(t, "127.0.0.1")

	res := runProbeNow(TypeTLS, addr, `{}`, ExecOptions{Allowed: allowed, RootCAs: roots})
	if !res.Success {
		t.Fatalf("tls probe with test root CAs failed: %s", res.Message)
	}
	wantFP := sha256Hex(cert.Raw)
	if res.Cert == nil {
		t.Fatal("tls probe must capture certificate info")
	}
	if res.CertFingerprint != wantFP || res.Cert.Fingerprint != wantFP {
		t.Errorf("fingerprint = %q / %q, want %q", res.CertFingerprint, res.Cert.Fingerprint, wantFP)
	}
	if res.CertNotAfter == nil || !res.CertNotAfter.Equal(cert.NotAfter) {
		t.Errorf("cert_not_after = %v, want %v", res.CertNotAfter, cert.NotAfter)
	}
	if res.Cert.Domain != host || res.Cert.Port != port {
		t.Errorf("cert domain/port = %s:%d, want %s:%d", res.Cert.Domain, res.Cert.Port, host, port)
	}
	if res.Cert.Issuer != cert.Issuer.String() {
		t.Errorf("issuer = %q, want %q", res.Cert.Issuer, cert.Issuer.String())
	}
	if !res.Cert.NotBefore.Equal(cert.NotBefore) || !res.Cert.NotAfter.Equal(cert.NotAfter) {
		t.Errorf("cert validity mismatch: %+v", res.Cert)
	}
	if res.StatusCode != nil {
		t.Errorf("tls probe status_code should be nil, got %v", *res.StatusCode)
	}

	// Production default root pool must reject the self-signed certificate.
	resNoRoots := runProbeNow(TypeTLS, addr, `{}`, ExecOptions{Allowed: allowed})
	if resNoRoots.Success {
		t.Fatal("self-signed certificate must fail verification without injected roots")
	}
	if !strings.Contains(resNoRoots.Message, "TLS 握手失败") {
		t.Errorf("unexpected failure message: %q", resNoRoots.Message)
	}

	// "insecure"/"skip verify" style options can never be enabled through config.
	for _, badCfg := range []string{`{"insecure":true}`, `{"insecure_skip_verify":true}`, `{"skip_verify":true}`} {
		resBad := runProbeNow(TypeTLS, addr, badCfg, ExecOptions{Allowed: allowed, RootCAs: roots})
		if resBad.Success || !strings.Contains(resBad.Message, "配置无效") {
			t.Errorf("config %s must be rejected: success=%v msg=%q", badCfg, resBad.Success, resBad.Message)
		}
	}

	// SNI/domain override via config, using a name present in the test cert.
	if len(cert.DNSNames) > 0 {
		sni := cert.DNSNames[0]
		cfg := fmt.Sprintf(`{"servername":%q}`, sni)
		resSNI := runProbeNow(TypeTLS, addr, cfg, ExecOptions{Allowed: allowed, RootCAs: roots})
		if !resSNI.Success {
			t.Fatalf("tls probe with servername %q failed: %s", sni, resSNI.Message)
		}
		if resSNI.Cert == nil || resSNI.Cert.Domain != sni {
			t.Errorf("cert domain with servername override = %+v, want %q", resSNI.Cert, sni)
		}
	}
}

func TestHTTPSProbeExtractsCertificate(t *testing.T) {
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("secure microops"))
	}))
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.StartTLS()
	defer ts.Close()
	cert := ts.Certificate()
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	allowed := mustAllowed(t, "127.0.0.1")
	_, portStr, _ := net.SplitHostPort(ts.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	res := runProbeNow(TypeHTTP, ts.URL, `{"keyword":"microops"}`, ExecOptions{Allowed: allowed, RootCAs: roots})
	if !res.Success {
		t.Fatalf("https probe failed: %s", res.Message)
	}
	if res.StatusCode == nil || *res.StatusCode != 200 {
		t.Fatalf("https status_code = %v", res.StatusCode)
	}
	if res.Cert == nil {
		t.Fatal("https probe must extract the leaf certificate")
	}
	wantFP := sha256Hex(cert.Raw)
	if res.CertFingerprint != wantFP || res.Cert.Fingerprint != wantFP {
		t.Errorf("fingerprint = %q, want %q", res.CertFingerprint, wantFP)
	}
	if res.Cert.NotAfter.UTC() != cert.NotAfter.UTC() {
		t.Errorf("not_after = %v, want %v", res.Cert.NotAfter, cert.NotAfter)
	}
	if res.Cert.Domain != "127.0.0.1" || res.Cert.Port != port {
		t.Errorf("cert domain/port = %s:%d, want 127.0.0.1:%d", res.Cert.Domain, res.Cert.Port, port)
	}
	if res.CertNotAfter == nil || !res.CertNotAfter.Equal(cert.NotAfter) || res.CertFingerprint == "" {
		t.Errorf("result cert fields not populated: %+v", res)
	}

	// System roots (nil) must reject the self-signed test certificate.
	resNoRoots := runProbeNow(TypeHTTP, ts.URL, `{}`, ExecOptions{Allowed: allowed})
	if resNoRoots.Success {
		t.Fatal("https probe must verify certificates by default")
	}
	if !strings.Contains(resNoRoots.Message, "请求失败") {
		t.Errorf("unexpected https verification failure message: %q", resNoRoots.Message)
	}

	// HTTPS with SNI override.
	if len(cert.DNSNames) > 0 {
		sni := cert.DNSNames[0]
		cfg := fmt.Sprintf(`{"servername":%q}`, sni)
		resSNI := runProbeNow(TypeHTTP, ts.URL, cfg, ExecOptions{Allowed: allowed, RootCAs: roots})
		if !resSNI.Success {
			t.Fatalf("https probe with servername %q failed: %s", sni, resSNI.Message)
		}
		if resSNI.Cert == nil || resSNI.Cert.Domain != sni {
			t.Errorf("cert domain with servername override = %+v, want %q", resSNI.Cert, sni)
		}
	}
}

func TestHTTPProbeTimeout(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
			return
		case <-time.After(3 * time.Second):
			_, _ = w.Write([]byte("too late"))
		}
	}))
	defer ts.Close()
	p := newTestProbe(TypeHTTP, ts.URL, `{}`)
	p.TimeoutSeconds = 1
	start := time.Now()
	res := executeProbe(context.Background(), p, ExecOptions{Allowed: mustAllowed(t, "127.0.0.1")})
	elapsed := time.Since(start)
	if res.Success {
		t.Fatal("slow server must time out")
	}
	if elapsed > 2500*time.Millisecond {
		t.Fatalf("timeout not enforced: took %v", elapsed)
	}
	if res.LatencyMS < 800 {
		t.Errorf("latency = %v ms, expected around 1000ms", res.LatencyMS)
	}
	if !strings.Contains(res.Message, "请求失败") {
		t.Errorf("unexpected timeout message: %q", res.Message)
	}
}
