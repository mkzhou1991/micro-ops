package probes

import (
	"context"
	"net"
	"testing"

	"github.com/mkzhou1991/micro-ops/internal/netguard"
)

func mustAllowed(t *testing.T, cidrs ...string) []*net.IPNet {
	t.Helper()
	allowed, err := netguard.ParseAllowlist(cidrs)
	if err != nil {
		t.Fatalf("ParseAllowlist(%v): %v", cidrs, err)
	}
	return allowed
}

func TestValidateProbeTargetBlocksSSRFMatrix(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name   string
		typ    string
		target string
	}{
		{"metadata", TypeHTTP, "http://169.254.169.254/latest/meta-data/"},
		{"metadata tcp", TypeTCP, "169.254.169.254:80"},
		{"loopback v4", TypeHTTP, "http://127.0.0.1/"},
		{"loopback v4 port", TypeHTTP, "http://127.0.0.1:8080/healthz"},
		{"loopback v6", TypeHTTP, "http://[::1]/"},
		{"localhost", TypeHTTP, "http://localhost/"},
		{"localhost port", TypeHTTP, "http://localhost:8080/healthz"},
		{"private 10", TypeHTTP, "http://10.0.0.5/metrics"},
		{"private 172.16", TypeHTTP, "http://172.16.0.1/"},
		{"private 192.168", TypeHTTP, "http://192.168.1.1/"},
		{"link local v6", TypeHTTP, "http://[fe80::1]/"},
		{"cgnat 100.64", TypeHTTP, "http://100.64.0.1/"},
		{"unspecified", TypeHTTP, "http://0.0.0.0/"},
		{"userinfo http", TypeHTTP, "http://user:pass@93.184.216.34/"},
		{"userinfo only", TypeHTTP, "http://user@93.184.216.34/"},
		{"port zero http", TypeHTTP, "http://93.184.216.34:0/"},
		{"port too large http", TypeHTTP, "http://93.184.216.34:70000/"},
		{"file scheme", TypeHTTP, "file:///etc/passwd"},
		{"gopher scheme", TypeHTTP, "gopher://127.0.0.1:6379/_INFO"},
		{"ftp scheme", TypeHTTP, "ftp://93.184.216.34/file"},
		{"tcp scheme for http type", TypeHTTP, "tcp://127.0.0.1:6379"},
		{"empty target", TypeHTTP, ""},
		{"missing host", TypeHTTP, "http:///path"},
		{"tcp loopback v4", TypeTCP, "127.0.0.1:80"},
		{"tcp loopback v6", TypeTCP, "[::1]:80"},
		{"tcp private 10", TypeTCP, "10.0.0.1:22"},
		{"tcp private 172", TypeTCP, "172.16.5.5:443"},
		{"tcp private 192", TypeTCP, "192.168.1.10:80"},
		{"tcp cgnat", TypeTCP, "100.64.0.1:80"},
		{"tcp link local", TypeTCP, "[fe80::1]:80"},
		{"tcp scheme loopback", TypeTCP, "tcp://127.0.0.1:80"},
		{"tcp scheme tls", TypeTCP, "tls://127.0.0.1:443"},
		{"tcp wrong http scheme", TypeTCP, "http://127.0.0.1:80"},
		{"tcp port zero", TypeTCP, "127.0.0.1:0"},
		{"tcp port too large", TypeTCP, "127.0.0.1:70000"},
		{"tcp userinfo", TypeTCP, "user:pass@127.0.0.1:80"},
		{"tcp scheme userinfo", TypeTCP, "tcp://user:pass@127.0.0.1:80"},
		{"tcp missing port", TypeTCP, "127.0.0.1"},
		{"tcp path not allowed", TypeTCP, "tcp://127.0.0.1:80/path"},
		{"tls loopback", TypeTLS, "127.0.0.1:443"},
		{"tls v6 loopback", TypeTLS, "tls://[::1]:443"},
		{"tls wrong scheme", TypeTLS, "tcp://93.184.216.34:443"},
		{"tls missing port", TypeTLS, "93.184.216.34"},
	}
	for _, tc := range cases {
		if _, err := ValidateProbeTarget(ctx, tc.typ, tc.target, nil); err == nil {
			t.Errorf("%s: expected SSRF rejection for type=%s target=%q", tc.name, tc.typ, tc.target)
		}
	}
}

func TestValidateProbeTargetAllowlistIsExplicit(t *testing.T) {
	ctx := context.Background()
	allowed := mustAllowed(t, "127.0.0.1")

	rt, err := ValidateProbeTarget(ctx, TypeHTTP, "http://127.0.0.1:8080/healthz?x=1", allowed)
	if err != nil {
		t.Fatalf("allowlisted loopback should be permitted: %v", err)
	}
	if rt.Host != "127.0.0.1" || rt.Port != 8080 || rt.Scheme != "http" {
		t.Errorf("unexpected resolved target: %+v", rt)
	}
	if len(rt.IPs) != 1 || !rt.IPs[0].Equal(net.ParseIP("127.0.0.1")) {
		t.Errorf("unexpected resolved IPs: %v", rt.IPs)
	}

	// 127.0.0.2 is loopback but NOT in the explicit allowlist.
	if _, err := ValidateProbeTarget(ctx, TypeHTTP, "http://127.0.0.2:8080/", allowed); err == nil {
		t.Fatal("loopback address outside the allowlist must stay blocked")
	}
	if _, err := ValidateProbeTarget(ctx, TypeHTTP, "http://10.0.0.1/", allowed); err == nil {
		t.Fatal("private address outside the allowlist must stay blocked")
	}
	if _, err := ValidateProbeTarget(ctx, TypeTCP, "127.0.0.1:6379", allowed); err != nil {
		t.Fatalf("allowlisted tcp target should be permitted: %v", err)
	}
	rt, err = ValidateProbeTarget(ctx, TypeTCP, "tcp://127.0.0.1:6379", allowed)
	if err != nil || rt.Canonical != "127.0.0.1:6379" {
		t.Fatalf("tcp target canonicalization = %+v, err=%v", rt, err)
	}
	rt, err = ValidateProbeTarget(ctx, TypeTLS, "tls://127.0.0.1:8443", allowed)
	if err != nil || rt.Canonical != "127.0.0.1:8443" || rt.Port != 8443 {
		t.Fatalf("tls target canonicalization = %+v, err=%v", rt, err)
	}
	rt, err = ValidateProbeTarget(ctx, TypeTLS, "127.0.0.1:8443", allowed)
	if err != nil || rt.Canonical != "127.0.0.1:8443" {
		t.Fatalf("tls host:port canonicalization = %+v, err=%v", rt, err)
	}
	// https default port resolution
	rt, err = ValidateProbeTarget(ctx, TypeHTTP, "https://127.0.0.1/", allowed)
	if err != nil || rt.Port != 443 || rt.PortStr != "443" {
		t.Fatalf("https default port = %+v, err=%v", rt, err)
	}
	// scheme must match the declared probe type
	if _, err := ValidateProbeTarget(ctx, TypeTLS, "tcp://127.0.0.1:443", allowed); err == nil {
		t.Fatal("tcp:// scheme under type=tls must be rejected")
	}
	if _, err := ValidateProbeTarget(ctx, TypeTCP, "tls://127.0.0.1:443", allowed); err == nil {
		t.Fatal("tls:// scheme under type=tcp must be rejected")
	}
	// userinfo is rejected even with a matching scheme
	if _, err := ValidateProbeTarget(ctx, TypeTCP, "tcp://user:pass@127.0.0.1:22", allowed); err == nil {
		t.Fatal("userinfo must be rejected")
	}
}

func TestAllowlistParsingFailureMeansEmpty(t *testing.T) {
	if _, err := netguard.ParseAllowlist([]string{"not-a-cidr"}); err == nil {
		t.Fatal("invalid allowlist must report an error")
	}
}
