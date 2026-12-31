package probes

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestNormalizeIntervalAndTimeout(t *testing.T) {
	intervalCases := []struct {
		in      int
		want    int
		wantErr bool
	}{
		{0, 60, false}, {30, 30, false}, {60, 60, false}, {86400, 86400, false},
		{29, 0, true}, {86401, 0, true}, {-1, 0, true},
	}
	for _, tc := range intervalCases {
		got, err := NormalizeInterval(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("NormalizeInterval(%d): expected error", tc.in)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("NormalizeInterval(%d) = %d, %v; want %d", tc.in, got, err, tc.want)
		}
	}
	timeoutCases := []struct {
		in      int
		want    int
		wantErr bool
	}{
		{0, 5, false}, {1, 1, false}, {10, 10, false},
		{11, 0, true}, {-1, 0, true},
	}
	for _, tc := range timeoutCases {
		got, err := NormalizeTimeout(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("NormalizeTimeout(%d): expected error", tc.in)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("NormalizeTimeout(%d) = %d, %v; want %d", tc.in, got, err, tc.want)
		}
	}
	if ValidateIntervalStrict(0) == nil || ValidateTimeoutStrict(0) == nil {
		t.Fatal("explicit zero interval/timeout must be rejected by strict validators")
	}
	if ValidateIntervalStrict(30) != nil || ValidateTimeoutStrict(10) != nil {
		t.Fatal("boundary values must be accepted")
	}
}

func TestValidateNameAndType(t *testing.T) {
	name, err := ValidateName("  api health  ")
	if err != nil || name != "api health" {
		t.Fatalf("ValidateName trim = %q, %v", name, err)
	}
	if _, err := ValidateName("   "); err == nil {
		t.Fatal("empty name must be rejected")
	}
	if _, err := ValidateName(strings.Repeat("a", 129)); err == nil {
		t.Fatal("name longer than 128 must be rejected")
	}
	if _, err := ValidateName(strings.Repeat("探", 128)); err != nil {
		t.Fatalf("128 runes must be accepted: %v", err)
	}
	if _, err := ValidateName(strings.Repeat("探", 129)); err == nil {
		t.Fatal("129 runes must be rejected")
	}
	if _, err := ValidateName("bad\nname"); err == nil {
		t.Fatal("control characters in name must be rejected")
	}
	for _, typ := range []string{"http", " HTTP ", "tcp", "TLS"} {
		if _, err := NormalizeType(typ); err != nil {
			t.Errorf("NormalizeType(%q): %v", typ, err)
		}
	}
	for _, typ := range []string{"", "dns", "udp"} {
		if _, err := NormalizeType(typ); err == nil {
			t.Errorf("NormalizeType(%q): expected error", typ)
		}
	}
}

func TestParseProbeConfigValidAndNormalized(t *testing.T) {
	rawIn := `{"method":"get","expected_status":[200,204],"keyword":"ok","follow_redirects":true,` +
		`"headers":{"user-agent":"custom/1.0","authorization":"Bearer abc","accept":"application/json"},` +
		`"servername":"Example.COM","domain":"example.com"}`
	cfg, raw, err := ParseProbeConfig(TypeHTTP, json.RawMessage(rawIn))
	if err != nil {
		t.Fatalf("valid http config rejected: %v", err)
	}
	if cfg.Method != "GET" {
		t.Errorf("method = %q, want GET", cfg.Method)
	}
	if cfg.ExpectedStatus == nil || !cfg.ExpectedStatus.Matches(200) || !cfg.ExpectedStatus.Matches(204) || cfg.ExpectedStatus.Matches(201) {
		t.Errorf("expected_status mismatch: %+v", cfg.ExpectedStatus)
	}
	if cfg.Keyword != "ok" || !cfg.FollowRedirects {
		t.Errorf("keyword/follow_redirects not preserved: %+v", cfg)
	}
	if cfg.Headers["User-Agent"] != "custom/1.0" || cfg.Headers["Authorization"] != "Bearer abc" || cfg.Headers["Accept"] != "application/json" {
		t.Errorf("headers not canonicalized: %+v", cfg.Headers)
	}
	if cfg.ServerName != "example.com" || cfg.Domain != "example.com" {
		t.Errorf("servername/domain not normalized: %+v", cfg)
	}
	// Normalized JSON must round-trip cleanly.
	cfg2, raw2, err := ParseProbeConfig(TypeHTTP, raw)
	if err != nil {
		t.Fatalf("normalized config rejected: %v", err)
	}
	if string(raw) != string(raw2) || cfg2.Headers["User-Agent"] != "custom/1.0" {
		t.Errorf("normalized config not stable: %s vs %s", raw, raw2)
	}

	cfg, raw, err = ParseProbeConfig(TypeHTTP, json.RawMessage(`{"expected_status":201}`))
	if err != nil || cfg.ExpectedStatus == nil || !cfg.ExpectedStatus.Matches(201) || cfg.ExpectedStatus.Matches(200) {
		t.Fatalf("expected_status int parse failed: %+v raw=%s err=%v", cfg, raw, err)
	}
	if string(raw) != `{"expected_status":201}` {
		t.Errorf("unexpected normalized raw: %s", raw)
	}

	cfg, raw, err = ParseProbeConfig(TypeHTTP, json.RawMessage(`{"keyword":"`+strings.Repeat("a", 256)+`"}`))
	if err != nil || len(cfg.Keyword) != 256 {
		t.Fatalf("256-byte keyword should be accepted: %v", err)
	}
	_, raw, err = ParseProbeConfig(TypeTLS, json.RawMessage(`{"servername":"api.example.com","domain":"api.example.com"}`))
	if err != nil || !strings.Contains(string(raw), `"servername":"api.example.com"`) {
		t.Fatalf("tls config rejected: %v raw=%s", err, raw)
	}
	if _, raw, err = ParseProbeConfig(TypeTCP, nil); err != nil || string(raw) != "{}" {
		t.Fatalf("empty tcp config should normalize to {}: raw=%s err=%v", raw, err)
	}
	if _, raw, err = ParseProbeConfig(TypeHTTP, json.RawMessage("null")); err != nil || string(raw) != "{}" {
		t.Fatalf("null http config should normalize to {}: raw=%s err=%v", raw, err)
	}
}

func TestParseProbeConfigRejectsInvalid(t *testing.T) {
	bad := []struct {
		name string
		typ  string
		raw  string
	}{
		{"unknown field", TypeHTTP, `{"unknown":1}`},
		{"method POST", TypeHTTP, `{"method":"POST"}`},
		{"method null", TypeHTTP, `{"method":null}`},
		{"status too low", TypeHTTP, `{"expected_status":99}`},
		{"status too high", TypeHTTP, `{"expected_status":600}`},
		{"status array invalid entry", TypeHTTP, `{"expected_status":[200,600]}`},
		{"status empty array", TypeHTTP, `{"expected_status":[]}`},
		{"status string", TypeHTTP, `{"expected_status":"200"}`},
		{"status bool", TypeHTTP, `{"expected_status":true}`},
		{"status float", TypeHTTP, `{"expected_status":200.5}`},
		{"status null", TypeHTTP, `{"expected_status":null}`},
		{"keyword too long", TypeHTTP, `{"keyword":"` + strings.Repeat("a", 257) + `"}`},
		{"keyword non-string", TypeHTTP, `{"keyword":123}`},
		{"follow_redirects non-bool", TypeHTTP, `{"follow_redirects":"true"}`},
		{"header Host", TypeHTTP, `{"headers":{"Host":"evil.example"}}`},
		{"header Connection", TypeHTTP, `{"headers":{"Connection":"close"}}`},
		{"header Cookie", TypeHTTP, `{"headers":{"Cookie":"a=b"}}`},
		{"header Transfer-Encoding", TypeHTTP, `{"headers":{"Transfer-Encoding":"chunked"}}`},
		{"header X-Forwarded-For", TypeHTTP, `{"headers":{"X-Forwarded-For":"1.2.3.4"}}`},
		{"header CRLF value", TypeHTTP, `{"headers":{"User-Agent":"a\r\nX-Evil: y"}}`},
		{"header non-string value", TypeHTTP, `{"headers":{"User-Agent":123}}`},
		{"insecure skip verify", TypeHTTP, `{"insecure_skip_verify":true}`},
		{"servername with scheme", TypeHTTP, `{"servername":"https://example.com"}`},
		{"servername with port", TypeHTTP, `{"servername":"example.com:443"}`},
		{"domain with path", TypeHTTP, `{"domain":"example.com/x"}`},
		{"tls method not allowed", TypeTLS, `{"method":"GET"}`},
		{"tls insecure not allowed", TypeTLS, `{"insecure":true}`},
		{"tcp keyword not allowed", TypeTCP, `{"keyword":"x"}`},
		{"config not object", TypeHTTP, `["not","object"]`},
	}
	for _, tc := range bad {
		if _, _, err := ParseProbeConfig(tc.typ, json.RawMessage(tc.raw)); err == nil {
			t.Errorf("%s: expected rejection for %s", tc.name, tc.raw)
		}
	}
	if AllowedProbeHeader("Host") || AllowedProbeHeader("Connection") || AllowedProbeHeader("Cookie") {
		t.Fatal("dangerous headers must never be whitelisted")
	}
	if !AllowedProbeHeader("User-Agent") || !AllowedProbeHeader("authorization") || !AllowedProbeHeader("x-request-id") {
		t.Fatal("safe headers should be whitelisted case-insensitively")
	}
}

func TestFilterHelpers(t *testing.T) {
	if b, err := ParseEnabledFilter(""); b != nil || err != nil {
		t.Fatalf("empty enabled filter: %v %v", b, err)
	}
	if b, err := ParseEnabledFilter("true"); err != nil || b == nil || !*b {
		t.Fatalf("enabled=true: %v %v", b, err)
	}
	if b, err := ParseEnabledFilter("false"); err != nil || b == nil || *b {
		t.Fatalf("enabled=false: %v %v", b, err)
	}
	for _, bad := range []string{"maybe", "2", "yes"} {
		if _, err := ParseEnabledFilter(bad); err == nil {
			t.Errorf("ParseEnabledFilter(%q): expected error", bad)
		}
	}
	limitCases := []struct {
		raw  string
		def  int
		max  int
		want int
	}{
		{"", 20, 200, 20},
		{"abc", 20, 200, 20},
		{"0", 20, 200, 20},
		{"-5", 20, 200, 20},
		{"5", 20, 200, 5},
		{"200", 20, 200, 200},
		{"999", 20, 200, 200},
		{"", 500, 200, 200},
		{"50", 500, 200, 50},
	}
	for _, tc := range limitCases {
		if got := ParseLimit(tc.raw, tc.def, tc.max); got != tc.want {
			t.Errorf("ParseLimit(%q,%d,%d) = %d, want %d", tc.raw, tc.def, tc.max, got, tc.want)
		}
	}
	if got := EscapeLike(`50%_a\b`); got != `50\%\_a\\b` {
		t.Errorf("EscapeLike = %q", got)
	}
}

func TestCertStatusThresholds(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		offset   time.Duration
		wantDays int
		want     string
	}{
		{-48 * time.Hour, -2, "expired"},
		{-time.Hour, 0, "expired"},
		{12 * time.Hour, 1, "critical"},
		{7 * 24 * time.Hour, 7, "critical"},
		{7*24*time.Hour + time.Hour, 8, "warning"},
		{8 * 24 * time.Hour, 8, "warning"},
		{30 * 24 * time.Hour, 30, "warning"},
		{30*24*time.Hour + time.Hour, 31, "ok"},
		{31 * 24 * time.Hour, 31, "ok"},
	}
	for _, tc := range cases {
		days, status := CertStatus(now.Add(tc.offset), now)
		if days != tc.wantDays || status != tc.want {
			t.Errorf("CertStatus(offset=%v) = (%d,%s), want (%d,%s)", tc.offset, days, status, tc.wantDays, tc.want)
		}
	}
}

func TestNextDueAndTickInterval(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	if !NextDue(nil, 60, now) {
		t.Fatal("probe without any result must be due immediately")
	}
	last := now.Add(-60 * time.Second)
	if !NextDue(&last, 60, now) {
		t.Fatal("probe at exactly interval must be due")
	}
	last = now.Add(-59 * time.Second)
	if NextDue(&last, 60, now) {
		t.Fatal("probe before interval must not be due")
	}
	last = now.Add(-30 * time.Second)
	if NextDue(&last, 10, now) {
		t.Fatal("interval below minimum falls back to 60s and must not be due at 30s")
	}
	last = now.Add(-60 * time.Second)
	if !NextDue(&last, 10, now) {
		t.Fatal("fallback interval 60s must be due at 60s")
	}
	tickCases := []struct {
		in   time.Duration
		want time.Duration
	}{
		{0, 5 * time.Second},
		{-time.Second, 5 * time.Second},
		{100 * time.Millisecond, time.Second},
		{2 * time.Second, 2 * time.Second},
		{5 * time.Second, 5 * time.Second},
		{10 * time.Second, 5 * time.Second},
	}
	for _, tc := range tickCases {
		if got := ProbeTickInterval(tc.in); got != tc.want {
			t.Errorf("ProbeTickInterval(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}
