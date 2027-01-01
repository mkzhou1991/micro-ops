package alerts

import (
	"net/url"
	"testing"
	"time"
)

func TestParseAlertWindow(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	// No filter.
	if key, from, to, msg := parseAlertWindow(url.Values{}, now); key != "" || from != nil || to != nil || msg != "" {
		t.Fatalf("empty window unexpected: %q %v %v %q", key, from, to, msg)
	}
	// Presets.
	for key, dur := range map[string]time.Duration{
		"24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour,
		"90d": 90 * 24 * time.Hour, "180d": 180 * 24 * time.Hour, "365d": 365 * 24 * time.Hour,
	} {
		rk, from, to, msg := parseAlertWindow(url.Values{"range": {key}}, now)
		if msg != "" || rk != key || from == nil || to == nil || !to.Equal(now) || !from.Equal(now.Add(-dur)) {
			t.Errorf("range %s: rk=%q from=%v to=%v msg=%q", key, rk, from, to, msg)
		}
	}
	// Invalid preset.
	if _, _, _, msg := parseAlertWindow(url.Values{"range": {"2h"}}, now); msg == "" {
		t.Fatal("invalid range should be rejected")
	}
	// Custom RFC3339 with default to=now; 90 days earlier must work.
	from := now.Add(-90 * 24 * time.Hour).Format(time.RFC3339)
	rk, f, to, msg := parseAlertWindow(url.Values{"from": {from}}, now)
	if msg != "" || rk != "custom" || f == nil || to == nil || !to.Equal(now) || !f.Equal(now.Add(-90*24*time.Hour)) {
		t.Fatalf("custom RFC3339: rk=%q f=%v to=%v msg=%q", rk, f, to, msg)
	}
	// Custom unix seconds.
	rk, f, to, msg = parseAlertWindow(url.Values{"from": {"1798761600"}, "to": {"1798848000"}}, now)
	if msg != "" || rk != "custom" || f.Unix() != 1798761600 || to.Unix() != 1798848000 {
		t.Fatalf("custom unix: rk=%q f=%v to=%v msg=%q", rk, f, to, msg)
	}
	// Invalid cases.
	bad := []url.Values{
		{"to": {"2026-12-31T00:00:00Z"}},
		{"from": {"bad-time"}},
		{"from": {"2027-01-02T00:00:00Z"}, "to": {"2027-01-01T00:00:00Z"}},
		{"from": {"2027-01-01T00:00:00Z"}, "to": {"bad"}},
	}
	for i, q := range bad {
		if _, _, _, msg := parseAlertWindow(q, now); msg == "" {
			t.Errorf("bad case %d should fail", i)
		}
	}
}
