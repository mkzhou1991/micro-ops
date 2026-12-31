package dashboard

import (
	"reflect"
	"testing"

	"github.com/mkzhou1991/micro-ops/internal/auth"
)

func TestFilterAttention(t *testing.T) {
	risky1 := map[string]any{"id": "h1", "risk_score": 9, "risk_reasons": []string{"离线"}}
	safe := map[string]any{"id": "h_safe", "risk_score": 0, "risk_reasons": []string{}}
	risky2 := map[string]any{"id": "h2", "risk_score": 4, "risk_reasons": []string{"严重告警 1 条"}}
	safe2 := map[string]any{"id": "h_safe2", "risk_score": 0, "risk_reasons": []string{}}
	risky3 := map[string]any{"id": "h3", "risk_score": 2, "risk_reasons": []any{"警告 1 条"}}
	riskyFallback := map[string]any{"id": "h4", "risk_score": 1}

	items := []map[string]any{risky1, safe, risky2, safe2, risky3, riskyFallback, nil}
	got := filterAttention(items, 6)
	if len(got) != 4 {
		t.Fatalf("filterAttention len = %d, want 4 (risk-free hosts must not fill the list)", len(got))
	}
	wantOrder := []string{"h1", "h2", "h3", "h4"}
	for i, want := range wantOrder {
		if got[i]["id"] != want {
			t.Fatalf("attention[%d] = %v, want %s (order must be preserved)", i, got[i]["id"], want)
		}
	}

	// Limit is applied after filtering and shortage must not be padded.
	limited := filterAttention([]map[string]any{safe, risky1, risky2, risky3, riskyFallback}, 2)
	if len(limited) != 2 || limited[0]["id"] != "h1" || limited[1]["id"] != "h2" {
		t.Fatalf("limited attention = %v", limited)
	}
	if got := filterAttention([]map[string]any{safe, safe2}, 6); len(got) != 0 {
		t.Fatalf("no-risk input should produce empty attention, got %v", got)
	}
	if got := filterAttention(items, 0); len(got) != 0 {
		t.Fatalf("limit 0 should produce empty attention, got %v", got)
	}

	// Ensure we never mutate/reorder the caller's slice.
	if items[0]["id"] != "h1" || items[1]["id"] != "h_safe" {
		t.Fatal("filterAttention modified input order")
	}
}

func TestHostHasRisk(t *testing.T) {
	cases := []struct {
		name string
		item map[string]any
		want bool
	}{
		{"nil map", nil, false},
		{"offline reason", map[string]any{"risk_reasons": []string{"离线"}}, true},
		{"empty reasons", map[string]any{"risk_reasons": []string{}, "risk_score": 0}, false},
		{"any slice reasons", map[string]any{"risk_reasons": []any{"警告 1 条"}}, true},
		{"score fallback int", map[string]any{"risk_score": 3}, true},
		{"score fallback float", map[string]any{"risk_score": 0.5}, true},
		{"zero score", map[string]any{"risk_score": 0}, false},
		{"nothing", map[string]any{}, false},
	}
	for _, tc := range cases {
		if got := hostHasRisk(tc.item); got != tc.want {
			t.Fatalf("%s: hostHasRisk = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestSelfIdentifiers(t *testing.T) {
	p := &auth.Principal{UserID: "u_1", Username: "alice"}
	if got := selfIdentifiers(p); !reflect.DeepEqual(got, []string{"u_1", "alice"}) {
		t.Fatalf("selfIdentifiers = %v", got)
	}
	p = &auth.Principal{UserID: "same", Username: "same"}
	if got := selfIdentifiers(p); !reflect.DeepEqual(got, []string{"same"}) {
		t.Fatalf("selfIdentifiers duplicate = %v", got)
	}
	if got := selfIdentifiers(nil); len(got) != 0 {
		t.Fatalf("selfIdentifiers(nil) = %v", got)
	}
}

func TestSummaryRangeValidation(t *testing.T) {
	for _, raw := range []string{"", "1h", "6h", "24h"} {
		if _, _, ok := parseRange(raw, summaryRanges); !ok {
			t.Fatalf("summary range %q should be valid", raw)
		}
	}
	for _, raw := range []string{"7d", "30d", "1m", "abc"} {
		if _, _, ok := parseRange(raw, summaryRanges); ok {
			t.Fatalf("summary range %q should be rejected", raw)
		}
	}
}
