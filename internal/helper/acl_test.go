package helper

import (
	"strings"
	"testing"
)

func singleEntryPayload() map[string]any {
	return map[string]any{
		"proto":       "tcp",
		"port":        float64(443),
		"mode":        "allowlist",
		"allow_cidrs": []any{"10.0.10.0/24", "10.0.0.1/8"},
		"deny_cidrs":  []any{"203.0.113.0/24", "2001:db8::/32"},
		"revision":    float64(3),
		"table":       "micromgr_port_acl",
	}
}

func TestParsePortACLPolicySingleEntry(t *testing.T) {
	pol, err := ParsePortACLPolicy(singleEntryPayload())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pol.Revision != 3 || len(pol.Entries) != 1 {
		t.Fatalf("unexpected policy: %+v", pol)
	}
	e := pol.Entries[0]
	if e.Proto != "tcp" || e.Port != 443 || e.Mode != "allowlist" {
		t.Fatalf("unexpected entry: %+v", e)
	}
	if len(e.AllowCIDRs) != 2 || e.AllowCIDRs[0] != "10.0.0.0/8" || e.AllowCIDRs[1] != "10.0.10.0/24" {
		t.Fatalf("CIDRs not canonicalised/deduplicated: %v", e.AllowCIDRs)
	}
	if len(e.DenyCIDRs) != 2 {
		t.Fatalf("unexpected deny CIDRs: %v", e.DenyCIDRs)
	}
}

func TestParsePortACLPolicyEntriesArray(t *testing.T) {
	pol, err := ParsePortACLPolicy(map[string]any{
		"revision": float64(7),
		"entries": []any{
			map[string]any{"port": float64(22), "mode": "local_only", "revision": float64(4)},
			map[string]any{"proto": "udp", "port": float64(53), "mode": "denylist", "deny_cidrs": []any{"198.51.100.0/24"}, "revision": float64(5)},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pol.Revision != 7 || len(pol.Entries) != 2 {
		t.Fatalf("unexpected policy: %+v", pol)
	}
	if pol.Entries[0].Proto != "tcp" {
		t.Fatalf("proto should default to tcp: %+v", pol.Entries[0])
	}
	// Without a top-level revision the maximum entry revision is used.
	pol2, err := ParsePortACLPolicy(map[string]any{
		"entries": []any{
			map[string]any{"port": float64(22), "mode": "open", "revision": float64(4)},
			map[string]any{"port": float64(80), "mode": "open", "revision": float64(9)},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pol2.Revision != 9 {
		t.Fatalf("expected max entry revision 9, got %d", pol2.Revision)
	}
}

func TestParsePortACLPolicyRejectsInvalidPayloads(t *testing.T) {
	tooMany := make([]any, 0, PortACLMaxCIDRs+1)
	for i := 0; i < PortACLMaxCIDRs+1; i++ {
		tooMany = append(tooMany, "10.0."+itoa(i/256)+"."+itoa(i%256)+".0/24")
	}
	cases := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"unknown field", func(m map[string]any) { m["script"] = "flush ruleset" }},
		{"table override", func(m map[string]any) { m["table"] = "filter" }},
		{"bad mode", func(m map[string]any) { m["mode"] = "permit" }},
		{"port zero", func(m map[string]any) { m["port"] = float64(0) }},
		{"port too large", func(m map[string]any) { m["port"] = float64(65536) }},
		{"fractional port", func(m map[string]any) { m["port"] = float64(44.5) }},
		{"revision zero", func(m map[string]any) { m["revision"] = float64(0) }},
		{"negative revision", func(m map[string]any) { m["revision"] = float64(-2) }},
		{"bad cidr", func(m map[string]any) { m["allow_cidrs"] = []any{"10.0.0.0/33"} }},
		{"cidr injection", func(m map[string]any) { m["allow_cidrs"] = []any{"10.0.0.1/32 } accept #"} }},
		{"cidr wrong type", func(m map[string]any) { m["allow_cidrs"] = []any{float64(10)} }},
		{"too many cidrs", func(m map[string]any) { m["allow_cidrs"] = tooMany }},
		{"bad proto", func(m map[string]any) { m["proto"] = "icmp" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := singleEntryPayload()
			tc.mutate(m)
			if _, err := ParsePortACLPolicy(m); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}

	// entries combined with single-entry fields is rejected
	if _, err := ParsePortACLPolicy(map[string]any{
		"entries": []any{map[string]any{"port": float64(22), "mode": "open", "revision": float64(1)}},
		"port":    float64(80),
	}); err == nil {
		t.Fatal("expected error for mixed entries and single-entry fields")
	}
	// duplicate port/proto entries are rejected
	if _, err := ParsePortACLPolicy(map[string]any{
		"entries": []any{
			map[string]any{"port": float64(22), "mode": "open", "revision": float64(1)},
			map[string]any{"port": float64(22), "mode": "local_only", "revision": float64(2)},
		},
	}); err == nil {
		t.Fatal("expected error for duplicate entries")
	}
	// empty entries require a top-level revision
	if _, err := ParsePortACLPolicy(map[string]any{"entries": []any{}}); err == nil {
		t.Fatal("expected error for empty entries without revision")
	}
	if pol, err := ParsePortACLPolicy(map[string]any{"entries": []any{}, "revision": float64(2)}); err != nil || len(pol.Entries) != 0 {
		t.Fatalf("empty entries with revision should be valid: %v %+v", err, pol)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	digits := ""
	for n > 0 {
		digits = string(rune('0'+n%10)) + digits
		n /= 10
	}
	return digits
}

// assertDropOnly checks the generated script only contains the chain header,
// the fixed loopback return rule and DROP rules. The single chain-policy
// "policy accept" token is the only allowed accept keyword.
func assertDropOnly(t *testing.T, script string) []string {
	t.Helper()
	lines := strings.Split(script, "\n")
	ruleLines := []string{}
	dropCount := 0
	acceptTokens := 0
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		acceptTokens += strings.Count(strings.ToLower(line), "accept")
		switch {
		case line == portACLHookLine:
			continue
		case line == portACLLoopbackLine:
			continue
		case strings.HasSuffix(line, "drop"):
			ruleLines = append(ruleLines, line)
			dropCount++
		default:
			// table/chain structural lines only
			if strings.HasPrefix(line, "table ") || strings.HasPrefix(line, "delete table ") ||
				strings.HasPrefix(line, "chain ") || line == "}" || strings.HasPrefix(line, "type filter") {
				continue
			}
			t.Fatalf("unexpected non-drop rule line in generated script: %q", line)
		}
	}
	if acceptTokens != 1 {
		t.Fatalf("generated script must contain exactly one accept token (chain policy), got %d:\n%s", acceptTokens, script)
	}
	if dropCount == 0 && len(ruleLines) != 0 {
		t.Fatalf("unexpected drop count")
	}
	return ruleLines
}

func TestPortACLScriptAllowlistIPv4OnlyDropsIPv6(t *testing.T) {
	script := PortACLScript(PortACLPolicy{Entries: []PortACLEntry{{
		Proto: "tcp", Port: 443, Mode: "allowlist",
		AllowCIDRs: []string{"10.0.0.0/8", "10.0.10.0/24"}, Revision: 1,
	}}, Revision: 1})
	rules := assertDropOnly(t, script)
	joined := strings.Join(rules, "\n")
	if !strings.Contains(joined, `tcp dport 443 meta nfproto ipv4 ip saddr != { 10.0.0.0/8, 10.0.10.0/24 } drop`) {
		t.Fatalf("IPv4 allowlist rule missing:\n%s", joined)
	}
	if !strings.Contains(joined, "tcp dport 443 meta nfproto ipv6 drop") {
		t.Fatalf("IPv6 catch-all drop rule missing:\n%s", joined)
	}
	if strings.Contains(script, "flush ruleset") {
		t.Fatal("script must never flush the global ruleset")
	}
	if !strings.Contains(script, "table inet micromgr_port_acl") || !strings.Contains(script, "delete table inet micromgr_port_acl") {
		t.Fatalf("atomic table replace header missing:\n%s", script)
	}
	if !strings.Contains(script, `iifname "lo" return`) {
		t.Fatalf("loopback return rule missing:\n%s", script)
	}
}

func TestPortACLScriptAllowlistBothFamilies(t *testing.T) {
	script := PortACLScript(PortACLPolicy{Entries: []PortACLEntry{{
		Proto: "tcp", Port: 5432, Mode: "allowlist",
		AllowCIDRs: []string{"10.0.0.0/8", "2001:db8::/32"},
		DenyCIDRs:  []string{"10.9.0.0/16", "2001:db8:dead::/48"}, Revision: 2,
	}}, Revision: 2})
	rules := assertDropOnly(t, script)
	joined := strings.Join(rules, "\n")
	for _, want := range []string{
		"tcp dport 5432 meta nfproto ipv4 ip saddr { 10.9.0.0/16 } drop",
		"tcp dport 5432 meta nfproto ipv6 ip6 saddr { 2001:db8:dead::/48 } drop",
		"tcp dport 5432 meta nfproto ipv4 ip saddr != { 10.0.0.0/8 } drop",
		"tcp dport 5432 meta nfproto ipv6 ip6 saddr != { 2001:db8::/32 } drop",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing rule %q in:\n%s", want, joined)
		}
	}
}

func TestPortACLScriptAllowlistEmptyDropsAll(t *testing.T) {
	script := PortACLScript(PortACLPolicy{Entries: []PortACLEntry{{Proto: "udp", Port: 53, Mode: "allowlist", Revision: 1}}, Revision: 1})
	rules := assertDropOnly(t, script)
	joined := strings.Join(rules, "\n")
	if !strings.Contains(joined, "udp dport 53 meta nfproto ipv4 drop") || !strings.Contains(joined, "udp dport 53 meta nfproto ipv6 drop") {
		t.Fatalf("empty allowlist must drop both address families:\n%s", joined)
	}
	if strings.Contains(joined, "{") {
		t.Fatalf("empty allowlist must not render an empty nft set:\n%s", joined)
	}
}

func TestPortACLScriptLocalOnlyAndDenylistAndOpen(t *testing.T) {
	local := strings.Join(assertDropOnly(t, PortACLScript(PortACLPolicy{Entries: []PortACLEntry{{Port: 22, Mode: "local_only", Revision: 1}}, Revision: 1})), "\n")
	if !strings.Contains(local, "tcp dport 22 meta nfproto ipv4 drop") || !strings.Contains(local, "tcp dport 22 meta nfproto ipv6 drop") {
		t.Fatalf("local_only rules missing:\n%s", local)
	}

	deny := strings.Join(assertDropOnly(t, PortACLScript(PortACLPolicy{Entries: []PortACLEntry{{
		Proto: "tcp", Port: 8080, Mode: "denylist",
		DenyCIDRs: []string{"203.0.113.0/24"}, Revision: 1,
	}}, Revision: 1})), "\n")
	if !strings.Contains(deny, "tcp dport 8080 meta nfproto ipv4 ip saddr { 203.0.113.0/24 } drop") {
		t.Fatalf("denylist IPv4 rule missing:\n%s", deny)
	}
	if strings.Contains(deny, "nfproto ipv6") {
		t.Fatalf("denylist without IPv6 CIDRs must not add an IPv6 rule:\n%s", deny)
	}

	open := PortACLScript(PortACLPolicy{Entries: []PortACLEntry{{Port: 80, Mode: "open", Revision: 1}}, Revision: 1})
	if rules := assertDropOnly(t, open); len(rules) != 0 {
		t.Fatalf("open mode must not generate port rules, got %v", rules)
	}
}

func TestPortACLScriptMultipleEntriesAndSorting(t *testing.T) {
	script := PortACLScript(PortACLPolicy{Revision: 3, Entries: []PortACLEntry{
		{Proto: "udp", Port: 53, Mode: "local_only", Revision: 3},
		{Proto: "tcp", Port: 443, Mode: "local_only", Revision: 3},
		{Proto: "tcp", Port: 22, Mode: "local_only", Revision: 3},
	}})
	rules := assertDropOnly(t, script)
	if len(rules) != 6 {
		t.Fatalf("expected 6 drop rules, got %d: %v", len(rules), rules)
	}
	if !strings.Contains(rules[0], "dport 22") || !strings.Contains(rules[2], "dport 53") || !strings.Contains(rules[4], "dport 443") {
		t.Fatalf("entries not deterministically sorted: %v", rules)
	}
}

func TestNormalizePortACLCIDR(t *testing.T) {
	got, err := NormalizePortACLCIDR("10.1.2.3/8")
	if err != nil || got != "10.0.0.0/8" {
		t.Fatalf("expected 10.0.0.0/8, got %q, %v", got, err)
	}
	got, err = NormalizePortACLCIDR("2001:DB8::1/32")
	if err != nil || got != "2001:db8::/32" {
		t.Fatalf("expected 2001:db8::/32, got %q, %v", got, err)
	}
	got, err = NormalizePortACLCIDR("192.0.2.7")
	if err != nil || got != "192.0.2.7/32" {
		t.Fatalf("expected 192.0.2.7/32, got %q, %v", got, err)
	}
	for _, bad := range []string{"", "not-a-cidr", "10.0.0.0/33", "10.0.0.0/8 drop", "10.0.0.0/8\nflush ruleset"} {
		if _, err := NormalizePortACLCIDR(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestVerifyPortACLListing(t *testing.T) {
	listing := "table inet micromgr_port_acl {\n  chain ports {\n    type filter hook input priority filter - 10; policy accept;\n    iifname \"lo\" return\n    tcp dport 443 meta nfproto ipv4 drop\n  }\n}"
	if !VerifyPortACLListing(listing, 1) {
		t.Fatal("valid listing with one drop rule should pass post-check")
	}
	if VerifyPortACLListing(listing, 2) {
		t.Fatal("drop count mismatch must fail post-check")
	}
	if VerifyPortACLListing(strings.ReplaceAll(listing, `iifname "lo" return`, ""), 1) {
		t.Fatal("missing loopback return rule must fail post-check")
	}
	if VerifyPortACLListing(strings.ReplaceAll(listing, "table inet micromgr_port_acl", "table inet filter"), 1) {
		t.Fatal("wrong table must fail post-check")
	}
	// A listing with no drop rules still passes when zero are expected.
	empty := "table inet micromgr_port_acl {\n  chain ports {\n    type filter hook input priority filter - 10; policy accept;\n    iifname \"lo\" return\n  }\n}"
	if !VerifyPortACLListing(empty, 0) {
		t.Fatal("zero-rule listing should pass when zero drops expected")
	}
}
