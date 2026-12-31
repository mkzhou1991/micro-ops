package network

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestNormalizeCIDRListStrict(t *testing.T) {
	got, err := normalizeCIDRListStrict([]string{"10.0.0.1/8", "10.0.0.0/8", "2001:DB8::1/32"}, 64, "cidrs")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 2 || got[0] != "10.0.0.0/8" || got[1] != "2001:db8::/32" {
		t.Fatalf("CIDRs not canonicalised/deduplicated/sorted: %v", got)
	}
	for _, bad := range [][]string{{}, {""}, {"10.0.0.1"}, {"not-a-cidr"}, {"10.0.0.0/33"}, {"10.0.0.0/8; drop"}} {
		if _, err := normalizeCIDRListStrict(bad, 64, "cidrs"); err == nil {
			t.Fatalf("expected error for %v", bad)
		}
	}
	tooMany := make([]string, 0, 65)
	for i := 0; i < 65; i++ {
		tooMany = append(tooMany, fmt.Sprintf("10.0.%d.0/24", i))
	}
	if _, err := normalizeCIDRListStrict(tooMany, 64, "cidrs"); err == nil {
		t.Fatal("expected error for more than 64 CIDRs")
	}
}

func TestIPsToCIDRs(t *testing.T) {
	got := ipsToCIDRs([]string{"10.0.0.1", "", "bad", "10.0.0.1", "2001:db8::1", "10.0.0.2"})
	want := []string{"10.0.0.1/32", "10.0.0.2/32", "2001:db8::1/128"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("ipsToCIDRs = %v, want %v", got, want)
	}
}

func assertNoAccept(t *testing.T, label, text string) {
	t.Helper()
	if strings.Contains(strings.ToLower(text), "accept") {
		t.Fatalf("%s must not contain the allow-verdict keyword: %q", label, text)
	}
}

func TestBuildRuleSummaryAllowlistDropsIPv6WhenMissing(t *testing.T) {
	intent := PolicyIntent{
		PortID: "pt_1", HostID: "h_1", Proto: "tcp", Port: 443, Mode: "allowlist",
		AllowGroupNames: []string{"办公网"}, AllowCIDRs: []string{"10.0.0.0/8"},
		DenyGroupNames: []string{}, DenyCIDRs: []string{}, Version: 3, Table: ACLTableName,
	}
	summary, diff, rules := BuildRuleSummary("h_1", "tcp", 443, intent)
	if len(rules) != 2 {
		t.Fatalf("expected 2 drop rules, got %d: %v", len(rules), rules)
	}
	if rules[0] != "tcp dport 443 meta nfproto ipv4 ip saddr != { 10.0.0.0/8 } drop" {
		t.Fatalf("unexpected IPv4 allowlist rule: %q", rules[0])
	}
	if rules[1] != "tcp dport 443 meta nfproto ipv6 drop" {
		t.Fatalf("missing IPv6 catch-all drop rule: %q", rules[1])
	}
	for _, r := range rules {
		if !strings.HasSuffix(r, " drop") || strings.Contains(strings.ToLower(r), "accept") {
			t.Fatalf("rules must be drop-only: %q", r)
		}
	}
	assertNoAccept(t, "summary", summary)
	assertNoAccept(t, "diff", diff)
	for _, want := range []string{"drop", "IPv4", "IPv6", "inet micromgr_port_acl"} {
		if !strings.Contains(diff, want) {
			t.Fatalf("diff must clearly mention %q:\n%s", want, diff)
		}
	}
	if !strings.Contains(summary, "allowlist") || !strings.Contains(summary, "inet micromgr_port_acl") || !strings.Contains(summary, "drop") {
		t.Fatalf("summary missing mode/table/drop explanation: %s", summary)
	}
}

func TestBuildRuleSummaryAllModes(t *testing.T) {
	type tc struct {
		name   string
		proto  string
		port   int
		intent PolicyIntent
		want   []string
	}
	cases := []tc{
		{
			name: "local_only", proto: "tcp", port: 22, intent: PolicyIntent{Mode: "local_only"},
			want: []string{"tcp dport 22 meta nfproto ipv4 drop", "tcp dport 22 meta nfproto ipv6 drop"},
		},
		{
			name: "denylist v4+v6", proto: "tcp", port: 8080,
			intent: PolicyIntent{Mode: "denylist", DenyCIDRs: []string{"203.0.113.0/24", "2001:db8::/32"}},
			want: []string{
				"tcp dport 8080 meta nfproto ipv4 ip saddr { 203.0.113.0/24 } drop",
				"tcp dport 8080 meta nfproto ipv6 ip6 saddr { 2001:db8::/32 } drop",
			},
		},
		{
			name: "denylist empty", proto: "udp", port: 53, intent: PolicyIntent{Mode: "denylist"},
			want: []string{},
		},
		{
			name: "open", proto: "tcp", port: 80, intent: PolicyIntent{Mode: "open"}, want: []string{},
		},
		{
			name: "allowlist ipv6 only", proto: "tcp", port: 8443,
			intent: PolicyIntent{Mode: "allowlist", AllowCIDRs: []string{"2001:db8::/32"}},
			want: []string{
				"tcp dport 8443 meta nfproto ipv4 drop",
				"tcp dport 8443 meta nfproto ipv6 ip6 saddr != { 2001:db8::/32 } drop",
			},
		},
		{
			name: "allowlist empty drops all", proto: "tcp", port: 9000, intent: PolicyIntent{Mode: "allowlist"},
			want: []string{
				"tcp dport 9000 meta nfproto ipv4 drop",
				"tcp dport 9000 meta nfproto ipv6 drop",
			},
		},
		{
			name: "allowlist with deny lists", proto: "tcp", port: 5432,
			intent: PolicyIntent{Mode: "allowlist", AllowCIDRs: []string{"10.0.0.0/8", "2001:db8::/32"}, DenyCIDRs: []string{"10.9.0.0/16", "2001:db8:dead::/48"}},
			want: []string{
				"tcp dport 5432 meta nfproto ipv4 ip saddr { 10.9.0.0/16 } drop",
				"tcp dport 5432 meta nfproto ipv6 ip6 saddr { 2001:db8:dead::/48 } drop",
				"tcp dport 5432 meta nfproto ipv4 ip saddr != { 10.0.0.0/8 } drop",
				"tcp dport 5432 meta nfproto ipv6 ip6 saddr != { 2001:db8::/32 } drop",
			},
		},
		{
			name: "", proto: "", port: 80, intent: PolicyIntent{Mode: "local_only"},
			want: []string{"tcp dport 80 meta nfproto ipv4 drop", "tcp dport 80 meta nfproto ipv6 drop"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			summary, diff, rules := BuildRuleSummary("h_1", c.proto, c.port, c.intent)
			if strings.Join(rules, "\n") != strings.Join(c.want, "\n") {
				t.Fatalf("rules mismatch:\n got: %v\nwant: %v", rules, c.want)
			}
			for _, r := range rules {
				if !strings.HasSuffix(r, " drop") {
					t.Fatalf("non-drop rule emitted: %q", r)
				}
			}
			assertNoAccept(t, "summary", summary)
			assertNoAccept(t, "diff", diff)
			for _, want := range []string{"drop", "IPv4", "IPv6", "inet micromgr_port_acl"} {
				if !strings.Contains(diff, want) {
					t.Fatalf("diff must mention %q:\n%s", want, diff)
				}
			}
			if summary == "" {
				t.Fatal("summary must not be empty")
			}
		})
	}
}

func TestBuildRuleSummarySafetyForHostileInputs(t *testing.T) {
	intent := PolicyIntent{Mode: "allowlist", AllowCIDRs: []string{"10.0.0.0/8"}, AllowGroupNames: []string{"accept everything"}, Version: 1}
	// Host id and group names are sanitized so the allow-verdict keyword can
	// never leak into preview text.
	summary, diff, rules := BuildRuleSummary("h_accept_bad", "tcp", 443, intent)
	assertNoAccept(t, "summary", summary)
	assertNoAccept(t, "diff", diff)
	for _, r := range rules {
		assertNoAccept(t, "rule", r)
	}

	// Invalid proto / port / mode never panic and never emit rules.
	for _, c := range []struct {
		proto, mode string
		port        int
	}{
		{"icmp", "local_only", 80}, {"tcp", "local_only", 0}, {"tcp", "local_only", 70000}, {"tcp", "permit", 80},
	} {
		summary, diff, rules := BuildRuleSummary("h_1", c.proto, c.port, PolicyIntent{Mode: c.mode})
		if len(rules) != 0 {
			t.Fatalf("invalid input must not generate rules: %v", rules)
		}
		if !strings.Contains(summary, "无法生成规则") || !strings.Contains(diff, "drop") {
			t.Fatalf("invalid input summary should explain refusal: %s / %s", summary, diff)
		}
		assertNoAccept(t, "summary", summary)
		assertNoAccept(t, "diff", diff)
	}
}

func TestBuildRuleSummaryIgnoresInvalidAndIrrelevantCIDRs(t *testing.T) {
	// denylist ignores AllowCIDRs; invalid CIDRs are skipped defensively.
	intent := PolicyIntent{Mode: "denylist", AllowCIDRs: []string{"10.0.0.0/8"}, DenyCIDRs: []string{"not-a-cidr", "203.0.113.7"}}
	_, _, rules := BuildRuleSummary("h_1", "tcp", 80, intent)
	if len(rules) != 1 || rules[0] != "tcp dport 80 meta nfproto ipv4 ip saddr { 203.0.113.7/32 } drop" {
		t.Fatalf("unexpected rules: %v", rules)
	}
}

func TestNormalizeACLMode(t *testing.T) {
	for _, m := range []string{"open", "local_only", "allowlist", "denylist", " OPEN ", "AllowList"} {
		if _, err := normalizeACLMode(m); err != nil {
			t.Fatalf("mode %q should be valid: %v", m, err)
		}
	}
	for _, m := range []string{"", "permit", "block", "accept"} {
		if _, err := normalizeACLMode(m); err == nil {
			t.Fatalf("mode %q should be rejected", m)
		}
	}
}

func TestPolicyIntentJSONFieldsComplete(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	intent := PolicyIntent{
		PortID: "pt_1", HostID: "h_1", Proto: "tcp", Port: 443, Mode: "allowlist",
		AllowGroupIDs: []string{"acl_a"}, DenyGroupIDs: []string{}, AllowCIDRs: []string{"10.0.0.0/8"},
		DenyCIDRs: []string{}, Version: 2, NeedsReapply: true, Reason: "test",
		UpdatedBy: "u_1", UpdatedAt: &now, Table: ACLTableName,
	}
	raw, err := json.Marshal(intent)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, key := range []string{"port_id", "host_id", "proto", "port", "mode", "allow_group_ids", "deny_group_ids",
		"allow_cidrs", "deny_cidrs", "version", "needs_reapply", "table"} {
		if _, ok := m[key]; !ok {
			t.Fatalf("PolicyIntent JSON missing field %q", key)
		}
	}
}

func TestPolicyIntentHelperEntry(t *testing.T) {
	intent := PolicyIntent{Proto: "", Port: 80, Mode: "local_only", Version: 0}
	entry := intent.HelperEntry()
	if entry["proto"] != "tcp" || entry["port"] != 80 || entry["mode"] != "local_only" || entry["revision"] != 1 {
		t.Fatalf("unexpected helper entry: %+v", entry)
	}
	if _, ok := entry["allow_cidrs"].([]string); !ok {
		t.Fatalf("allow_cidrs should be a non-nil []string: %#v", entry["allow_cidrs"])
	}
	if _, ok := entry["deny_cidrs"].([]string); !ok {
		t.Fatalf("deny_cidrs should be a non-nil []string: %#v", entry["deny_cidrs"])
	}
	safe := PolicyIntent{Proto: "tcp", Port: 443, Mode: "allowlist", AllowCIDRs: []string{"10.0.0.0/8"}, Version: 4}
	e2 := safe.HelperEntry()
	if e2["revision"] != 4 || len(e2["allow_cidrs"].([]string)) != 1 {
		t.Fatalf("unexpected safe helper entry: %+v", e2)
	}
}

func TestExpandACLGroupWithMembers(t *testing.T) {
	// IP group: canonicalised CIDRs, invalid/empty entries ignored, duplicates removed.
	ipGroup := aclGroupRow{ID: "acl_office", Kind: "ip", CIDRs: []string{"10.20.0.0/16", "10.20.1.2/16", "", "bad", "2001:db8::/32"}}
	got, err := expandACLGroupWithMembers(ipGroup, nil, nil)
	if err != nil {
		t.Fatalf("ip group expansion failed: %v", err)
	}
	if strings.Join(got, ",") != "10.20.0.0/16,2001:db8::/32" {
		t.Fatalf("unexpected ip expansion: %v", got)
	}

	// Host group backed by host_group_id: member host IPs expand to /32 and /128,
	// invalid values are ignored.
	hostGroupByGroup := aclGroupRow{ID: "acl_host_prod_core", Kind: "host", HostGroupID: "grp_prod_core"}
	got, err = expandACLGroupWithMembers(hostGroupByGroup,
		[]string{"10.0.0.11", "10.0.0.12", "bad", "", "2001:db8::11", "10.0.0.11"}, nil)
	if err != nil {
		t.Fatalf("host_group_id expansion failed: %v", err)
	}
	if strings.Join(got, ",") != "10.0.0.11/32,10.0.0.12/32,2001:db8::11/128" {
		t.Fatalf("unexpected host_group_id expansion: %v", got)
	}

	// Host group with explicit host_ids (and, when both are present, union).
	hostGroupByIDs := aclGroupRow{ID: "acl_custom", Kind: "host", HostIDs: []string{"h_1", "h_2"}}
	got, err = expandACLGroupWithMembers(hostGroupByIDs, nil, []string{"10.1.0.1", "10.1.0.2", "10.1.0.1"})
	if err != nil || strings.Join(got, ",") != "10.1.0.1/32,10.1.0.2/32" {
		t.Fatalf("unexpected host_ids expansion: %v err=%v", got, err)
	}
	got, err = expandACLGroupWithMembers(aclGroupRow{ID: "acl_both", Kind: "host", HostGroupID: "grp", HostIDs: []string{"h_1"}},
		[]string{"10.0.0.1"}, []string{"10.0.0.2"})
	if err != nil || strings.Join(got, ",") != "10.0.0.1/32,10.0.0.2/32" {
		t.Fatalf("unexpected union expansion: %v err=%v", got, err)
	}
	// Host group with no valid IPs expands to an empty list (allowlist then
	// fails closed by dropping the whole address family).
	got, err = expandACLGroupWithMembers(aclGroupRow{ID: "acl_empty", Kind: "host"}, []string{"", "bad"}, nil)
	if err != nil || len(got) != 0 {
		t.Fatalf("empty host group should expand to no CIDRs: %v err=%v", got, err)
	}
	// Unknown kinds are rejected.
	if _, err := expandACLGroupWithMembers(aclGroupRow{ID: "acl_bad", Kind: "domain"}, nil, nil); err == nil {
		t.Fatal("unknown group kind should be rejected")
	}
}

func TestNormalizePolicyLists(t *testing.T) {
	// allowlist requires a non-empty allow list; dedupes and keeps deny list.
	allow, deny, err := normalizePolicyLists("allowlist", []string{" acl_a ", "acl_a", "", "acl_b"}, []string{"acl_c"})
	if err != nil {
		t.Fatalf("valid allowlist rejected: %v", err)
	}
	if strings.Join(allow, ",") != "acl_a,acl_b" || strings.Join(deny, ",") != "acl_c" {
		t.Fatalf("unexpected lists: allow=%v deny=%v", allow, deny)
	}
	for _, empty := range [][]string{nil, {}, {"", " "}} {
		if _, _, err := normalizePolicyLists("allowlist", empty, nil); err == nil {
			t.Fatalf("allowlist with empty allow list must be rejected: %v", empty)
		}
		if _, _, err := normalizePolicyLists("denylist", nil, empty); err == nil {
			t.Fatalf("denylist with empty deny list must be rejected: %v", empty)
		}
	}
	// denylist ignores the allow list.
	allow, deny, err = normalizePolicyLists("denylist", []string{"acl_ignored"}, []string{"acl_b"})
	if err != nil || len(allow) != 0 || strings.Join(deny, ",") != "acl_b" {
		t.Fatalf("denylist normalization wrong: allow=%v deny=%v err=%v", allow, deny, err)
	}
	// open / local_only clear both lists.
	for _, mode := range []string{"open", "local_only"} {
		allow, deny, err = normalizePolicyLists(mode, []string{"acl_a"}, []string{"acl_b"})
		if err != nil || len(allow) != 0 || len(deny) != 0 {
			t.Fatalf("%s should clear lists: allow=%v deny=%v err=%v", mode, allow, deny, err)
		}
	}
	// Invalid mode and oversized lists are rejected.
	if _, _, err := normalizePolicyLists("permit", nil, nil); err == nil {
		t.Fatal("invalid mode must be rejected")
	}
	tooMany := make([]string, aclMaxGroupIDsPerPolicy+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("acl_%d", i)
	}
	if _, _, err := normalizePolicyLists("allowlist", tooMany, nil); err == nil {
		t.Fatal("too many group ids must be rejected")
	}
}

func TestACLGroupInUse(t *testing.T) {
	policies := []aclPolicyRefs{
		{AllowGroupIDs: []string{"acl_allow"}, DenyGroupIDs: []string{"acl_deny"}},
		{AllowGroupIDs: []string{"acl_other"}, DenyGroupIDs: []string{}},
	}
	if !aclGroupInUse("acl_allow", policies) {
		t.Fatal("group referenced in allow list must be considered in use")
	}
	if !aclGroupInUse("acl_deny", policies) {
		t.Fatal("group referenced in deny list must be considered in use")
	}
	if aclGroupInUse("acl_unused", policies) {
		t.Fatal("unreferenced group must be deletable")
	}
	if aclGroupInUse("", policies) || aclGroupInUse("acl_allow", nil) {
		t.Fatal("empty group id / empty policy list must not be in use")
	}
}
