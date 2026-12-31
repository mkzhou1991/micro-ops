package actions

import (
	"reflect"
	"strings"
	"testing"
)

func assertNoAllowVerdictKeyword(t *testing.T, label, text string) {
	t.Helper()
	if strings.Contains(strings.ToLower(text), "accept") {
		t.Fatalf("%s must not contain the allow-verdict keyword:\n%s", label, text)
	}
}

func addRuleLines(diff string) []string {
	out := make([]string, 0)
	for _, line := range strings.Split(diff, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "add rule ") {
			out = append(out, line)
		}
	}
	return out
}

func baseACLInput(mode string) ACLRuleInput {
	return ACLRuleInput{
		HostName: "web-01", HostID: "h_abc", PortID: "port_abc",
		Proto: "tcp", Port: 8080, BindAddr: "0.0.0.0", ProcessName: "nginx",
		Mode: mode,
	}
}

func TestBuildACLRulePreviewOpen(t *testing.T) {
	in := baseACLInput("open")
	in.AllowCIDRs = []string{"10.0.10.0/24"}
	in.DenyCIDRs = []string{"203.0.113.0/24"}
	summary, diff, err := BuildACLRulePreview(in)
	if err != nil {
		t.Fatalf("open preview failed: %v", err)
	}
	assertNoAllowVerdictKeyword(t, "summary", summary)
	assertNoAllowVerdictKeyword(t, "diff", diff)
	for _, want := range []string{"inet micromgr_port_acl", "回环", "现有防火墙", "open"} {
		if !strings.Contains(summary, want) {
			t.Fatalf("open summary missing %q: %s", want, summary)
		}
	}
	for _, want := range []string{"inet micromgr_port_acl", `iifname "lo" return`, "open"} {
		if !strings.Contains(diff, want) {
			t.Fatalf("open diff missing %q:\n%s", want, diff)
		}
	}
	lines := addRuleLines(diff)
	if len(lines) != 1 || !strings.HasSuffix(lines[0], " return") {
		t.Fatalf("open mode must only render the loopback return rule, got %v", lines)
	}
}

func TestBuildACLRulePreviewLocalOnly(t *testing.T) {
	summary, diff, err := BuildACLRulePreview(baseACLInput("local_only"))
	if err != nil {
		t.Fatalf("local_only preview failed: %v", err)
	}
	assertNoAllowVerdictKeyword(t, "summary", summary)
	assertNoAllowVerdictKeyword(t, "diff", diff)
	for _, text := range []string{summary, diff} {
		for _, want := range []string{"IPv4", "IPv6", "inet micromgr_port_acl"} {
			if !strings.Contains(text, want) {
				t.Fatalf("local_only preview missing %q:\n%s", want, text)
			}
		}
	}
	if !strings.Contains(diff, `iifname "lo" return`) {
		t.Fatalf("local_only diff missing loopback rule:\n%s", diff)
	}
	for _, want := range []string{
		"add rule inet micromgr_port_acl acl_input meta nfproto ipv4 tcp dport 8080 drop",
		"add rule inet micromgr_port_acl acl_input meta nfproto ipv6 tcp dport 8080 drop",
	} {
		if !strings.Contains(diff, want) {
			t.Fatalf("local_only diff missing drop rule %q:\n%s", want, diff)
		}
	}
	for _, line := range addRuleLines(diff) {
		if !strings.HasSuffix(line, " return") && !strings.HasSuffix(line, " drop") {
			t.Fatalf("non-loopback rule must be a drop rule: %s", line)
		}
	}
}

func TestBuildACLRulePreviewAllowlistIPv4AndIPv6(t *testing.T) {
	in := baseACLInput("allowlist")
	in.AllowGroupNames = []string{"运维工作站", "办公网"}
	in.DenyGroupNames = []string{"合作方/外网"}
	in.AllowCIDRs = []string{"10.0.10.0/24", "2001:db8::/32", "10.0.10.0/24"}
	in.DenyCIDRs = []string{"203.0.113.0/24", "2001:db8:dead::/48"}
	summary, diff, err := BuildACLRulePreview(in)
	if err != nil {
		t.Fatalf("allowlist preview failed: %v", err)
	}
	assertNoAllowVerdictKeyword(t, "summary", summary)
	assertNoAllowVerdictKeyword(t, "diff", diff)
	for _, text := range []string{summary, diff} {
		for _, want := range []string{"IPv4", "IPv6", "inet micromgr_port_acl", "drop"} {
			if !strings.Contains(text, want) {
				t.Fatalf("allowlist preview missing %q:\n%s", want, text)
			}
		}
	}
	for _, want := range []string{
		`iifname "lo" return`,
		`meta nfproto ipv4 tcp dport 8080 ip saddr { 203.0.113.0/24 } drop`,
		`meta nfproto ipv6 tcp dport 8080 ip6 saddr { 2001:db8:dead::/48 } drop`,
		`meta nfproto ipv4 tcp dport 8080 ip saddr != { 10.0.10.0/24 } drop`,
		`meta nfproto ipv6 tcp dport 8080 ip6 saddr != { 2001:db8::/32 } drop`,
	} {
		if !strings.Contains(diff, want) {
			t.Fatalf("allowlist diff missing %q:\n%s", want, diff)
		}
	}
	if strings.Contains(diff, "203.0.113.0/24, 203.0.113.0/24") {
		t.Fatalf("allowlist diff must dedupe CIDRs:\n%s", diff)
	}
	for _, line := range addRuleLines(diff) {
		if !strings.HasSuffix(line, " return") && !strings.HasSuffix(line, " drop") {
			t.Fatalf("allowlist rendered non-drop rule: %s", line)
		}
	}
}

func TestBuildACLRulePreviewAllowlistUncoveredIPv6DropsAll(t *testing.T) {
	in := baseACLInput("allowlist")
	in.AllowGroupNames = []string{"办公网"}
	in.AllowCIDRs = []string{"10.20.0.0/16"}
	summary, diff, err := BuildACLRulePreview(in)
	if err != nil {
		t.Fatalf("allowlist preview failed: %v", err)
	}
	assertNoAllowVerdictKeyword(t, "summary", summary)
	assertNoAllowVerdictKeyword(t, "diff", diff)
	if !strings.Contains(summary, "IPv6") || !strings.Contains(diff, "IPv6") {
		t.Fatalf("allowlist preview must explicitly explain IPv6 handling")
	}
	// With no IPv6 allow CIDR, every non-loopback IPv6 source for this port is dropped.
	wantIPv6 := `add rule inet micromgr_port_acl acl_input meta nfproto ipv6 tcp dport 8080 drop`
	if !strings.Contains(diff, wantIPv6) {
		t.Fatalf("allowlist without IPv6 allow CIDR must drop all IPv6:\n%s", diff)
	}
	if strings.Contains(diff, "ip6 saddr") {
		t.Fatalf("allowlist without IPv6 CIDR should not render a partial IPv6 match:\n%s", diff)
	}
	wantIPv4 := `add rule inet micromgr_port_acl acl_input meta nfproto ipv4 tcp dport 8080 ip saddr != { 10.20.0.0/16 } drop`
	if !strings.Contains(diff, wantIPv4) {
		t.Fatalf("allowlist IPv4 negation rule missing:\n%s", diff)
	}
}

func TestBuildACLRulePreviewAllowlistIPv6OnlyDropsAllIPv4(t *testing.T) {
	in := baseACLInput("allowlist")
	in.AllowCIDRs = []string{"2001:db8::/32"}
	_, diff, err := BuildACLRulePreview(in)
	if err != nil {
		t.Fatalf("allowlist preview failed: %v", err)
	}
	assertNoAllowVerdictKeyword(t, "diff", diff)
	if !strings.Contains(diff, `add rule inet micromgr_port_acl acl_input meta nfproto ipv4 tcp dport 8080 drop`) {
		t.Fatalf("allowlist without IPv4 CIDR must drop all IPv4:\n%s", diff)
	}
	if !strings.Contains(diff, `add rule inet micromgr_port_acl acl_input meta nfproto ipv6 tcp dport 8080 ip6 saddr != { 2001:db8::/32 } drop`) {
		t.Fatalf("allowlist IPv6 negation rule missing:\n%s", diff)
	}
}

func TestBuildACLRulePreviewDenylist(t *testing.T) {
	in := baseACLInput("denylist")
	in.DenyGroupNames = []string{"合作方/外网", "办公网"}
	in.DenyCIDRs = []string{"203.0.113.0/24", "2001:db8:dead::/48"}
	in.AllowCIDRs = []string{"10.0.10.0/24"} // must be ignored in denylist mode
	summary, diff, err := BuildACLRulePreview(in)
	if err != nil {
		t.Fatalf("denylist preview failed: %v", err)
	}
	assertNoAllowVerdictKeyword(t, "summary", summary)
	assertNoAllowVerdictKeyword(t, "diff", diff)
	for _, text := range []string{summary, diff} {
		for _, want := range []string{"IPv4", "IPv6", "inet micromgr_port_acl"} {
			if !strings.Contains(text, want) {
				t.Fatalf("denylist preview missing %q:\n%s", want, text)
			}
		}
	}
	for _, want := range []string{
		`iifname "lo" return`,
		`meta nfproto ipv4 tcp dport 8080 ip saddr { 203.0.113.0/24 } drop`,
		`meta nfproto ipv6 tcp dport 8080 ip6 saddr { 2001:db8:dead::/48 } drop`,
	} {
		if !strings.Contains(diff, want) {
			t.Fatalf("denylist diff missing %q:\n%s", want, diff)
		}
	}
	if strings.Contains(diff, "!=") || strings.Contains(diff, "10.0.10.0/24") {
		t.Fatalf("denylist diff must not render allowlist negation rules:\n%s", diff)
	}
	for _, line := range addRuleLines(diff) {
		if !strings.HasSuffix(line, " return") && !strings.HasSuffix(line, " drop") {
			t.Fatalf("denylist rendered non-drop rule: %s", line)
		}
	}
}

func TestBuildACLRulePreviewSanitizesDynamicAllowKeyword(t *testing.T) {
	in := baseACLInput("allowlist")
	in.HostName = "acceptance-web"
	in.ProcessName = "accept-daemon"
	in.AllowGroupNames = []string{"Accept-Team"}
	in.AllowCIDRs = []string{"10.0.10.0/24"}
	summary, diff, err := BuildACLRulePreview(in)
	if err != nil {
		t.Fatalf("preview should sanitize dynamic names, got error: %v", err)
	}
	assertNoAllowVerdictKeyword(t, "summary", summary)
	assertNoAllowVerdictKeyword(t, "diff", diff)
}

func TestBuildACLRulePreviewInvalidInputs(t *testing.T) {
	bad := []ACLRuleInput{
		func() ACLRuleInput { in := baseACLInput("bogus"); return in }(),
		func() ACLRuleInput { in := baseACLInput("open"); in.Port = 0; return in }(),
		func() ACLRuleInput { in := baseACLInput("open"); in.Port = 65536; return in }(),
		func() ACLRuleInput { in := baseACLInput("open"); in.Proto = "icmp"; return in }(),
		func() ACLRuleInput {
			in := baseACLInput("allowlist")
			in.AllowCIDRs = []string{"not-a-cidr"}
			return in
		}(),
		func() ACLRuleInput {
			in := baseACLInput("denylist")
			in.DenyCIDRs = []string{"999.1.1.1"}
			return in
		}(),
	}
	for i, in := range bad {
		if _, _, err := BuildACLRulePreview(in); err == nil {
			t.Fatalf("case %d: expected error for invalid ACL input %+v", i, in)
		}
	}
}

func TestBuildACLRulePreviewUDPAndNormalization(t *testing.T) {
	in := baseACLInput("local_only")
	in.Proto = "udp"
	in.Port = 53
	_, diff, err := BuildACLRulePreview(in)
	if err != nil {
		t.Fatalf("udp preview failed: %v", err)
	}
	if !strings.Contains(diff, `meta nfproto ipv4 udp dport 53 drop`) || !strings.Contains(diff, `meta nfproto ipv6 udp dport 53 drop`) {
		t.Fatalf("udp rules must use udp dport 53:\n%s", diff)
	}
	in2 := baseACLInput("allowlist")
	in2.AllowCIDRs = []string{"10.0.10.7/24", "10.0.10.7"}
	_, diff2, err := BuildACLRulePreview(in2)
	if err != nil {
		t.Fatalf("normalization preview failed: %v", err)
	}
	if !strings.Contains(diff2, "10.0.10.0/24") || strings.Contains(diff2, "10.0.10.7/24") {
		t.Fatalf("CIDR must be normalized to network address:\n%s", diff2)
	}
}

func TestHostIPsToCIDRs(t *testing.T) {
	got := HostIPsToCIDRs([]string{"10.0.0.1", "2001:db8::1", "bogus", "10.0.0.1", " 192.168.1.9 "})
	want := []string{"10.0.0.1/32", "192.168.1.9/32", "2001:db8::1/128"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("HostIPsToCIDRs = %v, want %v", got, want)
	}
	if empty := HostIPsToCIDRs(nil); len(empty) != 0 {
		t.Fatalf("empty IP list should yield empty CIDRs, got %v", empty)
	}
}
