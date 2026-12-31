package helper

import (
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

// Port ACL helper semantics.
//
// The helper only ever writes the dedicated table `inet micromgr_port_acl`.
// Rules are generated locally from a typed policy: a fixed loopback return
// rule followed by DROP-only rules per configured port. The chain policy is
// `accept` (the nftables default for a filter chain) so that traffic which is
// not matched by a DROP rule simply continues to the host's existing firewall
// and is never implicitly allowed by this table. No non-loopback accept rule
// is ever generated.
const (
	PortACLTableName    = "micromgr_port_acl"
	PortACLChainName    = "ports"
	PortACLMaxCIDRs     = 512
	PortACLMaxEntries   = 256
	portACLHookLine     = "type filter hook input priority filter - 10; policy accept;"
	portACLLoopbackLine = `iifname "lo" return`
)

var portACLAllowedModes = map[string]bool{
	"open": true, "local_only": true, "allowlist": true, "denylist": true,
}

var portACLAllowedProtos = map[string]bool{"tcp": true, "udp": true, "sctp": true}

// PortACLEntry is one port's drop-only policy in the dedicated table.
type PortACLEntry struct {
	Proto      string   `json:"proto"`
	Port       int      `json:"port"`
	Mode       string   `json:"mode"`
	AllowCIDRs []string `json:"allow_cidrs"`
	DenyCIDRs  []string `json:"deny_cidrs"`
	Revision   int      `json:"revision"`
}

// PortACLPolicy is the validated, typed policy for one atomic table rebuild.
type PortACLPolicy struct {
	Entries  []PortACLEntry `json:"entries"`
	Revision int            `json:"revision"`
}

func portACLInt(v any) (int, bool) {
	switch t := v.(type) {
	case float64:
		if t != float64(int64(t)) {
			return 0, false
		}
		return int(t), true
	case float32:
		if t != float32(int64(t)) {
			return 0, false
		}
		return int(t), true
	case int:
		return t, true
	case int32:
		return int(t), true
	case int64:
		if t != int64(int(t)) {
			return 0, false
		}
		return int(t), true
	case json.Number:
		n, err := t.Int64()
		if err != nil || n != int64(int(n)) {
			return 0, false
		}
		return int(n), true
	default:
		return 0, false
	}
}

func portACLStringSlice(v any, field string) ([]string, error) {
	if v == nil {
		return nil, nil
	}
	switch t := v.(type) {
	case []string:
		return t, nil
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			s, ok := item.(string)
			if !ok {
				return nil, codeErr("validation_failed", field+" must be an array of strings")
			}
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, codeErr("validation_failed", field+" must be an array of strings")
	}
}

// NormalizePortACLCIDR validates a CIDR (or bare IP, expanded to /32 or /128)
// and returns its canonical network form.
func NormalizePortACLCIDR(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("empty CIDR")
	}
	if !strings.Contains(s, "/") {
		ip := net.ParseIP(s)
		if ip == nil {
			return "", fmt.Errorf("invalid CIDR")
		}
		if v4 := ip.To4(); v4 != nil {
			return v4.String() + "/32", nil
		}
		return ip.String() + "/128", nil
	}
	_, ipnet, err := net.ParseCIDR(s)
	if err != nil {
		return "", fmt.Errorf("invalid CIDR")
	}
	return ipnet.String(), nil
}

func normalizePortACLCIDRs(items []string, field string, max int) ([]string, error) {
	if len(items) > max {
		return nil, codeErr("validation_failed", fmt.Sprintf("%s accepts at most %d entries", field, max))
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(items))
	for _, raw := range items {
		c, err := NormalizePortACLCIDR(raw)
		if err != nil {
			return nil, codeErr("validation_failed", field+" contains an invalid CIDR")
		}
		if seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	sort.Strings(out)
	return out, nil
}

func portACLEntryFromMap(m map[string]any) (PortACLEntry, error) {
	var e PortACLEntry
	allowed := map[string]bool{
		"proto": true, "port": true, "mode": true,
		"allow_cidrs": true, "deny_cidrs": true, "revision": true,
	}
	for k := range m {
		if !allowed[k] {
			return e, codeErr("validation_failed", fmt.Sprintf("unexpected field %q in ACL entry", k))
		}
	}
	proto := "tcp"
	if v, ok := m["proto"]; ok && v != nil {
		s, ok := v.(string)
		if !ok {
			return e, codeErr("validation_failed", "proto must be a string")
		}
		if s = strings.ToLower(strings.TrimSpace(s)); s != "" {
			proto = s
		}
	}
	if !portACLAllowedProtos[proto] {
		return e, codeErr("validation_failed", "proto must be one of tcp, udp, sctp")
	}
	e.Proto = proto

	port, ok := portACLInt(m["port"])
	if !ok || port < 1 || port > 65535 {
		return e, codeErr("validation_failed", "port must be an integer in 1..65535")
	}
	e.Port = port

	mode, ok := m["mode"].(string)
	if !ok {
		return e, codeErr("validation_failed", "mode is required")
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if !portACLAllowedModes[mode] {
		return e, codeErr("validation_failed", "mode must be one of open, local_only, allowlist, denylist")
	}
	e.Mode = mode

	rev, ok := portACLInt(m["revision"])
	if !ok || rev <= 0 {
		return e, codeErr("validation_failed", "revision must be a positive integer")
	}
	e.Revision = rev

	allow, err := portACLStringSlice(m["allow_cidrs"], "allow_cidrs")
	if err != nil {
		return e, err
	}
	deny, err := portACLStringSlice(m["deny_cidrs"], "deny_cidrs")
	if err != nil {
		return e, err
	}
	if len(allow)+len(deny) > PortACLMaxCIDRs {
		return e, codeErr("validation_failed", fmt.Sprintf("at most %d CIDRs are allowed per port entry", PortACLMaxCIDRs))
	}
	if e.AllowCIDRs, err = normalizePortACLCIDRs(allow, "allow_cidrs", PortACLMaxCIDRs); err != nil {
		return e, err
	}
	if e.DenyCIDRs, err = normalizePortACLCIDRs(deny, "deny_cidrs", PortACLMaxCIDRs); err != nil {
		return e, err
	}
	return e, nil
}

// ParsePortACLPolicy parses and validates the helper's typed ACL payload. It
// accepts either a complete `entries` array (atomic replace) or the single
// port fields proto/port/mode/allow_cidrs/deny_cidrs/revision (treated as a
// one-entry list). The table name is fixed and cannot be overridden.
func ParsePortACLPolicy(params map[string]any) (PortACLPolicy, error) {
	var pol PortACLPolicy
	if len(params) == 0 {
		return pol, codeErr("validation_failed", "ACL policy payload is required")
	}
	allowed := map[string]bool{
		"entries": true, "proto": true, "port": true, "mode": true,
		"allow_cidrs": true, "deny_cidrs": true, "revision": true,
		"table": true, "reason": true,
	}
	for k := range params {
		if !allowed[k] {
			return pol, codeErr("validation_failed", fmt.Sprintf("unexpected field %q", k))
		}
	}
	if v, ok := params["table"]; ok && v != nil {
		s, ok := v.(string)
		if !ok || strings.TrimSpace(s) != PortACLTableName {
			return pol, codeErr("validation_failed", "table is fixed to micromgr_port_acl")
		}
	}
	if v, ok := params["reason"]; ok && v != nil {
		if _, ok := v.(string); !ok {
			return pol, codeErr("validation_failed", "reason must be a string")
		}
	}
	topRev, hasTopRev := 0, false
	if v, ok := params["revision"]; ok && v != nil {
		n, ok := portACLInt(v)
		if !ok || n <= 0 {
			return pol, codeErr("validation_failed", "revision must be a positive integer")
		}
		topRev, hasTopRev = n, true
	}

	if rawEntries, exists := params["entries"]; exists {
		for _, k := range []string{"proto", "port", "mode", "allow_cidrs", "deny_cidrs"} {
			if _, dup := params[k]; dup {
				return pol, codeErr("validation_failed", "entries cannot be combined with single-entry fields")
			}
		}
		items, ok := rawEntries.([]any)
		if !ok {
			if typed, ok2 := rawEntries.([]map[string]any); ok2 {
				items = make([]any, 0, len(typed))
				for _, t := range typed {
					items = append(items, t)
				}
			} else {
				return pol, codeErr("validation_failed", "entries must be an array")
			}
		}
		if len(items) > PortACLMaxEntries {
			return pol, codeErr("validation_failed", fmt.Sprintf("at most %d port entries are allowed", PortACLMaxEntries))
		}
		seen := map[string]bool{}
		entries := make([]PortACLEntry, 0, len(items))
		for _, it := range items {
			m, ok := it.(map[string]any)
			if !ok {
				return pol, codeErr("validation_failed", "each entries item must be an object")
			}
			e, err := portACLEntryFromMap(m)
			if err != nil {
				return pol, err
			}
			key := e.Proto + "/" + strconv.Itoa(e.Port)
			if seen[key] {
				return pol, codeErr("validation_failed", "duplicate ACL entry for "+key)
			}
			seen[key] = true
			entries = append(entries, e)
		}
		pol.Entries = entries
		if hasTopRev {
			pol.Revision = topRev
		} else if len(entries) > 0 {
			maxRev := 0
			for _, e := range entries {
				if e.Revision > maxRev {
					maxRev = e.Revision
				}
			}
			pol.Revision = maxRev
		} else {
			return pol, codeErr("validation_failed", "revision is required when entries is empty")
		}
		return pol, nil
	}

	// Single-port legacy/current action payload.
	entryParams := make(map[string]any, len(params))
	for k, v := range params {
		if k == "table" || k == "reason" {
			continue
		}
		entryParams[k] = v
	}
	e, err := portACLEntryFromMap(entryParams)
	if err != nil {
		return pol, err
	}
	if hasTopRev && topRev != e.Revision {
		return pol, codeErr("validation_failed", "revision mismatch")
	}
	pol.Entries = []PortACLEntry{e}
	pol.Revision = e.Revision
	return pol, nil
}

func normalizePortACLProto(proto string) string {
	p := strings.ToLower(strings.TrimSpace(proto))
	switch p {
	case "tcp6":
		return "tcp"
	case "udp6":
		return "udp"
	case "sctp6":
		return "sctp"
	}
	if p == "" {
		return "tcp"
	}
	return p
}

// splitPortACLCIDRs splits canonical CIDRs into IPv4 and IPv6 lists.
func splitPortACLCIDRs(cidrs []string) (v4, v6 []string) {
	seen := map[string]bool{}
	for _, raw := range cidrs {
		c, err := NormalizePortACLCIDR(raw)
		if err != nil || c == "" || seen[c] {
			continue
		}
		seen[c] = true
		_, ipnet, err := net.ParseCIDR(c)
		if err != nil {
			continue
		}
		if ipnet.IP.To4() != nil {
			v4 = append(v4, c)
		} else {
			v6 = append(v6, c)
		}
	}
	sort.Strings(v4)
	sort.Strings(v6)
	return v4, v6
}

// PortACLEntryRules returns the drop-only nft rules for a single port entry.
// The loopback return rule is chain-level and is not repeated here. When an
// allowlist has no address of an address family, a catch-all DROP for that
// family is emitted so that IPv6 (or IPv4) cannot bypass the allowlist.
func PortACLEntryRules(e PortACLEntry) []string {
	proto := normalizePortACLProto(e.Proto)
	l4 := fmt.Sprintf("%s dport %d", proto, e.Port)
	v4Allow, v6Allow := splitPortACLCIDRs(e.AllowCIDRs)
	v4Deny, v6Deny := splitPortACLCIDRs(e.DenyCIDRs)
	rules := []string{}
	switch e.Mode {
	case "local_only":
		rules = append(rules,
			l4+" meta nfproto ipv4 drop",
			l4+" meta nfproto ipv6 drop",
		)
	case "allowlist":
		if len(v4Deny) > 0 {
			rules = append(rules, fmt.Sprintf("%s meta nfproto ipv4 ip saddr { %s } drop", l4, strings.Join(v4Deny, ", ")))
		}
		if len(v6Deny) > 0 {
			rules = append(rules, fmt.Sprintf("%s meta nfproto ipv6 ip6 saddr { %s } drop", l4, strings.Join(v6Deny, ", ")))
		}
		if len(v4Allow) > 0 {
			rules = append(rules, fmt.Sprintf("%s meta nfproto ipv4 ip saddr != { %s } drop", l4, strings.Join(v4Allow, ", ")))
		} else {
			rules = append(rules, l4+" meta nfproto ipv4 drop")
		}
		if len(v6Allow) > 0 {
			rules = append(rules, fmt.Sprintf("%s meta nfproto ipv6 ip6 saddr != { %s } drop", l4, strings.Join(v6Allow, ", ")))
		} else {
			rules = append(rules, l4+" meta nfproto ipv6 drop")
		}
	case "denylist":
		if len(v4Deny) > 0 {
			rules = append(rules, fmt.Sprintf("%s meta nfproto ipv4 ip saddr { %s } drop", l4, strings.Join(v4Deny, ", ")))
		}
		if len(v6Deny) > 0 {
			rules = append(rules, fmt.Sprintf("%s meta nfproto ipv6 ip6 saddr { %s } drop", l4, strings.Join(v6Deny, ", ")))
		}
	case "open":
		// open: no rule for this port
	}
	return rules
}

// PortACLScriptDropCount returns how many DROP rules a rendered script carries.
func PortACLScriptDropCount(pol PortACLPolicy) int {
	n := 0
	for _, e := range pol.Entries {
		n += len(PortACLEntryRules(e))
	}
	return n
}

// PortACLScript renders the complete nftables script for the dedicated table.
// The "table / delete table / table { ... }" sequence replaces the whole table
// atomically within one nft -f transaction. Only `inet micromgr_port_acl` is
// referenced. The only accept token in the script is the chain policy
// `policy accept`, which means unmatched traffic continues to the existing
// firewall rules normally (this table never allows anything by itself).
func PortACLScript(pol PortACLPolicy) string {
	entries := append([]PortACLEntry(nil), pol.Entries...)
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].Port != entries[j].Port {
			return entries[i].Port < entries[j].Port
		}
		return normalizePortACLProto(entries[i].Proto) < normalizePortACLProto(entries[j].Proto)
	})
	var sb strings.Builder
	sb.WriteString("table inet " + PortACLTableName + "\n")
	sb.WriteString("delete table inet " + PortACLTableName + "\n")
	sb.WriteString("table inet " + PortACLTableName + " {\n")
	sb.WriteString("  chain " + PortACLChainName + " {\n")
	sb.WriteString("    " + portACLHookLine + "\n")
	sb.WriteString("    " + portACLLoopbackLine + "\n")
	for _, e := range entries {
		for _, r := range PortACLEntryRules(e) {
			sb.WriteString("    " + r + "\n")
		}
	}
	sb.WriteString("  }\n}\n")
	return sb.String()
}

// VerifyPortACLListing post-checks `nft list table inet micromgr_port_acl`
// output: the expected table/chain and loopback return rule must exist and the
// number of DROP tokens must equal the number of DROP rules generated from the
// policy. (Exported so the Linux helper and tests share one check.)
func VerifyPortACLListing(listing string, wantDrops int) bool {
	if !strings.Contains(listing, "table inet "+PortACLTableName) {
		return false
	}
	if !strings.Contains(listing, "chain "+PortACLChainName) {
		return false
	}
	if !strings.Contains(listing, portACLLoopbackLine) {
		return false
	}
	drops := 0
	for _, tok := range strings.Fields(listing) {
		if tok == "drop" {
			drops++
		}
	}
	return drops == wantDrops
}
