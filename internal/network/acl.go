package network

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/internal/ids"
	"github.com/mkzhou1991/micro-ops/internal/store"
)

const (
	// ACLTableName / ACLTableRef name the only nftables table the platform
	// manages for port ACLs.
	ACLTableName = "micromgr_port_acl"
	ACLTableRef  = "inet micromgr_port_acl"

	aclMaxIPGroupCIDRs      = 64
	aclMaxHostGroupMembers  = 100
	aclMaxGroupIDsPerPolicy = 100
	aclMaxPolicyCIDRs       = 512
	aclGroupNameMaxRunes    = 64
)

var (
	aclValidModes = map[string]bool{"open": true, "local_only": true, "allowlist": true, "denylist": true}
	aclValidKinds = map[string]bool{"ip": true, "host": true}
	acceptWordRE  = regexp.MustCompile(`(?i)accept`)
)

// PolicyIntent is the fully resolved, typed port ACL intent used for previews
// and as the helper payload source. JSON fields are complete: caller/helper can
// build the nftables payload from HostID/Proto/Port/Mode/AllowCIDRs/DenyCIDRs/
// Version/Table without re-reading the database.
type PolicyIntent struct {
	PortID          string     `json:"port_id"`
	HostID          string     `json:"host_id"`
	Proto           string     `json:"proto"`
	Port            int        `json:"port"`
	Mode            string     `json:"mode"`
	AllowGroupIDs   []string   `json:"allow_group_ids"`
	DenyGroupIDs    []string   `json:"deny_group_ids"`
	AllowGroupNames []string   `json:"allow_group_names"`
	DenyGroupNames  []string   `json:"deny_group_names"`
	AllowCIDRs      []string   `json:"allow_cidrs"`
	DenyCIDRs       []string   `json:"deny_cidrs"`
	Version         int        `json:"version"`
	NeedsReapply    bool       `json:"needs_reapply"`
	Reason          string     `json:"reason"`
	UpdatedBy       string     `json:"updated_by"`
	UpdatedAt       *time.Time `json:"updated_at"`
	Table           string     `json:"table"`
}

type dbQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

type aclGroupRow struct {
	ID          string
	Name        string
	Kind        string
	CIDRs       []string
	HostIDs     []string
	HostGroupID string
	Builtin     bool
	CreatedAt   time.Time
	CreatedBy   string
}

type aclPortRow struct {
	ID          string
	HostID      string
	Proto       string
	BindAddr    string
	Port        int
	ProcessName string
}

type aclPolicyRow struct {
	Mode          string
	AllowGroupIDs []string
	DenyGroupIDs  []string
	Version       int
	NeedsReapply  bool
	Reason        string
	UpdatedBy     string
	UpdatedAt     *time.Time
	Exists        bool
}

func decodeJSONStringSlice(raw []byte) []string {
	out := []string{}
	if len(bytes.TrimSpace(raw)) == 0 {
		return out
	}
	if err := json.Unmarshal(raw, &out); err != nil || out == nil {
		return []string{}
	}
	return out
}

func normalizeACLMode(mode string) (string, error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	if !aclValidModes[m] {
		return "", validationErrorf("mode 仅支持 open、local_only、allowlist、denylist")
	}
	return m, nil
}

func safeMsg(s string) string {
	return truncateRunes(sanitizeACLText(s), 64)
}

func sanitizeACLText(s string) string {
	s = acceptWordRE.ReplaceAllString(s, "allow")
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

// normalizeCIDRAny accepts a CIDR or a bare IP (expanded to /32 or /128),
// returning the canonical network form and whether it is IPv6.
func normalizeCIDRAny(raw string) (cidr string, isV6 bool, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false, false
	}
	if !strings.Contains(s, "/") {
		ip := net.ParseIP(s)
		if ip == nil {
			return "", false, false
		}
		if v4 := ip.To4(); v4 != nil {
			return v4.String() + "/32", false, true
		}
		return ip.String() + "/128", true, true
	}
	_, ipnet, err := net.ParseCIDR(s)
	if err != nil {
		return "", false, false
	}
	if ipnet.IP.To4() != nil {
		return ipnet.String(), false, true
	}
	return ipnet.String(), true, true
}

// normalizeCIDRListStrict validates user supplied CIDRs for ACL group CRUD:
// each item must be a legal CIDR, duplicates are removed and the list is
// canonicalised and sorted. Empty input is rejected.
func normalizeCIDRListStrict(items []string, max int, field string) ([]string, error) {
	if len(items) > max {
		return nil, validationErrorf("%s 最多允许 %d 条 CIDR", field, max)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(items))
	for _, raw := range items {
		s := strings.TrimSpace(raw)
		if s == "" {
			return nil, validationErrorf("%s 包含空 CIDR", field)
		}
		_, ipnet, err := net.ParseCIDR(s)
		if err != nil {
			return nil, validationErrorf("%s 包含非法 CIDR: %s", field, truncateRunes(s, 64))
		}
		c := ipnet.String()
		if seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, validationErrorf("%s 不能为空", field)
	}
	if len(out) > max {
		return nil, validationErrorf("%s 去重后仍超过 %d 条上限", field, max)
	}
	sort.Strings(out)
	return out, nil
}

// ipsToCIDRs converts member host IPs into /32 (IPv4) and /128 (IPv6) entries,
// ignoring empty/invalid values.
func ipsToCIDRs(ips []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(ips))
	for _, raw := range ips {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		ip := net.ParseIP(s)
		if ip == nil {
			continue
		}
		var c string
		if v4 := ip.To4(); v4 != nil {
			c = v4.String() + "/32"
		} else {
			c = ip.String() + "/128"
		}
		if seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

func appendUniqueCIDRs(dst []string, items ...string) []string {
	seen := make(map[string]bool, len(dst)+len(items))
	for _, d := range dst {
		seen[d] = true
	}
	for _, it := range items {
		if it == "" || seen[it] {
			continue
		}
		seen[it] = true
		dst = append(dst, it)
	}
	return dst
}

// cleanACLGroupIDs trims, drops empty entries and deduplicates preserving order.
func cleanACLGroupIDs(ids []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(ids))
	for _, raw := range ids {
		s := strings.TrimSpace(raw)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func loadACLPortRow(ctx context.Context, q dbQuerier, portID string) (aclPortRow, error) {
	var p aclPortRow
	err := q.QueryRow(ctx, `SELECT id, host_id, proto, bind_addr, port, process_name FROM config.host_ports WHERE id=$1`, portID).
		Scan(&p.ID, &p.HostID, &p.Proto, &p.BindAddr, &p.Port, &p.ProcessName)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, notFoundErrorf("端口不存在")
	}
	return p, err
}

func loadACLPolicyRow(ctx context.Context, q dbQuerier, portID string) (aclPolicyRow, error) {
	p := aclPolicyRow{Mode: "open", AllowGroupIDs: []string{}, DenyGroupIDs: []string{}}
	var allowRaw, denyRaw []byte
	err := q.QueryRow(ctx, `SELECT mode, allow_group_ids_json, deny_group_ids_json, version, needs_reapply,
		reason, COALESCE(updated_by,''), updated_at
		FROM config.port_acl_policies WHERE port_id=$1`, portID).
		Scan(&p.Mode, &allowRaw, &denyRaw, &p.Version, &p.NeedsReapply, &p.Reason, &p.UpdatedBy, &p.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	p.Exists = true
	p.AllowGroupIDs = decodeJSONStringSlice(allowRaw)
	p.DenyGroupIDs = decodeJSONStringSlice(denyRaw)
	if p.UpdatedAt != nil {
		u := p.UpdatedAt.UTC()
		p.UpdatedAt = &u
	}
	return p, nil
}

func loadACLGroups(ctx context.Context, q dbQuerier, ids []string) (map[string]aclGroupRow, error) {
	out := make(map[string]aclGroupRow, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := q.Query(ctx, `SELECT id, name, kind, cidrs_json, host_ids_json, COALESCE(host_group_id,''),
		builtin, created_at, COALESCE(created_by,'')
		FROM config.acl_groups WHERE id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var g aclGroupRow
		var cidrsRaw, hostsRaw []byte
		if err := rows.Scan(&g.ID, &g.Name, &g.Kind, &cidrsRaw, &hostsRaw, &g.HostGroupID,
			&g.Builtin, &g.CreatedAt, &g.CreatedBy); err != nil {
			return nil, err
		}
		g.CIDRs = decodeJSONStringSlice(cidrsRaw)
		g.HostIDs = decodeJSONStringSlice(hostsRaw)
		g.CreatedAt = g.CreatedAt.UTC()
		out[g.ID] = g
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func scanHostIPLists(rows pgx.Rows, ips *[]string) error {
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return err
		}
		var list []string
		if err := json.Unmarshal(raw, &list); err != nil {
			continue
		}
		*ips = append(*ips, list...)
	}
	return rows.Err()
}

// expandACLGroupWithMembers computes the CIDR expansion of one ACL group from
// already-resolved member IP lists:
//   - ip groups yield their canonical CIDRs (invalid/empty entries ignored);
//   - host groups yield /32 or /128 entries for the member hosts' IPs, where
//     groupMemberIPs are the IPs of host_group_id members and explicitMemberIPs
//     are the IPs of hosts listed in host_ids (both are unioned, invalid IPs
//     are ignored and duplicates are removed).
func expandACLGroupWithMembers(g aclGroupRow, groupMemberIPs, explicitMemberIPs []string) ([]string, error) {
	switch g.Kind {
	case "ip":
		out := []string{}
		seen := map[string]bool{}
		for _, raw := range g.CIDRs {
			c, _, ok := normalizeCIDRAny(raw)
			if !ok || seen[c] {
				continue
			}
			seen[c] = true
			out = append(out, c)
		}
		return out, nil
	case "host":
		ips := make([]string, 0, len(groupMemberIPs)+len(explicitMemberIPs))
		ips = append(ips, groupMemberIPs...)
		ips = append(ips, explicitMemberIPs...)
		return ipsToCIDRs(ips), nil
	default:
		return nil, validationErrorf("名单组 %s 的类型不受支持", safeMsg(g.ID))
	}
}

// expandACLGroup expands one ACL group to its current CIDR membership by
// reading member host IP lists from the database and delegating the pure
// expansion to expandACLGroupWithMembers.
func expandACLGroup(ctx context.Context, q dbQuerier, g aclGroupRow) ([]string, error) {
	switch g.Kind {
	case "ip":
		return expandACLGroupWithMembers(g, nil, nil)
	case "host":
		var groupIPs, explicitIPs []string
		if g.HostGroupID != "" {
			rows, err := q.Query(ctx, `SELECT ip_list FROM config.hosts WHERE group_id=$1 ORDER BY id`, g.HostGroupID)
			if err != nil {
				return nil, err
			}
			if err := scanHostIPLists(rows, &groupIPs); err != nil {
				return nil, err
			}
		}
		if len(g.HostIDs) > 0 {
			rows, err := q.Query(ctx, `SELECT ip_list FROM config.hosts WHERE id = ANY($1) ORDER BY id`, g.HostIDs)
			if err != nil {
				return nil, err
			}
			if err := scanHostIPLists(rows, &explicitIPs); err != nil {
				return nil, err
			}
		}
		return expandACLGroupWithMembers(g, groupIPs, explicitIPs)
	default:
		return nil, validationErrorf("名单组 %s 的类型不受支持", safeMsg(g.ID))
	}
}

// resolveACLGroupList loads the referenced groups, rejects missing IDs and
// returns their names and expanded, de-duplicated CIDRs.
func resolveACLGroupList(ctx context.Context, q dbQuerier, ids []string) ([]string, []string, error) {
	names := []string{}
	cidrs := []string{}
	if len(ids) == 0 {
		return names, cidrs, nil
	}
	groups, err := loadACLGroups(ctx, q, ids)
	if err != nil {
		return nil, nil, err
	}
	missing := make([]string, 0)
	for _, id := range ids {
		if _, ok := groups[id]; !ok {
			missing = append(missing, id)
		}
	}
	if len(missing) > 0 {
		return nil, nil, validationErrorf("引用的名单组不存在: %s", strings.Join(missing, ", "))
	}
	for _, id := range ids {
		g := groups[id]
		if !aclValidKinds[g.Kind] {
			return nil, nil, validationErrorf("名单组 %s 的类型不受支持", safeMsg(g.ID))
		}
		expanded, err := expandACLGroup(ctx, q, g)
		if err != nil {
			return nil, nil, err
		}
		names = append(names, g.Name)
		cidrs = appendUniqueCIDRs(cidrs, expanded...)
	}
	return names, cidrs, nil
}

func buildPolicyIntent(ctx context.Context, q dbQuerier, port aclPortRow, mode string, allowIDs, denyIDs []string) (PolicyIntent, error) {
	modeN, err := normalizeACLMode(mode)
	if err != nil {
		return PolicyIntent{}, err
	}
	allow, deny, err := normalizePolicyLists(modeN, allowIDs, denyIDs)
	if err != nil {
		return PolicyIntent{}, err
	}
	allowNames, allowCIDRs, err := resolveACLGroupList(ctx, q, allow)
	if err != nil {
		return PolicyIntent{}, err
	}
	denyNames, denyCIDRs, err := resolveACLGroupList(ctx, q, deny)
	if err != nil {
		return PolicyIntent{}, err
	}
	if allowNames == nil {
		allowNames = []string{}
	}
	if denyNames == nil {
		denyNames = []string{}
	}
	if allowCIDRs == nil {
		allowCIDRs = []string{}
	}
	if denyCIDRs == nil {
		denyCIDRs = []string{}
	}
	return PolicyIntent{
		PortID: port.ID, HostID: port.HostID, Proto: normalizeProto(port.Proto), Port: port.Port,
		Mode: modeN, AllowGroupIDs: allow, DenyGroupIDs: deny,
		AllowGroupNames: allowNames, DenyGroupNames: denyNames,
		AllowCIDRs: allowCIDRs, DenyCIDRs: denyCIDRs,
		Table: ACLTableName,
	}, nil
}

// normalizePolicyLists applies the per-mode semantics of the allow/deny group
// lists and rejects empty required lists:
//   - open / local_only: both lists are cleared (the port is unrestricted);
//   - denylist: allow list is cleared, deny list must be non-empty;
//   - allowlist: allow list must be non-empty, deny list is optional (extra deny).
func normalizePolicyLists(mode string, allowIDs, denyIDs []string) ([]string, []string, error) {
	modeN, err := normalizeACLMode(mode)
	if err != nil {
		return nil, nil, err
	}
	allow := cleanACLGroupIDs(allowIDs)
	deny := cleanACLGroupIDs(denyIDs)
	switch modeN {
	case "open", "local_only":
		allow, deny = []string{}, []string{}
	case "denylist":
		allow = []string{}
		if len(deny) == 0 {
			return nil, nil, validationErrorf("denylist 模式必须至少提供一个拒绝名单组")
		}
	case "allowlist":
		if len(allow) == 0 {
			return nil, nil, validationErrorf("allowlist 模式必须至少提供一个允许名单组")
		}
	}
	if len(allow) > aclMaxGroupIDsPerPolicy || len(deny) > aclMaxGroupIDsPerPolicy {
		return nil, nil, validationErrorf("单个策略最多引用 %d 个名单组", aclMaxGroupIDsPerPolicy)
	}
	return allow, deny, nil
}

// aclPolicyRefs is the pair of ACL group ID lists stored on one policy row.
type aclPolicyRefs struct {
	AllowGroupIDs []string
	DenyGroupIDs  []string
}

// aclGroupInUse reports whether any port ACL policy references the group in
// its allow or deny list. Used by DELETE /acl-groups/{id} to refuse deleting a
// referenced group with 409 acl_group_in_use.
func aclGroupInUse(groupID string, policies []aclPolicyRefs) bool {
	if groupID == "" {
		return false
	}
	for _, p := range policies {
		for _, id := range p.AllowGroupIDs {
			if id == groupID {
				return true
			}
		}
		for _, id := range p.DenyGroupIDs {
			if id == groupID {
				return true
			}
		}
	}
	return false
}

// ResolveACLPolicy returns the stored port ACL intent with group references
// expanded to their current CIDRs (host groups are expanded at read time, so
// membership changes are reflected without re-saving the policy). A port with
// no policy row resolves to open/version 0. Invalid stored intents (for example
// an allowlist with no allow group) return a validation error.
func ResolveACLPolicy(ctx context.Context, st *store.Store, portID string) (PolicyIntent, error) {
	var zero PolicyIntent
	if st == nil || st.Pool == nil {
		return zero, fmt.Errorf("store is not available")
	}
	pid := strings.TrimSpace(portID)
	if pid == "" {
		return zero, validationErrorf("port_id 不能为空")
	}
	port, err := loadACLPortRow(ctx, st.Pool, pid)
	if err != nil {
		return zero, err
	}
	pol, err := loadACLPolicyRow(ctx, st.Pool, pid)
	if err != nil {
		return zero, err
	}
	intent, err := buildPolicyIntent(ctx, st.Pool, port, pol.Mode, pol.AllowGroupIDs, pol.DenyGroupIDs)
	if err != nil {
		return zero, err
	}
	intent.Version = pol.Version
	intent.NeedsReapply = pol.NeedsReapply
	intent.Reason = pol.Reason
	intent.UpdatedBy = pol.UpdatedBy
	intent.UpdatedAt = pol.UpdatedAt
	return intent, nil
}

// ValidateACLRequest validates a requested port ACL change: port ownership by
// hostID, mode, non-empty required group lists, group existence and group kind
// validity. It returns the resolved intent for preview/apply where Version is
// the proposed next policy version (stored version + 1). It never writes to
// the database.
func ValidateACLRequest(ctx context.Context, st *store.Store, hostID, portID, mode string, allowIDs, denyIDs []string) (PolicyIntent, error) {
	var zero PolicyIntent
	if st == nil || st.Pool == nil {
		return zero, fmt.Errorf("store is not available")
	}
	hid := strings.TrimSpace(hostID)
	pid := strings.TrimSpace(portID)
	if hid == "" || pid == "" {
		return zero, validationErrorf("host_id 与 port_id 不能为空")
	}
	if _, err := normalizeACLMode(mode); err != nil {
		return zero, err
	}
	port, err := loadACLPortRow(ctx, st.Pool, pid)
	if err != nil {
		return zero, err
	}
	if port.HostID != hid {
		return zero, validationErrorf("端口不属于目标主机")
	}
	intent, err := buildPolicyIntent(ctx, st.Pool, port, mode, allowIDs, denyIDs)
	if err != nil {
		return zero, err
	}
	cur, err := loadACLPolicyRow(ctx, st.Pool, pid)
	if err != nil {
		return zero, err
	}
	intent.Version = cur.Version + 1
	if intent.Version < 1 {
		intent.Version = 1
	}
	intent.NeedsReapply = false
	intent.Reason = cur.Reason
	intent.UpdatedBy = cur.UpdatedBy
	intent.UpdatedAt = nil
	return intent, nil
}

func splitCIDRsForRules(cidrs []string) (v4, v6 []string) {
	seen := map[string]bool{}
	for _, raw := range cidrs {
		c, isV6, ok := normalizeCIDRAny(raw)
		if !ok || seen[c] {
			continue
		}
		seen[c] = true
		if isV6 {
			v6 = append(v6, c)
		} else {
			v4 = append(v4, c)
		}
	}
	sort.Strings(v4)
	sort.Strings(v6)
	return v4, v6
}

// buildPortDropRules generates the drop-only nft rules for one port. The rule
// text is kept in sync with internal/helper.PortACLEntryRules. Only `drop`
// verdicts are emitted. An allowlist without an entry for an address family
// drops that whole family so IPv6 can never bypass an IPv4-only allowlist.
func buildPortDropRules(proto string, port int, mode string, allowCIDRs, denyCIDRs []string) []string {
	l4 := fmt.Sprintf("%s dport %d", proto, port)
	v4Allow, v6Allow := splitCIDRsForRules(allowCIDRs)
	v4Deny, v6Deny := splitCIDRsForRules(denyCIDRs)
	rules := []string{}
	switch mode {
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
		// no port-specific rule
	}
	return rules
}

func summarizeCIDRList(cidrs []string) string {
	if len(cidrs) == 0 {
		return "无"
	}
	const maxShown = 12
	if len(cidrs) <= maxShown {
		return strings.Join(cidrs, ", ")
	}
	return fmt.Sprintf("%s 等 %d 条", strings.Join(cidrs[:maxShown], ", "), len(cidrs))
}

func summarizeGroupNames(names []string) string {
	if len(names) == 0 {
		return "无"
	}
	shown := names
	suffix := ""
	if len(shown) > 8 {
		shown = shown[:8]
		suffix = fmt.Sprintf(" 等 %d 个", len(names))
	}
	safe := make([]string, 0, len(shown))
	for _, n := range shown {
		safe = append(safe, sanitizeACLText(n))
	}
	return strings.Join(safe, "、") + suffix
}

// BuildRuleSummary renders a human-readable summary, a multi-line diff/rules
// explanation and the concrete per-port nft rule strings. Only `drop` rules
// are ever emitted for a port (loopback is handled by the fixed chain-level
// return rule) and the text is guaranteed not to contain the allow-verdict
// keyword. The only table referenced is inet micromgr_port_acl.
func BuildRuleSummary(hostID, proto string, port int, intent PolicyIntent) (summary string, diff string, rules []string) {
	host := sanitizeACLText(hostID)
	if host == "" {
		host = "unknown-host"
	}
	p := strings.ToLower(strings.TrimSpace(proto))
	if p == "" {
		p = "tcp"
	}
	switch p {
	case "tcp6":
		p = "tcp"
	case "udp6":
		p = "udp"
	case "sctp6":
		p = "sctp"
	}
	fail := func(reason string) (string, string, []string) {
		s := fmt.Sprintf("端口访问策略无法生成规则：%s。未生成任何规则，也未修改任何防火墙。", reason)
		d := fmt.Sprintf("# 端口访问策略规则说明\n# 主机: %s\n# 无法生成规则: %s\n# 未生成任何 drop 规则\n", host, reason)
		return acceptWordRE.ReplaceAllString(s, "allow"), acceptWordRE.ReplaceAllString(d, "allow"), []string{}
	}
	if p != "tcp" && p != "udp" && p != "sctp" {
		return fail(fmt.Sprintf("不支持的协议 %s（仅支持 tcp/udp/sctp）", safeMsg(proto)))
	}
	if port < 1 || port > 65535 {
		return fail(fmt.Sprintf("端口 %d 超出 1..65535 范围", port))
	}
	mode, err := normalizeACLMode(intent.Mode)
	if err != nil {
		return fail("不支持的策略模式（仅支持 open/local_only/allowlist/denylist）")
	}
	allow := []string{}
	deny := []string{}
	switch mode {
	case "allowlist":
		allow = append(allow, intent.AllowCIDRs...)
		deny = append(deny, intent.DenyCIDRs...)
	case "denylist":
		deny = append(deny, intent.DenyCIDRs...)
	}
	rules = buildPortDropRules(p, port, mode, allow, deny)
	v4a, v6a := splitCIDRsForRules(allow)
	v4d, v6d := splitCIDRsForRules(deny)
	totalV4, totalV6 := 0, 0
	for _, r := range rules {
		if strings.Contains(r, "nfproto ipv4") {
			totalV4++
		} else if strings.Contains(r, "nfproto ipv6") {
			totalV6++
		}
	}

	modeLabel := map[string]string{
		"open": "open（开放，不保留本端口 drop 规则）", "local_only": "local_only（仅本机回环可访问）",
		"allowlist": "allowlist（白名单，未覆盖来源全部 drop）", "denylist": "denylist（黑名单，命中来源 drop）",
	}[mode]
	header := fmt.Sprintf("主机 %s 的 %s/%d 端口访问策略：%s 模式。", host, p, port, modeLabel)

	var body string
	switch mode {
	case "open":
		body = fmt.Sprintf("影响：仅原子替换 nftables 专用表 inet micromgr_port_acl；本端口不保留任何 drop 规则；回环流量由固定规则放行；IPv4 与 IPv6 来源均不因本策略被 drop；不新增任何非回环放行规则、不放宽现有防火墙；不修改其他防火墙表/链，不修改服务监听绑定。允许组：%s；拒绝组：%s。",
			summarizeGroupNames(intent.AllowGroupNames), summarizeGroupNames(intent.DenyGroupNames))
	case "local_only":
		body = fmt.Sprintf("影响：仅向 nftables 专用表 inet micromgr_port_acl 写入该端口的 drop 规则；回环流量由固定规则放行；非回环的 IPv4 与 IPv6 来源全部 drop；未命中流量继续交由主机现有防火墙处理；不修改其他防火墙表/链，不修改服务监听绑定。")
	case "allowlist":
		body = fmt.Sprintf("允许名单组：%s；额外拒绝名单组：%s。白名单 IPv4 条目：%s（无条目时全部 IPv4 来源 drop）；白名单 IPv6 条目：%s（无条目时全部 IPv6 来源 drop）；额外拒绝 IPv4 条目：%s；额外拒绝 IPv6 条目：%s。影响：仅向 nftables 专用表 inet micromgr_port_acl 写入该端口的 drop 规则；回环流量由固定规则放行；IPv4 与 IPv6 同等匹配，白名单未覆盖的来源（含未覆盖的 IPv6 来源）全部 drop；未命中流量继续交由主机现有防火墙处理；不新增任何非回环放行规则；不修改其他防火墙表/链，不修改服务监听绑定。",
			summarizeGroupNames(intent.AllowGroupNames), summarizeGroupNames(intent.DenyGroupNames),
			summarizeCIDRList(v4a), summarizeCIDRList(v6a), summarizeCIDRList(v4d), summarizeCIDRList(v6d))
	case "denylist":
		body = fmt.Sprintf("拒绝名单组：%s。拒绝 IPv4 条目：%s；拒绝 IPv6 条目：%s。影响：仅向 nftables 专用表 inet micromgr_port_acl 写入该端口的 drop 规则；回环流量由固定规则放行；仅对拒绝 CIDR 来源 drop（IPv4 与 IPv6 同等匹配）；其余流量继续交由主机现有防火墙处理；不新增任何非回环放行规则；不修改其他防火墙表/链，不修改服务监听绑定。",
			summarizeGroupNames(intent.DenyGroupNames), summarizeCIDRList(v4d), summarizeCIDRList(v6d))
	}
	summary = header + body

	lines := []string{
		"# 端口访问策略规则说明（仅 drop 规则；仅平台专用表）",
		fmt.Sprintf("# 主机: %s", host),
		fmt.Sprintf("# 端口: %s/%d（port_id=%s）", p, port, sanitizeACLText(intent.PortID)),
		fmt.Sprintf("# 模式: %s", mode),
		"# 作用表: inet micromgr_port_acl（仅原子替换该专用表；不修改其他表/链；不修改服务监听绑定）",
		`# 回环: iifname "lo" return（链级固定规则，放行回环；不是本端口规则）`,
		fmt.Sprintf("# 策略版本: %d", intent.Version),
	}
	if len(rules) > 0 {
		lines = append(lines, "# 本端口全部规则（每条均以 drop 结束）:")
		lines = append(lines, rules...)
	} else if mode == "open" {
		lines = append(lines, "# 本端口无 drop 规则（open 模式不保留任何端口规则）")
	} else {
		lines = append(lines, "# 拒绝名单展开后没有有效 CIDR，本端口无 drop 规则")
	}
	if mode == "allowlist" && len(v6a) == 0 {
		lines = append(lines, "# IPv6 白名单为空：全部 IPv6 来源 drop，防止 IPv6 绕过白名单")
	}
	lines = append(lines, fmt.Sprintf("# 汇总: 共 %d 条 drop 规则（IPv4 %d 条，IPv6 %d 条）；回环固定放行；未命中规则的流量继续交给主机现有防火墙", len(rules), totalV4, totalV6))
	diff = strings.Join(lines, "\n")

	summary = acceptWordRE.ReplaceAllString(summary, "allow")
	diff = acceptWordRE.ReplaceAllString(diff, "allow")
	return summary, diff, rules
}

func normalizePolicyJSON(v any) ([]byte, error) {
	switch t := v.(type) {
	case nil:
		return []byte("{}"), nil
	case json.RawMessage:
		if len(bytes.TrimSpace(t)) == 0 {
			return []byte("{}"), nil
		}
		if !json.Valid(t) {
			return nil, validationErrorf("policy_json 不是合法 JSON")
		}
		return []byte(t), nil
	case []byte:
		if len(bytes.TrimSpace(t)) == 0 {
			return []byte("{}"), nil
		}
		if !json.Valid(t) {
			return nil, validationErrorf("policy_json 不是合法 JSON")
		}
		return []byte(t), nil
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return []byte("{}"), nil
		}
		if json.Valid([]byte(s)) {
			return []byte(s), nil
		}
		return json.Marshal(s)
	default:
		return json.Marshal(t)
	}
}

// RecordACLRevision appends one immutable revision history row inside the
// caller's transaction. policyJSON may be a string/[]byte/json.RawMessage of
// valid JSON or any JSON-marshalable value. Errors must fail the transaction.
func RecordACLRevision(ctx context.Context, tx pgx.Tx, hostID, portID string, version int, policyJSON any, jobID, result, actor string) error {
	if tx == nil {
		return fmt.Errorf("transaction is required")
	}
	hid := strings.TrimSpace(hostID)
	pid := strings.TrimSpace(portID)
	if hid == "" || pid == "" {
		return validationErrorf("host_id 与 port_id 不能为空")
	}
	if version <= 0 {
		return validationErrorf("version 必须为正整数")
	}
	raw, err := normalizePolicyJSON(policyJSON)
	if err != nil {
		return err
	}
	res := strings.ToLower(strings.TrimSpace(result))
	if res == "" {
		res = "applied"
	}
	if len(res) > 32 {
		res = res[:32]
	}
	var jobArg any
	if j := strings.TrimSpace(jobID); j != "" {
		jobArg = j
	}
	var actorArg any
	if a := strings.TrimSpace(actor); a != "" {
		actorArg = truncateRunes(a, 128)
	}
	_, err = tx.Exec(ctx, `INSERT INTO config.port_acl_revisions
		(id, port_id, host_id, version, policy_json, job_id, result, actor)
		VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7,$8)`,
		ids.New("aclrev"), pid, hid, version, string(raw), jobArg, res, actorArg)
	return err
}

// MarkACLNeedsReapplyForHosts flags every port ACL policy that references a
// host ACL group (explicit host_ids membership or host_group_id membership)
// affected by a change to the given hosts (for example their IP list changed).
// It never applies or changes any rules.
func MarkACLNeedsReapplyForHosts(ctx context.Context, st *store.Store, hostIDs []string) error {
	if st == nil || st.Pool == nil {
		return fmt.Errorf("store is not available")
	}
	clean := cleanACLGroupIDs(hostIDs)
	if len(clean) == 0 {
		return nil
	}
	_, err := st.Pool.Exec(ctx, `WITH affected_groups AS (
			SELECT id FROM config.acl_groups
			WHERE kind='host' AND (
				host_ids_json ?| $1::text[]
				OR host_group_id IN (
					SELECT DISTINCT group_id FROM config.hosts
					WHERE id = ANY($1::text[]) AND group_id IS NOT NULL
				)
			)
		), affected_ports AS (
			SELECT port_id FROM config.port_acl_policies
			WHERE allow_group_ids_json ?| ARRAY(SELECT id FROM affected_groups)
			   OR deny_group_ids_json ?| ARRAY(SELECT id FROM affected_groups)
		)
		UPDATE config.port_acl_policies SET needs_reapply=true, updated_at=now()
		WHERE port_id IN (SELECT port_id FROM affected_ports)`, clean)
	return err
}

// HelperEntry renders this intent as one helper `entries[]` element. Empty
// lists are always present as arrays so the helper payload shape is stable.
func (p PolicyIntent) HelperEntry() map[string]any {
	allow := p.AllowCIDRs
	if allow == nil {
		allow = []string{}
	}
	deny := p.DenyCIDRs
	if deny == nil {
		deny = []string{}
	}
	rev := p.Version
	if rev < 1 {
		rev = 1
	}
	return map[string]any{
		"proto": normalizeProto(p.Proto), "port": p.Port, "mode": p.Mode,
		"allow_cidrs": allow, "deny_cidrs": deny, "revision": rev,
	}
}

// BuildHostACLApplyPayload assembles the complete helper payload for one host:
// every configured port ACL policy of that host (resolved against current
// group membership), with change replacing the entry for change.PortID.
//
// The helper atomically rebuilds inet micromgr_port_acl from entries[], so the
// control plane MUST send the complete desired rule set, not just the changed
// port; otherwise applying one port would drop every other port's rules.
func BuildHostACLApplyPayload(ctx context.Context, st *store.Store, hostID string, change PolicyIntent) (map[string]any, error) {
	if st == nil || st.Pool == nil {
		return nil, fmt.Errorf("store is not available")
	}
	hid := strings.TrimSpace(hostID)
	if hid == "" || change.HostID != hid {
		return nil, validationErrorf("变更策略与目标主机不匹配")
	}
	if _, err := normalizeACLMode(change.Mode); err != nil {
		return nil, err
	}
	if change.PortID == "" || change.Port < 1 || change.Port > 65535 {
		return nil, validationErrorf("端口策略不完整")
	}
	if change.Version < 1 {
		return nil, validationErrorf("策略版本必须为正整数")
	}
	type storedPolicy struct {
		portID, proto, mode string
		port, version       int
		allow, deny         []string
	}
	rows, err := st.Pool.Query(ctx, `SELECT p.port_id, hp.proto, hp.port, p.mode,
		p.allow_group_ids_json, p.deny_group_ids_json, p.version
		FROM config.port_acl_policies p JOIN config.host_ports hp ON hp.id = p.port_id
		WHERE p.host_id=$1 ORDER BY hp.port ASC, hp.proto ASC, hp.bind_addr ASC, p.port_id ASC`, hid)
	if err != nil {
		return nil, err
	}
	stored := make([]storedPolicy, 0)
	for rows.Next() {
		var sp storedPolicy
		var allowRaw, denyRaw []byte
		if err := rows.Scan(&sp.portID, &sp.proto, &sp.port, &sp.mode, &allowRaw, &denyRaw, &sp.version); err != nil {
			rows.Close()
			return nil, err
		}
		sp.allow = decodeJSONStringSlice(allowRaw)
		sp.deny = decodeJSONStringSlice(denyRaw)
		stored = append(stored, sp)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	seen := map[string]bool{}
	keyOf := func(proto string, port int) string {
		return fmt.Sprintf("%s/%d", normalizeProto(proto), port)
	}
	entries := make([]map[string]any, 0, len(stored)+1)
	topRevision := change.Version
	for _, sp := range stored {
		if sp.portID == change.PortID {
			continue
		}
		mode, merr := normalizeACLMode(sp.mode)
		if merr != nil {
			return nil, fmt.Errorf("端口 %s 的已存策略模式非法: %w", sp.portID, merr)
		}
		port := aclPortRow{ID: sp.portID, HostID: hid, Proto: sp.proto, Port: sp.port}
		intent, ierr := buildPolicyIntent(ctx, st.Pool, port, mode, sp.allow, sp.deny)
		if ierr != nil {
			return nil, fmt.Errorf("展开端口 %s 的已存策略失败: %w", sp.portID, ierr)
		}
		rev := sp.version
		if rev < 1 {
			rev = 1
		}
		intent.Version = rev
		key := keyOf(intent.Proto, intent.Port)
		if seen[key] {
			return nil, validationErrorf("主机存在多个相同协议/端口的访问策略记录（%s），无法合并为单条规则", key)
		}
		seen[key] = true
		if rev > topRevision {
			topRevision = rev
		}
		entries = append(entries, intent.HelperEntry())
	}
	changeEntry := change.HelperEntry()
	changeKey := keyOf(change.Proto, change.Port)
	if seen[changeKey] {
		return nil, validationErrorf("主机已有其他端口记录使用相同的协议/端口（%s），无法同时下发不同的访问策略", changeKey)
	}
	entries = append(entries, changeEntry)
	return map[string]any{
		"entries": entries, "revision": topRevision, "table": ACLTableName,
	}, nil
}

// ACLGroupMember is a host listed in a host-kind ACL group.
type ACLGroupMember struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

// ACLGroupView is the API representation of an ACL group.
type ACLGroupView struct {
	ID          string           `json:"id"`
	Name        string           `json:"name"`
	Kind        string           `json:"kind"`
	CIDRs       []string         `json:"cidrs"`
	HostIDs     []string         `json:"host_ids"`
	HostGroupID string           `json:"host_group_id"`
	Builtin     bool             `json:"builtin"`
	CreatedBy   string           `json:"created_by,omitempty"`
	CreatedAt   time.Time        `json:"created_at"`
	MemberCount int              `json:"member_count"`
	MemberHosts []ACLGroupMember `json:"member_hosts"`
}

// groupMemberHosts returns the current member hosts of a host-kind group
// (union of explicit host_ids and host_group_id members), de-duplicated.
func groupMemberHosts(ctx context.Context, q dbQuerier, g aclGroupRow) ([]ACLGroupMember, error) {
	members := []ACLGroupMember{}
	if g.Kind != "host" {
		return members, nil
	}
	seen := map[string]bool{}
	collect := func(rows pgx.Rows) error {
		defer rows.Close()
		for rows.Next() {
			var m ACLGroupMember
			if err := rows.Scan(&m.ID, &m.Name, &m.Status); err != nil {
				return err
			}
			if seen[m.ID] {
				continue
			}
			seen[m.ID] = true
			members = append(members, m)
		}
		return rows.Err()
	}
	if g.HostGroupID != "" {
		rows, err := q.Query(ctx, `SELECT id, name, status FROM config.hosts WHERE group_id=$1 ORDER BY name ASC, id ASC`, g.HostGroupID)
		if err != nil {
			return nil, err
		}
		if err := collect(rows); err != nil {
			return nil, err
		}
	}
	if len(g.HostIDs) > 0 {
		rows, err := q.Query(ctx, `SELECT id, name, status FROM config.hosts WHERE id = ANY($1) ORDER BY name ASC, id ASC`, g.HostIDs)
		if err != nil {
			return nil, err
		}
		if err := collect(rows); err != nil {
			return nil, err
		}
	}
	sort.SliceStable(members, func(i, j int) bool {
		if members[i].Name != members[j].Name {
			return members[i].Name < members[j].Name
		}
		return members[i].ID < members[j].ID
	})
	return members, nil
}

// aclGroupView builds the API view of a group. visible filters the member host
// list for scoped principals so host names outside the caller's scope are never
// disclosed; visible == nil means global scope (all members are shown).
// member_count always reflects the full current membership count.
func aclGroupView(ctx context.Context, q dbQuerier, g aclGroupRow, visible map[string]bool) (ACLGroupView, error) {
	members, err := groupMemberHosts(ctx, q, g)
	if err != nil {
		return ACLGroupView{}, err
	}
	cidrs := g.CIDRs
	if cidrs == nil {
		cidrs = []string{}
	}
	hostIDs := g.HostIDs
	if hostIDs == nil {
		hostIDs = []string{}
	}
	count := len(cidrs)
	if g.Kind == "host" {
		count = len(members)
	}
	shown := members
	if g.Kind == "host" && visible != nil {
		shown = make([]ACLGroupMember, 0, len(members))
		for _, m := range members {
			if visible[m.ID] {
				shown = append(shown, m)
			}
		}
	}
	return ACLGroupView{
		ID: g.ID, Name: g.Name, Kind: g.Kind, CIDRs: cidrs, HostIDs: hostIDs,
		HostGroupID: g.HostGroupID, Builtin: g.Builtin, CreatedBy: g.CreatedBy,
		CreatedAt: g.CreatedAt.UTC(), MemberCount: count, MemberHosts: shown,
	}, nil
}

// validateHostIDList trims, de-duplicates and verifies that every host ID
// exists in config.hosts. It never returns scope-filtered subsets: ACL groups
// are global configuration; scope checks apply to per-host port operations.
func validateHostIDList(ctx context.Context, q dbQuerier, items []string) ([]string, error) {
	clean := make([]string, 0, len(items))
	seen := map[string]bool{}
	for _, raw := range items {
		s := strings.TrimSpace(raw)
		if s == "" {
			return nil, validationErrorf("host_ids 包含空值")
		}
		if seen[s] {
			continue
		}
		seen[s] = true
		clean = append(clean, s)
	}
	if len(clean) == 0 {
		return nil, validationErrorf("host_ids 不能为空")
	}
	if len(clean) > aclMaxHostGroupMembers {
		return nil, validationErrorf("host_ids 最多允许 %d 个主机", aclMaxHostGroupMembers)
	}
	rows, err := q.Query(ctx, `SELECT id FROM config.hosts WHERE id = ANY($1)`, clean)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	exists := make(map[string]bool, len(clean))
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		exists[id] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	missing := make([]string, 0)
	for _, id := range clean {
		if !exists[id] {
			missing = append(missing, id)
		}
	}
	if len(missing) > 0 {
		return nil, validationErrorf("host_ids 包含不存在的主机: %s", strings.Join(missing, ", "))
	}
	return clean, nil
}

func validateACLGroupName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", validationErrorf("名单组名称不能为空")
	}
	if strings.ContainsAny(name, "\r\n\t") {
		return "", validationErrorf("名单组名称不能包含换行或制表符")
	}
	if n := len([]rune(name)); n > aclGroupNameMaxRunes {
		return "", validationErrorf("名单组名称最长 %d 个字符", aclGroupNameMaxRunes)
	}
	return name, nil
}
