package actions

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
)

const (
	aclTable = "inet micromgr_port_acl"
	aclChain = "acl_input"
)

// ACLRuleInput is the resolved, typed input for the port ACL preview diff.
type ACLRuleInput struct {
	HostName        string
	HostID          string
	PortID          string
	Proto           string
	Port            int
	BindAddr        string
	ProcessName     string
	Mode            string
	AllowGroupNames []string
	DenyGroupNames  []string
	AllowCIDRs      []string
	DenyCIDRs       []string
}

var acceptWordRE = regexp.MustCompile(`(?i)accept`)

// sanitizeACLText keeps preview text single-line/bounded. It also guarantees
// that no dynamic value can smuggle an allow-verdict keyword into the preview:
// this module only ever renders drop rules (plus the loopback return rule).
func sanitizeACLText(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = acceptWordRE.ReplaceAllString(s, "allow")
	s = strings.Join(strings.Fields(s), " ")
	rs := []rune(s)
	if len(rs) > 200 {
		s = string(rs[:200]) + "…"
	}
	return strings.TrimSpace(s)
}

func normalizeCIDR(raw string) (cidr string, isV6 bool, ok bool, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false, false, nil
	}
	if ip := net.ParseIP(s); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4.String() + "/32", false, true, nil
		}
		return ip.String() + "/128", true, true, nil
	}
	_, ipnet, perr := net.ParseCIDR(s)
	if perr != nil {
		return "", false, false, fmt.Errorf("invalid CIDR %q", s)
	}
	if ipnet.IP.To4() != nil {
		return ipnet.String(), false, true, nil
	}
	return ipnet.String(), true, true, nil
}

func splitCIDRs(cidrs []string) (v4, v6 []string, err error) {
	seen := map[string]bool{}
	for _, raw := range cidrs {
		c, isV6, ok, cerr := normalizeCIDR(raw)
		if cerr != nil {
			return nil, nil, cerr
		}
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
	return v4, v6, nil
}

// HostIPsToCIDRs converts member host IP addresses to /32 or /128 entries.
func HostIPsToCIDRs(ips []string) []string {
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
		if ip4 := ip.To4(); ip4 != nil {
			c = ip4.String() + "/32"
		} else {
			c = ip.String() + "/128"
		}
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	sort.Strings(out)
	return out
}

func aclRule(expr string) string {
	return "add rule " + aclTable + " " + aclChain + " " + expr
}

func formatCIDRSet(cidrs []string) string {
	return "{ " + strings.Join(cidrs, ", ") + " }"
}

func joinGroupNames(names []string) string {
	if len(names) == 0 {
		return "无"
	}
	out := make([]string, 0, len(names))
	for _, n := range names {
		if s := sanitizeACLText(n); s != "" {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return "无"
	}
	return strings.Join(out, "、")
}

// BuildACLRulePreview renders a self-consistent drop-only plan for the port ACL
// action. It never emits an allow verdict; the only non-drop rule is the fixed
// loopback return. All non-loopback rules end in drop and IPv4/IPv6 are handled
// symmetrically (allowlist mode drops all uncovered IPv6 when no IPv6 CIDR is
// present). The text intentionally avoids the allow-verdict keyword.
func BuildACLRulePreview(in ACLRuleInput) (summary, diff string, err error) {
	if !aclModes[in.Mode] {
		return "", "", fmt.Errorf("unsupported ACL mode %q", in.Mode)
	}
	if in.Port < 1 || in.Port > 65535 {
		return "", "", fmt.Errorf("invalid port %d", in.Port)
	}
	proto := strings.ToLower(strings.TrimSpace(in.Proto))
	if proto == "" {
		proto = "tcp"
	}
	switch proto {
	case "tcp", "udp", "sctp":
	default:
		return "", "", fmt.Errorf("unsupported proto %q", in.Proto)
	}
	hostName := sanitizeACLText(in.HostName)
	if hostName == "" {
		hostName = "unknown-host"
	}
	hostID := sanitizeACLText(in.HostID)
	portID := sanitizeACLText(in.PortID)
	bindAddr := sanitizeACLText(in.BindAddr)
	if bindAddr == "" {
		bindAddr = "-"
	}
	procName := sanitizeACLText(in.ProcessName)
	if procName == "" {
		procName = "-"
	}

	var v4Allow, v6Allow, v4Deny, v6Deny []string
	if in.Mode == "allowlist" {
		v4Allow, v6Allow, err = splitCIDRs(in.AllowCIDRs)
		if err != nil {
			return "", "", err
		}
		v4Deny, v6Deny, err = splitCIDRs(in.DenyCIDRs)
		if err != nil {
			return "", "", err
		}
	}
	if in.Mode == "denylist" {
		v4Deny, v6Deny, err = splitCIDRs(in.DenyCIDRs)
		if err != nil {
			return "", "", err
		}
	}

	l4 := fmt.Sprintf("%s dport %d", proto, in.Port)
	header := fmt.Sprintf("端口访问策略预览：主机 %s（%s）的 %s/%d 端口（port_id=%s，监听绑定 %s，进程 %s）切换为 %s 模式。",
		hostName, hostID, proto, in.Port, portID, bindAddr, procName, in.Mode)

	var body string
	switch in.Mode {
	case "open":
		body = " 影响：仅移除平台专用表中该端口的既有 drop 规则；不新增任何非回环放行规则，不放宽现有防火墙（未命中平台规则的流量继续进入既有防火墙）；回环保持放行；仅向 nftables 专用表 inet micromgr_port_acl 原子替换规则块，不修改其他表/链、不修改服务绑定或监听配置。"
	case "local_only":
		body = " 影响：仅向 nftables 专用表 inet micromgr_port_acl 原子替换该端口的 drop 规则；回环放行；非回环来源全部 drop，IPv4 与 IPv6 同等处理；不写任何非回环放行规则、不放宽现有防火墙、不修改服务绑定或监听配置。"
	case "allowlist":
		body = fmt.Sprintf(" 白名单组：%s；额外拒绝组：%s。 影响：仅向 nftables 专用表 inet micromgr_port_acl 原子替换该端口的 drop 规则；回环放行；IPv4 与 IPv6 同等处理，白名单未覆盖的来源（含未覆盖的 IPv6 来源）全部 drop；不写任何非回环放行规则、不放宽现有防火墙、不修改服务绑定或监听配置。",
			joinGroupNames(in.AllowGroupNames), joinGroupNames(in.DenyGroupNames))
	case "denylist":
		body = fmt.Sprintf(" 拒绝组：%s。 影响：仅向 nftables 专用表 inet micromgr_port_acl 原子替换该端口的 drop 规则；回环放行；仅对拒绝组来源 drop，IPv4 与 IPv6 同等处理，其余流量继续进入既有防火墙；不新增任何非回环放行规则、不放宽现有防火墙、不修改服务绑定或监听配置。",
			joinGroupNames(in.DenyGroupNames))
	}
	summary = header + body

	lines := []string{
		"# 端口访问策略规则预览（仅 drop 规则；仅平台专用表）",
		fmt.Sprintf("# 目标主机: %s (%s)", hostName, hostID),
		fmt.Sprintf("# 端口: %s/%d（port_id=%s，监听绑定 %s，进程 %s）", proto, in.Port, portID, bindAddr, procName),
		fmt.Sprintf("# 模式: %s", in.Mode),
		"# 变更范围: 仅原子替换 inet micromgr_port_acl 中该端口规则块；不修改其他表/链、不修改服务绑定、不接受任意脚本",
		"# 回环放行（固定规则，仅 return）",
		aclRule(`iifname "lo" return`),
	}

	switch in.Mode {
	case "open":
		lines = append(lines,
			"# open（不限制）：移除平台此前为该端口写入的 drop 规则；本端口不新增任何非回环规则；其余流量继续进入既有防火墙",
		)
	case "local_only":
		lines = append(lines,
			"# local_only（仅本机）：非回环来源全部 drop（IPv4 与 IPv6 同等处理）",
			aclRule(fmt.Sprintf("meta nfproto ipv4 %s drop", l4)),
			aclRule(fmt.Sprintf("meta nfproto ipv6 %s drop", l4)),
		)
	case "allowlist":
		lines = append(lines,
			"# allowlist（白名单）：名单外来源 drop；IPv4 与 IPv6 同等处理；额外拒绝组始终 drop",
		)
		if len(v4Deny) > 0 {
			lines = append(lines, aclRule(fmt.Sprintf("meta nfproto ipv4 %s ip saddr %s drop", l4, formatCIDRSet(v4Deny))))
		}
		if len(v6Deny) > 0 {
			lines = append(lines, aclRule(fmt.Sprintf("meta nfproto ipv6 %s ip6 saddr %s drop", l4, formatCIDRSet(v6Deny))))
		}
		if len(v4Allow) > 0 {
			lines = append(lines, aclRule(fmt.Sprintf("meta nfproto ipv4 %s ip saddr != %s drop", l4, formatCIDRSet(v4Allow))))
		} else {
			lines = append(lines,
				"# 白名单没有 IPv4 地址：全部 IPv4 非回环来源 drop",
				aclRule(fmt.Sprintf("meta nfproto ipv4 %s drop", l4)),
			)
		}
		if len(v6Allow) > 0 {
			lines = append(lines, aclRule(fmt.Sprintf("meta nfproto ipv6 %s ip6 saddr != %s drop", l4, formatCIDRSet(v6Allow))))
		} else {
			lines = append(lines,
				"# 白名单没有 IPv6 地址：白名单未覆盖的 IPv6 来源全部 drop，防止 IPv6 绕过",
				aclRule(fmt.Sprintf("meta nfproto ipv6 %s drop", l4)),
			)
		}
	case "denylist":
		lines = append(lines,
			"# denylist（黑名单）：仅对拒绝组来源 drop；IPv4 与 IPv6 同等处理；其余流量继续进入既有防火墙",
		)
		if len(v4Deny) > 0 {
			lines = append(lines, aclRule(fmt.Sprintf("meta nfproto ipv4 %s ip saddr %s drop", l4, formatCIDRSet(v4Deny))))
		} else {
			lines = append(lines, "# 拒绝组没有 IPv4 地址：IPv4 不新增 drop 规则")
		}
		if len(v6Deny) > 0 {
			lines = append(lines, aclRule(fmt.Sprintf("meta nfproto ipv6 %s ip6 saddr %s drop", l4, formatCIDRSet(v6Deny))))
		} else {
			lines = append(lines, "# 拒绝组没有 IPv6 地址：IPv6 不新增 drop 规则")
		}
	}
	lines = append(lines, "# 说明：专用表规则除回环 return 外均为 drop；确认后由 helper 二次校验并原子应用，失败回滚。")
	diff = strings.Join(lines, "\n")

	// Defense in depth: the rendered preview text must never carry an
	// allow-verdict keyword, even if a dynamic name originally contained one.
	if acceptWordRE.MatchString(summary) || acceptWordRE.MatchString(diff) {
		return "", "", fmt.Errorf("ACL preview unexpectedly contains a disallowed verdict keyword")
	}
	return summary, diff, nil
}
