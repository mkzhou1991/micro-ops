package probes

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/mkzhou1991/micro-ops/internal/netguard"
)

// ResolvedTarget is a fully validated probe target. IPs are the addresses
// returned by the guard at validation time and are the only addresses the
// executor will connect to.
type ResolvedTarget struct {
	Type      string
	Original  string
	Canonical string
	Scheme    string
	Host      string
	Port      int
	PortStr   string
	IPs       []net.IP
	URL       *url.URL
}

// ValidateProbeTarget validates and resolves a probe target against the SSRF
// guard. For http probes the target must be an http(s) URL; for tcp/tls probes
// it must be host:port or <type>://host:port. The returned Canonical value is
// what gets persisted (tcp/tls schemes are stripped).
func ValidateProbeTarget(ctx context.Context, probeType, rawTarget string, allowed []*net.IPNet) (*ResolvedTarget, error) {
	raw := strings.TrimSpace(rawTarget)
	if raw == "" {
		return nil, verr("target 不能为空")
	}
	if len(raw) > 2048 {
		return nil, verr("target 过长")
	}
	switch probeType {
	case TypeHTTP:
		return resolveHTTPTarget(ctx, raw, allowed)
	case TypeTCP, TypeTLS:
		return resolveHostPortTarget(ctx, probeType, raw, allowed)
	default:
		return nil, verr("不支持的探针类型")
	}
}

func resolveHTTPTarget(ctx context.Context, raw string, allowed []*net.IPNet) (*ResolvedTarget, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, verr("target URL 无效: %v", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, verr("仅允许 http 或 https 目标")
	}
	if u.User != nil {
		return nil, verr("target 不允许包含用户信息 (userinfo)")
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, verr("target 缺少主机名")
	}
	if strings.HasSuffix(u.Host, ":") {
		return nil, verr("target 端口无效")
	}
	host := u.Hostname()
	if err := validateHostSyntax(host); err != nil {
		return nil, verr("target 主机名无效: %v", err)
	}
	defaultPort := "80"
	if u.Scheme == "https" {
		defaultPort = "443"
	}
	portStr := u.Port()
	if portStr == "" {
		portStr = defaultPort
	}
	port, err := parsePortStrict(portStr)
	if err != nil {
		return nil, verr("target 端口无效: %v", err)
	}
	vt, err := netguard.ValidateURL(ctx, u.String(), allowed)
	if err != nil {
		return nil, verr("目标校验失败: %v", err)
	}
	canonicalHost := canonicalHost(host)
	return &ResolvedTarget{
		Type:      TypeHTTP,
		Original:  raw,
		Canonical: raw,
		Scheme:    u.Scheme,
		Host:      canonicalHost,
		Port:      port,
		PortStr:   strconv.Itoa(port),
		IPs:       vt.IPs,
		URL:       vt.URL,
	}, nil
}

func resolveHostPortTarget(ctx context.Context, probeType, raw string, allowed []*net.IPNet) (*ResolvedTarget, error) {
	var host, portStr string
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return nil, verr("target 无效: %v", err)
		}
		if u.Scheme != probeType {
			return nil, verr("target 协议必须为 %s:// 或省略协议", probeType)
		}
		if u.User != nil {
			return nil, verr("target 不允许包含用户信息 (userinfo)")
		}
		if u.Path != "" && u.Path != "/" {
			return nil, verr("target 不能包含路径")
		}
		if u.RawQuery != "" || u.Fragment != "" {
			return nil, verr("target 不能包含查询参数或片段")
		}
		host, portStr = u.Hostname(), u.Port()
		if host == "" || portStr == "" {
			return nil, verr("target 必须为 host:port 形式")
		}
	} else {
		if strings.ContainsAny(raw, "/?#@\\") {
			return nil, verr("target 必须为 host:port 形式")
		}
		var err error
		host, portStr, err = net.SplitHostPort(raw)
		if err != nil {
			return nil, verr("target 必须为 host:port 形式: %v", err)
		}
	}
	if host == "" {
		return nil, verr("target 缺少主机名")
	}
	if err := validateHostSyntax(host); err != nil {
		return nil, verr("target 主机名无效: %v", err)
	}
	port, err := parsePortStrict(portStr)
	if err != nil {
		return nil, verr("target 端口无效: %v", err)
	}
	ch := canonicalHost(host)
	hostPort := net.JoinHostPort(ch, strconv.Itoa(port))
	// ValidateURL only accepts http/https; use a synthetic https URL to reuse
	// the exact same resolution + IP classification rules for tcp/tls targets.
	vt, err := netguard.ValidateURL(ctx, "https://"+hostPort, allowed)
	if err != nil {
		return nil, verr("目标校验失败: %v", err)
	}
	return &ResolvedTarget{
		Type:      probeType,
		Original:  raw,
		Canonical: hostPort,
		Scheme:    probeType,
		Host:      ch,
		Port:      port,
		PortStr:   strconv.Itoa(port),
		IPs:       vt.IPs,
	}, nil
}

func canonicalHost(host string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	return h
}

func parsePortStrict(portStr string) (int, error) {
	if portStr == "" || len(portStr) > 5 {
		return 0, errors.New("端口必须在 1-65535 之间")
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return 0, errors.New("端口必须为数字")
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return 0, errors.New("端口必须在 1-65535 之间")
	}
	return port, nil
}

func validateHostSyntax(host string) error {
	if host == "" {
		return errors.New("主机名不能为空")
	}
	if net.ParseIP(strings.Trim(host, "[]")) != nil {
		return nil
	}
	h := strings.TrimSuffix(host, ".")
	if h == "" {
		return errors.New("主机名不能为空")
	}
	if len(h) > 253 {
		return errors.New("主机名过长")
	}
	for _, label := range strings.Split(h, ".") {
		if len(label) == 0 || len(label) > 63 {
			return fmt.Errorf("主机名标签长度非法: %q", host)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return fmt.Errorf("主机名包含非法字符: %q", host)
			}
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("主机名标签不能以连字符开头或结尾: %q", host)
		}
	}
	return nil
}
