package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ParseAllowlist converts explicit administrator-approved CIDRs/IPs into
// networks. Private ranges are blocked by default; an allowlist entry is an
// explicit, audited exception.
func ParseAllowlist(cidrs []string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, raw := range cidrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if !strings.Contains(raw, "/") {
			ip := net.ParseIP(raw)
			if ip == nil {
				return nil, fmt.Errorf("invalid IP in allowlist: %q", raw)
			}
			if v4 := ip.To4(); v4 != nil {
				raw += "/32"
			} else {
				raw += "/128"
			}
		}
		_, n, err := net.ParseCIDR(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR in allowlist: %q", raw)
		}
		out = append(out, n)
	}
	return out, nil
}

func inAllowlist(ip net.IP, allowed []*net.IPNet) bool {
	for _, n := range allowed {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// IsForbiddenIP classifies an IP as an SSRF-sensitive destination unless it is
// explicitly in the admin allowlist. IPv4-mapped IPv6 addresses are unwrapped.
func IsForbiddenIP(ip net.IP, allowed []*net.IPNet) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if inAllowlist(ip, allowed) {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		// Carrier-grade NAT 100.64.0.0/10
		if v4[0] == 100 && v4[1]&0xc0 == 64 {
			return true
		}
		// 0.0.0.0/8 and limited broadcast
		if v4[0] == 0 || v4[0] == 255 {
			return true
		}
		// 198.18.0.0/15 benchmarking, 192.0.0.0/24 IETF protocol assignments
		if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
			return true
		}
		if v4[0] == 192 && v4[1] == 0 && v4[2] == 0 {
			return true
		}
		// Documentation, benchmarking, reserved and broadcast ranges must never
		// be accepted as probe/webhook destinations.
		if v4[0] == 192 && v4[1] == 0 && v4[2] == 2 {
			return true
		}
		if v4[0] == 198 && v4[1] == 51 && v4[2] == 100 {
			return true
		}
		if v4[0] == 203 && v4[1] == 0 && v4[2] == 113 {
			return true
		}
		if v4[0] >= 240 {
			return true
		}
	}
	// IPv6 unique local fc00::/7
	if len(ip) == net.IPv6len && ip[0]&0xfe == 0xfc {
		return true
	}
	// IPv6 NAT64 well-known prefix 64:ff9b::/96 and 6to4 2002::/16 can embed
	// sensitive IPv4 destinations; block them as SSRF vectors.
	if len(ip) == net.IPv6len {
		if ip[0] == 0x00 && ip[1] == 0x64 && ip[2] == 0xff && ip[3] == 0x9b {
			return true
		}
		if ip[0] == 0x20 && ip[1] == 0x02 {
			return true
		}
	}
	return false
}

type ValidatedTarget struct {
	URL  *url.URL
	IPs  []net.IP
	Port string
	Host string
}

// ValidateURL parses and resolves a URL, rejecting credentials, unsupported
// schemes, empty hosts and SSRF-sensitive addresses.
func ValidateURL(ctx context.Context, raw string, allowed []*net.IPNet) (*ValidatedTarget, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("target URL is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("only http and https targets are allowed")
	}
	if u.User != nil {
		return nil, errors.New("credentials in URLs are not allowed")
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("target host is required")
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		lookupCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		addrs, err := net.DefaultResolver.LookupIPAddr(lookupCtx, host)
		if err != nil {
			return nil, fmt.Errorf("resolve %s: %w", host, err)
		}
		for _, a := range addrs {
			ips = append(ips, a.IP)
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP addresses resolved for %s", host)
	}
	for _, ip := range ips {
		if IsForbiddenIP(ip, allowed) {
			return nil, fmt.Errorf("target address %s is blocked (private/loopback/link-local/metadata destination)", ip.String())
		}
	}
	return &ValidatedTarget{URL: u, IPs: ips, Port: port, Host: host}, nil
}

// NewHTTPClient returns an HTTP client that validates SSRF rules before every
// dial (including redirects) and connects to the resolved IP rather than
// re-resolving the hostname, preventing DNS rebinding. Environment proxies are
// intentionally disabled so an HTTP proxy cannot bypass the guard.
func NewHTTPClient(timeout time.Duration, allowed []*net.IPNet) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          10,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: timeout,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			var ips []net.IP
			if ip := net.ParseIP(host); ip != nil {
				ips = []net.IP{ip}
			} else {
				addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
				if err != nil {
					return nil, err
				}
				for _, a := range addrs {
					ips = append(ips, a.IP)
				}
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("no IP addresses resolved for %s", host)
			}
			for _, ip := range ips {
				if IsForbiddenIP(ip, allowed) {
					return nil, fmt.Errorf("target address %s is blocked", ip.String())
				}
			}
			var lastErr error
			for _, ip := range ips {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			_, err := ValidateURL(req.Context(), req.URL.String(), allowed)
			return err
		},
	}
}
