package probes

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/netguard"
)

// ExecOptions carries process-wide execution settings. RootCAs is only set by
// tests; production always uses the system root pool.
type ExecOptions struct {
	Allowed []*net.IPNet
	RootCAs *x509.CertPool
	Now     func() time.Time
}

// CertInfo is the leaf certificate data captured from a TLS handshake.
type CertInfo struct {
	Domain      string
	Port        int
	Issuer      string
	NotBefore   time.Time
	NotAfter    time.Time
	Fingerprint string
}

// Result is the outcome of one probe execution.
type Result struct {
	CheckedAt       time.Time
	Success         bool
	LatencyMS       float64
	StatusCode      *int
	CertNotAfter    *time.Time
	CertFingerprint string
	Message         string
	Cert            *CertInfo
}

func probeTimeout(p Probe) time.Duration {
	sec := p.TimeoutSeconds
	if sec < MinTimeoutSeconds || sec > MaxTimeoutSeconds {
		sec = DefaultTimeoutSeconds
	}
	return time.Duration(sec) * time.Second
}

// executeProbe validates the target again on every run and executes the probe
// once. It never panics and always returns a Result (success or failure).
func executeProbe(ctx context.Context, p Probe, opts ExecOptions) Result {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	startWall := time.Now()
	checkedAt := nowFn().UTC()
	timeout := probeTimeout(p)
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var res Result
	switch p.Type {
	case TypeHTTP:
		res = runHTTPProbe(runCtx, p, timeout, opts, checkedAt)
	case TypeTCP, TypeTLS:
		res = runTCPTLSProbe(runCtx, p, opts, checkedAt)
	default:
		res = Result{CheckedAt: checkedAt, Message: "不支持的探针类型"}
	}
	res.CheckedAt = checkedAt
	latency := float64(time.Since(startWall).Microseconds()) / 1000.0
	if latency < 0 {
		latency = 0
	}
	res.LatencyMS = math.Round(latency*100) / 100
	return res
}

func expectedStatusMatches(cfg ProbeConfig, code int) bool {
	if cfg.ExpectedStatus == nil {
		return code >= 200 && code <= 399
	}
	return cfg.ExpectedStatus.Matches(code)
}

func expectedStatusLabel(cfg ProbeConfig) string {
	if cfg.ExpectedStatus == nil {
		return "200-399"
	}
	return cfg.ExpectedStatus.String()
}

func runHTTPProbe(ctx context.Context, p Probe, timeout time.Duration, opts ExecOptions, checkedAt time.Time) Result {
	res := Result{CheckedAt: checkedAt}
	cfg, _, err := ParseProbeConfig(TypeHTTP, p.ConfigRaw)
	if err != nil {
		res.Message = "配置无效: " + err.Error()
		return res
	}
	resolved, err := ValidateProbeTarget(ctx, TypeHTTP, p.Target, opts.Allowed)
	if err != nil {
		res.Message = err.Error()
		return res
	}
	client := netguard.NewHTTPClient(timeout, opts.Allowed)
	baseCheckRedirect := client.CheckRedirect

	sni := cfg.ServerName
	if sni == "" {
		sni = cfg.Domain
	}

	var stateMu sync.Mutex
	curHost, curPort, curScheme := resolved.Host, resolved.Port, resolved.Scheme
	setCur := func(host string, port int, scheme string) {
		stateMu.Lock()
		curHost, curPort, curScheme = host, port, scheme
		stateMu.Unlock()
	}
	var certLeaf *x509.Certificate

	if !cfg.FollowRedirects {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	} else {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if baseCheckRedirect != nil {
				if err := baseCheckRedirect(req, via); err != nil {
					return err
				}
			}
			if sni != "" && len(via) > 0 && !strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname()) {
				return errors.New("重定向到不同主机时不允许固定 servername")
			}
			host := canonicalHost(req.URL.Hostname())
			port, perr := urlPort(req.URL)
			if perr != nil {
				return perr
			}
			setCur(host, port, req.URL.Scheme)
			return nil
		}
	}

	if sni != "" || opts.RootCAs != nil {
		if tr, ok := client.Transport.(*http.Transport); ok {
			cloned := tr.Clone()
			tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
			if opts.RootCAs != nil {
				tlsCfg.RootCAs = opts.RootCAs
			}
			if sni != "" {
				tlsCfg.ServerName = sni
			}
			cloned.TLSClientConfig = tlsCfg
			client.Transport = cloned
		}
	}

	method := cfg.Method
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, p.Target, nil)
	if err != nil {
		res.Message = "请求构造失败: " + sanitizeMessage(err.Error())
		return res
	}
	req.Header.Set("User-Agent", UserAgent)
	for name, value := range cfg.Headers {
		canonical := http.CanonicalHeaderKey(name)
		if !allowedProbeHeaders[canonical] {
			res.Message = "请求头不允许: " + name
			return res
		}
		if err := validateHeaderValue(value); err != nil {
			res.Message = "请求头值无效: " + name
			return res
		}
		req.Header.Set(canonical, value)
	}
	trace := &httptrace.ClientTrace{
		TLSHandshakeDone: func(state tls.ConnectionState, err error) {
			if len(state.PeerCertificates) > 0 {
				stateMu.Lock()
				certLeaf = state.PeerCertificates[0]
				stateMu.Unlock()
			}
		},
	}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))

	resp, err := client.Do(req)
	if err != nil {
		res.Message = "请求失败: " + sanitizeErr(err, p.Target)
		return res
	}
	defer resp.Body.Close()

	stateMu.Lock()
	leaf := certLeaf
	host, port, scheme := curHost, curPort, curScheme
	stateMu.Unlock()
	if leaf != nil && scheme == "https" {
		applyCert(&res, buildCertInfo(leaf, cfg, host, port))
	}

	code := resp.StatusCode
	res.StatusCode = &code
	if !expectedStatusMatches(cfg, code) {
		res.Message = fmt.Sprintf("状态码 %d 不符合期望 %s", code, expectedStatusLabel(cfg))
		return res
	}
	if cfg.Keyword != "" {
		if !isTextContentType(resp.Header.Get("Content-Type")) {
			res.Message = "响应内容类型非文本，无法匹配关键字"
			return res
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, KeywordBodyLimit))
		if rerr != nil {
			res.Message = "读取响应失败: " + sanitizeErr(rerr, p.Target)
			return res
		}
		if !bytes.Contains(body, []byte(cfg.Keyword)) {
			res.Message = "响应中未找到关键字"
			return res
		}
		res.Success = true
		res.Message = fmt.Sprintf("HTTP %d，关键字匹配", code)
		return res
	}
	res.Success = true
	res.Message = fmt.Sprintf("HTTP %d", code)
	return res
}

func runTCPTLSProbe(ctx context.Context, p Probe, opts ExecOptions, checkedAt time.Time) Result {
	res := Result{CheckedAt: checkedAt}
	var cfg ProbeConfig
	var err error
	if p.Type == TypeTLS {
		cfg, _, err = ParseProbeConfig(TypeTLS, p.ConfigRaw)
	} else {
		_, _, err = ParseProbeConfig(TypeTCP, p.ConfigRaw)
	}
	if err != nil {
		res.Message = "配置无效: " + err.Error()
		return res
	}
	resolved, err := ValidateProbeTarget(ctx, p.Type, p.Target, opts.Allowed)
	if err != nil {
		res.Message = err.Error()
		return res
	}
	dialer := &net.Dialer{Timeout: probeTimeout(p), KeepAlive: -1}
	var conn net.Conn
	var lastErr error
	for _, ip := range resolved.IPs {
		if ip == nil || netguard.IsForbiddenIP(ip, opts.Allowed) {
			if ip == nil {
				lastErr = errors.New("目标地址无效")
			} else {
				lastErr = fmt.Errorf("target address %s is blocked", ip.String())
			}
			continue
		}
		c, derr := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), resolved.PortStr))
		if derr == nil {
			conn = c
			break
		}
		lastErr = derr
	}
	if conn == nil {
		if lastErr == nil {
			lastErr = errors.New("没有可用目标地址")
		}
		res.Message = "TCP 连接失败: " + sanitizeErr(lastErr, p.Target)
		return res
	}
	defer conn.Close()

	if p.Type == TypeTCP {
		res.Success = true
		res.Message = "TCP 连接成功"
		return res
	}

	sni := cfg.ServerName
	if sni == "" {
		sni = cfg.Domain
	}
	if sni == "" {
		sni = resolved.Host
	}
	tlsCfg := &tls.Config{
		ServerName: sni,
		RootCAs:    opts.RootCAs,
		MinVersion: tls.VersionTLS12,
	}
	tlsConn := tls.Client(conn, tlsCfg)
	herr := tlsConn.HandshakeContext(ctx)
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) > 0 {
		applyCert(&res, buildCertInfo(state.PeerCertificates[0], cfg, resolved.Host, resolved.Port))
	}
	if herr != nil {
		res.Message = "TLS 握手失败: " + sanitizeErr(herr, p.Target)
		return res
	}
	res.Success = true
	res.Message = "TLS 握手成功"
	return res
}

func buildCertInfo(leaf *x509.Certificate, cfg ProbeConfig, host string, port int) *CertInfo {
	domain := cfg.Domain
	if domain == "" {
		domain = cfg.ServerName
	}
	if domain == "" {
		domain = host
	}
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	sum := sha256.Sum256(leaf.Raw)
	return &CertInfo{
		Domain:      domain,
		Port:        port,
		Issuer:      leaf.Issuer.String(),
		NotBefore:   leaf.NotBefore.UTC(),
		NotAfter:    leaf.NotAfter.UTC(),
		Fingerprint: hex.EncodeToString(sum[:]),
	}
}

func applyCert(res *Result, info *CertInfo) {
	if info == nil {
		return
	}
	res.Cert = info
	na := info.NotAfter.UTC()
	res.CertNotAfter = &na
	res.CertFingerprint = info.Fingerprint
}

func urlPort(u *url.URL) (int, error) {
	if p := u.Port(); p != "" {
		return parsePortStrict(p)
	}
	switch u.Scheme {
	case "https":
		return 443, nil
	case "http":
		return 80, nil
	default:
		return 0, fmt.Errorf("不支持的协议: %s", u.Scheme)
	}
}

func isTextContentType(contentType string) bool {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if ct == "" {
		return false
	}
	media := ct
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		media = strings.TrimSpace(ct[:i])
	}
	if strings.HasPrefix(media, "text/") {
		return true
	}
	switch media {
	case "application/json", "application/xml", "application/javascript", "application/x-javascript",
		"application/x-www-form-urlencoded", "application/xhtml+xml", "application/rss+xml", "application/atom+xml":
		return true
	}
	return strings.HasSuffix(media, "+json") || strings.HasSuffix(media, "+xml")
}

func sanitizeErr(err error, fallbackTarget string) string {
	if err == nil {
		return ""
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		redacted := redactURL(ue.URL, fallbackTarget)
		inner := ue.Err
		if inner == nil {
			inner = errors.New("unknown error")
		}
		return sanitizeMessage(ue.Op + " " + redacted + ": " + inner.Error())
	}
	return sanitizeMessage(err.Error())
}

func redactURL(raw, fallbackTarget string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<url>"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	if u.Scheme == "" || u.Host == "" {
		if fu, ferr := url.Parse(fallbackTarget); ferr == nil && fu.Host != "" {
			fu.User = nil
			fu.RawQuery = ""
			fu.Fragment = ""
			return fu.String()
		}
		return "<url>"
	}
	return u.String()
}

func sanitizeMessage(msg string) string {
	cleaned := strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			return ' '
		case r < 0x20 || r == 0x7f:
			return -1
		default:
			return r
		}
	}, msg)
	cleaned = strings.TrimSpace(cleaned)
	if cleaned == "" {
		return "探测失败"
	}
	const maxRunes = 400
	runes := []rune(cleaned)
	if len(runes) > maxRunes {
		return string(runes[:maxRunes-3]) + "..."
	}
	return cleaned
}
