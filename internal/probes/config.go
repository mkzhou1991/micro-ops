package probes

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	TypeHTTP = "http"
	TypeTCP  = "tcp"
	TypeTLS  = "tls"

	DefaultIntervalSeconds = 60
	MinIntervalSeconds     = 30
	MaxIntervalSeconds     = 86400
	DefaultTimeoutSeconds  = 5
	MinTimeoutSeconds      = 1
	MaxTimeoutSeconds      = 10

	// UserAgent is sent by every HTTP(S) probe unless explicitly overridden by
	// an allowlisted User-Agent header.
	UserAgent = "MicroOps-Probe/1.0"

	// KeywordMaxBytes is the maximum accepted keyword length.
	KeywordMaxBytes = 256
	// KeywordBodyLimit is how much of a text response body is searched.
	KeywordBodyLimit = 512 * 1024

	maxHeadersPerProbe = 16
	maxHeaderValueLen  = 1024
)

// ValidationError marks input that must be rejected with 422 by the API.
type ValidationError struct{ Message string }

func (e *ValidationError) Error() string { return e.Message }

func verr(format string, args ...any) error {
	return &ValidationError{Message: fmt.Sprintf(format, args...)}
}

// ProbeConfig is the validated, allowlisted configuration stored in
// config.probes.config_json.
type ProbeConfig struct {
	Method          string            `json:"method,omitempty"`
	ExpectedStatus  *StatusExpect     `json:"expected_status,omitempty"`
	Keyword         string            `json:"keyword,omitempty"`
	FollowRedirects bool              `json:"follow_redirects,omitempty"`
	Headers         map[string]string `json:"headers,omitempty"`
	ServerName      string            `json:"servername,omitempty"`
	Domain          string            `json:"domain,omitempty"`
}

// StatusExpect is an expected HTTP status code or list of status codes.
type StatusExpect struct {
	Codes []int
}

func (e *StatusExpect) UnmarshalJSON(b []byte) error {
	t := bytes.TrimSpace(b)
	if len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return errors.New("不能为空")
	}
	var codes []int
	if t[0] == '[' {
		if err := json.Unmarshal(t, &codes); err != nil {
			return errors.New("必须是 100-599 的整数或整数数组")
		}
		if len(codes) == 0 {
			return errors.New("数组不能为空")
		}
		if len(codes) > 100 {
			return errors.New("状态码数量过多")
		}
	} else {
		var code int
		if err := json.Unmarshal(t, &code); err != nil {
			return errors.New("必须是 100-599 的整数或整数数组")
		}
		codes = []int{code}
	}
	for _, c := range codes {
		if c < 100 || c > 599 {
			return fmt.Errorf("状态码 %d 超出 100-599", c)
		}
	}
	e.Codes = codes
	return nil
}

func (e StatusExpect) MarshalJSON() ([]byte, error) {
	if len(e.Codes) == 1 {
		return json.Marshal(e.Codes[0])
	}
	return json.Marshal(e.Codes)
}

func (e StatusExpect) Matches(code int) bool {
	for _, c := range e.Codes {
		if c == code {
			return true
		}
	}
	return false
}

func (e StatusExpect) String() string {
	if len(e.Codes) == 1 {
		return strconv.Itoa(e.Codes[0])
	}
	parts := make([]string, 0, len(e.Codes))
	for _, c := range e.Codes {
		parts = append(parts, strconv.Itoa(c))
	}
	return "[" + strings.Join(parts, ",") + "]"
}

// allowedProbeHeaders is the closed header whitelist. Host, Connection,
// Transfer-Encoding, Cookie, X-Forwarded-*, ... are intentionally absent.
var allowedProbeHeaders = map[string]bool{
	"User-Agent":      true,
	"Authorization":   true,
	"Accept":          true,
	"Accept-Language": true,
	"Cache-Control":   true,
	"X-Request-Id":    true,
}

// AllowedProbeHeader reports whether name (canonicalized) may be configured.
func AllowedProbeHeader(name string) bool {
	return allowedProbeHeaders[http.CanonicalHeaderKey(name)]
}

func validateHeaderName(name string) (string, error) {
	if name == "" || len(name) > 64 {
		return "", errors.New("请求头名称为空或过长")
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
			return "", fmt.Errorf("请求头名称非法: %q", name)
		}
	}
	canonical := http.CanonicalHeaderKey(name)
	if !allowedProbeHeaders[canonical] {
		return "", fmt.Errorf("不允许的请求头: %s", name)
	}
	return canonical, nil
}

func validateHeaderValue(value string) error {
	if len(value) > maxHeaderValueLen {
		return errors.New("请求头值过长")
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c < 0x20 && c != '\t') || c == 0x7f {
			return errors.New("请求头值包含控制字符")
		}
	}
	return nil
}

func decodeStrict(raw json.RawMessage, dst any) error {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return errors.New("不能为 null")
	}
	return json.Unmarshal(t, dst)
}

func isInsecureKey(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "insecure", "insecure_skip_verify", "skip_verify", "tls_skip_verify", "tls_insecure_skip_verify":
		return true
	}
	return false
}

func allowedConfigKeys(probeType string) map[string]bool {
	switch probeType {
	case TypeHTTP:
		return map[string]bool{
			"method": true, "expected_status": true, "keyword": true, "follow_redirects": true,
			"headers": true, "servername": true, "domain": true,
		}
	case TypeTLS:
		return map[string]bool{"servername": true, "domain": true}
	default:
		return map[string]bool{}
	}
}

// ParseProbeConfig validates raw config JSON for a probe type. Unknown fields,
// dangerous headers and attempts to disable TLS verification are rejected.
// It returns the parsed config and the normalized JSON to persist.
func ParseProbeConfig(probeType string, raw json.RawMessage) (ProbeConfig, json.RawMessage, error) {
	var cfg ProbeConfig
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return cfg, json.RawMessage("{}"), nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return cfg, nil, verr("config 必须是 JSON 对象")
	}
	if obj == nil {
		obj = map[string]json.RawMessage{}
	}
	allowed := allowedConfigKeys(probeType)
	for key := range obj {
		if isInsecureKey(key) {
			return cfg, nil, verr("不允许跳过 TLS 证书校验 (%s)", key)
		}
		if !allowed[key] {
			return cfg, nil, verr("config 包含未知或不允许的字段: %s", key)
		}
	}
	if r, ok := obj["method"]; ok {
		var m string
		if err := decodeStrict(r, &m); err != nil {
			return cfg, nil, verr("method 必须是字符串")
		}
		m = strings.ToUpper(strings.TrimSpace(m))
		if m == "" {
			m = http.MethodGet
		}
		if m != http.MethodGet && m != http.MethodHead {
			return cfg, nil, verr("method 仅支持 GET 或 HEAD")
		}
		cfg.Method = m
	}
	if r, ok := obj["expected_status"]; ok {
		var se StatusExpect
		if err := se.UnmarshalJSON(r); err != nil {
			return cfg, nil, verr("expected_status 无效: %v", err)
		}
		cfg.ExpectedStatus = &se
	}
	if r, ok := obj["keyword"]; ok {
		var kw string
		if err := decodeStrict(r, &kw); err != nil {
			return cfg, nil, verr("keyword 必须是字符串")
		}
		if len(kw) > KeywordMaxBytes {
			return cfg, nil, verr("keyword 长度不能超过 %d 字节", KeywordMaxBytes)
		}
		cfg.Keyword = kw
	}
	if r, ok := obj["follow_redirects"]; ok {
		var b bool
		if err := decodeStrict(r, &b); err != nil {
			return cfg, nil, verr("follow_redirects 必须是布尔值")
		}
		cfg.FollowRedirects = b
	}
	if r, ok := obj["headers"]; ok {
		var headers map[string]string
		if err := decodeStrict(r, &headers); err != nil {
			return cfg, nil, verr("headers 必须是字符串键值对象")
		}
		if len(headers) > maxHeadersPerProbe {
			return cfg, nil, verr("请求头数量不能超过 %d", maxHeadersPerProbe)
		}
		normalized := make(map[string]string, len(headers))
		for name, value := range headers {
			canonical, err := validateHeaderName(name)
			if err != nil {
				return cfg, nil, verr("%v", err)
			}
			if err := validateHeaderValue(value); err != nil {
				return cfg, nil, verr("%v", err)
			}
			if _, dup := normalized[canonical]; dup {
				return cfg, nil, verr("请求头重复: %s", canonical)
			}
			normalized[canonical] = value
		}
		if len(normalized) > 0 {
			cfg.Headers = normalized
		}
	}
	for _, field := range []struct {
		key string
		dst *string
	}{
		{"servername", &cfg.ServerName},
		{"domain", &cfg.Domain},
	} {
		r, ok := obj[field.key]
		if !ok {
			continue
		}
		var v string
		if err := decodeStrict(r, &v); err != nil {
			return cfg, nil, verr("%s 必须是字符串", field.key)
		}
		v = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(v), "."))
		if v != "" {
			if err := validateDomainValue(v); err != nil {
				return cfg, nil, verr("%s 无效: %v", field.key, err)
			}
		}
		*field.dst = v
	}
	out, err := json.Marshal(cfg)
	if err != nil {
		return cfg, nil, verr("config 序列化失败")
	}
	if len(out) == 0 || string(out) == "null" {
		out = []byte("{}")
	}
	return cfg, json.RawMessage(out), nil
}

func validateDomainValue(v string) error {
	if v == "" {
		return errors.New("不能为空")
	}
	if len(v) > 253 {
		return errors.New("长度不能超过 253")
	}
	if ip := net.ParseIP(v); ip != nil {
		return nil
	}
	return validateHostSyntax(v)
}

// ValidateName trims and validates a probe name (non-empty, <=128 runes).
func ValidateName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", verr("name 不能为空")
	}
	if utf8.RuneCountInString(name) > 128 {
		return "", verr("name 长度不能超过 128 个字符")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return "", verr("name 包含非法控制字符")
		}
	}
	return name, nil
}

// NormalizeType validates and normalizes a probe type.
func NormalizeType(raw string) (string, error) {
	t := strings.ToLower(strings.TrimSpace(raw))
	switch t {
	case TypeHTTP, TypeTCP, TypeTLS:
		return t, nil
	default:
		return "", verr("type 必须为 http、tcp 或 tls")
	}
}

func validProbeType(t string) bool {
	return t == TypeHTTP || t == TypeTCP || t == TypeTLS
}

// ValidateIntervalStrict requires 30..86400 seconds (explicit value).
func ValidateIntervalStrict(n int) error {
	if n < MinIntervalSeconds || n > MaxIntervalSeconds {
		return verr("interval_seconds 必须在 %d-%d 秒之间", MinIntervalSeconds, MaxIntervalSeconds)
	}
	return nil
}

// NormalizeInterval applies the default (60s) when n==0, otherwise validates.
func NormalizeInterval(n int) (int, error) {
	if n == 0 {
		return DefaultIntervalSeconds, nil
	}
	if err := ValidateIntervalStrict(n); err != nil {
		return 0, err
	}
	return n, nil
}

// ValidateTimeoutStrict requires 1..10 seconds (explicit value).
func ValidateTimeoutStrict(n int) error {
	if n < MinTimeoutSeconds || n > MaxTimeoutSeconds {
		return verr("timeout_seconds 必须在 %d-%d 秒之间", MinTimeoutSeconds, MaxTimeoutSeconds)
	}
	return nil
}

// NormalizeTimeout applies the default (5s) when n==0, otherwise validates.
func NormalizeTimeout(n int) (int, error) {
	if n == 0 {
		return DefaultTimeoutSeconds, nil
	}
	if err := ValidateTimeoutStrict(n); err != nil {
		return 0, err
	}
	return n, nil
}

// ParseEnabledFilter parses the optional ?enabled= query value.
func ParseEnabledFilter(raw string) (*bool, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	b, err := strconv.ParseBool(raw)
	if err != nil {
		return nil, verr("enabled 参数必须为 true 或 false")
	}
	return &b, nil
}

// ParseLimit parses ?limit= with defaults and clamping to [1, max].
func ParseLimit(raw string, def, max int) int {
	if max < 1 {
		max = 1
	}
	if def < 1 || def > max {
		def = max
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		return def
	}
	if n > max {
		return max
	}
	return n
}

// EscapeLike escapes LIKE/ILIKE wildcards in a user search term.
func EscapeLike(q string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(q)
}

// NextDue reports whether a probe with last result at `last` is due at `now`.
func NextDue(last *time.Time, intervalSeconds int, now time.Time) bool {
	if last == nil {
		return true
	}
	if intervalSeconds < MinIntervalSeconds {
		intervalSeconds = DefaultIntervalSeconds
	}
	due := last.Add(time.Duration(intervalSeconds) * time.Second)
	return !now.Before(due)
}

// CertStatus computes days_left (remaining partial days rounded up, so a
// certificate that has not yet expired is never reported as 0 days left) and
// the certificate center status from not_after. Thresholds follow the
// documentation: expired <= 0, critical <= 7 days, warning <= 30 days,
// otherwise ok.
func CertStatus(notAfter, now time.Time) (int, string) {
	now = now.UTC()
	notAfter = notAfter.UTC()
	days := int(math.Ceil(notAfter.Sub(now).Hours() / 24))
	switch {
	case days <= 0:
		return days, "expired"
	case days <= 7:
		return days, "critical"
	case days <= 30:
		return days, "warning"
	default:
		return days, "ok"
	}
}

// ProbeTickInterval clamps the scheduler tick to [1s, 5s].
func ProbeTickInterval(configured time.Duration) time.Duration {
	d := configured
	if d <= 0 || d > 5*time.Second {
		d = 5 * time.Second
	}
	if d < time.Second {
		d = time.Second
	}
	return d
}
