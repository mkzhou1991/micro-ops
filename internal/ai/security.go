package ai

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// EstimateTokens is the deterministic token estimate used when an upstream
// Provider does not return usage: roughly one token per four Unicode runes,
// rounded up.
func EstimateTokens(s string) int {
	n := utf8.RuneCountInString(s)
	if n <= 0 {
		return 0
	}
	return (n + 3) / 4
}

func escapeUntrustedContent(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

func escapeUntrustedAttr(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;").Replace(s)
}

// WrapUntrusted wraps tool / host data as explicitly untrusted text. All
// markup characters in the content are escaped so data cannot close the
// wrapper or inject instructions into the surrounding prompt.
func WrapUntrusted(source, id, content string) string {
	return `<untrusted source="` + escapeUntrustedAttr(source) + `" id="` + escapeUntrustedAttr(id) + `">` +
		escapeUntrustedContent(content) + `</untrusted>`
}

var secretPatterns = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`), `[REDACTED PRIVATE KEY]`},
	{regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+`), `Bearer ***`},
	{regexp.MustCompile(`(?i)\bsk-[A-Za-z0-9_-]{4,}`), `sk-***`},
	{regexp.MustCompile(`(?i)"(password|passwd|pwd|secret|token|api[_-]?key|authorization)"\s*:\s*"[^"]*"`), `"$1":"***"`},
	{regexp.MustCompile(`(?i)'(password|passwd|pwd|secret|token|api[_-]?key|authorization)'\s*:\s*'[^']*'`), `'$1':'***'`},
	{regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|authorization)(\s*[:=]\s*)([^\s,;]+)`), `${1}${2}***`},
	{regexp.MustCompile(`(?i)(https?://)([^/\s:@]+):([^/\s@]+)@`), `${1}***@`},
}

// RedactSecrets masks common credential forms (passwords, bearer tokens,
// sk-* API keys, URL userinfo, private keys) in free-form text before it is
// shown to a user, written to a tool result or included in an error.
func RedactSecrets(s string) string {
	out := s
	for _, p := range secretPatterns {
		out = p.re.ReplaceAllString(out, p.repl)
	}
	return out
}

// RedactValue additionally removes an exact secret value if it is known.
func RedactValue(s, secret string) string {
	out := RedactSecrets(s)
	if secret != "" {
		out = strings.ReplaceAll(out, secret, "***")
	}
	return out
}

func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max])
}

func truncateRunesEllipsis(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	if max == 1 {
		return "…"
	}
	return string(r[:max-1]) + "…"
}

func truncateUTF8Bytes(s string, max int) (string, bool) {
	if max <= 0 {
		return "", len(s) > 0
	}
	if len(s) <= max {
		return s, false
	}
	// Walk back to a rune boundary.
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut], true
}

// truncateEscapedBytes cuts an escaped string at a byte budget, preferring a
// rune boundary. HTML entities cut in the middle are harmless data text.
func truncateEscapedBytes(s string, max int) (string, bool) {
	if max <= 0 {
		return "", len(s) > 0
	}
	if len(s) <= max {
		return s, false
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut], true
}

// Citation is the stable attribution record stored in messages and returned
// alongside every tool result.
type Citation struct {
	Type    string `json:"type"`
	ID      string `json:"id"`
	Title   string `json:"title"`
	Label   string `json:"label,omitempty"`
	RefType string `json:"ref_type,omitempty"`
	RefID   string `json:"ref_id,omitempty"`
	HostID  string `json:"host_id,omitempty"`
	Metric  string `json:"metric,omitempty"`
	Index   int    `json:"index,omitempty"`
}

func newCitation(typ, id, title, label, hostID string) Citation {
	return Citation{Type: typ, ID: id, Title: title, Label: label, RefType: typ, RefID: id, HostID: hostID}
}

type citationCollector struct {
	list  []Citation
	index map[string]int
}

func newCitationCollector() *citationCollector {
	return &citationCollector{list: []Citation{}, index: map[string]int{}}
}

func citationKey(c Citation) string { return c.Type + "|" + c.ID }

// Add registers citations and returns copies carrying their 1-based [n]
// reference index. Duplicate type/id pairs reuse the first index.
func (cc *citationCollector) Add(cs ...Citation) []Citation {
	out := make([]Citation, 0, len(cs))
	for _, c := range cs {
		if c.Type == "" && c.ID == "" && c.Title == "" {
			continue
		}
		if c.RefType == "" {
			c.RefType = c.Type
		}
		if c.RefID == "" {
			c.RefID = c.ID
		}
		key := citationKey(c)
		if n, ok := cc.index[key]; ok {
			existing := cc.list[n-1]
			c.Index = existing.Index
			out = append(out, c)
			continue
		}
		c.Index = len(cc.list) + 1
		cc.list = append(cc.list, c)
		cc.index[key] = c.Index
		out = append(out, c)
	}
	return out
}

func (cc *citationCollector) List() []Citation {
	if cc == nil || cc.list == nil {
		return []Citation{}
	}
	out := make([]Citation, len(cc.list))
	copy(out, cc.list)
	return out
}

// citationPayload converts a citation slice to the generic JSON form stored in
// ai.messages.citations_json (always an array).
func citationsJSON(cs []Citation) []byte {
	if cs == nil {
		cs = []Citation{}
	}
	b, err := json.Marshal(cs)
	if err != nil {
		return []byte("[]")
	}
	return b
}

func formatCitationRefs(cs []Citation) string {
	var b strings.Builder
	for _, c := range cs {
		if c.Index > 0 {
			fmt.Fprintf(&b, "[%d]", c.Index)
		}
	}
	return b.String()
}

// sanitizeArgs returns a small JSON-safe redacted copy of tool arguments for
// ai.tool_calls and SSE args_summary.
func sanitizeArgs(args map[string]any) map[string]any {
	out := map[string]any{}
	if len(args) == 0 {
		return out
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return map[string]any{"redacted": true}
	}
	// Mask any sensitive-looking keys (e.g. if a future tool ever accepts one).
	var sanitized any
	if err := json.Unmarshal(raw, &sanitized); err != nil {
		return map[string]any{"redacted": true}
	}
	sanitized = redactMap(sanitized)
	m, ok := sanitized.(map[string]any)
	if !ok {
		return map[string]any{"redacted": true}
	}
	for k, v := range m {
		m[k] = trimArgValue(v)
		out[k] = m[k]
	}
	return out
}

var sensitiveArgParts = []string{"password", "secret", "token", "api_key", "apikey", "authorization", "credential", "private_key", "passphrase"}

func redactMap(v any) any {
	switch t := v.(type) {
	case map[string]any:
		res := make(map[string]any, len(t))
		for k, val := range t {
			lk := strings.ToLower(k)
			sensitive := false
			for _, part := range sensitiveArgParts {
				if strings.Contains(lk, part) {
					sensitive = true
					break
				}
			}
			if sensitive {
				res[k] = "***"
			} else {
				res[k] = redactMap(val)
			}
		}
		return res
	case []any:
		for i := range t {
			t[i] = redactMap(t[i])
		}
		return t
	default:
		return v
	}
}

func trimArgValue(v any) any {
	switch t := v.(type) {
	case string:
		return truncateRunesEllipsis(RedactSecrets(t), 120)
	case map[string]any:
		for k, val := range t {
			t[k] = trimArgValue(val)
		}
		return t
	case []any:
		if len(t) > 20 {
			t = t[:20]
		}
		for i := range t {
			t[i] = trimArgValue(t[i])
		}
		return t
	default:
		return v
	}
}

func argsSummary(args map[string]any) string {
	s := sanitizeArgs(args)
	b, err := json.Marshal(s)
	if err != nil {
		return "{}"
	}
	return truncateRunesEllipsis(string(b), 300)
}
