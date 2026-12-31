// Package threats implements the read-only threat detection, triage (ack /
// false-positive) and local deterministic intel sync APIs (M2b). It never
// blocks, isolates, fixes or deletes hosts, evidence or firewall state, and
// never makes external network requests.
package threats

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mkzhou1991/micro-ops/internal/auth"
)

const (
	StatusOpen          = "open"
	StatusAcked         = "acked"
	StatusFalsePositive = "false_positive"

	RuleKeyExposedPort     = "exposed_port"
	TypeExposedPort        = "exposed_port"
	TypeIntelC2            = "intel_c2"
	TypeSuspiciousOutbound = "suspicious_outbound"

	SourcePortBaseline = "port-baseline"
	SourceLocalSync    = "local-sync"

	// MaxExposurePerCycle caps threats created by one exposure scan tick.
	MaxExposurePerCycle = 20
	// ExposureScanInterval is the periodic port exposure scan cadence.
	ExposureScanInterval = 60 * time.Second

	DefaultPageSize = 20
	MaxPageSize     = 100
	maxPageNumber   = 100000

	// Transaction-scoped advisory lock keys. audit.Insert uses 742001; these
	// locks are always acquired before audit locks to keep one lock order.
	syncLockKey     int64 = 742020
	exposureLockKey int64 = 742021

	FPReasonMinRunes = 2
	FPReasonMaxRunes = 512
)

// TransitionDecision describes what a status-changing request should do.
type TransitionDecision int

const (
	// TransitionApply performs the update.
	TransitionApply TransitionDecision = iota
	// TransitionIdempotent means the target state is already set; return 200.
	TransitionIdempotent
	// TransitionConflict means the current state forbids the transition (409).
	TransitionConflict
)

// AckDecision decides how POST /threats/{id}/ack behaves for a current status.
// open -> acked; acked -> idempotent; false_positive (or anything else) ->
// conflict.
func AckDecision(status string) (TransitionDecision, string) {
	switch status {
	case StatusOpen:
		return TransitionApply, ""
	case StatusAcked:
		return TransitionIdempotent, ""
	case StatusFalsePositive:
		return TransitionConflict, "威胁已标记为误报，无法确认"
	default:
		return TransitionConflict, "当前威胁状态不允许确认"
	}
}

// FalsePositiveDecision decides how POST /threats/{id}/false-positive behaves.
// open/acked -> false_positive; false_positive -> idempotent; unknown ->
// conflict.
func FalsePositiveDecision(status string) (TransitionDecision, string) {
	switch status {
	case StatusOpen, StatusAcked:
		return TransitionApply, ""
	case StatusFalsePositive:
		return TransitionIdempotent, ""
	default:
		return TransitionConflict, "当前威胁状态不允许标记为误报"
	}
}

var (
	// ErrFPReasonRequired is returned when the false-positive reason is empty.
	ErrFPReasonRequired = errors.New("误报原因必填")
	// ErrFPReasonLength is returned when the reason is outside 2..512 runes.
	ErrFPReasonLength = errors.New("误报原因长度需为 2-512 个字符")
)

// ValidateFPReason trims and validates a false-positive reason: required and
// between 2 and 512 Unicode code points long.
func ValidateFPReason(reason string) (string, error) {
	trimmed := strings.TrimSpace(reason)
	if trimmed == "" {
		return "", ErrFPReasonRequired
	}
	n := utf8.RuneCountInString(trimmed)
	if n < FPReasonMinRunes || n > FPReasonMaxRunes {
		return "", ErrFPReasonLength
	}
	return trimmed, nil
}

// PageParams is the validated pagination for GET /threats.
type PageParams struct {
	Page     int
	PageSize int
}

// Offset returns the SQL OFFSET for the page.
func (p PageParams) Offset() int { return (p.Page - 1) * p.PageSize }

// ParsePagination parses page/page_size: defaults 1/20, page_size max 100,
// non-numeric or non-positive values fall back to defaults, and page is capped
// to avoid an unbounded offset.
func ParsePagination(pageRaw, pageSizeRaw string) PageParams {
	page := atoiDefault(strings.TrimSpace(pageRaw), 1)
	if page < 1 {
		page = 1
	}
	if page > maxPageNumber {
		page = maxPageNumber
	}
	size := atoiDefault(strings.TrimSpace(pageSizeRaw), DefaultPageSize)
	if size < 1 {
		size = DefaultPageSize
	}
	if size > MaxPageSize {
		size = MaxPageSize
	}
	return PageParams{Page: page, PageSize: size}
}

func atoiDefault(s string, d int) int {
	if s == "" {
		return d
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return d
	}
	return n
}

// EscapeLike escapes the LIKE/ILIKE metacharacters so user input is matched
// literally when the query uses ESCAPE '\'.
func EscapeLike(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}

// LikePattern builds a contains-pattern from a literal query string.
func LikePattern(q string) string {
	return "%" + EscapeLike(strings.TrimSpace(q)) + "%"
}

// ThreatFilters are the user-controlled list filters. All values are bound as
// SQL parameters; no filter interpolates into the SQL text.
type ThreatFilters struct {
	Severity string
	Status   string
	Type     string
	HostID   string
	Q        string
}

// ScopeFilter builds the host-group scope SQL fragment for the given host
// alias (" AND alias.group_id = ANY($n)") plus its argument. Global principals
// (admin, or empty scope_groups per auth.Principal.HasGlobalScope) get an
// empty fragment.
func ScopeFilter(p *auth.Principal, alias string, nextArg int) (string, []any) {
	if p == nil || p.HasGlobalScope() {
		return "", nil
	}
	groups := make([]string, 0, len(p.ScopeGroups))
	for g := range p.ScopeGroups {
		groups = append(groups, g)
	}
	sort.Strings(groups)
	if len(groups) == 0 {
		return "", nil
	}
	return fmt.Sprintf(" AND %s.group_id = ANY($%d)", alias, nextArg), []any{groups}
}

// BuildThreatWhere builds a parameterized WHERE fragment (starting with
// " AND ") for config.threat_alerts t joined to config.hosts h. Ordering is
// intentionally not part of this builder: the list endpoint always orders by
// t.ts DESC, t.id DESC.
func BuildThreatWhere(p *auth.Principal, f ThreatFilters, startArg int) (string, []any) {
	clause := ""
	args := make([]any, 0, 6)
	add := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(startArg+len(args)-1)
	}
	if f.Severity != "" {
		clause += " AND t.severity = " + add(f.Severity)
	}
	if f.Status != "" {
		clause += " AND t.status = " + add(f.Status)
	}
	if f.Type != "" {
		clause += " AND t.type = " + add(f.Type)
	}
	if f.HostID != "" {
		clause += " AND t.host_id = " + add(f.HostID)
	}
	if q := strings.TrimSpace(f.Q); q != "" {
		ph := add(LikePattern(q))
		clause += fmt.Sprintf(" AND (t.title ILIKE %s ESCAPE '\\' OR t.type ILIKE %s ESCAPE '\\' OR t.intel ILIKE %s ESCAPE '\\')", ph, ph, ph)
	}
	scopeClause, scopeArgs := ScopeFilter(p, "h", startArg+len(args))
	clause += scopeClause
	args = append(args, scopeArgs...)
	return clause, args
}

// IOC is one threat intel entry produced by the local deterministic sync.
type IOC struct {
	ID         string   `json:"id"`
	Kind       string   `json:"kind"`
	Value      string   `json:"value"`
	Tags       []string `json:"tags"`
	Confidence int      `json:"confidence"`
	Source     string   `json:"source"`
}

// GenerateIOCs deterministically produces exactly one ip, one domain and one
// hash IOC for a sync run. The same (runID, seq, now) always yields identical
// values; different seq or runID yields different values. The IPv4 value
// encodes seq in its low 24 bits inside 198.18.0.0/15, so runs serialized by the
// sync advisory lock never collide even without relying on the random runID.
func GenerateIOCs(runID string, seq int64, now time.Time) []IOC {
	seed := fmt.Sprintf("local-sync|%s|%d|%d", runID, seq, now.UTC().UnixNano())
	digest := func(parts ...string) []byte {
		h := sha256.New()
		h.Write([]byte(seed))
		for _, part := range parts {
			h.Write([]byte("|"))
			h.Write([]byte(part))
		}
		sum := h.Sum(nil)
		return sum
	}

	n := uint64(seq) & 0xFFFFFF
	ipValue := fmt.Sprintf("198.%d.%d.%d", 18+int((n>>16)&1), int((n>>8)&0xff), int(n&0xff))

	d := digest("domain")
	domainValue := fmt.Sprintf("sync-%d-%s.intel.example", seq, hex.EncodeToString(d[:6]))

	hashValue := hex.EncodeToString(digest("hash"))

	makeIOC := func(kind, value, extraTag string) IOC {
		meta := digest("meta", kind, value)
		return IOC{
			ID:         "ioc_" + hex.EncodeToString(meta[:16]),
			Kind:       kind,
			Value:      value,
			Tags:       []string{"demo", "local-sync", extraTag},
			Confidence: 70 + int(meta[0])%16, // 70..85 inclusive
			Source:     SourceLocalSync,
		}
	}
	return []IOC{
		makeIOC("ip", ipValue, "c2"),
		makeIOC("domain", domainValue, "c2"),
		makeIOC("hash", hashValue, "malware-hash"),
	}
}

// PortCandidate is a host_ports row considered by the exposure detector.
type PortCandidate struct {
	PortID      string
	HostID      string
	HostName    string
	Proto       string
	BindAddr    string
	Port        int
	ProcessName string
	Present     bool
	Exposed     bool
	Baseline    bool
}

// ExposureKey identifies the (host, related port) pair that a historical
// exposed_port threat already covers.
type ExposureKey struct {
	HostID string
	PortID string
}

// SelectExposureCandidates applies the pure exposure-detection decision: the
// rule must be enabled, the port must be present + exposed + non-baseline, it
// must not already have an exposed_port threat (existing), duplicates within
// one batch are dropped, and at most max candidates are returned in order.
func SelectExposureCandidates(ports []PortCandidate, existing map[ExposureKey]bool, ruleEnabled bool, max int) []PortCandidate {
	if !ruleEnabled || max <= 0 {
		return []PortCandidate{}
	}
	out := make([]PortCandidate, 0, min(max, len(ports)))
	seen := make(map[ExposureKey]bool, len(ports))
	for _, c := range ports {
		if len(out) >= max {
			break
		}
		if !c.Present || !c.Exposed || c.Baseline {
			continue
		}
		key := ExposureKey{HostID: c.HostID, PortID: c.PortID}
		if existing[key] || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, c)
	}
	return out
}

// SeverityForExposedPort maps a non-baseline exposed port to a threat
// severity: 445 (SMB) and 3389 (RDP) are high, everything else medium.
func SeverityForExposedPort(port int) string {
	switch port {
	case 445, 3389:
		return "high"
	default:
		return "medium"
	}
}

// ExposureTitle builds the threat title, e.g. "非基线端口暴露 · tcp/8080".
func ExposureTitle(proto string, port int) string {
	proto = strings.ToLower(strings.TrimSpace(proto))
	if proto == "" {
		proto = "tcp"
	}
	return fmt.Sprintf("非基线端口暴露 · %s/%d", proto, port)
}

// PortIndicator is the read-only indicator shape for exposed_port threats.
type PortIndicator struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// NewThreat is the draft of a threat_alerts row (always inserted as open).
type NewThreat struct {
	ID             string
	TS             time.Time
	Severity       string
	Type           string
	Title          string
	HostID         string
	Source         string
	Confidence     int
	Intel          string
	Description    string
	IndicatorsJSON []byte
	EvidenceJSON   []byte
	AdviceJSON     []byte
	RelatedPort    *string
	IntelSyncID    *string
}

// BuildExposedPortThreat builds the read-only threat draft for one exposed,
// non-baseline port. No action beyond inserting the threat is implied.
func BuildExposedPortThreat(c PortCandidate, id string, now time.Time) *NewThreat {
	proto := strings.ToLower(strings.TrimSpace(c.Proto))
	if proto == "" {
		proto = "tcp"
	}
	hostLabel := c.HostName
	if strings.TrimSpace(hostLabel) == "" {
		hostLabel = c.HostID
	}
	proc := c.ProcessName
	if strings.TrimSpace(proc) == "" {
		proc = "未知进程"
	}
	bind := c.BindAddr
	if strings.TrimSpace(bind) == "" {
		bind = "未知"
	}
	indicators, _ := json.Marshal([]PortIndicator{{Kind: "port", Value: fmt.Sprintf("%s/%d", proto, c.Port)}})
	evidence, _ := json.Marshal([]string{
		fmt.Sprintf("host_ports.id=%s, host_id=%s", c.PortID, c.HostID),
		fmt.Sprintf("proto=%s, bind_addr=%s, port=%d, process=%s", proto, bind, c.Port, proc),
		"present=true, exposed=true, baseline=false",
		"rule=exposed_port; source=port-baseline",
	})
	advice, _ := json.Marshal([]string{
		"人工核查该端口对应的业务与进程是否确实需要对外暴露。",
		"如为已知业务，请在核实后将其设为端口基线；否则通过端口 ACL 预览与受控动作收紧访问来源。",
		"本告警为只读检测结果，平台不会自动封禁、隔离或修改防火墙。",
	})
	portID := c.PortID
	return &NewThreat{
		ID:         id,
		TS:         now.UTC(),
		Severity:   SeverityForExposedPort(c.Port),
		Type:       TypeExposedPort,
		Title:      ExposureTitle(proto, c.Port),
		HostID:     c.HostID,
		Source:     SourcePortBaseline,
		Confidence: 85,
		Intel:      "本地端口基线",
		Description: fmt.Sprintf(
			"主机 %s 的 %s/%d（监听地址 %s，进程 %s）处于暴露状态且不在端口基线中，可能扩大攻击面。",
			hostLabel, proto, c.Port, bind, proc),
		IndicatorsJSON: indicators,
		EvidenceJSON:   evidence,
		AdviceJSON:     advice,
		RelatedPort:    &portID,
	}
}

// BuildSyncThreat builds the single open threat added by a local intel sync.
// indicators/evidence/advice are readonly string arrays.
func BuildSyncThreat(id, syncID, hostID, hostName string, iocs []IOC, now time.Time) *NewThreat {
	hostLabel := hostName
	if strings.TrimSpace(hostLabel) == "" {
		hostLabel = hostID
	}
	indicators := make([]string, 0, len(iocs))
	primaryIntel := ""
	for _, ioc := range iocs {
		indicators = append(indicators, ioc.Kind+":"+ioc.Value)
		if ioc.Kind == "domain" && primaryIntel == "" {
			primaryIntel = ioc.Value
		}
	}
	if primaryIntel == "" && len(iocs) > 0 {
		primaryIntel = iocs[0].Value
	}
	if primaryIntel == "" {
		primaryIntel = "local-sync:" + syncID
	}
	indicatorsJSON, _ := json.Marshal(indicators)
	evidence, _ := json.Marshal([]string{
		fmt.Sprintf("intel_sync_id=%s, host_id=%s", syncID, hostID),
		fmt.Sprintf("local-sync 新增 IOC 数量=%d，本威胁由本地同步增量生成", len(iocs)),
		"source=local-sync（未发起任何外部网络请求）",
		"未调用任何主机写接口，未自动封禁、隔离或修复",
	})
	advice, _ := json.Marshal([]string{
		"人工核查该主机的外联目的地、相关进程与计划任务。",
		"结合主机进程快照与网络会话进一步研判，不要仅凭本告警执行处置。",
		"平台不会自动封禁、隔离或修复；确认或标记误报仅更新状态并写入审计。",
	})
	return &NewThreat{
		ID:         id,
		TS:         now.UTC(),
		Severity:   "high",
		Type:       TypeIntelC2,
		Title:      "C2 可疑外联命中（本地情报同步）",
		HostID:     hostID,
		Source:     SourceLocalSync,
		Confidence: 85,
		Intel:      primaryIntel,
		Description: fmt.Sprintf(
			"本地情报同步新增 %d 条 IOC，并在主机 %s 上生成可疑外联命中（演示用本地合成信号，仅用于研判）。",
			len(iocs), hostLabel),
		IndicatorsJSON: indicatorsJSON,
		EvidenceJSON:   evidence,
		AdviceJSON:     advice,
		IntelSyncID:    &syncID,
	}
}
