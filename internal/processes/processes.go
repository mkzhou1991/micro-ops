// Package processes implements read-only process snapshot collection and the
// process inspection API (M2b). It never exposes a direct kill endpoint:
// terminating a process must go through the actions pipeline (process.signal).
package processes

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/auth"
)

const (
	// MaxProcesses is the hard per-host upper bound for stored processes.
	MaxProcesses = 2000
	// MaxSnapshotBytes is the 1 MiB upper bound for payload_json.
	MaxSnapshotBytes = 1 << 20
	// DefaultLimit and MaxLimit bound GET /hosts/{id}/processes pagination.
	DefaultLimit = 500
	MaxLimit     = 2000

	// CollectInterval is the background snapshot cadence.
	CollectInterval = 15 * time.Second
	// RefreshAfter is the on-demand refresh threshold for GET requests.
	RefreshAfter = 15 * time.Second
	// StaleAfter is the age after which an online host's snapshot is stale.
	StaleAfter = 30 * time.Second
	// RefreshTimeout bounds a single processes.list command.
	RefreshTimeout = 8 * time.Second
)

// Process is the strict, sanitized process whitelist persisted in
// host_process_snapshots.payload_json and returned by the API. Fields that are
// not listed here (environ, env, cmd, cmdline, ...) are always discarded.
type Process struct {
	PID            int     `json:"pid"`
	PPID           int     `json:"ppid"`
	User           string  `json:"user"`
	State          string  `json:"state"`
	Name           string  `json:"name"`
	CmdMasked      string  `json:"cmd_masked"`
	CPUPct         float64 `json:"cpu_pct"`
	RSSBytes       int64   `json:"rss_bytes"`
	Threads        int     `json:"threads"`
	StartedAt      string  `json:"started_at"`
	RuntimeSeconds float64 `json:"runtime_seconds"`
	StartTicks     int64   `json:"start_ticks"`
	Unit           string  `json:"unit"`
	Container      string  `json:"container"`
	Ports          []int   `json:"ports"`
	Cgroup         string  `json:"cgroup"`
	Protected      bool    `json:"protected"`
}

// ParsedSnapshot is the sanitized result of one helper/simulator payload.
type ParsedSnapshot struct {
	Processes    []Process
	Payload      []byte // JSON array, <= MaxSnapshotBytes
	ProcessCount int
	ThreadCount  int
	ZombieCount  int
	Truncated    bool
	Collector    string // informational only; not persisted by the schema
}

// Field length caps keep a single hostile payload from bloating a snapshot.
const (
	maxUserBytes      = 128
	maxStateBytes     = 16
	maxNameBytes      = 256
	maxCmdMaskedBytes = 1024
	maxStartedBytes   = 40
	maxUnitBytes      = 256
	maxContainerBytes = 128
	maxCgroupBytes    = 512
	maxPortsPerProc   = 128
)

// ParseSnapshot parses a helper or simulator processes.list payload. Both a
// bare process array and the {"processes":[...]} envelope are accepted. Only
// whitelisted fields are read; unknown keys such as environ/env/cmd are never
// copied. The returned slice is capped at MaxProcesses and the marshalled
// payload is trimmed (by dropping trailing entries) to MaxSnapshotBytes.
func ParseSnapshot(raw []byte) (*ParsedSnapshot, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty processes.list payload")
	}
	var (
		items     []json.RawMessage
		collector string
	)
	switch trimmed[0] {
	case '[':
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return nil, fmt.Errorf("decode processes array: %w", err)
		}
	case '{':
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return nil, fmt.Errorf("decode processes.list payload: %w", err)
		}
		rawProcs, ok := obj["processes"]
		if !ok {
			return nil, errors.New("processes.list payload missing processes field")
		}
		if err := json.Unmarshal(rawProcs, &items); err != nil {
			return nil, fmt.Errorf("decode processes: %w", err)
		}
		collector = cleanText(jsonString(obj, "collector"), 64)
	default:
		return nil, errors.New("unsupported processes.list payload")
	}

	procs := make([]Process, 0, len(items))
	truncated := false
	for _, item := range items {
		obj, ok := decodeObject(item)
		if !ok {
			continue
		}
		pidRaw, ok := obj["pid"]
		if !ok {
			continue
		}
		pid := intFromRaw(pidRaw)
		if pid < 0 {
			continue
		}
		if len(procs) >= MaxProcesses {
			truncated = true
			break
		}
		procs = append(procs, sanitizeProcess(obj))
	}

	payload, err := json.Marshal(procs)
	if err != nil {
		return nil, fmt.Errorf("encode process snapshot: %w", err)
	}
	if len(payload) > MaxSnapshotBytes {
		// Prefix sizes are monotonic in the number of entries, so a binary
		// search finds the largest prefix that still fits in 1 MiB.
		lo, hi := 0, len(procs)
		for lo < hi {
			mid := (lo + hi + 1) / 2
			b, merr := json.Marshal(procs[:mid])
			if merr != nil {
				return nil, merr
			}
			if len(b) <= MaxSnapshotBytes {
				lo = mid
			} else {
				hi = mid - 1
			}
		}
		procs = procs[:lo]
		truncated = true
		payload, err = json.Marshal(procs)
		if err != nil {
			return nil, fmt.Errorf("encode process snapshot: %w", err)
		}
		if len(payload) > MaxSnapshotBytes {
			return nil, errors.New("process snapshot exceeds size limit")
		}
	}

	ps := &ParsedSnapshot{
		Processes: procs,
		Payload:   append([]byte(nil), payload...),
		Truncated: truncated,
		Collector: collector,
	}
	for i := range procs {
		ps.ThreadCount += procs[i].Threads
		if procs[i].State == "Z" {
			ps.ZombieCount++
		}
	}
	ps.ProcessCount = len(procs)
	return ps, nil
}

// DecodePayload decodes a stored payload_json array and re-applies the
// server-side protection fallback so stale rows can never display a dangerous
// process as unprotected.
func DecodePayload(payload []byte) ([]Process, error) {
	procs := make([]Process, 0)
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return procs, nil
	}
	if err := json.Unmarshal(trimmed, &procs); err != nil {
		return nil, err
	}
	if procs == nil {
		procs = make([]Process, 0)
	}
	if len(procs) > MaxProcesses {
		procs = procs[:MaxProcesses]
	}
	for i := range procs {
		if procs[i].Ports == nil {
			procs[i].Ports = []int{}
		}
		procs[i].Protected = ServerProtected(procs[i])
	}
	return procs, nil
}

// ServerProtected applies the display-only protection fallback on top of the
// helper-provided protected flag. Real enforcement stays in helper/actions.
func ServerProtected(p Process) bool {
	if p.Protected {
		return true
	}
	if p.PID <= 1 {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(p.Name)) {
	case "systemd", "sshd", "micromgr-agent", "micromgr-helper":
		return true
	}
	if strings.TrimSpace(p.CmdMasked) == "" {
		return true
	}
	return false
}

func sanitizeProcess(obj map[string]json.RawMessage) Process {
	ports := parsePorts(obj["ports"])
	started := cleanText(jsonString(obj, "started_at"), maxStartedBytes)
	p := Process{
		PID:            intFromRaw(obj["pid"]),
		PPID:           intFromRaw(obj["ppid"]),
		User:           cleanText(jsonString(obj, "user"), maxUserBytes),
		State:          cleanText(jsonString(obj, "state"), maxStateBytes),
		Name:           cleanText(jsonString(obj, "name"), maxNameBytes),
		CmdMasked:      cleanText(jsonString(obj, "cmd_masked"), maxCmdMaskedBytes),
		CPUPct:         clampFloat(jsonFloat(obj["cpu_pct"]), 0, 100),
		RSSBytes:       nonNegativeInt64(jsonInt(obj["rss_bytes"])),
		Threads:        nonNegativeInt(intFromRaw(obj["threads"])),
		StartedAt:      started,
		RuntimeSeconds: nonNegativeFloat(jsonFloat(obj["runtime_seconds"])),
		StartTicks:     nonNegativeInt64(jsonInt(obj["start_ticks"])),
		Unit:           cleanText(jsonString(obj, "unit"), maxUnitBytes),
		Container:      cleanText(jsonString(obj, "container"), maxContainerBytes),
		Ports:          ports,
		Cgroup:         cleanText(jsonString(obj, "cgroup"), maxCgroupBytes),
		Protected:      jsonBool(obj["protected"]),
	}
	if p.PPID < 0 {
		p.PPID = 0
	}
	p.Protected = ServerProtected(p)
	return p
}

// SortProcesses orders processes in place. Recognized sort keys are cpu
// (default, descending), mem (descending) and pid (ascending); anything else
// falls back to cpu. Ties are broken by ascending PID for determinism.
func SortProcesses(procs []Process, sortBy string) {
	key := strings.ToLower(strings.TrimSpace(sortBy))
	if key != "mem" && key != "pid" {
		key = "cpu"
	}
	sort.SliceStable(procs, func(i, j int) bool {
		a, b := procs[i], procs[j]
		switch key {
		case "mem":
			if a.RSSBytes != b.RSSBytes {
				return a.RSSBytes > b.RSSBytes
			}
		case "pid":
			return a.PID < b.PID
		default:
			if a.CPUPct != b.CPUPct {
				return a.CPUPct > b.CPUPct
			}
		}
		return a.PID < b.PID
	})
}

// FilterProcesses returns a new slice containing processes that match the
// filter (all|port|container|service) and the literal, case-insensitive query
// on name and cmd_masked only. Percent/underscore/backslash characters in q
// are ordinary literals (no SQL LIKE or wildcard expansion happens).
func FilterProcesses(procs []Process, filter, q string) []Process {
	f := strings.ToLower(strings.TrimSpace(filter))
	needle := strings.ToLower(strings.TrimSpace(q))
	out := make([]Process, 0, len(procs))
	for _, p := range procs {
		switch f {
		case "port":
			if len(p.Ports) == 0 {
				continue
			}
		case "container":
			if strings.TrimSpace(p.Container) == "" {
				continue
			}
		case "service":
			if strings.TrimSpace(p.Unit) == "" {
				continue
			}
		}
		if needle != "" {
			if !strings.Contains(strings.ToLower(p.Name), needle) &&
				!strings.Contains(strings.ToLower(p.CmdMasked), needle) {
				continue
			}
		}
		out = append(out, p)
	}
	return out
}

// NormalizeLimitOffset applies the default and upper bounds for limit and
// clamps offset to zero.
func NormalizeLimitOffset(limit, offset int) (int, int) {
	if limit <= 0 {
		limit = DefaultLimit
	}
	if limit > MaxLimit {
		limit = MaxLimit
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}

// Paginate returns the requested window without mutating the input.
func Paginate(procs []Process, limit, offset int) []Process {
	limit, offset = NormalizeLimitOffset(limit, offset)
	out := make([]Process, 0)
	if offset >= len(procs) {
		return out
	}
	end := offset + limit
	if end > len(procs) {
		end = len(procs)
	}
	out = append(out, procs[offset:end]...)
	return out
}

// IsStale reports whether a snapshot must be marked stale: the host is not
// online, there is no snapshot, or sampled_at is older than 30 seconds.
func IsStale(hostOnline bool, sampledAt *time.Time, now time.Time) bool {
	if !hostOnline || sampledAt == nil {
		return true
	}
	return now.Sub(*sampledAt) > StaleAfter
}

// ScopeFilter builds the host-group scope SQL fragment (" AND alias.group_id =
// ANY($n)") and its argument for non-global principals. Global principals
// (admin or empty scope groups, matching auth.Principal.HasGlobalScope) get an
// empty fragment and nil args.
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

func decodeObject(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return nil, false
	}
	return obj, true
}

func jsonString(obj map[string]json.RawMessage, key string) string {
	raw, ok := obj[key]
	if !ok {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return ""
	}
	return s
}

func rawNumber(raw json.RawMessage) (float64, bool) {
	if len(raw) == 0 {
		return 0, false
	}
	var n json.Number
	if err := json.Unmarshal(raw, &n); err == nil {
		if f, err := n.Float64(); err == nil {
			return f, true
		}
	}
	var f float64
	if err := json.Unmarshal(raw, &f); err == nil {
		return f, true
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		if f, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err == nil {
			return f, true
		}
	}
	return 0, false
}

func jsonFloat(raw json.RawMessage) float64 {
	f, _ := rawNumber(raw)
	return f
}

func jsonInt(raw json.RawMessage) int64 {
	f, ok := rawNumber(raw)
	if !ok {
		return 0
	}
	return int64(f)
}

func intFromRaw(raw json.RawMessage) int {
	f, ok := rawNumber(raw)
	if !ok {
		return 0
	}
	return int(f)
}

func jsonBool(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var b bool
	if err := json.Unmarshal(raw, &b); err == nil {
		return b
	}
	if f, ok := rawNumber(raw); ok {
		return f != 0
	}
	return false
}

func parsePorts(raw json.RawMessage) []int {
	out := make([]int, 0)
	if len(raw) == 0 {
		return out
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return out
	}
	seen := make(map[int]bool, len(items))
	for _, it := range items {
		f, ok := rawNumber(it)
		if !ok {
			continue
		}
		p := int(f)
		if p < 1 || p > 65535 || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Ints(out)
	if len(out) > maxPortsPerProc {
		out = out[:maxPortsPerProc]
	}
	return out
}

func cleanText(s string, maxBytes int) string {
	s = strings.ToValidUTF8(s, "")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f:
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	s = strings.TrimSpace(b.String())
	if len(s) > maxBytes {
		s = strings.TrimSpace(truncateUTF8(s, maxBytes))
	}
	return s
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := 0
	for i := range s {
		if i > maxBytes {
			break
		}
		cut = i
	}
	return s[:cut]
}

func clampFloat(v, min, max float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return min
	}
	if v < min {
		return min
	}
	if v > max {
		return max
	}
	return v
}

func nonNegativeFloat(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return v
}

func nonNegativeInt(v int) int {
	if v < 0 {
		return 0
	}
	return v
}

func nonNegativeInt64(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}
