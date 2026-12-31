package network

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"time"
)

// Flow is one normalized connection observation. It intentionally carries no
// payload/PCAP fields: unknown JSON fields from collectors are discarded during
// decoding, so no payload can ever reach the in-memory cache or an API reply.
type Flow struct {
	ID              string    `json:"id"`
	HostID          string    `json:"host_id"`
	HostName        string    `json:"host_name,omitempty"`
	Direction       string    `json:"direction"`
	SrcIP           string    `json:"src_ip"`
	SrcPort         int       `json:"src_port"`
	DstIP           string    `json:"dst_ip"`
	DstPort         int       `json:"dst_port"`
	Proto           string    `json:"proto"`
	State           string    `json:"state"`
	PID             int       `json:"pid"`
	ProcessName     string    `json:"process_name"`
	ContainerID     string    `json:"container_id"`
	Service         string    `json:"service"`
	PacketsIn       int64     `json:"packets_in"`
	PacketsOut      int64     `json:"packets_out"`
	BytesIn         int64     `json:"bytes_in"`
	BytesOut        int64     `json:"bytes_out"`
	DurationMS      int64     `json:"duration_ms"`
	RateBps         float64   `json:"rate_bps"`
	FirstSeenAt     time.Time `json:"first_seen_at"`
	LastSeenAt      time.Time `json:"last_seen_at"`
	IntelHit        bool      `json:"intel_hit"`
	Verdict         string    `json:"verdict"`
	RelatedThreatID string    `json:"related_threat_id"`
	Collector       string    `json:"collector"`
}

// flexInt accepts a JSON integer number or a numeric string.
type flexInt int

func (f *flexInt) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	if s[0] == '"' {
		var str string
		if err := json.Unmarshal(b, &str); err != nil {
			return err
		}
		s = strings.TrimSpace(str)
		if s == "" {
			*f = 0
			return nil
		}
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		*f = flexInt(n)
		return nil
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return fmt.Errorf("invalid integer %q", s)
	}
	*f = flexInt(int64(v))
	return nil
}

type flexInt64 int64

func (f *flexInt64) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	if s[0] == '"' {
		var str string
		if err := json.Unmarshal(b, &str); err != nil {
			return err
		}
		s = strings.TrimSpace(str)
		if s == "" {
			*f = 0
			return nil
		}
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		*f = flexInt64(n)
		return nil
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return fmt.Errorf("invalid integer %q", s)
	}
	*f = flexInt64(int64(v))
	return nil
}

type flexFloat float64

func (f *flexFloat) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	if s[0] == '"' {
		var str string
		if err := json.Unmarshal(b, &str); err != nil {
			return err
		}
		s = strings.TrimSpace(str)
		if s == "" {
			*f = 0
			return nil
		}
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return fmt.Errorf("invalid number %q", s)
	}
	if math.IsNaN(v) || math.IsInf(v, 0) {
		*f = 0
		return nil
	}
	*f = flexFloat(v)
	return nil
}

type flexBool bool

func (f *flexBool) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "" || s == "null" {
		*f = false
		return nil
	}
	switch strings.ToLower(s) {
	case "true", `"true"`, "1", `"1"`, `"yes"`:
		*f = true
		return nil
	case "false", `"false"`, "0", `"0"`, `"no"`:
		*f = false
		return nil
	}
	// numeric truthiness
	if v, err := strconv.ParseFloat(strings.Trim(s, `"`), 64); err == nil {
		*f = v != 0
		return nil
	}
	*f = false
	return nil
}

type flexTime time.Time

func parseFlexTimeString(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05"} {
		if tm, err := time.Parse(layout, s); err == nil {
			return tm.UTC()
		}
	}
	return time.Time{}
}

func (f *flexTime) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "" || s == "null" {
		*f = flexTime(time.Time{})
		return nil
	}
	if s[0] == '"' {
		var str string
		if err := json.Unmarshal(b, &str); err != nil {
			return err
		}
		*f = flexTime(parseFlexTimeString(str))
		return nil
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		*f = flexTime(time.Time{})
		return nil
	}
	if v > 1e12 {
		*f = flexTime(time.UnixMilli(int64(v)).UTC())
	} else {
		*f = flexTime(time.Unix(int64(v), 0).UTC())
	}
	return nil
}

type flowWire struct {
	ID              string    `json:"id"`
	HostID          string    `json:"host_id"`
	Direction       string    `json:"direction"`
	SrcIP           string    `json:"src_ip"`
	SrcPort         flexInt   `json:"src_port"`
	DstIP           string    `json:"dst_ip"`
	DstPort         flexInt   `json:"dst_port"`
	Proto           string    `json:"proto"`
	State           string    `json:"state"`
	PID             flexInt   `json:"pid"`
	ProcessName     string    `json:"process_name"`
	ContainerID     string    `json:"container_id"`
	Service         string    `json:"service"`
	PacketsIn       flexInt64 `json:"packets_in"`
	PacketsOut      flexInt64 `json:"packets_out"`
	BytesIn         flexInt64 `json:"bytes_in"`
	BytesOut        flexInt64 `json:"bytes_out"`
	DurationMS      flexInt64 `json:"duration_ms"`
	RateBps         flexFloat `json:"rate_bps"`
	FirstSeenAt     flexTime  `json:"first_seen_at"`
	LastSeenAt      flexTime  `json:"last_seen_at"`
	IntelHit        flexBool  `json:"intel_hit"`
	Verdict         string    `json:"verdict"`
	RelatedThreatID string    `json:"related_threat_id"`
	Collector       string    `json:"collector"`
}

// UnmarshalJSON decodes the known contract fields and silently discards any
// other field (for example payload/data/pcap blobs a collector might attach).
func (f *Flow) UnmarshalJSON(b []byte) error {
	var w flowWire
	if err := json.Unmarshal(b, &w); err != nil {
		return err
	}
	*f = Flow{
		ID: w.ID, HostID: w.HostID, Direction: w.Direction,
		SrcIP: w.SrcIP, SrcPort: int(w.SrcPort), DstIP: w.DstIP, DstPort: int(w.DstPort),
		Proto: w.Proto, State: w.State, PID: int(w.PID), ProcessName: w.ProcessName,
		ContainerID: w.ContainerID, Service: w.Service,
		PacketsIn: int64(w.PacketsIn), PacketsOut: int64(w.PacketsOut),
		BytesIn: int64(w.BytesIn), BytesOut: int64(w.BytesOut),
		DurationMS: int64(w.DurationMS), RateBps: float64(w.RateBps),
		FirstSeenAt: time.Time(w.FirstSeenAt), LastSeenAt: time.Time(w.LastSeenAt),
		IntelHit: bool(w.IntelHit), Verdict: w.Verdict,
		RelatedThreatID: w.RelatedThreatID, Collector: w.Collector,
	}
	return nil
}

func normalizeDirection(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "in", "inbound", "ingress", "incoming":
		return "in"
	case "loop", "loopback", "local":
		return "loop"
	case "out", "outbound", "egress", "outgoing":
		return "out"
	default:
		return "out"
	}
}

func canonicalIP(raw string) string {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}

func normalizeProto(raw string) string {
	p := strings.ToLower(strings.TrimSpace(raw))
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

func clampPort(p int) int {
	if p < 0 {
		return 0
	}
	if p > 65535 {
		return 65535
	}
	return p
}

func truncateRunes(s string, max int) string {
	rs := []rune(s)
	if len(rs) <= max {
		return s
	}
	return string(rs[:max])
}

// FlowID is the deterministic flow identifier defined by the contract:
// "flow_" + sha1(host_id|src_ip|src_port|dst_ip|dst_port|proto|first_seen)[:16].
func FlowID(hostID, srcIP string, srcPort int, dstIP string, dstPort int, proto string, firstSeen time.Time) string {
	raw := fmt.Sprintf("%s|%s|%d|%s|%d|%s|%s", hostID, srcIP, srcPort, dstIP, dstPort, proto,
		firstSeen.UTC().Format(time.RFC3339))
	sum := sha1.Sum([]byte(raw))
	return "flow_" + hex.EncodeToString(sum[:])[:16]
}

// flowKey identifies one directed connection inside a host snapshot and in the
// topology dedupe step. It is the 5-tuple plus proto.
func flowKey(srcIP string, srcPort int, dstIP string, dstPort int, proto string) string {
	return fmt.Sprintf("%s|%d|%s|%d|%s", srcIP, srcPort, dstIP, dstPort, proto)
}

func flowKeyOf(f Flow) string {
	return flowKey(f.SrcIP, f.SrcPort, f.DstIP, f.DstPort, f.Proto)
}

// normalizeFlow sanitises one collector flow and forces the server-known
// host_id (a collector can never claim another host). It returns false when the
// flow lacks valid source/destination addresses.
func normalizeFlow(f Flow, hostID, defaultCollector string, now time.Time) (Flow, bool) {
	f.HostID = hostID
	f.HostName = ""
	f.Direction = normalizeDirection(f.Direction)
	f.SrcIP = canonicalIP(f.SrcIP)
	f.DstIP = canonicalIP(f.DstIP)
	if f.SrcIP == "" || f.DstIP == "" {
		return f, false
	}
	f.SrcPort = clampPort(f.SrcPort)
	f.DstPort = clampPort(f.DstPort)
	f.Proto = normalizeProto(f.Proto)
	f.State = strings.ToUpper(strings.TrimSpace(f.State))
	if len(f.State) > 32 {
		f.State = f.State[:32]
	}
	if f.PID < 0 {
		f.PID = 0
	}
	f.ProcessName = truncateRunes(strings.TrimSpace(f.ProcessName), 128)
	f.ContainerID = truncateRunes(strings.TrimSpace(f.ContainerID), 80)
	f.Service = truncateRunes(strings.TrimSpace(f.Service), 64)
	f.RelatedThreatID = truncateRunes(strings.TrimSpace(f.RelatedThreatID), 128)
	f.PacketsIn = clampNonNegative(f.PacketsIn)
	f.PacketsOut = clampNonNegative(f.PacketsOut)
	f.BytesIn = clampNonNegative(f.BytesIn)
	f.BytesOut = clampNonNegative(f.BytesOut)
	f.DurationMS = clampNonNegative(f.DurationMS)
	if math.IsNaN(f.RateBps) || math.IsInf(f.RateBps, 0) || f.RateBps < 0 {
		f.RateBps = 0
	}
	if f.FirstSeenAt.IsZero() {
		f.FirstSeenAt = now
	}
	f.FirstSeenAt = f.FirstSeenAt.UTC()
	if f.LastSeenAt.IsZero() || f.LastSeenAt.Before(f.FirstSeenAt) {
		f.LastSeenAt = f.FirstSeenAt
	}
	f.LastSeenAt = f.LastSeenAt.UTC()
	if f.DurationMS == 0 && f.LastSeenAt.After(f.FirstSeenAt) {
		f.DurationMS = f.LastSeenAt.Sub(f.FirstSeenAt).Milliseconds()
	}
	f.Verdict = strings.ToLower(strings.TrimSpace(f.Verdict))
	if len(f.Verdict) > 32 {
		f.Verdict = f.Verdict[:32]
	}
	if f.IntelHit || f.RelatedThreatID != "" || f.Verdict == "intel" {
		f.IntelHit = true
	}
	if f.Verdict == "" {
		if f.IntelHit {
			f.Verdict = "intel"
		} else {
			f.Verdict = "normal"
		}
	}
	f.Collector = strings.TrimSpace(f.Collector)
	if f.Collector == "" {
		f.Collector = defaultCollector
	}
	if f.Collector == "" {
		f.Collector = "helper"
	}
	if len(f.Collector) > 32 {
		f.Collector = f.Collector[:32]
	}
	f.ID = FlowID(f.HostID, f.SrcIP, f.SrcPort, f.DstIP, f.DstPort, f.Proto, f.FirstSeenAt)
	return f, true
}

func clampNonNegative(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}

type flowEnvelope struct {
	Flows     *[]json.RawMessage `json:"flows"`
	SampledAt flexTime           `json:"sampled_at"`
	Collector string             `json:"collector"`
}

// parseFlowsPayload parses both the helper envelope
// {flows:[...], sampled_at, collector} and the simulator's identical envelope /
// a bare flow array. Missing flows is an error so a malformed reply never wipes
// the last good snapshot.
func parseFlowsPayload(raw json.RawMessage, hostID, fallbackCollector string, now time.Time) ([]Flow, time.Time, string, int, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, time.Time{}, "", 0, fmt.Errorf("empty flows payload")
	}
	var items []json.RawMessage
	var env flowEnvelope
	if trimmed[0] == '[' {
		if err := json.Unmarshal([]byte(trimmed), &items); err != nil {
			return nil, time.Time{}, "", 0, fmt.Errorf("decode flows array: %w", err)
		}
	} else {
		if err := json.Unmarshal([]byte(trimmed), &env); err != nil {
			return nil, time.Time{}, "", 0, fmt.Errorf("decode flows envelope: %w", err)
		}
		if env.Flows == nil {
			return nil, time.Time{}, "", 0, fmt.Errorf("flows field missing")
		}
		items = *env.Flows
	}
	collector := strings.TrimSpace(env.Collector)
	if collector == "" {
		collector = fallbackCollector
	}
	if collector == "" {
		collector = "helper"
	}
	if len(collector) > 32 {
		collector = collector[:32]
	}
	sampledAt := time.Time(env.SampledAt).UTC()
	if sampledAt.IsZero() || sampledAt.After(now.Add(10*time.Minute)) {
		sampledAt = now.UTC()
	}
	flows := make([]Flow, 0, len(items))
	invalid := 0
	for _, item := range items {
		var f Flow
		if err := json.Unmarshal(item, &f); err != nil {
			invalid++
			continue
		}
		nf, ok := normalizeFlow(f, hostID, collector, sampledAt)
		if !ok {
			invalid++
			continue
		}
		flows = append(flows, nf)
	}
	if len(items) > 0 && len(flows) == 0 {
		return nil, time.Time{}, "", invalid, fmt.Errorf("no valid flows in payload")
	}
	return flows, sampledAt, collector, invalid, nil
}
