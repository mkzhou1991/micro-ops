package network

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func httptestNewRequest(qs string) *http.Request {
	target := "/network/flows"
	if qs != "" {
		target += "?" + qs
	}
	return httptest.NewRequest(http.MethodGet, target, nil)
}

func mkFlow(host, dir, src string, sp int, dst string, dp int, proto string, first, last time.Time, rate float64, bytesIn, bytesOut int64, proc string) Flow {
	return Flow{
		ID: FlowID(host, src, sp, dst, dp, proto, first), HostID: host, Direction: dir,
		SrcIP: src, SrcPort: sp, DstIP: dst, DstPort: dp, Proto: proto, State: "ESTABLISHED",
		ProcessName: proc, RateBps: rate, BytesIn: bytesIn, BytesOut: bytesOut,
		FirstSeenAt: first, LastSeenAt: last, Verdict: "normal", Collector: "test",
	}
}

func TestFlowIDFormulaAndStability(t *testing.T) {
	ts := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	raw := "h_abc|10.0.0.1|40000|10.0.0.2|443|tcp|2026-01-02T03:04:05Z"
	sum := sha1.Sum([]byte(raw))
	want := "flow_" + hex.EncodeToString(sum[:])[:16]
	got := FlowID("h_abc", "10.0.0.1", 40000, "10.0.0.2", 443, "tcp", ts)
	if got != want {
		t.Fatalf("FlowID = %s, want %s", got, want)
	}
	if got != FlowID("h_abc", "10.0.0.1", 40000, "10.0.0.2", 443, "tcp", ts) {
		t.Fatal("FlowID must be deterministic")
	}
	if got == FlowID("h_other", "10.0.0.1", 40000, "10.0.0.2", 443, "tcp", ts) {
		t.Fatal("FlowID must include host_id")
	}
}

func TestParseFlowsPayloadHelperFormat(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 12, 0, time.UTC)
	raw := json.RawMessage(`{
		"flows": [{
			"id": "collector-supplied-id", "host_id": "h_spoofed", "direction": "in",
			"src_ip": "10.0.0.1", "src_port": "40000", "dst_ip": "10.0.0.2", "dst_port": 443,
			"proto": "tcp", "state": "ESTABLISHED", "pid": 123, "process_name": "nginx",
			"container_id": "", "service": "", "packets_in": 10, "packets_out": 20,
			"bytes_in": 1000, "bytes_out": 2000, "duration_ms": 5000, "rate_bps": 1234.5,
			"first_seen_at": "2026-01-02T03:04:05Z", "last_seen_at": "2026-01-02T03:04:10Z",
			"intel_hit": false, "verdict": "normal", "related_threat_id": "",
			"collector": "procfs", "payload": "SECRET-PAYLOAD", "data": "RAW-DATA"
		}],
		"sampled_at": "2026-01-02T03:04:11Z", "collector": "procfs"
	}`)
	flows, sampledAt, collector, invalid, err := parseFlowsPayload(raw, "h_real", "helper", now)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if invalid != 0 || len(flows) != 1 {
		t.Fatalf("invalid=%d flows=%d", invalid, len(flows))
	}
	f := flows[0]
	if f.HostID != "h_real" {
		t.Fatalf("host_id must be forced to polled host, got %q", f.HostID)
	}
	wantID := FlowID("h_real", "10.0.0.1", 40000, "10.0.0.2", 443, "tcp", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	if f.ID != wantID {
		t.Fatalf("flow id = %q, want recomputed %q", f.ID, wantID)
	}
	if f.SrcPort != 40000 || f.DstPort != 443 || f.PID != 123 || f.ProcessName != "nginx" {
		t.Fatalf("unexpected flow fields: %+v", f)
	}
	if collector != "procfs" || !sampledAt.Equal(time.Date(2026, 1, 2, 3, 4, 11, 0, time.UTC)) {
		t.Fatalf("unexpected envelope meta: collector=%q sampled_at=%v", collector, sampledAt)
	}
	out, _ := json.Marshal(f)
	if strings.Contains(string(out), "SECRET-PAYLOAD") || strings.Contains(string(out), "RAW-DATA") {
		t.Fatalf("payload fields must never survive decoding: %s", out)
	}
}

func TestParseFlowsPayloadSimulatorFormatAndErrors(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	raw := json.RawMessage(`{"flows":[{"id":"sim-web-01","host_id":"h1","direction":"out",
		"src_ip":"10.0.10.211","src_port":43812,"dst_ip":"10.0.10.231","dst_port":8080,
		"proto":"tcp","state":"ESTABLISHED","pid":1201,"process_name":"nginx","container_id":"",
		"service":"","packets_in":1200,"packets_out":1300,"bytes_in":768000,"bytes_out":936000,
		"duration_ms":42000,"rate_bps":42000,"first_seen_at":"2026-01-02T03:00:00Z",
		"last_seen_at":"2026-01-02T03:00:00Z","intel_hit":false,"verdict":"normal",
		"related_threat_id":"","collector":"simulated"}],"sampled_at":"2026-01-02T03:00:00Z",
		"collector":"simulated","simulated":true}`)
	flows, _, collector, invalid, err := parseFlowsPayload(raw, "h1", "helper", now)
	if err != nil || invalid != 0 || len(flows) != 1 || collector != "simulated" {
		t.Fatalf("simulator payload failed: flows=%d invalid=%d collector=%q err=%v", len(flows), invalid, collector, err)
	}
	if flows[0].BytesIn != 768000 || flows[0].DstPort != 8080 {
		t.Fatalf("simulator flow fields wrong: %+v", flows[0])
	}

	// Missing flows must be an error (never wipe the previous snapshot).
	if _, _, _, _, err := parseFlowsPayload(json.RawMessage(`{"sampled_at":"2026-01-02T03:00:00Z"}`), "h1", "helper", now); err == nil {
		t.Fatal("missing flows field should be an error")
	}
	// All-invalid payload must be an error.
	if _, _, _, _, err := parseFlowsPayload(json.RawMessage(`{"flows":[{"src_ip":"not-an-ip","dst_ip":"x"}]}`), "h1", "helper", now); err == nil {
		t.Fatal("all-invalid flows should be an error")
	}
	// Empty array is a valid successful empty snapshot.
	if flows, _, _, _, err := parseFlowsPayload(json.RawMessage(`{"flows":[]}`), "h1", "helper", now); err != nil || len(flows) != 0 {
		t.Fatalf("empty flows should be valid: %v", err)
	}
	// Partially invalid: valid entries kept, invalid counted.
	flows, _, _, invalid, err = parseFlowsPayload(json.RawMessage(`{"flows":[
		{"src_ip":"10.0.0.1","src_port":1,"dst_ip":"10.0.0.2","dst_port":2,"proto":"tcp"},
		{"src_ip":"bad","dst_ip":"10.0.0.2"}]}`), "h1", "helper", now)
	if err != nil || len(flows) != 1 || invalid != 1 {
		t.Fatalf("partial invalid handling wrong: len=%d invalid=%d err=%v", len(flows), invalid, err)
	}
	if flows[0].Proto != "tcp" || flows[0].Direction != "out" || flows[0].Verdict != "normal" {
		t.Fatalf("defaults not applied: %+v", flows[0])
	}
}

func TestFlowCacheReplaceKeepsStableIDAndFirstSeen(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	c := NewFlowCache(100, 100, 15*time.Minute)
	t1 := now.Add(-10 * time.Second)
	t2 := now.Add(-2 * time.Second)

	first := mkFlow("h1", "out", "10.0.0.1", 40000, "10.0.0.2", 443, "tcp", t1, t1, 100, 1000, 2000, "curl")
	c.ReplaceHost("h1", []Flow{first}, t1, t1)
	snap := c.HostSnapshot("h1", t1)
	if !snap.Fresh || len(snap.Flows) != 1 {
		t.Fatalf("snapshot not stored: %+v", snap)
	}
	origID := snap.Flows[0].ID

	// The helper reports first_seen_at=now on every sample; the cache must keep
	// the earliest first_seen and the same flow id, while counters update.
	second := mkFlow("h1", "out", "10.0.0.1", 40000, "10.0.0.2", 443, "tcp", t2, t2, 250, 5000, 6000, "curl")
	second.ProcessName = ""
	c.ReplaceHost("h1", []Flow{second}, t2, t2)
	snap = c.HostSnapshot("h1", t2)
	if len(snap.Flows) != 1 {
		t.Fatalf("expected 1 flow, got %d", len(snap.Flows))
	}
	got := snap.Flows[0]
	if got.ID != origID {
		t.Fatalf("flow id changed across samples: %s -> %s", origID, got.ID)
	}
	if !got.FirstSeenAt.Equal(t1) {
		t.Fatalf("earliest first_seen lost: got %v want %v", got.FirstSeenAt, t1)
	}
	if got.BytesIn != 5000 || got.RateBps != 250 {
		t.Fatalf("counters not updated from latest sample: %+v", got)
	}
	if got.ProcessName != "curl" {
		t.Fatalf("empty process should inherit previous: %q", got.ProcessName)
	}

	// A successful sample without the flow removes it.
	c.ReplaceHost("h1", []Flow{}, t2.Add(time.Second), t2.Add(time.Second))
	if snap := c.HostSnapshot("h1", t2.Add(time.Second)); len(snap.Flows) != 0 {
		t.Fatalf("flow should be removed after a successful empty sample: %d", len(snap.Flows))
	}
}

func TestFlowCacheDeduplicatesWithinSample(t *testing.T) {
	t0 := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	c := NewFlowCache(100, 100, 15*time.Minute)
	a := mkFlow("h1", "out", "10.0.0.1", 40001, "10.0.0.2", 443, "tcp", t0, t0, 10, 100, 100, "a")
	b := mkFlow("h1", "out", "10.0.0.1", 40001, "10.0.0.2", 443, "tcp", t0.Add(-5*time.Second), t0, 50, 900, 900, "b")
	c.ReplaceHost("h1", []Flow{a, b}, t0, t0)
	flows, _ := c.FlowsForHosts([]string{"h1"}, t0)
	if len(flows) != 1 {
		t.Fatalf("duplicate connection must be merged, got %d flows", len(flows))
	}
	if flows[0].BytesIn != 900 || flows[0].RateBps != 50 || flows[0].ProcessName != "b" {
		t.Fatalf("busier observation should win the merge: %+v", flows[0])
	}
	if !flows[0].FirstSeenAt.Equal(t0.Add(-5 * time.Second)) {
		t.Fatalf("earliest first_seen should win: %v", flows[0].FirstSeenAt)
	}
}

func TestFlowCacheExpiry(t *testing.T) {
	t0 := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	c := NewFlowCache(100, 100, 15*time.Minute)
	f := mkFlow("h1", "out", "10.0.0.1", 40001, "10.0.0.2", 443, "tcp", t0, t0, 10, 100, 100, "a")
	c.ReplaceHost("h1", []Flow{f}, t0, t0)

	within := t0.Add(15*time.Minute - time.Second)
	if view := c.HostSnapshot("h1", within); !view.Fresh || len(view.Flows) != 1 {
		t.Fatalf("snapshot should be fresh within TTL: %+v", view)
	}
	expiredAt := t0.Add(15*time.Minute + time.Second)
	view := c.HostSnapshot("h1", expiredAt)
	if view.Fresh || len(view.Flows) != 0 || !view.Exists || !view.Expired {
		t.Fatalf("expired snapshot must return empty flows + stale flag, keeping metadata: %+v", view)
	}
	if !view.SampledAt.Equal(t0) {
		t.Fatalf("sampled_at should be preserved after expiry: %v", view.SampledAt)
	}
	if flows, _ := c.FlowsForHosts([]string{"h1"}, expiredAt); len(flows) != 0 {
		t.Fatalf("expired flows must not be returned globally: %d", len(flows))
	}
	if _, ok := c.Find(f.ID, map[string]bool{"h1": true}, expiredAt); ok {
		t.Fatal("expired flow must not be found")
	}
	c.PruneExpired(expiredAt)
	st := c.Stats()
	if st.FlowCount != 0 || st.ExpiredEntries != 1 {
		t.Fatalf("unexpected stats after prune: %+v", st)
	}
	if view := c.HostSnapshot("h1", expiredAt); !view.Exists || !view.Expired {
		t.Fatalf("metadata should survive prune: %+v", view)
	}
}

func TestFlowCacheGlobalCapEvictsOldestAndCountsDropped(t *testing.T) {
	t0 := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	c := NewFlowCache(3, 10, 15*time.Minute)
	fa1 := mkFlow("a", "out", "10.0.0.1", 1, "10.0.0.2", 1, "tcp", t0, t0.Add(1*time.Second), 1, 1, 1, "a")
	fa2 := mkFlow("a", "out", "10.0.0.1", 2, "10.0.0.2", 2, "tcp", t0, t0.Add(5*time.Second), 1, 1, 1, "a")
	fb1 := mkFlow("b", "out", "10.0.0.3", 1, "10.0.0.4", 1, "tcp", t0, t0.Add(2*time.Second), 1, 1, 1, "b")
	fb2 := mkFlow("b", "out", "10.0.0.3", 2, "10.0.0.4", 2, "tcp", t0, t0.Add(3*time.Second), 1, 1, 1, "b")
	c.ReplaceHost("a", []Flow{fa1, fa2}, t0, t0.Add(5*time.Second))
	c.ReplaceHost("b", []Flow{fb1, fb2}, t0, t0.Add(5*time.Second))

	st := c.Stats()
	if st.FlowCount != 3 || st.DroppedEntries != 1 {
		t.Fatalf("expected cap 3 with 1 dropped, got %+v", st)
	}
	// fa1 has the oldest last_seen_at and must be the victim.
	visible := map[string]bool{"a": true, "b": true}
	now := t0.Add(6 * time.Second)
	if _, ok := c.Find(fa1.ID, visible, now); ok {
		t.Fatal("oldest flow should have been evicted")
	}
	for _, f := range []Flow{fa2, fb1, fb2} {
		if _, ok := c.Find(f.ID, visible, now); !ok {
			t.Fatalf("newer flow %s should be retained", f.ID)
		}
	}
	// Per-host cap also drops busiest-trimmed entries and counts them.
	c2 := NewFlowCache(100, 2, 15*time.Minute)
	f1 := mkFlow("h", "out", "10.0.0.1", 1, "10.0.0.2", 1, "tcp", t0, t0, 1, 10, 0, "p")
	f2 := mkFlow("h", "out", "10.0.0.1", 2, "10.0.0.2", 2, "tcp", t0, t0, 5, 500, 0, "p")
	f3 := mkFlow("h", "out", "10.0.0.1", 3, "10.0.0.2", 3, "tcp", t0, t0, 3, 300, 0, "p")
	c2.ReplaceHost("h", []Flow{f1, f3, f2}, t0, t0)
	if st := c2.Stats(); st.FlowCount != 2 || st.DroppedEntries != 1 {
		t.Fatalf("per-host cap should drop 1, got %+v", st)
	}
	if _, ok := c2.Find(f1.ID, map[string]bool{"h": true}, t0); ok {
		t.Fatal("smallest flow should be trimmed by per-host cap")
	}
}

func TestFlowPollIntervalFromEnv(t *testing.T) {
	cases := []struct {
		raw  string
		want time.Duration
	}{
		{"", 2 * time.Second}, {"1", time.Second}, {"3s", 3 * time.Second},
		{"500ms", time.Second}, {"300ms", time.Second}, {"10s", 5 * time.Second}, {"garbage", 2 * time.Second},
	}
	for _, tc := range cases {
		t.Setenv("MICROMGR_FLOW_POLL_INTERVAL", tc.raw)
		if got := flowPollIntervalFromEnv(); got != tc.want {
			t.Fatalf("env %q: got %v want %v", tc.raw, got, tc.want)
		}
	}
}

func TestParseFlowListQueryStrictness(t *testing.T) {
	mk := func(qs string) (*flowListQuery, error) {
		req := httptestNewRequest(qs)
		q, err := parseFlowListQuery(req)
		if err != nil {
			return nil, err
		}
		return &q, nil
	}
	q, err := mk("")
	if err != nil || q.Direction != "all" || q.Limit != 100 {
		t.Fatalf("defaults wrong: %+v err=%v", q, err)
	}
	if q, err = mk("limit=5000&direction=in&proto=TCP&process=ngi&cursor=" + encodeFlowCursor(25)); err != nil {
		t.Fatalf("valid query rejected: %v", err)
	}
	if q.Limit != 2000 || q.Direction != "in" || q.Offset != 25 {
		t.Fatalf("query parsed wrong: %+v", q)
	}
	for _, bad := range []string{"limit=0", "limit=-1", "limit=abc", "direction=sideways", "cursor=!!!", "cursor=Zm9v"} {
		if _, err := mk(bad); err == nil {
			t.Fatalf("expected validation error for %q", bad)
		}
	}
}

func TestFilterFlowsAndPagination(t *testing.T) {
	t0 := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	hosts := map[string]hostRef{
		"a": {ID: "a", Name: "A", IPs: []string{"10.0.0.1"}},
		"b": {ID: "b", Name: "B", IPs: []string{"10.0.0.2"}},
	}
	f1 := mkFlow("a", "out", "10.0.0.1", 40000, "10.0.0.2", 443, "tcp", t0, t0, 300, 100, 100, "curl")
	f2 := mkFlow("b", "in", "10.0.0.1", 40000, "10.0.0.2", 443, "tcp", t0, t0, 50, 100, 100, "nginx")
	f3 := mkFlow("a", "out", "10.0.0.1", 40001, "198.51.100.9", 80, "tcp", t0, t0, 10, 10, 10, "curl")
	all := []Flow{f3, f2, f1}
	byID := map[string]hostRef{"h1": {ID: "h1"}}
	_ = byID

	q := flowListQuery{Direction: "out", Proto: "tc", Process: "cur", SrcHostID: "a", DstHostID: "b", Limit: 1}
	got := filterFlows(all, q, hosts)
	if len(got) != 1 || got[0].ID != f1.ID {
		t.Fatalf("filters wrong: %+v", got)
	}
	sortFlowsForList(got)
	page, total, next, truncated := paginateFlows(got, q)
	if total != 1 || len(page) != 1 || truncated || next != "" {
		t.Fatalf("pagination wrong: total=%d page=%d truncated=%v next=%q", total, len(page), truncated, next)
	}
	// Two pages across three matching flows.
	got = filterFlows(all, flowListQuery{Direction: "all", Limit: 2}, hosts)
	sortFlowsForList(got)
	if got[0].ID != f1.ID || got[1].ID != f2.ID || got[2].ID != f3.ID {
		t.Fatalf("sort order wrong: %s %s %s", got[0].ID, got[1].ID, got[2].ID)
	}
	page, total, next, truncated = paginateFlows(got, flowListQuery{Limit: 2})
	if total != 3 || len(page) != 2 || !truncated || next == "" {
		t.Fatalf("first page wrong: total=%d len=%d truncated=%v next=%q", total, len(page), truncated, next)
	}
	page2, total2, next2, trunc2 := paginateFlows(got, flowListQuery{Limit: 2, Offset: 2})
	if total2 != 3 || len(page2) != 1 || trunc2 || next2 != "" || page2[0].ID != f3.ID {
		t.Fatalf("second page wrong: total=%d len=%d next=%q", total2, len(page2), next2)
	}
	if fmt.Sprint(len(got)) != "3" {
		t.Fatal("unreachable")
	}
}
