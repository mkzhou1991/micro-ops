package alerts

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestHostSnapshotRawMetricAggregation(t *testing.T) {
	h := HostSnapshot{Raw: []HostRawSample{
		{Name: "node_filesystem_avail_bytes", Labels: map[string]string{"mountpoint": "/"}, Value: 500},
		{Name: "node_filesystem_avail_bytes", Labels: map[string]string{"mountpoint": "/data"}, Value: 120},
		{Name: "node_memory_MemTotal_bytes", Value: 1024},
	}}
	// "<" alerts use the minimum across series so any low mount triggers.
	v, ok := h.metricFor("filesystem_avail", "<")
	if !ok || v != 120 {
		t.Fatalf("min filesystem_avail = (%v, %v), want (120, true)", v, ok)
	}
	// ">" alerts use the maximum across series.
	v, ok = h.metricFor("filesystem_avail", ">=")
	if !ok || v != 500 {
		t.Fatalf("max filesystem_avail = (%v, %v), want (500, true)", v, ok)
	}
	// Metric names resolve to the canonical key.
	v, ok = h.metricFor("node_memory_MemTotal_bytes", ">")
	if !ok || v != 1024 {
		t.Fatalf("memory_total by name = (%v, %v)", v, ok)
	}
	if !h.hasMetric("memory_total") || !h.hasMetric("filesystem_avail") {
		t.Fatal("hasMetric should find raw metrics")
	}
	if h.hasMetric("memory_free") {
		t.Fatal("missing raw metric must not be reported present")
	}
	if _, ok := h.metricFor("disk_read_bytes_total", ">"); ok {
		t.Fatal("cumulative counter must not be alertable")
	}
}

func TestNormalizeConditionAcceptsCatalogMetrics(t *testing.T) {
	cases := []struct {
		in      string
		wantKey string
	}{
		{`{"metric":"memory_available","operator":"<","threshold":536870912}`, "memory_available"},
		{`{"metric":"node_memory_MemTotal_bytes","operator":">=","threshold":1}`, "memory_total"},
		{`{"metric":"inode_percent","operator":">","threshold":80}`, "inode_percent"},
		{`{"metric":"sockstat_tcp_tw","operator":">","threshold":1000}`, "sockstat_tcp_tw"},
	}
	for _, tc := range cases {
		out, err := normalizeConditionJSON(ruleTypeMetric, json.RawMessage(tc.in))
		if err != nil {
			t.Fatalf("%s rejected: %v", tc.in, err)
		}
		var cond MetricCondition
		if err := json.Unmarshal(out, &cond); err != nil {
			t.Fatal(err)
		}
		if cond.Metric != tc.wantKey {
			t.Fatalf("metric %q canonicalized to %q, want %q", tc.in, cond.Metric, tc.wantKey)
		}
	}
	for _, bad := range []string{
		`{"metric":"disk_read_bytes_total","operator":">","threshold":1}`,
		`{"metric":"not_a_metric","operator":">","threshold":1}`,
		`{"metric":"cpu_percent; drop table x","operator":">","threshold":1}`,
	} {
		if _, err := normalizeConditionJSON(ruleTypeMetric, json.RawMessage(bad)); err == nil {
			t.Errorf("expected rejection for %s", bad)
		} else if !strings.Contains(err.Error(), "metric") {
			t.Errorf("unexpected error for %s: %v", bad, err)
		}
	}
}
