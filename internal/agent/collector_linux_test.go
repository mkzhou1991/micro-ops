//go:build linux

package agent

import (
	"strings"
	"testing"

	"github.com/mkzhou1991/micro-ops/internal/metrics"
)

// TestCollectorLinuxLiveOutput runs the real collector on the Linux CI runner
// and verifies the text can be parsed and that every sample passes the
// control-plane allowlist without duplicates.
func TestCollectorLinuxLiveOutput(t *testing.T) {
	c := &Collector{Version: "test"}
	text, err := c.collectLocked()
	if err != nil {
		t.Fatal(err)
	}
	samples, err := metrics.ParsePrometheusText(text)
	if err != nil {
		t.Fatalf("agent output failed parser: %v", err)
	}
	if len(samples) < 40 {
		t.Fatalf("expected comprehensive sample set, got %d\n%s", len(samples), text)
	}
	clean := metrics.ValidateAgentSamples(samples)
	if len(clean) != len(samples) {
		names := map[string]bool{}
		for _, s := range samples {
			names[s.Name] = true
			if _, ok := metrics.ByName(s.Name); !ok {
				t.Errorf("metric not in catalog: %s", s.Name)
			}
		}
		t.Fatalf("validation dropped samples: %d -> %d", len(samples), len(clean))
	}
	got := map[string]bool{}
	for _, s := range clean {
		got[s.Name] = true
	}
	for _, want := range []string{
		"micromgr_cpu_usage_percent", "micromgr_memory_used_percent", "micromgr_filesystem_used_percent",
		"micromgr_network_receive_bytes_per_second", "node_memory_MemTotal_bytes",
		"node_network_receive_bytes_total", "node_filesystem_size_bytes", "micromgr_agent_collect_success",
	} {
		if !got[want] {
			t.Errorf("missing expected metric %q", want)
		}
	}
	if strings.Contains(text, "NaN") || strings.Contains(text, "+Inf") {
		t.Fatal("collector emitted non-finite value")
	}
}
