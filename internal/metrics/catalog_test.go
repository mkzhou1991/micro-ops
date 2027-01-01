package metrics

import "testing"

func TestCatalogIntegrity(t *testing.T) {
	if len(Catalog) < 75 {
		t.Fatalf("catalog expected >= 75 metrics, got %d", len(Catalog))
	}
	keys := map[string]bool{}
	names := map[string]bool{}
	categories := map[string]int{}
	for _, d := range Catalog {
		if d.Key == "" || d.Name == "" || d.Title == "" || d.Category == "" || d.Description == "" {
			t.Errorf("incomplete catalog entry: %+v", d)
		}
		if keys[d.Key] {
			t.Errorf("duplicate key %q", d.Key)
		}
		keys[d.Key] = true
		if names[d.Name] {
			t.Errorf("duplicate name %q", d.Name)
		}
		names[d.Name] = true
		if d.Kind != KindGauge && d.Kind != KindCounter {
			t.Errorf("%s: invalid kind %q", d.Key, d.Kind)
		}
		if d.Kind == KindCounter && d.Alertable {
			t.Errorf("%s: cumulative counters cannot be alertable", d.Key)
		}
		if len(d.Labels) > 8 {
			t.Errorf("%s: too many labels", d.Key)
		}
		for _, l := range d.Labels {
			if !allowedLabels[l] {
				t.Errorf("%s: label %q not in allowlist", d.Key, l)
			}
		}
		categories[d.Category]++
		if got, ok := ByKey(d.Key); !ok || got.Name != d.Name {
			t.Errorf("ByKey(%q) failed", d.Key)
		}
		if got, ok := ByName(d.Name); !ok || got.Key != d.Key {
			t.Errorf("ByName(%q) failed", d.Name)
		}
		if name, ok := MetricKeyToName(d.Key); !ok || name != d.Name {
			t.Errorf("MetricKeyToName(%q) failed", d.Key)
		}
	}
	for _, cat := range []string{"cpu", "memory", "disk", "filesystem", "network", "system", "agent"} {
		if categories[cat] == 0 {
			t.Errorf("category %q has no metrics", cat)
		}
	}
}

func TestCatalogMatchesLegacyMetrics(t *testing.T) {
	legacy := []string{
		"micromgr_cpu_usage_percent", "micromgr_load1", "micromgr_memory_used_percent",
		"micromgr_filesystem_used_percent", "micromgr_network_receive_bytes_per_second",
		"micromgr_tcp_connections", "micromgr_uptime_seconds",
	}
	for _, name := range legacy {
		if _, ok := ByName(name); !ok {
			t.Errorf("legacy metric %q missing from catalog", name)
		}
	}
}

func TestValidateAgentSamplesDeduplicatesAndRejects(t *testing.T) {
	in := []Sample{
		{Name: "node_disk_reads_completed_total", Labels: map[string]string{"device": "sda"}, Value: 1},
		{Name: "node_disk_reads_completed_total", Labels: map[string]string{"device": "sda"}, Value: 2},
		{Name: "node_disk_reads_completed_total", Labels: map[string]string{"device": "sdb"}, Value: 3},
		{Name: "node_filesystem_size_bytes", Labels: map[string]string{"device": "/dev/sda1", "mountpoint": "/", "fstype": "xfs"}, Value: 4},
		{Name: "node_filesystem_size_bytes", Labels: map[string]string{"device": "/dev/sda1", "mountpoint": "/", "fstype": "xfs", "pid": "1"}, Value: 5},
		{Name: "node_memory_MemTotal_bytes", Labels: map[string]string{"device": "x"}, Value: 6},
	}
	out := ValidateAgentSamples(in)
	if len(out) != 4 {
		t.Fatalf("want 4 accepted samples (dedupe + reject), got %d: %+v", len(out), out)
	}
	if out[0].Value != 1 {
		t.Fatalf("dedupe should retain first sample in order, got %v", out[0].Value)
	}
}

func TestValidateAgentSamplesRejectsOverlongAndUnknownLabels(t *testing.T) {
	long := make([]byte, 129)
	for i := range long {
		long[i] = 'a'
	}
	in := []Sample{
		{Name: "micromgr_cpu_usage_percent", Labels: map[string]string{"evil": "x"}, Value: 1},
		{Name: "node_memory_MemTotal_bytes", Labels: map[string]string{"mode": string(long)}, Value: 1},
		{Name: "not_in_catalog", Value: 1},
		{Name: "micromgr_cpu_usage_percent", Labels: map[string]string{"host_id": "spoof"}, Value: 2},
	}
	out := ValidateAgentSamples(in)
	if len(out) != 1 || len(out[0].Labels) != 0 || out[0].Value != 2 {
		t.Fatalf("unexpected validation result: %+v", out)
	}
}
