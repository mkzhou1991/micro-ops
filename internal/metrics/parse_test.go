package metrics

import "testing"

func TestParsePrometheusText(t *testing.T) {
	text := `# HELP test help
# TYPE test gauge
micromgr_cpu_usage_percent 12.5
micromgr_network_receive_bytes_per_second{nic="eth0"} 1024
micromgr_filesystem_used_percent{device="/dev/sda1",mountpoint="/"} 42.5
micromgr_agent_info{version="1.0"} 1
`
	samples, err := ParsePrometheusText(text)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(samples) != 4 {
		t.Fatalf("want 4 samples, got %d", len(samples))
	}
	if samples[0].Name != "micromgr_cpu_usage_percent" || samples[0].Value != 12.5 {
		t.Fatalf("unexpected first sample: %+v", samples[0])
	}
	if samples[1].Labels["nic"] != "eth0" || samples[1].Value != 1024 {
		t.Fatalf("unexpected nic sample: %+v", samples[1])
	}
	if samples[2].Labels["mountpoint"] != "/" {
		t.Fatalf("unexpected mountpoint: %+v", samples[2])
	}
}

func TestParseRejectsMalformed(t *testing.T) {
	bad := []string{
		"micromgr_cpu_usage_percent",
		"micromgr_cpu_usage_percent{nic=\"eth0\"",
		"1badmetric 1",
		"micromgr_cpu_usage_percent NaN 123",
		"micromgr_cpu_usage_percent{a=\"x\"}",
	}
	for _, line := range bad {
		if _, err := ParsePrometheusText(line); err == nil {
			t.Errorf("expected error for %q", line)
		}
	}
}

func TestValidateAgentSamplesStripsControlLabels(t *testing.T) {
	in := []Sample{
		{Name: "micromgr_cpu_usage_percent", Value: 10, Labels: map[string]string{"host_id": "evil", "host_name": "evil", "instance": "evil"}},
		{Name: "micromgr_cpu_usage_percent", Value: 20, Labels: map[string]string{"mode": "user"}},
		{Name: "evil_metric", Value: 30},
		{Name: "micromgr_memory_used_percent", Value: 40, Labels: map[string]string{"pid": "1"}},
	}
	out := ValidateAgentSamples(in)
	if len(out) != 2 {
		t.Fatalf("want 2 accepted samples, got %d", len(out))
	}
	if len(out[0].Labels) != 0 {
		t.Fatalf("control-plane labels must be stripped, got %v", out[0].Labels)
	}
	if out[1].Labels["mode"] != "user" {
		t.Fatalf("safe label lost: %v", out[1].Labels)
	}
}

func TestMetricKeyToName(t *testing.T) {
	if name, ok := MetricKeyToName("cpu_percent"); !ok || name != "micromgr_cpu_usage_percent" {
		t.Fatalf("key resolution failed: %s %v", name, ok)
	}
	if _, ok := MetricKeyToName("not_a_metric"); ok {
		t.Fatal("unknown metric accepted")
	}
}
