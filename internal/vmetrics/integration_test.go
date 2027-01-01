package vmetrics

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/metrics"
)

// TestPrometheusIntegration exercises real remote write and PromQL against a
// disposable Prometheus started with --web.enable-remote-write-receiver.
// It is skipped unless MICROMGR_PROMETHEUS_TEST_URL points at that instance.
func TestPrometheusIntegration(t *testing.T) {
	baseURL := os.Getenv("MICROMGR_PROMETHEUS_TEST_URL")
	if baseURL == "" {
		t.Skip("MICROMGR_PROMETHEUS_TEST_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c := NewWithBackend("prometheus", baseURL)
	if err := c.Health(ctx); err != nil {
		t.Fatalf("health: %v", err)
	}
	ts := time.Now().UTC().Truncate(time.Second)
	err := c.Import(ctx, "h_it_test", "prom-it", []metrics.Sample{
		{Name: "micromgr_it_test_gauge", Value: 42.5},
		{Name: "micromgr_it_test_labels", Labels: map[string]string{"mode": "user"}, Value: 7},
	}, ts)
	if err != nil {
		t.Fatalf("remote write: %v", err)
	}
	deadline := time.Now().Add(8 * time.Second)
	for {
		series, err := c.Query(ctx, `micromgr_it_test_gauge{host_id="h_it_test"}`, time.Now())
		if err == nil && len(series) == 1 && len(series[0].Points) == 1 && series[0].Points[0].Value == 42.5 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("remote-written sample not queryable: series=%+v err=%v", series, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	rng, err := c.QueryRange(ctx, `micromgr_it_test_labels{mode="user"}`, ts.Add(-time.Minute), ts.Add(time.Minute), 15*time.Second)
	if err != nil || len(rng) != 1 || len(rng[0].Points) == 0 || rng[0].Points[0].Value != 7 {
		t.Fatalf("range query mismatch: series=%+v err=%v", rng, err)
	}
}
