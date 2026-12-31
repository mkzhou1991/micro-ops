package ai

import (
	"context"
	"encoding/json"
	"testing"
)

func TestGoldenEvalsAllPass(t *testing.T) {
	report := runGoldenEvals(context.Background())
	if !report.Passed {
		metricsJSON, _ := json.MarshalIndent(report.Metrics, "", "  ")
		t.Fatalf("golden evals failed:\n%s", metricsJSON)
	}
	total, _ := report.Metrics["total"].(int)
	passed, _ := report.Metrics["passed"].(int)
	failed, _ := report.Metrics["failed"].(int)
	if total < 8 || total > 10 {
		t.Fatalf("golden eval set should contain 8-10 cases, got %d", total)
	}
	if passed != total || failed != 0 {
		t.Fatalf("eval counts inconsistent: total=%d passed=%d failed=%d", total, passed, failed)
	}
	if _, ok := report.Metrics["cases"]; !ok {
		t.Fatalf("metrics must include case details")
	}
	if report.Notes == "" {
		t.Fatalf("eval notes should not be empty")
	}
}
