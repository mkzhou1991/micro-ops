package alerts

import (
	"testing"
	"time"
)

func TestAlertRetentionCutoff(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	if got := alertRetentionCutoff(now, 400); !got.Equal(now.Add(-400 * 24 * time.Hour)) {
		t.Fatalf("cutoff = %v", got)
	}
	if got := alertRetentionCutoff(now, 0); !got.IsZero() {
		t.Fatalf("disabled retention should yield zero time, got %v", got)
	}
	if got := alertRetentionCutoff(now, -1); !got.IsZero() {
		t.Fatalf("negative retention should yield zero time, got %v", got)
	}
}
