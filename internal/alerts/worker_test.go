package alerts

import (
	"encoding/json"
	"testing"
	"time"
)

func TestDeliveryRetryPlan(t *testing.T) {
	steps := []struct {
		attemptsAfter int
		retryable     bool
		wantStatus    string
		wantDelay     time.Duration
	}{
		{1, true, deliveryStatusPending, time.Second},
		{2, true, deliveryStatusPending, 5 * time.Second},
		{3, true, deliveryStatusPending, 30 * time.Second},
		{4, true, deliveryStatusFailed, 0},
		{5, true, deliveryStatusFailed, 0},
		{1, false, deliveryStatusFailed, 0},
		{3, false, deliveryStatusFailed, 0},
	}
	for _, tc := range steps {
		status, delay := deliveryRetryPlan(tc.attemptsAfter, tc.retryable)
		if status != tc.wantStatus || delay != tc.wantDelay {
			t.Errorf("deliveryRetryPlan(%d, %v) = (%q, %v), want (%q, %v)",
				tc.attemptsAfter, tc.retryable, status, delay, tc.wantStatus, tc.wantDelay)
		}
	}
}

func TestRefreshPayloadUpdatesEventAndSentAt(t *testing.T) {
	old := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	raw, err := buildDeliveryPayload(eventAlertFired, map[string]any{"id": "al_1", "summary": "x"}, old)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC)
	out, err := refreshPayload(raw, eventAlertResolved, now)
	if err != nil {
		t.Fatal(err)
	}
	var env struct {
		Event  string         `json:"event"`
		Alert  map[string]any `json:"alert"`
		SentAt time.Time      `json:"sent_at"`
	}
	if err := json.Unmarshal(out, &env); err != nil {
		t.Fatal(err)
	}
	if env.Event != eventAlertResolved {
		t.Fatalf("event = %q", env.Event)
	}
	if env.Alert["id"] != "al_1" {
		t.Fatalf("alert changed: %v", env.Alert)
	}
	if !env.SentAt.Equal(now) {
		t.Fatalf("sent_at = %v, want %v", env.SentAt, now)
	}
}
