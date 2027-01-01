package iam

import (
	"net/http"
	"net/url"
	"testing"
	"time"
)

func TestParseTimelineWindow(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	w, err := parseTimelineWindow(url.Values{}, now)
	if err != nil || w.RangeKey != "24h" || !w.From.Equal(now.Add(-24*time.Hour)) || !w.To.Equal(now) {
		t.Fatalf("default window = %+v err=%v", w, err)
	}
	for key, dur := range timelineRangePresets {
		w, err := parseTimelineWindow(url.Values{"range": {key}}, now)
		if err != nil || w.RangeKey != key || !w.From.Equal(now.Add(-dur)) || !w.To.Equal(now) {
			t.Errorf("range %s: %+v err=%v", key, w, err)
		}
	}
	w, err = parseTimelineWindow(url.Values{"from": {"2026-10-01T00:00:00Z"}, "to": {"2026-12-31T23:59:59Z"}}, now)
	if err != nil || w.RangeKey != "custom" || w.From.Month() != 10 || w.To.Month() != 12 {
		t.Fatalf("custom window = %+v err=%v", w, err)
	}
	w, err = parseTimelineWindow(url.Values{"from": {"1767225600"}}, now)
	if err != nil || w.RangeKey != "custom" || w.From.Unix() != 1767225600 || !w.To.Equal(now) {
		t.Fatalf("unix from window = %+v err=%v", w, err)
	}
	bad := []url.Values{
		{"range": {"2h"}},
		{"to": {"2026-12-31T00:00:00Z"}},
		{"from": {"bad"}},
		{"from": {"2027-01-02T00:00:00Z"}, "to": {"2027-01-01T00:00:00Z"}},
	}
	for i, q := range bad {
		if _, err := parseTimelineWindow(q, now); err == nil {
			t.Errorf("bad case %d should fail", i)
		} else if he, ok := err.(*httpError); !ok || he.status != http.StatusUnprocessableEntity {
			t.Errorf("bad case %d error type: %T", i, err)
		}
	}
}

func TestAlertEventTimelineMapping(t *testing.T) {
	if alertEventTitle("firing") != "告警触发" || alertEventTitle("resolved") != "告警已恢复" || alertEventTitle("unknown") != "告警事件" {
		t.Fatal("unexpected alert event titles")
	}
	if alertEventSeverity("resolved", "critical") != "resolved" {
		t.Fatal("resolved event should use resolved severity")
	}
	if alertEventSeverity("firing", "critical") != "critical" || alertEventSeverity("ack", "critical") != "info" {
		t.Fatal("unexpected alert event severity mapping")
	}
	if got := clipRunes("abcdef", 3); got != "abc…" {
		t.Fatalf("clipRunes = %q", got)
	}
	if got := clipRunes("主机事件", 3); got != "主机事…" {
		t.Fatalf("clipRunes rune handling = %q", got)
	}
}

func TestSortTimelineItems(t *testing.T) {
	t0 := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	items := []timelineItem{
		{TS: t0, Type: "alert", RefID: "a"},
		{TS: t0.Add(time.Minute), Type: "job", RefID: "j1"},
		{TS: t0, Type: "audit", RefID: "z"},
	}
	sortTimelineItems(items)
	if items[0].RefID != "j1" || items[1].Type != "alert" || items[2].Type != "audit" {
		t.Fatalf("unexpected order: %+v", items)
	}
}
