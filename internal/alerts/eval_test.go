package alerts

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"
)

func TestCompareMetricOperators(t *testing.T) {
	cases := []struct {
		op        string
		value     float64
		threshold float64
		want      bool
	}{
		{">", 85, 80, true},
		{">", 80, 80, false},
		{">=", 80, 80, true},
		{">=", 79.9, 80, false},
		{"<", 79.9, 80, true},
		{"<", 80, 80, false},
		{"<=", 80, 80, true},
		{"<=", 80.1, 80, false},
		{"==", 80, 80, false},
		{"!=", 80, 80, false},
		{"", 100, 0, false},
	}
	for _, tc := range cases {
		if got := CompareMetric(tc.op, tc.value, tc.threshold); got != tc.want {
			t.Errorf("CompareMetric(%q, %v, %v) = %v, want %v", tc.op, tc.value, tc.threshold, got, tc.want)
		}
		cond := MetricCondition{Metric: "cpu_percent", Operator: tc.op, Threshold: tc.threshold}
		if got := cond.Matches(tc.value); got != tc.want {
			t.Errorf("MetricCondition.Matches(%q, %v) = %v, want %v", tc.op, tc.value, got, tc.want)
		}
	}
}

func TestHostSnapshotMetricMapping(t *testing.T) {
	cpu, mem, disk, load := 12.5, 66.0, 91.2, 3.75
	h := HostSnapshot{CPUPercent: &cpu, MemoryPercent: &mem, DiskPercent: &disk, Load1: &load}
	for name, want := range map[string]float64{
		"cpu_percent": cpu, "memory_percent": mem, "disk_percent": disk, "load1": load,
	} {
		got, ok := h.metric(name)
		if !ok || got != want {
			t.Errorf("metric(%q) = (%v, %v), want (%v, true)", name, got, ok, want)
		}
	}
	if _, ok := h.metric("load5"); ok {
		t.Fatal("unsupported metric must not be mapped")
	}
	nan := math.NaN()
	h.CPUPercent = &nan
	if _, ok := h.metric("cpu_percent"); ok {
		t.Fatal("NaN metric value must be treated as missing")
	}
	h.CPUPercent = nil
	if _, ok := h.metric("cpu_percent"); ok {
		t.Fatal("nil metric value must be treated as missing")
	}
}

func TestDecideTransitionForSeconds(t *testing.T) {
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	// No active instance: abnormal creates pending when for_seconds > 0.
	status, tr := DecideTransition("", time.Time{}, true, 30, start)
	if status != statusPending || tr != TransitionCreatePending {
		t.Fatalf("initial abnormal: got (%q, %q), want (pending, create_pending)", status, tr)
	}
	// No active instance, for_seconds = 0 fires immediately.
	status, tr = DecideTransition("", time.Time{}, true, 0, start)
	if status != statusFiring || tr != TransitionCreateFiring {
		t.Fatalf("for=0 abnormal: got (%q, %q), want (firing, create_firing)", status, tr)
	}
	// Healthy and no active instance -> nothing.
	if status, tr = DecideTransition("", time.Time{}, false, 30, start); status != "" || tr != TransitionNone {
		t.Fatalf("healthy no-active: got (%q, %q)", status, tr)
	}

	// Pending before the window elapses stays pending.
	status, tr = DecideTransition(statusPending, start, true, 30, start.Add(29*time.Second))
	if status != statusPending || tr != TransitionRenew {
		t.Fatalf("pending 29s: got (%q, %q), want (pending, renew)", status, tr)
	}
	// Pending at exactly for_seconds becomes firing.
	status, tr = DecideTransition(statusPending, start, true, 30, start.Add(30*time.Second))
	if status != statusFiring || tr != TransitionPendingToFiring {
		t.Fatalf("pending 30s: got (%q, %q), want (firing, pending_to_firing)", status, tr)
	}
	// Pending that recovers before firing resolves without notification.
	status, tr = DecideTransition(statusPending, start, false, 30, start.Add(10*time.Second))
	if status != statusResolved || tr != TransitionResolve {
		t.Fatalf("pending recovered: got (%q, %q), want (resolved, resolve)", status, tr)
	}
	// Pending with for_seconds reduced to 0 fires on the next evaluation.
	status, tr = DecideTransition(statusPending, start, true, 0, start.Add(time.Second))
	if status != statusFiring || tr != TransitionPendingToFiring {
		t.Fatalf("pending for=0: got (%q, %q)", status, tr)
	}

	// Firing keeps firing while abnormal and resolves on recovery.
	status, tr = DecideTransition(statusFiring, start, true, 30, start.Add(time.Hour))
	if status != statusFiring || tr != TransitionRenew {
		t.Fatalf("firing abnormal: got (%q, %q)", status, tr)
	}
	status, tr = DecideTransition(statusFiring, start, false, 30, start.Add(time.Hour))
	if status != statusResolved || tr != TransitionResolve {
		t.Fatalf("firing healthy: got (%q, %q)", status, tr)
	}
	// Acked stays acked while abnormal (no re-notification) and resolves on recovery.
	status, tr = DecideTransition(statusAcked, start, true, 30, start.Add(time.Hour))
	if status != statusAcked || tr != TransitionRenew {
		t.Fatalf("acked abnormal: got (%q, %q)", status, tr)
	}
	status, tr = DecideTransition(statusAcked, start, false, 30, start.Add(time.Hour))
	if status != statusResolved || tr != TransitionResolve {
		t.Fatalf("acked healthy: got (%q, %q)", status, tr)
	}
}

func TestConsecutiveFailures(t *testing.T) {
	cases := []struct {
		results []bool
		want    int
	}{
		{nil, 0},
		{[]bool{true}, 0},
		{[]bool{false}, 1},
		{[]bool{false, false, false}, 3},
		{[]bool{false, false, true, false}, 2},
		{[]bool{true, false, false}, 0},
	}
	for _, tc := range cases {
		if got := ConsecutiveFailures(tc.results); got != tc.want {
			t.Errorf("ConsecutiveFailures(%v) = %d, want %d", tc.results, got, tc.want)
		}
	}
}

func TestRuleTargetMatches(t *testing.T) {
	group := "grp_prod_app"
	h := HostSnapshot{ID: "h_1", GroupID: &group, Env: "prod"}
	if !(RuleTarget{}).matches(h) {
		t.Fatal("empty target must match every host")
	}
	if !(RuleTarget{HostIDs: []string{"h_1"}}).matches(h) {
		t.Fatal("host_ids should match")
	}
	if (RuleTarget{HostIDs: []string{"h_2"}}).matches(h) {
		t.Fatal("host_ids mismatch should not match")
	}
	if !(RuleTarget{GroupIDs: []string{"grp_prod_app"}}).matches(h) {
		t.Fatal("group_ids should match")
	}
	if (RuleTarget{GroupIDs: []string{"grp_staging"}}).matches(h) {
		t.Fatal("group_ids mismatch should not match")
	}
	if !(RuleTarget{Env: "prod"}).matches(h) {
		t.Fatal("env should match")
	}
	if (RuleTarget{Env: "staging"}).matches(h) {
		t.Fatal("env mismatch should not match")
	}
	if (RuleTarget{HostIDs: []string{"h_1"}, Env: "staging"}).matches(h) {
		t.Fatal("different target fields must combine with AND")
	}
	h.GroupID = nil
	if (RuleTarget{GroupIDs: []string{"grp_prod_app"}}).matches(h) {
		t.Fatal("host without group must not match a group filter")
	}
}

func TestSuppressionReason(t *testing.T) {
	now := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	future := now.Add(10 * time.Minute)
	past := now.Add(-10 * time.Minute)
	base := SuppressInput{
		Now: now, AlertID: "al_1", RuleID: "rule_1", HostID: "h_1", GroupID: "grp_1",
	}

	if got := SuppressionReason(base); got != "" {
		t.Fatalf("no suppression expected, got %q", got)
	}
	in := base
	in.AlertSilenceUntil = &future
	if got := SuppressionReason(in); got == "" {
		t.Fatal("active alert instance silence must suppress")
	}
	in.AlertSilenceUntil = &past
	if got := SuppressionReason(in); got != "" {
		t.Fatalf("expired alert instance silence must not suppress, got %q", got)
	}
	in = base
	in.MaintenanceUntil = &future
	if got := SuppressionReason(in); !strings.Contains(got, "维护") {
		t.Fatalf("active maintenance must suppress, got %q", got)
	}
	in.MaintenanceUntil = &past
	if got := SuppressionReason(in); got != "" {
		t.Fatalf("expired maintenance must not suppress, got %q", got)
	}

	for _, tc := range []struct {
		name string
		s    Silence
		want bool
	}{
		{"alert match", Silence{TargetType: "alert", TargetID: "al_1"}, true},
		{"alert other", Silence{TargetType: "alert", TargetID: "al_2"}, false},
		{"rule match", Silence{TargetType: "rule", TargetID: "rule_1"}, true},
		{"rule other", Silence{TargetType: "rule", TargetID: "rule_2"}, false},
		{"host match", Silence{TargetType: "host", TargetID: "h_1"}, true},
		{"host other", Silence{TargetType: "host", TargetID: "h_2"}, false},
		{"group match", Silence{TargetType: "group", TargetID: "grp_1"}, true},
		{"group other", Silence{TargetType: "group", TargetID: "grp_2"}, false},
	} {
		in := base
		in.Silences = []Silence{tc.s}
		got := SuppressionReason(in)
		if (got != "") != tc.want {
			t.Errorf("%s: SuppressionReason = %q, want suppressed=%v", tc.name, got, tc.want)
		}
	}
	// A global alert (no host/group) can still be suppressed by rule silence.
	global := SuppressInput{Now: now, AlertID: "al_g", RuleID: "rule_g",
		Silences: []Silence{{TargetType: "host", TargetID: "h_1"}, {TargetType: "rule", TargetID: "rule_g"}}}
	if got := SuppressionReason(global); got == "" {
		t.Fatal("global alert should be suppressed by rule silence")
	}
}

func ptr[T any](v T) *T { return &v }

func TestRuleValidation(t *testing.T) {
	valid := rulePatch{
		Name: ptr("CPU 高"), Type: ptr("metric"), Severity: ptr("critical"),
		TargetJSON:    json.RawMessage(`{"host_ids":["h_1"],"env":"prod"}`),
		ConditionJSON: json.RawMessage(`{"metric":"cpu_percent","operator":">=","threshold":85}`),
		ForSeconds:    ptr(30), IntervalSeconds: ptr(10),
		ChannelsJSON: json.RawMessage(`["ch_1"]`), Enabled: ptr(true),
	}
	if _, err := applyRulePatch(defaultNormalizedRule(), valid); err != nil {
		t.Fatalf("valid metric rule rejected: %v", err)
	}
	offline := rulePatch{Name: ptr("离线"), Type: ptr("offline"), Severity: ptr("critical")}
	n, err := applyRulePatch(defaultNormalizedRule(), offline)
	if err != nil {
		t.Fatalf("valid offline rule without condition_json rejected: %v", err)
	}
	if string(n.ConditionJSON) != "{}" || n.IntervalSeconds != 10 || !n.Enabled || string(n.TargetJSON) != "{}" || string(n.ChannelsJSON) != "[]" {
		t.Fatalf("unexpected offline defaults: %+v", n)
	}
	probe := rulePatch{Name: ptr("探针"), Type: ptr("probe"), Severity: ptr("warning"),
		ConditionJSON: json.RawMessage(`{"consecutive_failures":2}`)}
	if _, err := applyRulePatch(defaultNormalizedRule(), probe); err != nil {
		t.Fatalf("valid probe rule rejected: %v", err)
	}
	cert := rulePatch{Name: ptr("证书"), Type: ptr("cert"), Severity: ptr("warning"),
		ConditionJSON: json.RawMessage(`{"days":14}`)}
	if _, err := applyRulePatch(defaultNormalizedRule(), cert); err != nil {
		t.Fatalf("valid cert rule rejected: %v", err)
	}

	badCases := []struct {
		name  string
		patch rulePatch
	}{
		{"bad type", rulePatch{Name: ptr("x"), Type: ptr("platform"), Severity: ptr("critical")}},
		{"bad severity", rulePatch{Name: ptr("x"), Type: ptr("offline"), Severity: ptr("high")}},
		{"bad operator", rulePatch{Name: ptr("x"), Type: ptr("metric"), Severity: ptr("critical"),
			ConditionJSON: json.RawMessage(`{"metric":"cpu_percent","operator":"==","threshold":85}`)}},
		{"bad metric", rulePatch{Name: ptr("x"), Type: ptr("metric"), Severity: ptr("critical"),
			ConditionJSON: json.RawMessage(`{"metric":"load99","operator":">","threshold":5}`)}},
		{"missing threshold", rulePatch{Name: ptr("x"), Type: ptr("metric"), Severity: ptr("critical"),
			ConditionJSON: json.RawMessage(`{"metric":"cpu_percent","operator":">="}`)}},
		{"metric missing condition", rulePatch{Name: ptr("x"), Type: ptr("metric"), Severity: ptr("critical")}},
		{"for too large", rulePatch{Name: ptr("x"), Type: ptr("offline"), Severity: ptr("critical"), ForSeconds: ptr(3601)}},
		{"for negative", rulePatch{Name: ptr("x"), Type: ptr("offline"), Severity: ptr("critical"), ForSeconds: ptr(-1)}},
		{"interval too small", rulePatch{Name: ptr("x"), Type: ptr("offline"), Severity: ptr("critical"), IntervalSeconds: ptr(4)}},
		{"unknown target field", rulePatch{Name: ptr("x"), Type: ptr("offline"), Severity: ptr("critical"),
			TargetJSON: json.RawMessage(`{"host_ids":["h"],"bogus":1}`)}},
		{"empty target id", rulePatch{Name: ptr("x"), Type: ptr("offline"), Severity: ptr("critical"),
			TargetJSON: json.RawMessage(`{"host_ids":[""]}`)}},
		{"empty name", rulePatch{Name: ptr("  "), Type: ptr("offline"), Severity: ptr("critical")}},
		{"probe zero failures", rulePatch{Name: ptr("x"), Type: ptr("probe"), Severity: ptr("warning"),
			ConditionJSON: json.RawMessage(`{"consecutive_failures":0}`)}},
		{"cert zero days", rulePatch{Name: ptr("x"), Type: ptr("cert"), Severity: ptr("warning"),
			ConditionJSON: json.RawMessage(`{"days":0}`)}},
		{"offline non-empty condition", rulePatch{Name: ptr("x"), Type: ptr("offline"), Severity: ptr("critical"),
			ConditionJSON: json.RawMessage(`{"foo":1}`)}},
		{"channels not array", rulePatch{Name: ptr("x"), Type: ptr("offline"), Severity: ptr("critical"),
			ChannelsJSON: json.RawMessage(`"ch_1"`)}},
	}
	for _, tc := range badCases {
		if _, err := applyRulePatch(defaultNormalizedRule(), tc.patch); err == nil {
			t.Errorf("%s: expected validation error", tc.name)
		}
	}
}
