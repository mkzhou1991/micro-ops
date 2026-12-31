package actions

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/mkzhou1991/micro-ops/gen/agentv1"
	"github.com/mkzhou1991/micro-ops/internal/auth"
)

func TestDeriveJobStatus(t *testing.T) {
	cases := []struct {
		name     string
		statuses []string
		cancel   bool
		want     string
	}{
		{"empty", nil, false, JobUnknown},
		{"all success", []string{TargetSuccess, TargetSuccess}, false, JobSuccess},
		{"all success with cancel flag", []string{TargetSuccess, TargetSuccess}, true, JobSuccess},
		{"success and failed", []string{TargetSuccess, TargetFailed}, false, JobPartialFailed},
		{"success and timeout", []string{TargetSuccess, TargetTimeout}, false, JobPartialFailed},
		{"all failed", []string{TargetFailed, TargetFailed}, false, JobFailed},
		{"failed and timeout", []string{TargetFailed, TargetTimeout}, false, JobFailed},
		{"all timeout", []string{TargetTimeout, TargetTimeout}, false, JobTimeout},
		{"timeout and success", []string{TargetTimeout, TargetSuccess}, false, JobPartialFailed},
		{"unknown only", []string{TargetUnknown}, false, JobUnknown},
		{"success and unknown", []string{TargetSuccess, TargetUnknown}, false, JobUnknown},
		{"cancelled only", []string{TargetCancelled}, false, JobCancelled},
		{"cancelled and success without cancel flag", []string{TargetCancelled, TargetSuccess}, false, JobPartialFailed},
		{"cancelled and success with cancel flag", []string{TargetCancelled, TargetSuccess}, true, JobCancelled},
		{"cancelled and failed with cancel flag", []string{TargetCancelled, TargetFailed}, true, JobCancelled},
		{"cancel flag with failed", []string{TargetFailed}, true, JobCancelled},
		{"cancel flag with unknown", []string{TargetUnknown}, true, JobCancelled},
		{"pending queued", []string{TargetSuccess, TargetQueued}, false, JobRunning},
		{"pending running with cancel flag", []string{TargetRunning}, true, JobRunning},
		{"pending dispatched", []string{TargetDispatched}, false, JobRunning},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := DeriveJobStatus(tc.statuses, tc.cancel); got != tc.want {
				t.Fatalf("DeriveJobStatus(%v, %v) = %q, want %q", tc.statuses, tc.cancel, got, tc.want)
			}
		})
	}
}

func TestCountTargetsAndSummarizeJob(t *testing.T) {
	statuses := []string{
		TargetSuccess, TargetFailed, TargetTimeout, TargetUnknown, TargetCancelled,
		TargetQueued, TargetRunning, TargetDispatched,
	}
	c := CountTargets(statuses)
	want := TargetCounts{Success: 1, Failed: 1, Timeout: 1, Unknown: 1, Cancelled: 1, Pending: 3}
	if c != want {
		t.Fatalf("CountTargets = %+v, want %+v", c, want)
	}
	if c.Total() != 8 || c.FailedCount() != 4 || !HasPendingStatus(statuses) {
		t.Fatalf("counts aggregation wrong: total=%d failed=%d pending=%v", c.Total(), c.FailedCount(), HasPendingStatus(statuses))
	}
	if HasPendingStatus([]string{TargetSuccess, TargetFailed}) {
		t.Fatalf("terminal statuses must not be pending")
	}
	weird := CountTargets([]string{"bogus"})
	if weird.Unknown != 1 || weird.Success != 0 {
		t.Fatalf("unexpected status must be counted as unknown, got %+v", weird)
	}

	pendingCounts := TargetCounts{Success: 1, Pending: 2, Failed: 1}
	cases := []struct {
		status string
		counts TargetCounts
		want   string
	}{
		{JobSuccess, TargetCounts{Success: 3}, "全部成功"},
		{JobPartialFailed, TargetCounts{Success: 1, Failed: 1}, "部分失败"},
		{JobFailed, TargetCounts{Failed: 2}, "执行失败"},
		{JobTimeout, TargetCounts{Timeout: 2}, "超时"},
		{JobUnknown, TargetCounts{Unknown: 2}, "人工确认"},
		{JobCancelled, TargetCounts{Success: 1, Cancelled: 1}, "已取消"},
		{JobRunning, pendingCounts, "执行中"},
		{JobCancelled, pendingCounts, "取消中"},
	}
	for _, tc := range cases {
		got := SummarizeJob(tc.status, tc.counts)
		if got == "" || !strings.Contains(got, tc.want) {
			t.Fatalf("SummarizeJob(%s, %+v) = %q, want substring %q", tc.status, tc.counts, got, tc.want)
		}
	}
}

func TestClassifyActionResult(t *testing.T) {
	success := classifyActionResult(&agentv1.ActionResult{Status: "success", ExitCode: 0, ResultJson: `{"ok":true}`})
	if success.Status != TargetSuccess || success.AbortJob || success.ResultJSON != `{"ok":true}` {
		t.Fatalf("success outcome wrong: %+v", success)
	}
	if success.ExitCode == nil || *success.ExitCode != 0 {
		t.Fatalf("success exit_code = %v, want 0", success.ExitCode)
	}
	failed := classifyActionResult(&agentv1.ActionResult{Status: "failed", ExitCode: 1, ErrorCode: "helper_unavailable", Message: "helper not running"})
	if failed.Status != TargetFailed || failed.ErrorCode != "helper_unavailable" || failed.ErrorMessage != "helper not running" || failed.AbortJob {
		t.Fatalf("failed outcome wrong: %+v", failed)
	}
	if failed.ExitCode == nil || *failed.ExitCode != 1 {
		t.Fatalf("failed exit_code = %v, want 1", failed.ExitCode)
	}
	failedNoCode := classifyActionResult(&agentv1.ActionResult{Status: "failed"})
	if failedNoCode.Status != TargetFailed || failedNoCode.ErrorCode != "action_failed" {
		t.Fatalf("failed without code wrong: %+v", failedNoCode)
	}
	cancelled := classifyActionResult(&agentv1.ActionResult{Status: "cancelled", Message: "cancelled"})
	if cancelled.Status != TargetCancelled || !cancelled.AbortJob {
		t.Fatalf("cancelled outcome wrong: %+v", cancelled)
	}
	for _, res := range []*agentv1.ActionResult{nil, {Status: ""}, {Status: "weird"}, {Status: "unknown"}} {
		out := classifyActionResult(res)
		if out.Status != TargetUnknown || out.ErrorCode == "" || !out.AbortJob {
			t.Fatalf("unknown outcome wrong for %+v: %+v", res, out)
		}
	}
}

func TestTruncateUTF8(t *testing.T) {
	s := strings.Repeat("中", 100) // 300 bytes
	for _, max := range []int{50, 51, 52, 3, 1, 20} {
		got := truncateUTF8(s, max)
		if len(got) > max {
			t.Fatalf("truncateUTF8(max=%d) length %d exceeds max", max, len(got))
		}
		if !utf8.ValidString(got) {
			t.Fatalf("truncateUTF8(max=%d) produced invalid UTF-8", max)
		}
	}
	if got := truncateUTF8("short", 100); got != "short" {
		t.Fatalf("truncateUTF8 should not alter short strings, got %q", got)
	}
	long := truncateUTF8(s, 50)
	if !strings.HasSuffix(long, "…[truncated]") {
		t.Fatalf("expected truncation suffix, got %q", long)
	}
}

func TestNormalizeResultJSON(t *testing.T) {
	if got := string(normalizeResultJSON("", 1024)); got != "{}" {
		t.Fatalf("empty result must normalize to {}, got %q", got)
	}
	raw := `{ "b": 1, "a": [1, 2] }`
	got := string(normalizeResultJSON(raw, 1024))
	if !json.Valid([]byte(got)) || got != `{"b":1,"a":[1,2]}` {
		t.Fatalf("valid JSON should be compacted, got %q", got)
	}
	bad := normalizeResultJSON("not json at all", 1024)
	if !json.Valid(bad) {
		t.Fatalf("invalid result must be wrapped into valid JSON: %s", bad)
	}
	var wrapped map[string]any
	if err := json.Unmarshal(bad, &wrapped); err != nil || wrapped["raw"] != "not json at all" {
		t.Fatalf("wrapped invalid JSON unexpected: %s (%v)", bad, err)
	}
	huge := `{"data":"` + strings.Repeat("中", 5000) + `"}`
	truncated := normalizeResultJSON(huge, 256)
	if !json.Valid(truncated) || len(truncated) > 1024 {
		t.Fatalf("huge result must be bounded valid JSON, got len=%d valid=%v", len(truncated), json.Valid(truncated))
	}
	var tm map[string]any
	if err := json.Unmarshal(truncated, &tm); err != nil || tm["truncated"] != true {
		t.Fatalf("huge result must carry truncated marker: %s (%v)", truncated, err)
	}
}

func TestBuildTargetOutputs(t *testing.T) {
	outs := buildTargetOutputs(targetOutcome{
		Status: TargetFailed, ErrorMessage: "boom", ResultJSON: `{"ok":false}`,
	})
	if len(outs) != 2 || outs[0].Stream != "stderr" || outs[0].Chunk != "boom" ||
		outs[1].Stream != "stdout" || outs[1].Chunk != `{"ok":false}` {
		t.Fatalf("unexpected outputs: %+v", outs)
	}
	if none := buildTargetOutputs(targetOutcome{Status: TargetSuccess, ResultJSON: "{}"}); len(none) != 0 {
		t.Fatalf("empty success outcome should produce no outputs, got %+v", none)
	}
	long := buildTargetOutputs(targetOutcome{
		Status: TargetFailed, ErrorMessage: strings.Repeat("x", outputChunkMaxBytes+1000), ResultJSON: "{}",
	})
	if len(long) != 1 || len(long[0].Chunk) > outputChunkMaxBytes || long[0].Stream != "stderr" {
		t.Fatalf("long output must be truncated to chunk limit: len=%d", len(long[0].Chunk))
	}
}

func TestCanViewJob(t *testing.T) {
	admin := &auth.Principal{UserID: "admin1", Role: "admin"}
	unscopedOperator := &auth.Principal{UserID: "u0", Role: "operator", ScopeGroups: map[string]bool{}}
	scoped := &auth.Principal{UserID: "u1", Role: "operator", ScopeGroups: map[string]bool{"g1": true}}
	if !CanViewJob(admin, "someone", []string{"g9"}) {
		t.Fatalf("admin must see all jobs")
	}
	if !CanViewJob(admin, "someone", nil) {
		t.Fatalf("admin must see jobs even without targets")
	}
	if CanViewJob(unscopedOperator, "someone", []string{"g9"}) {
		t.Fatalf("unscoped operator must not be treated as global")
	}
	if !CanViewJob(scoped, "u1", []string{"g2"}) {
		t.Fatalf("requester must see own job even outside target scope")
	}
	if !CanViewJob(scoped, "other", []string{"g1"}) {
		t.Fatalf("job with all targets in scope must be visible")
	}
	if CanViewJob(scoped, "other", []string{"g1", "g2"}) {
		t.Fatalf("job with any target outside scope must be hidden")
	}
	if CanViewJob(scoped, "other", nil) {
		t.Fatalf("job with no targets must be hidden from non-requesters")
	}
	if CanViewJob(scoped, "", nil) {
		t.Fatalf("empty requested_by / no target groups must be hidden")
	}
	if CanViewJob(scoped, "other", []string{""}) {
		t.Fatalf("ungrouped target host must be out of scope")
	}
	if CanViewJob(nil, "u1", []string{"g1"}) {
		t.Fatalf("nil principal must see nothing")
	}
}

func recvHubMessage(t *testing.T, ch <-chan sseMessage) sseMessage {
	t.Helper()
	select {
	case m := <-ch:
		return m
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for SSE hub message")
		return sseMessage{}
	}
}

func expectNoHubMessage(t *testing.T, ch <-chan sseMessage, wait time.Duration) {
	t.Helper()
	select {
	case m := <-ch:
		t.Fatalf("unexpected SSE hub message: %+v", m)
	case <-time.After(wait):
	}
}

func TestHubFiltersAndDelivers(t *testing.T) {
	hub := NewHub()
	admin := &auth.Principal{UserID: "admin1", Role: "admin"}
	scoped := &auth.Principal{UserID: "u1", Role: "operator", ScopeGroups: map[string]bool{"g1": true}}
	other := &auth.Principal{UserID: "u2", Role: "operator", ScopeGroups: map[string]bool{"g2": true}}

	allCh, unsubAll := hub.Subscribe(scoped, "")
	jobCh, unsubJob := hub.Subscribe(scoped, "job_1")
	otherCh, unsubOther := hub.Subscribe(other, "")
	adminCh, unsubAdmin := hub.Subscribe(admin, "")
	defer unsubAll()
	defer unsubJob()
	defer unsubOther()
	defer unsubAdmin()
	if hub.SubscriberCount() != 4 {
		t.Fatalf("subscriber count = %d, want 4", hub.SubscriberCount())
	}

	hub.Publish(hubEvent{
		Type: "job.progress", JobID: "job_1", RequestedBy: "someone", TargetGroups: []string{"g1"},
		Payload: map[string]any{"job_id": "job_1", "status": "running"},
	})
	for _, ch := range []<-chan sseMessage{allCh, jobCh, adminCh} {
		msg := recvHubMessage(t, ch)
		if msg.Event != "job.progress" {
			t.Fatalf("event = %q, want job.progress", msg.Event)
		}
		var data map[string]any
		if err := json.Unmarshal(msg.Data, &data); err != nil || data["job_id"] != "job_1" || data["status"] != "running" {
			t.Fatalf("event data JSON wrong: %s (%v)", msg.Data, err)
		}
	}
	expectNoHubMessage(t, otherCh, 20*time.Millisecond)

	// Job-scoped subscriber must not receive another job's events.
	hub.Publish(hubEvent{
		Type: "job.progress", JobID: "job_2", RequestedBy: "someone", TargetGroups: []string{"g1"},
		Payload: map[string]any{"job_id": "job_2", "status": "running"},
	})
	if msg := recvHubMessage(t, allCh); msg.Event != "job.progress" {
		t.Fatalf("all subscriber event = %q", msg.Event)
	}
	recvHubMessage(t, adminCh)
	expectNoHubMessage(t, jobCh, 20*time.Millisecond)

	// Event requested by u2 is visible to u2 (requester) only, not scoped u1.
	hub.Publish(hubEvent{
		Type: "job.finished", JobID: "job_3", RequestedBy: "u2", TargetGroups: []string{"g2"},
		Payload: map[string]any{"job_id": "job_3", "status": "success"},
	})
	if msg := recvHubMessage(t, otherCh); msg.Event != "job.finished" {
		t.Fatalf("other subscriber event = %q", msg.Event)
	}
	recvHubMessage(t, adminCh)
	expectNoHubMessage(t, allCh, 20*time.Millisecond)
	expectNoHubMessage(t, jobCh, 20*time.Millisecond)

	// Unsubscribe is idempotent and removes the subscriber.
	unsubAll()
	unsubAll()
	if hub.SubscriberCount() != 3 {
		t.Fatalf("subscriber count after unsubscribe = %d, want 3", hub.SubscriberCount())
	}
}

func TestHubPublishNeverBlocksOnSlowSubscriber(t *testing.T) {
	hub := NewHub()
	_, unsub := hub.Subscribe(&auth.Principal{UserID: "admin", Role: "admin"}, "")
	defer unsub()
	done := make(chan struct{})
	go func() {
		for i := 0; i < 500; i++ {
			hub.Publish(hubEvent{
				Type: "job.progress", JobID: "job_slow", RequestedBy: "u",
				Payload: map[string]any{"job_id": "job_slow", "status": "running"},
			})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("Publish blocked on a slow subscriber")
	}
}
