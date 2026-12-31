package terminal

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/auth"
)

func TestFinalizeGateRunsCleanupExactlyOnce(t *testing.T) {
	const n = 24
	gate := newFinalizeGate()
	var winners int32
	var completed int32
	results := make(chan finalResult, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if gate.begin() {
				atomic.AddInt32(&winners, 1)
				time.Sleep(15 * time.Millisecond) // widen the race window
				atomic.AddInt32(&completed, 1)
				gate.complete(finalResult{Status: "closed", Bytes: 7, RecordingOK: true})
				return
			}
			results <- gate.wait()
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	if got := atomic.LoadInt32(&winners); got != 1 {
		t.Fatalf("begin winners = %d, want exactly 1", got)
	}
	if got := atomic.LoadInt32(&completed); got != 1 {
		t.Fatalf("cleanup ran %d times, want 1", got)
	}
	seen := 0
	for res := range results {
		seen++
		if res.Status != "closed" || res.Bytes != 7 || !res.RecordingOK {
			t.Fatalf("waiter observed inconsistent result: %+v", res)
		}
	}
	if seen != n-1 {
		t.Fatalf("waiters = %d, want %d", seen, n-1)
	}
	if !gate.finalized() {
		t.Fatal("gate should report finalized")
	}
	// Later callers never win begin and keep observing the stored result.
	if gate.begin() {
		t.Fatal("gate allowed a second finalizer")
	}
	if res := gate.wait(); res.Status != "closed" || res.Bytes != 7 {
		t.Fatalf("late waiter result = %+v", res)
	}
}

func TestMarkKilledIsIdempotent(t *testing.T) {
	as := &activeSession{gate: newFinalizeGate()}
	first := &auth.Principal{UserID: "u_owner", Username: "owner", Role: "operator", AuthType: "session"}
	admin := &auth.Principal{UserID: "u_admin", Username: "admin", Role: "admin", AuthType: "session"}

	var wins int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			p := first
			if i%2 == 0 {
				p = admin
			}
			if as.markKilled(p) {
				atomic.AddInt32(&wins, 1)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if wins != 1 {
		t.Fatalf("markKilled winners = %d, want 1", wins)
	}
	if !as.killed || as.killReason != "killed_by_admin" {
		t.Fatalf("kill state not recorded: killed=%v reason=%q", as.killed, as.killReason)
	}
	if as.closeActor.ID != "u_owner" && as.closeActor.ID != "u_admin" {
		t.Fatalf("unexpected close actor: %+v", as.closeActor)
	}
	before := as.closeActor
	if as.markKilled(first) {
		t.Fatal("second markKilled must return false")
	}
	if as.closeActor != before {
		t.Fatal("second kill overwrote the actor")
	}
}

func TestTimeoutReason(t *testing.T) {
	svc := &Service{}
	now := time.Now()
	as := &activeSession{startedAt: now.Add(-31 * time.Minute), lastClientAt: now}
	if got := svc.timeoutReason(as); got != "session_timeout" {
		t.Fatalf("timeoutReason = %q, want session_timeout", got)
	}
	as = &activeSession{startedAt: now.Add(-time.Minute), ws: &wsSink{}, lastClientAt: now.Add(-31 * time.Minute)}
	if got := svc.timeoutReason(as); got != "idle_timeout" {
		t.Fatalf("timeoutReason = %q, want idle_timeout", got)
	}
	// Idle without WebSocket attachment does not trigger the idle timer.
	as = &activeSession{startedAt: now.Add(-time.Minute), lastClientAt: now.Add(-31 * time.Minute)}
	if got := svc.timeoutReason(as); got != "" {
		t.Fatalf("timeoutReason without ws = %q, want empty", got)
	}
	as = &activeSession{startedAt: now, ws: &wsSink{}, lastClientAt: now}
	if got := svc.timeoutReason(as); got != "" {
		t.Fatalf("fresh session timeoutReason = %q", got)
	}
}

func TestQueueOrSendOutputBuffersBeforeWebSocket(t *testing.T) {
	as := &activeSession{gate: newFinalizeGate()}
	frame := encodeDataFrame([]byte("chunk"))
	if len(frame) == 0 {
		t.Fatal("empty data frame")
	}
	for i := 0; i < maxPendingCount+10; i++ {
		if err := as.queueOrSendOutput(frame, 1024); err != nil {
			t.Fatalf("buffer write returned error: %v", err)
		}
	}
	as.mu.Lock()
	count, bytesBuffered := len(as.pending), as.pendingBytes
	as.mu.Unlock()
	if count != maxPendingCount {
		t.Fatalf("buffered frames = %d, want cap %d", count, maxPendingCount)
	}
	if bytesBuffered > maxPendingBytes {
		t.Fatalf("buffered bytes = %d exceeds %d", bytesBuffered, maxPendingBytes)
	}
	// A single oversized frame is dropped rather than buffered unboundedly.
	as2 := &activeSession{gate: newFinalizeGate()}
	if err := as2.queueOrSendOutput(frame, maxPendingBytes+1); err != nil {
		t.Fatalf("oversized buffer write returned error: %v", err)
	}
	as2.mu.Lock()
	defer as2.mu.Unlock()
	if len(as2.pending) != 0 {
		t.Fatal("oversized frame was buffered")
	}
}

func TestJoinErrorsAndClampBytes(t *testing.T) {
	if got := joinErrors("", "a", "a", " b ", "c"); got != "a; b; c" {
		t.Fatalf("joinErrors = %q", got)
	}
	if got := joinErrors("", "  "); got != "" {
		t.Fatalf("joinErrors empty = %q", got)
	}
	if got := clampBytesToInt(-5); got != 0 {
		t.Fatalf("clamp(-5) = %d", got)
	}
	if got := clampBytesToInt(123); got != 123 {
		t.Fatalf("clamp(123) = %d", got)
	}
}

func TestParseListLimit(t *testing.T) {
	cases := map[string]int{
		"": 100, "abc": 100, "0": 100, "-1": 100, "1": 1, "50": 50, "200": 200, "500": 200,
	}
	for raw, want := range cases {
		if got := parseListLimit(raw); got != want {
			t.Errorf("parseListLimit(%q) = %d, want %d", raw, got, want)
		}
	}
}

func TestTerminalSessionIDPattern(t *testing.T) {
	for _, id := range []string{"term_0123456789abcdef01234567", "term_ABCDEF"} {
		if !terminalSessionIDRE.MatchString(id) {
			t.Errorf("valid session id %q rejected", id)
		}
	}
	for _, id := range []string{"", "term_", "term_abc", "term_../../etc", "h_0123456789abcdef01234567", "term_abc def"} {
		if terminalSessionIDRE.MatchString(id) {
			t.Errorf("invalid session id %q accepted", id)
		}
	}
}
