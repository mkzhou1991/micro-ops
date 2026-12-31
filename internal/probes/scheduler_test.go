package probes

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newSchedulerTestService() *Service {
	return &Service{
		now: time.Now,
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		sem: make(chan struct{}, maxConcurrentRuns),
	}
}

func TestSchedulerConcurrencyLimitAndBatching(t *testing.T) {
	svc := newSchedulerTestService()
	probes := make([]Probe, 10)
	for i := range probes {
		probes[i] = Probe{ID: fmt.Sprintf("probe_%02d", i), Enabled: true, IntervalSeconds: 30, TimeoutSeconds: 5}
	}
	var doneMu sync.Mutex
	done := map[string]bool{}
	saveCounts := map[string]int{}
	var running, maxRunning, launches int32
	started := make(chan struct{}, 32)

	svc.fetchDueFunc = func(ctx context.Context, now time.Time) ([]Probe, error) {
		doneMu.Lock()
		defer doneMu.Unlock()
		out := make([]Probe, 0, len(probes))
		for _, p := range probes {
			if !done[p.ID] {
				out = append(out, p)
			}
		}
		return out, nil
	}
	svc.execFunc = func(ctx context.Context, p Probe) Result {
		n := atomic.AddInt32(&running, 1)
		for {
			m := atomic.LoadInt32(&maxRunning)
			if n <= m || atomic.CompareAndSwapInt32(&maxRunning, m, n) {
				break
			}
		}
		atomic.AddInt32(&launches, 1)
		started <- struct{}{}
		time.Sleep(40 * time.Millisecond)
		atomic.AddInt32(&running, -1)
		return Result{CheckedAt: time.Now().UTC(), Success: true, Message: "HTTP 200"}
	}
	svc.saveResultFunc = func(ctx context.Context, probeID string, res Result) error {
		doneMu.Lock()
		done[probeID] = true
		saveCounts[probeID]++
		doneMu.Unlock()
		return nil
	}

	ctx := context.Background()
	svc.tick(ctx) // launches at most 4
	for i := 0; i < maxConcurrentRuns; i++ {
		<-started
	}
	// While they are in flight, extra ticks must not launch duplicate or extra work.
	svc.tick(ctx)
	svc.tick(ctx)
	select {
	case <-started:
		t.Fatal("extra probe launched while the concurrency budget was exhausted")
	case <-time.After(20 * time.Millisecond):
	}
	if got := atomic.LoadInt32(&launches); got != maxConcurrentRuns {
		t.Fatalf("in-flight launches = %d, want %d", got, maxConcurrentRuns)
	}
	svc.waitIdle()

	for i := 0; i < 10; i++ {
		doneMu.Lock()
		n := len(done)
		doneMu.Unlock()
		if n == len(probes) {
			break
		}
		svc.tick(ctx)
		svc.waitIdle()
	}
	if got := atomic.LoadInt32(&launches); got != int32(len(probes)) {
		t.Fatalf("total launches = %d, want %d", got, len(probes))
	}
	if got := atomic.LoadInt32(&maxRunning); got > maxConcurrentRuns {
		t.Fatalf("max concurrent runs = %d, exceeded limit %d", got, maxConcurrentRuns)
	}
	doneMu.Lock()
	defer doneMu.Unlock()
	if len(done) != len(probes) {
		t.Fatalf("saved results for %d probes, want %d", len(done), len(probes))
	}
	for id, n := range saveCounts {
		if n != 1 {
			t.Errorf("probe %s saved %d results, want 1", id, n)
		}
	}
}

func TestSchedulerPerProbeInFlightLimit(t *testing.T) {
	svc := newSchedulerTestService()
	var launches int32
	started := make(chan struct{}, 8)
	release := make(chan struct{})
	svc.fetchDueFunc = func(ctx context.Context, now time.Time) ([]Probe, error) {
		return []Probe{{ID: "probe_a", Enabled: true, IntervalSeconds: 30, TimeoutSeconds: 5}}, nil
	}
	svc.execFunc = func(ctx context.Context, p Probe) Result {
		atomic.AddInt32(&launches, 1)
		started <- struct{}{}
		<-release
		return Result{CheckedAt: time.Now().UTC(), Success: true}
	}
	svc.saveResultFunc = func(ctx context.Context, probeID string, res Result) error { return nil }

	svc.tick(context.Background())
	<-started
	svc.tick(context.Background())
	svc.tick(context.Background())
	select {
	case <-started:
		t.Fatal("the same probe was launched more than once concurrently")
	case <-time.After(40 * time.Millisecond):
	}
	if got := atomic.LoadInt32(&launches); got != 1 {
		t.Fatalf("launches = %d, want 1", got)
	}
	close(release)
	svc.waitIdle()
	if got := atomic.LoadInt32(&launches); got != 1 {
		t.Fatalf("launches after completion = %d, want 1", got)
	}
}

func TestSchedulerFailureSavesFailureResult(t *testing.T) {
	svc := newSchedulerTestService()
	var saved Result
	var savedID string
	var launches int32
	svc.fetchDueFunc = func(ctx context.Context, now time.Time) ([]Probe, error) {
		return []Probe{{ID: "probe_fail", Enabled: true, IntervalSeconds: 30, TimeoutSeconds: 5}}, nil
	}
	svc.execFunc = func(ctx context.Context, p Probe) Result {
		atomic.AddInt32(&launches, 1)
		return Result{CheckedAt: time.Now().UTC(), Success: false, Message: "连接失败"}
	}
	svc.saveResultFunc = func(ctx context.Context, probeID string, res Result) error {
		savedID, saved = probeID, res
		return nil
	}
	svc.tick(context.Background())
	svc.waitIdle()
	if atomic.LoadInt32(&launches) != 1 || savedID != "probe_fail" {
		t.Fatalf("failure result not saved properly: launches=%d id=%q", launches, savedID)
	}
	if saved.Success || saved.Message != "连接失败" {
		t.Fatalf("unexpected saved result: %+v", saved)
	}
}

func TestSchedulerCancelledContextDoesNotLaunch(t *testing.T) {
	svc := newSchedulerTestService()
	called := false
	svc.fetchDueFunc = func(ctx context.Context, now time.Time) ([]Probe, error) {
		called = true
		return nil, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	svc.tick(ctx)
	if called {
		t.Fatal("cancelled scheduler must not fetch due probes")
	}
}
