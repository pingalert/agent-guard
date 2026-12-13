package runtime

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Lost run taint unit tests. A watchBinding is a RunBinding and a TaintWatch: the
// test sends a cause on its lost channel as the run-taint lease's renewal loop would, and sets what its
// Revive answers.

// watchBinding is a test RunBinding and TaintWatch.
type watchBinding struct {
	lost      chan string
	mu        sync.Mutex
	revives   int
	reviveErr error
}

func newWatchBinding() *watchBinding { return &watchBinding{lost: make(chan string, 1)} }

func (w *watchBinding) Bind(ctx context.Context) context.Context { return ctx }
func (w *watchBinding) Release()                                 {}
func (w *watchBinding) Lost() <-chan string                      { return w.lost }

func (w *watchBinding) Revive(context.Context) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.revives++
	return w.reviveErr
}

func (w *watchBinding) setReviveErr(err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.reviveErr = err
}

func (w *watchBinding) reviveCount() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.revives
}

// lose delivers a loss cause on the binding, as its renewal loop would.
func (w *watchBinding) lose(t *testing.T, cause string) {
	t.Helper()
	select {
	case w.lost <- cause:
	case <-time.After(5 * time.Second):
		t.Fatal("the lost channel stayed full: the supervisor never read the previous loss")
	}
}

// watchBinder hands out one watchBinding per run.
type watchBinder struct {
	mu       sync.Mutex
	bindings map[types.AgentRunID]*watchBinding
}

func (b *watchBinder) bind(_ context.Context, run AgentRun) (RunBinding, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.bindings == nil {
		b.bindings = map[types.AgentRunID]*watchBinding{}
	}
	w := newWatchBinding()
	b.bindings[run.ID] = w
	return w, nil
}

func (b *watchBinder) of(id types.AgentRunID) *watchBinding {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.bindings[id]
}

// taintFixture is one Manager over a fakeStore and a mock adapter with a watchBinder, the end watch
// every watch (none when 0) and a taint observer.
type taintFixture struct {
	j       *journal
	store   *fakeStore
	adapter *mockAdapter
	binder  *watchBinder
	taint   *stampObserver
	m       *Manager
	ctx     context.Context
}

func newTaintFixture(t *testing.T, watch time.Duration, ids ...string) *taintFixture {
	t.Helper()
	j := &journal{}
	f := &taintFixture{j: j, store: newFakeStore(j, ids...), adapter: &mockAdapter{j: j, log: NewEventLog()}, binder: &watchBinder{},
		taint: &stampObserver{}, ctx: testContext(t, testTenant, "operator")}
	registry := NewRegistry()
	if err := registry.Register("mock", func() (Adapter, error) { return f.adapter, nil }); err != nil {
		t.Fatal(err)
	}
	opts := []Option{WithPack(packOn), WithRunBinder(f.binder.bind), WithTaintObserver(f.taint.observe)}
	if watch > 0 {
		opts = append(opts, WithEndWatch(watch, nil))
	}
	m, err := registry.NewManager("mock", f.store, opts...)
	if err != nil {
		t.Fatal(err)
	}
	f.m = m
	return f
}

// start starts a run and stops its adapter run when the test ends, waiting for its supervisor.
func (f *taintFixture) start(t *testing.T, key string) AgentRun {
	t.Helper()
	run, err := f.m.Start(f.ctx, startRequest(key))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = f.adapter.Cancel(f.ctx, run)
		waitManager(t, f.m, 5*time.Second)
	})
	return run
}

func (f *taintFixture) hasLoss(id types.AgentRunID) bool {
	f.m.bindMu.Lock()
	defer f.m.bindMu.Unlock()
	_, ok := f.m.lost[id]
	return ok
}

// TestLiveStates: running and taint_lost are live; the terminal states and "" are not.
func TestLiveStates(t *testing.T) {
	for state, want := range map[string]bool{RunRunning: true, RunTaintLost: true, RunSucceeded: false, RunFailed: false, RunCancelled: false, "": false} {
		if got := Live(state); got != want {
			t.Fatalf("Live(%q) = %v, want %v", state, got, want)
		}
	}
}

// TestTaintLostInputRefused: a mark without a valid key of its own is refused before the database.
func TestTaintLostInputRefused(t *testing.T) {
	ctx := testContext(t, testTenant, "operator")
	for _, key := range []string{"", "bad key"} {
		if _, _, err := NewPostgresRunStore(nil).TaintLost(ctx, testRun, key); !errors.Is(err, ErrInvalid) {
			t.Fatalf("TaintLost with key %q: %v, want ErrInvalid", key, err)
		}
	}
}

// TestTaintLostMarksAndRevives (F5, F7, F8, F9, F15): a loss marks the run taint_lost as the taint-watch
// principal without stopping its adapter run; a resume (the run running again) revives the binding once;
// a second loss is a second mark with a new key; a definite revive failure marks again, a transient one
// keeps the run running and retries at a later tick.
func TestTaintLostMarksAndRevives(t *testing.T) {
	f := newTaintFixture(t, 20*time.Millisecond, testRun)
	run := f.start(t, "taint-start")
	w := f.binder.of(run.ID)

	// 1. A key another tenant owns: marked, counted only on the operator result.
	w.lose(t, TaintCauseTenantMismatch)
	pollWithin(t, 10*time.Second, "the run marked taint_lost", func() bool { return f.store.state(run.ID) == RunTaintLost })
	pollWithin(t, 10*time.Second, "marked_tenant_mismatch observed", func() bool { return f.taint.count(TaintMarkedForeign) == 1 })
	calls := f.store.taintLostCallsSnapshot()
	if len(calls) != 1 || calls[0].principal != "00000000-0000-7000-8000-000000004178" || calls[0].role != "system" || calls[0].key == "" {
		t.Fatalf("mark calls %+v, want one by the taint-watch principal with role system", calls)
	}
	if f.taint.count(TaintMarked) != 0 {
		t.Fatalf("observer %v: a foreign key counted as marked", f.taint.results())
	}
	if n := f.j.count("adapter:cancel:" + string(run.ID)); n != 0 {
		t.Fatalf("the adapter run of a taint_lost run was cancelled: %v", f.j.snapshot())
	}
	// While taint_lost the watch must not revive: wait well over 5 end-watch ticks (20ms each).
	time.Sleep(150 * time.Millisecond)
	if n := w.reviveCount(); n != 0 || f.taint.count(TaintRevived) != 0 || f.taint.count(TaintReviveFailed) != 0 {
		t.Fatalf("a taint_lost run was revived: %d Revive calls, observer %v", n, f.taint.results())
	}

	// 2. A resume: revived once, and not again.
	f.store.setState(run.ID, RunRunning)
	pollWithin(t, 10*time.Second, "revived", func() bool { return w.reviveCount() == 1 && f.taint.count(TaintRevived) == 1 })
	time.Sleep(100 * time.Millisecond)
	if n := w.reviveCount(); n != 1 {
		t.Fatalf("Revive called %d times after the revive, want 1", n)
	}

	// 3. A second loss: a second mark with a new key.
	w.lose(t, TaintCauseLost)
	pollWithin(t, 10*time.Second, "the run marked again", func() bool { return f.store.state(run.ID) == RunTaintLost })
	pollWithin(t, 10*time.Second, "marked observed", func() bool { return f.taint.count(TaintMarked) == 1 })
	calls = f.store.taintLostCallsSnapshot()
	if len(calls) != 2 || calls[1].key == calls[0].key {
		t.Fatalf("mark calls %+v, want a second with a new key", calls)
	}
	// Still taint_lost: no further revive over 5+ ticks (the one revive of step 2 stays the only one).
	time.Sleep(150 * time.Millisecond)
	if n := w.reviveCount(); n != 1 || f.taint.count(TaintRevived) != 1 || f.taint.count(TaintReviveFailed) != 0 {
		t.Fatalf("a taint_lost run was revived again: %d Revive calls, observer %v", n, f.taint.results())
	}

	// 4a. A definite revive failure: a third mark with a third key.
	w.setReviveErr(ErrPrecondition)
	f.store.setState(run.ID, RunRunning)
	pollWithin(t, 10*time.Second, "revive_failed then marked", func() bool {
		return f.taint.count(TaintReviveFailed) == 1 && f.taint.count(TaintMarked) == 2 && f.store.state(run.ID) == RunTaintLost
	})
	if got := f.taint.results(); got[len(got)-2] != TaintReviveFailed || got[len(got)-1] != TaintMarked {
		t.Fatalf("observer %v, want revive_failed then marked last", got)
	}
	calls = f.store.taintLostCallsSnapshot()
	if len(calls) != 3 || calls[2].key == calls[1].key || calls[2].key == calls[0].key {
		t.Fatalf("mark calls %+v, want a third with a third key", calls)
	}

	// 4b. A transient revive failure: the run stays running, Revive is retried, then revived.
	w.setReviveErr(ErrUnavailable)
	f.store.setState(run.ID, RunRunning)
	pollWithin(t, 10*time.Second, "a transient revive_failed", func() bool { return f.taint.count(TaintReviveFailed) >= 2 })
	failedAt := w.reviveCount()
	time.Sleep(100 * time.Millisecond)
	if s := f.store.state(run.ID); s != RunRunning {
		t.Fatalf("a transient revive failure left the run %s, want running", s)
	}
	if n := len(f.store.taintLostCallsSnapshot()); n != 3 {
		t.Fatalf("a transient revive failure marked the run: %d mark calls", n)
	}
	pollWithin(t, 10*time.Second, "Revive retried", func() bool { return w.reviveCount() > failedAt })
	w.setReviveErr(nil)
	pollWithin(t, 10*time.Second, "revived after the transient failures", func() bool { return f.taint.count(TaintRevived) == 2 })
	if s := f.store.state(run.ID); s != RunRunning {
		t.Fatalf("revived run is %s", s)
	}
}

// TestTaintLostMarkRetries (F6, F40): a failed mark is retried at the next tick and counted only once it
// committed; while pending the run stays running and is never revived. A hung store is bounded by the read
// timeout.
func TestTaintLostMarkRetries(t *testing.T) {
	setReadTimeout(t, 50*time.Millisecond)

	t.Run("failed", func(t *testing.T) {
		f := newTaintFixture(t, 20*time.Millisecond, testRun)
		run := f.start(t, "retry-start")
		w := f.binder.of(run.ID)
		var mu sync.Mutex
		var pendingStates []string
		f.taint.mu.Lock()
		f.taint.on = func(result string) {
			if result == TaintMarkFailed {
				mu.Lock()
				pendingStates = append(pendingStates, f.store.state(run.ID))
				mu.Unlock()
			}
		}
		f.taint.mu.Unlock()
		f.store.mu.Lock()
		f.store.taintLostFail = 2
		f.store.mu.Unlock()
		w.lose(t, TaintCauseLost)
		pollWithin(t, 10*time.Second, "marked after two failed marks", func() bool { return f.taint.count(TaintMarked) == 1 })
		if got := f.taint.results(); !equal(got, []string{TaintMarkFailed, TaintMarkFailed, TaintMarked}) {
			t.Fatalf("observer %v, want [mark_failed mark_failed marked]", got)
		}
		mu.Lock()
		defer mu.Unlock()
		if !equal(pendingStates, []string{RunRunning, RunRunning}) {
			t.Fatalf("states while the mark was pending %v, want running", pendingStates)
		}
		if n := w.reviveCount(); n != 0 {
			t.Fatalf("Revive called %d times while the mark was pending", n)
		}
		if s := f.store.state(run.ID); s != RunTaintLost {
			t.Fatalf("state %s", s)
		}
	})

	t.Run("hung", func(t *testing.T) {
		f := newTaintFixture(t, 20*time.Millisecond, testRun2)
		run := f.start(t, "retry-hung")
		release := make(chan struct{})
		t.Cleanup(func() { close(release) }) // runs before the supervisor is waited for
		w := f.binder.of(run.ID)
		f.store.mu.Lock()
		f.store.taintLostBlock = 1
		f.store.taintLostRelease = release
		f.store.mu.Unlock()
		lostAt := time.Now()
		w.lose(t, TaintCauseLost)
		pollWithin(t, time.Second, "mark_failed of the hung mark", func() bool { return f.taint.count(TaintMarkFailed) == 1 })
		if d := f.taint.first(TaintMarkFailed).Sub(lostAt); d > time.Second {
			t.Fatalf("mark_failed %s after the loss", d)
		}
		pollWithin(t, 10*time.Second, "marked at a later tick", func() bool {
			return f.taint.count(TaintMarked) == 1 && f.store.state(run.ID) == RunTaintLost
		})
	})
}

// TestTaintLostCountsOnlyAMarkedRun (F41): a mark is counted only when it left the run taint_lost; an ended
// run's loss is dropped uncounted; a replayed mark answered running (resumed since) is revived, not counted.
func TestTaintLostCountsOnlyAMarkedRun(t *testing.T) {
	t.Run("ended", func(t *testing.T) {
		f := newTaintFixture(t, time.Hour, testRun)
		run := f.start(t, "count-ended")
		f.store.setState(run.ID, RunFailed)
		f.binder.of(run.ID).lose(t, TaintCauseLost)
		pollWithin(t, 10*time.Second, "the mark tried and the loss dropped", func() bool {
			return len(f.store.taintLostCallsSnapshot()) == 1 && !f.hasLoss(run.ID)
		})
		time.Sleep(50 * time.Millisecond)
		if got := f.taint.results(); len(got) != 0 {
			t.Fatalf("observer %v, want nothing for an ended run", got)
		}
		if n := len(f.store.taintLostCallsSnapshot()); n != 1 {
			t.Fatalf("TaintLost called %d times, want 1", n)
		}
	})

	t.Run("replayed", func(t *testing.T) {
		f := newTaintFixture(t, 20*time.Millisecond, testRun2)
		run := f.start(t, "count-replayed")
		w := f.binder.of(run.ID)
		f.store.mu.Lock()
		f.store.taintLostState = RunRunning
		f.store.mu.Unlock()
		w.lose(t, TaintCauseLost)
		pollWithin(t, 10*time.Second, "revived after a replayed mark", func() bool {
			return w.reviveCount() >= 1 && f.taint.count(TaintRevived) == 1
		})
		if n := f.taint.count(TaintMarked); n != 0 {
			t.Fatalf("a replayed mark was counted %d times", n)
		}
	})
}

// TestTaintWatchNeedsEndWatch (F42): without the end watch no loss is read, so nothing is marked that
// could never be revived.
func TestTaintWatchNeedsEndWatch(t *testing.T) {
	f := newTaintFixture(t, 0, testRun)
	run := f.start(t, "no-watch")
	w := f.binder.of(run.ID)
	w.lose(t, TaintCauseLost)
	time.Sleep(300 * time.Millisecond)
	if n := len(w.lost); n != 1 {
		t.Fatalf("the lost channel holds %d causes, want 1 (never read)", n)
	}
	if n := len(f.store.taintLostCallsSnapshot()); n != 0 {
		t.Fatalf("TaintLost called %d times without the end watch", n)
	}
	if s := f.store.state(run.ID); s != RunRunning {
		t.Fatalf("state %s, want running", s)
	}
}

// TestEndWatchKeepsTaintLostRunSupervised (F10): a taint_lost run is not stopped by the end watch, its
// lease renewals count as renewals, so one failed renewal after 400 ms of them does not fence it.
func TestEndWatchKeepsTaintLostRunSupervised(t *testing.T) {
	setReadTimeout(t, 50*time.Millisecond)
	j := &journal{}
	store := newFakeStore(j)
	seedRun(store, testRun, testTenant, RunRunning)
	leases := newMemLeases(j, store)
	a := newLeaseReplica(t, j, store, leases, supervisorA, 300*time.Millisecond, 20*time.Millisecond, nil)
	if got := a.m.fenceAfter(); got != 180*time.Millisecond {
		t.Fatalf("fenceAfter = %s, want 180ms", got)
	}
	ctx := testContext(t, testTenant, "operator")
	if err := a.m.Adopt(ctx, runningRun(testRun)); err != nil {
		t.Fatal(err)
	}
	a.stopAtEnd(t, ctx, testRun)
	store.setState(testRun, RunTaintLost)
	time.Sleep(400 * time.Millisecond)
	leases.failRenews(1)
	expires := leases.lease(testRun).expires
	time.Sleep(200 * time.Millisecond)
	if n := j.count("adapter:cancel:" + testRun); n != 0 {
		t.Fatalf("the adapter run of a taint_lost run was cancelled: %v", j.snapshot())
	}
	if a.ends.count(EndWatchStopped) != 0 {
		t.Fatalf("end-watch observer %v: a taint_lost run was stopped", a.ends.results())
	}
	if a.leases.count(LeaseFenced) != 0 || a.leases.count(LeaseLost) != 0 {
		t.Fatalf("lease observer %v: a taint_lost run was fenced or lost", a.leases.results())
	}
	if !leases.lease(testRun).expires.After(expires) {
		t.Fatalf("the lease of a taint_lost run was not renewed after %v", expires)
	}
}
