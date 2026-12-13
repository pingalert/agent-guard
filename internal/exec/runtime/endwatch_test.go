package runtime

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// End-watch unit tests. Replica A is a Manager over its own mock adapter with
// the end watch on; replica B is a Manager over another mock adapter and the same store, without
// the watch: a Cancel through B commits the end but stops nothing on A's adapter.

const endWatchTick = 10 * time.Millisecond

// endObserver records the end watch's observer results in order.
type endObserver struct {
	mu  sync.Mutex
	got []string
}

func (o *endObserver) observe(result string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.got = append(o.got, result)
}

func (o *endObserver) results() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.got...)
}

// heldAdapter wraps an adapter. Its first Events call (the supervisor's) forwards the stream only
// once deliver is closed, closes terminalSent after forwarding a terminal event, and keeps its
// stream open after the source closes until hold is closed. Later Events calls pass through.
// With blockCancel set, its next Cancel blocks until its context ends and returns the context's
// error.
type heldAdapter struct {
	Adapter
	deliver, hold, terminalSent chan struct{}
	blockCancel                 atomic.Bool
	calls                       atomic.Int32
}

func newHeldAdapter(inner Adapter) *heldAdapter {
	return &heldAdapter{Adapter: inner, deliver: make(chan struct{}), hold: make(chan struct{}), terminalSent: make(chan struct{})}
}

func (a *heldAdapter) Events(ctx context.Context, id types.AgentRunID) (<-chan RuntimeEvent, error) {
	source, err := a.Adapter.Events(ctx, id)
	if err != nil || a.calls.Add(1) != 1 {
		return source, err
	}
	out := make(chan RuntimeEvent) // unbuffered: a send completes when the supervisor has the event
	go func() {
		defer close(out)
		<-a.deliver
		for event := range source {
			out <- event
			if event.Terminal() {
				close(a.terminalSent)
			}
		}
		<-a.hold
	}()
	return out, nil
}

func (a *heldAdapter) Cancel(ctx context.Context, run AgentRun) error {
	if a.blockCancel.CompareAndSwap(true, false) {
		<-ctx.Done()
		return ctx.Err()
	}
	return a.Adapter.Cancel(ctx, run)
}

// watchedStore counts Get calls and, when switched, fails the next Gets or answers ErrNotFound.
type watchedStore struct {
	RunStore
	gets     atomic.Int64
	failNext atomic.Int64
	notFound atomic.Bool
}

func (s *watchedStore) Get(ctx context.Context, id types.AgentRunID) (AgentRun, error) {
	s.gets.Add(1)
	if s.notFound.Load() {
		return AgentRun{}, ErrNotFound
	}
	if s.failNext.Add(-1) >= 0 {
		return AgentRun{}, ErrUnavailable
	}
	s.failNext.Store(0)
	return s.RunStore.Get(ctx, id)
}

// endWatchReplicas is replica A (watching) and replica B (not watching) over one store.
type endWatchReplicas struct {
	store      *fakeStore
	watched    *watchedStore
	jA, jB, jS *journal
	adapterA   *mockAdapter
	a, b       *Manager
	binder     *recordingBinder
	observer   *endObserver
	ctx        context.Context
}

func newEndWatchReplicas(t *testing.T, wrapA func(*mockAdapter) Adapter) *endWatchReplicas {
	t.Helper()
	r := &endWatchReplicas{jA: &journal{}, jB: &journal{}, jS: &journal{}, binder: &recordingBinder{}, observer: &endObserver{}}
	r.store = newFakeStore(r.jS, testRun, testRun2)
	r.watched = &watchedStore{RunStore: r.store}
	r.adapterA = &mockAdapter{j: r.jA, log: NewEventLog()}
	var adapterA Adapter = r.adapterA
	if wrapA != nil {
		adapterA = wrapA(r.adapterA)
	}
	regA := NewRegistry()
	if err := regA.Register("mock", func() (Adapter, error) { return adapterA, nil }); err != nil {
		t.Fatal(err)
	}
	var err error
	if r.a, err = regA.NewManager("mock", r.watched, WithPack(packOn), WithRunBinder(r.binder.bind),
		WithEndWatch(endWatchTick, r.observer.observe)); err != nil {
		t.Fatal(err)
	}
	r.b = newMockManager(t, &mockAdapter{j: r.jB, log: NewEventLog()}, r.store, packOn)
	r.ctx = testContext(t, testTenant, "operator")
	return r
}

func (r *endWatchReplicas) start(t *testing.T) AgentRun {
	t.Helper()
	run, err := r.a.Start(r.ctx, startRequest("start-ew"))
	if err != nil {
		t.Fatal(err)
	}
	return run
}

func (r *endWatchReplicas) cancel(t *testing.T, m *Manager, id types.AgentRunID, key string) {
	t.Helper()
	if err := m.Cancel(r.ctx, CancelRequest{TenantID: testTenant, RunID: id, Reason: "operator", IdempotencyKey: key}); err != nil {
		t.Fatalf("cancel: %v", err)
	}
}

// waitUntil polls cond until it holds or 5 s pass.
func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// TestEndWatchStopsRunEndedElsewhere (F11, F14): a run cancelled through replica B's Manager is
// stopped by replica A's supervisor: A's adapter gets Cancel, A's supervisor returns, the binding
// is released and the observer gets exactly stopped.
func TestEndWatchStopsRunEndedElsewhere(t *testing.T) {
	r := newEndWatchReplicas(t, nil)
	run := r.start(t)
	time.Sleep(5 * endWatchTick)
	r.cancel(t, r.b, run.ID, "cancel-elsewhere")
	if r.jB.count("adapter:cancel:"+string(run.ID)) != 1 {
		t.Fatalf("B's adapter journal = %v", r.jB.snapshot())
	}
	waitUntil(t, "A's adapter Cancel", func() bool { return r.jA.count("adapter:cancel:"+string(run.ID)) == 1 })
	waitReturns(t, r.a)
	waitReleases(t, r.binder, 1)
	if got := r.observer.results(); !equal(got, []string{EndWatchStopped}) {
		t.Fatalf("observer = %v, want [stopped]", got)
	}
	if state := r.store.state(run.ID); state != RunCancelled {
		t.Fatalf("state = %s", state)
	}
	if n := r.jS.count("store:end:" + RunCancelled); n != 1 {
		t.Fatalf("store ends = %d (%v)", n, r.jS.snapshot())
	}
	if last := lastAdapterEvent(t, r.adapterA.log, run.ID); last != EventCancelled {
		t.Fatalf("A's last adapter event = %s", last)
	}
}

// TestEndWatchLeavesRunningRunAlone (F12): many ticks on a running run stop nothing and report
// nothing.
func TestEndWatchLeavesRunningRunAlone(t *testing.T) {
	r := newEndWatchReplicas(t, nil)
	run := r.start(t)
	time.Sleep(20 * endWatchTick)
	if n := r.jA.count("adapter:cancel:" + string(run.ID)); n != 0 {
		t.Fatalf("A's adapter cancelled a running run: %v", r.jA.snapshot())
	}
	if got := r.observer.results(); len(got) != 0 {
		t.Fatalf("observer = %v, want nothing", got)
	}
	if state := r.store.state(run.ID); state != RunRunning {
		t.Fatalf("state = %s", state)
	}
	if r.watched.gets.Load() == 0 {
		t.Fatal("the watch never read the run")
	}
	r.cancel(t, r.a, run.ID, "cancel-cleanup")
	waitReturns(t, r.a)
}

// TestEndWatchIgnoresLocalEnd (F22): a run this replica's own adapter ended (a local Cancel, the
// adapter's own success) is neither stopped again nor reported.
func TestEndWatchIgnoresLocalEnd(t *testing.T) {
	t.Run("local-cancel", func(t *testing.T) {
		r := newEndWatchReplicas(t, nil)
		run := r.start(t)
		time.Sleep(3 * endWatchTick)
		r.cancel(t, r.a, run.ID, "cancel-local")
		waitReturns(t, r.a)
		if n := r.jA.count("adapter:cancel:" + string(run.ID)); n != 1 {
			t.Fatalf("A's adapter cancels = %d (%v)", n, r.jA.snapshot())
		}
		time.Sleep(3 * endWatchTick)
		if got := r.observer.results(); len(got) != 0 {
			t.Fatalf("observer = %v, want nothing", got)
		}
	})
	t.Run("local-cancel-unseen", func(t *testing.T) {
		var held *heldAdapter
		r := newEndWatchReplicas(t, func(a *mockAdapter) Adapter { held = newHeldAdapter(a); return held })
		close(held.hold)
		run := r.start(t)
		// The supervisor's stream is held: the store reads cancelled before the supervisor sees
		// the adapter's terminal event.
		r.cancel(t, r.a, run.ID, "cancel-local")
		if state := r.store.state(run.ID); state != RunCancelled {
			t.Fatalf("state = %s", state)
		}
		before := r.watched.gets.Load()
		waitUntil(t, "the watch to read the cancelled run", func() bool { return r.watched.gets.Load() > before })
		time.Sleep(10 * endWatchTick)
		if got := r.observer.results(); len(got) != 0 {
			t.Fatalf("observer = %v, want nothing", got)
		}
		if n := r.jA.count("adapter:cancel:" + string(run.ID)); n != 1 {
			t.Fatalf("A's adapter cancels = %d (%v)", n, r.jA.snapshot())
		}
		close(held.deliver)
		waitReturns(t, r.a)
	})
	t.Run("adapter-succeeded", func(t *testing.T) {
		var held *heldAdapter
		r := newEndWatchReplicas(t, func(a *mockAdapter) Adapter {
			a.finish = EventSucceeded
			held = newHeldAdapter(a)
			return held
		})
		close(held.deliver)
		run := r.start(t)
		select {
		case <-held.terminalSent:
		case <-time.After(5 * time.Second):
			t.Fatal("terminal event not forwarded")
		}
		// From here every read fails: a watch still running would read (and report) every tick.
		r.watched.failNext.Store(1 << 30)
		before := r.watched.gets.Load()
		time.Sleep(10 * endWatchTick)
		if after := r.watched.gets.Load(); after != before {
			t.Fatalf("the watch read the run %d more times after the adapter's own terminal event", after-before)
		}
		waitUntil(t, "the succeeded state", func() bool { return r.store.state(run.ID) == RunSucceeded })
		if got := r.observer.results(); len(got) != 0 {
			t.Fatalf("observer = %v, want nothing", got)
		}
		close(held.hold)
		waitReturns(t, r.a)
	})
}

// TestEndWatchRetries (F13, F23, F24): failed reads and a timed-out stop are reported and retried;
// a run the store no longer shows is stopped.
func TestEndWatchRetries(t *testing.T) {
	t.Run("read-and-stop-failures", func(t *testing.T) {
		old := endWatchReadTimeout
		endWatchReadTimeout = 50 * time.Millisecond
		var held *heldAdapter
		r := newEndWatchReplicas(t, func(a *mockAdapter) Adapter { held = newHeldAdapter(a); return held })
		t.Cleanup(func() {
			done := make(chan struct{})
			go func() { r.a.Wait(); close(done) }()
			select { // restore once A's supervisor is done (bounded: a stuck one fails the test anyway)
			case <-done:
			case <-time.After(3 * time.Second):
			}
			endWatchReadTimeout = old
		})
		close(held.deliver)
		close(held.hold)
		run := r.start(t)
		held.blockCancel.Store(true)
		r.watched.failNext.Store(2)
		r.cancel(t, r.b, run.ID, "cancel-elsewhere")
		want := []string{EndWatchReadFailed, EndWatchReadFailed, EndWatchStopFailed, EndWatchStopped}
		waitUntil(t, "four observer results", func() bool { return len(r.observer.results()) >= len(want) })
		waitReturns(t, r.a)
		if got := r.observer.results(); !equal(got, want) {
			t.Fatalf("observer = %v, want %v", got, want)
		}
		if n := r.jA.count("adapter:cancel:" + string(run.ID)); n != 1 {
			t.Fatalf("A's adapter cancels after the blocked one = %d (%v)", n, r.jA.snapshot())
		}
	})
	t.Run("not-found", func(t *testing.T) {
		r := newEndWatchReplicas(t, nil)
		run := r.start(t)
		time.Sleep(3 * endWatchTick)
		r.watched.notFound.Store(true)
		waitUntil(t, "A's adapter Cancel", func() bool { return r.jA.count("adapter:cancel:"+string(run.ID)) == 1 })
		waitReturns(t, r.a)
		if got := r.observer.results(); !equal(got, []string{EndWatchStopped}) {
			t.Fatalf("observer = %v, want [stopped]", got)
		}
		if state := r.store.state(run.ID); state != RunRunning {
			t.Fatalf("the watch wrote the run's state: %s", state)
		}
	})
}
