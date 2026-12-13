package runtime

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type bindKey struct{}

// recordingBinder binds a marker value and counts binds and releases per run.
type recordingBinder struct {
	mu       sync.Mutex
	binds    int
	releases int
	err      error
}

type recordingBinding struct {
	b  *recordingBinder
	id string
}

func (r recordingBinding) Bind(ctx context.Context) context.Context {
	return context.WithValue(ctx, bindKey{}, r.id)
}

func (r recordingBinding) Release() {
	r.b.mu.Lock()
	defer r.b.mu.Unlock()
	r.b.releases++
}

func (b *recordingBinder) bind(_ context.Context, run AgentRun) (RunBinding, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err != nil {
		return nil, b.err
	}
	b.binds++
	return recordingBinding{b: b, id: string(run.ID)}, nil
}

func (b *recordingBinder) counts() (int, int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.binds, b.releases
}

// ctxAdapter is the mock adapter that also records the binding its Start and Resume saw.
type ctxAdapter struct {
	*mockAdapter
	mu      sync.Mutex
	started string
	resumed string
}

func (a *ctxAdapter) Start(ctx context.Context, run AgentRun) error {
	a.mu.Lock()
	a.started, _ = ctx.Value(bindKey{}).(string)
	a.mu.Unlock()
	return a.mockAdapter.Start(ctx, run)
}

func (a *ctxAdapter) Resume(ctx context.Context, run AgentRun, input map[string]string) error {
	a.mu.Lock()
	a.resumed, _ = ctx.Value(bindKey{}).(string)
	a.mu.Unlock()
	return a.mockAdapter.Resume(ctx, run, input)
}

func newBoundManager(t *testing.T, adapter Adapter, store RunStore, binder *recordingBinder) *Manager {
	t.Helper()
	registry := NewRegistry()
	if err := registry.Register("mock", func() (Adapter, error) { return adapter, nil }); err != nil {
		t.Fatal(err)
	}
	m, err := registry.NewManager("mock", store, WithPack(packOn), WithRunBinder(binder.bind))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func waitReleases(t *testing.T, b *recordingBinder, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, released := b.counts(); released == want {
			return
		}
		if time.Now().After(deadline) {
			_, released := b.counts()
			t.Fatalf("releases = %d, want %d", released, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestRunBinderBindsEveryDrivenRun: the run binder's binding reaches the adapter's
// Start (Manager.Start and Adopt) and Resume, and is released exactly once when the run ends.
func TestRunBinderBindsEveryDrivenRun(t *testing.T) {
	ctx := testContext(t, testTenant, "operator")
	t.Run("start", func(t *testing.T) {
		j := &journal{}
		binder := &recordingBinder{}
		adapter := &ctxAdapter{mockAdapter: &mockAdapter{j: j, log: NewEventLog()}}
		m := newBoundManager(t, adapter, newFakeStore(j, testRun), binder)
		run, err := m.Start(ctx, startRequest("bind-start"))
		if err != nil {
			t.Fatal(err)
		}
		if adapter.started != string(run.ID) {
			t.Fatalf("adapter Start saw binding %q, want %q", adapter.started, run.ID)
		}
		if err = m.Resume(ctx, ResumeRequest{TenantID: testTenant, RunID: run.ID, IdempotencyKey: "bind-resume"}); err != nil {
			t.Fatal(err)
		}
		if adapter.resumed != string(run.ID) {
			t.Fatalf("adapter Resume saw binding %q", adapter.resumed)
		}
		if binds, released := binder.counts(); binds != 1 || released != 0 {
			t.Fatalf("running run: binds %d releases %d", binds, released)
		}
		if err = m.Cancel(ctx, CancelRequest{TenantID: testTenant, RunID: run.ID, IdempotencyKey: "bind-cancel"}); err != nil {
			t.Fatal(err)
		}
		waitReleases(t, binder, 1)
		m.Wait()
		if _, released := binder.counts(); released != 1 {
			t.Fatalf("released %d times", released)
		}
	})
	t.Run("adopt", func(t *testing.T) {
		j := &journal{}
		store := newFakeStore(j)
		seedRun(store, testRun, testTenant, RunRunning)
		binder := &recordingBinder{}
		adapter := &ctxAdapter{mockAdapter: &mockAdapter{j: j, log: NewEventLog(), finish: EventSucceeded}}
		m := newBoundManager(t, adapter, store, binder)
		if err := m.Adopt(ctx, runningRun(testRun)); err != nil {
			t.Fatal(err)
		}
		if adapter.started != testRun {
			t.Fatalf("adopted run started with binding %q", adapter.started)
		}
		waitState(t, store, testRun, RunSucceeded)
		waitReleases(t, binder, 1)
		m.Wait()
	})
	t.Run("adapter_start_failure_releases", func(t *testing.T) {
		j := &journal{}
		store := newFakeStore(j)
		seedRun(store, testRun, testTenant, RunRunning)
		binder := &recordingBinder{}
		m := newBoundManager(t, &mockAdapter{j: j, log: NewEventLog(), startErr: errors.New("down")}, store, binder)
		if err := m.Adopt(ctx, runningRun(testRun)); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Adopt = %v", err)
		}
		if binds, released := binder.counts(); binds != 1 || released != 1 {
			t.Fatalf("binds %d releases %d", binds, released)
		}
	})
}

// TestRunBinderErrorRefusesTheRun: a run that cannot be bound is never handed to its
// adapter: it ends failed and the caller sees ErrUnavailable.
func TestRunBinderErrorRefusesTheRun(t *testing.T) {
	ctx := testContext(t, testTenant, "operator")
	j := &journal{}
	store := newFakeStore(j, testRun)
	binder := &recordingBinder{err: errors.New("lease expired")}
	m := newBoundManager(t, &mockAdapter{j: j, log: NewEventLog()}, store, binder)
	if _, err := m.Start(ctx, startRequest("bind-refused")); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Start = %v, want ErrUnavailable", err)
	}
	if n := j.count("adapter:start:" + testRun); n != 0 {
		t.Fatalf("adapter started an unbound run: %v", j.snapshot())
	}
	if store.state(testRun) != RunFailed {
		t.Fatalf("unbound run state %s, want failed", store.state(testRun))
	}
	adoptStore := newFakeStore(j)
	seedRun(adoptStore, testRun2, testTenant, RunRunning)
	m = newBoundManager(t, &mockAdapter{j: j, log: NewEventLog()}, adoptStore, binder)
	if err := m.Adopt(ctx, runningRun(testRun2)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Adopt = %v, want ErrUnavailable", err)
	}
	if n := j.count("adapter:start:" + testRun2); n != 0 || adoptStore.state(testRun2) != RunFailed {
		t.Fatalf("unbound adopted run: state %s, %v", adoptStore.state(testRun2), j.snapshot())
	}
}
