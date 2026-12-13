package runtime

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// seedRun stores a run as if another component (the agent registry) had committed it.
func seedRun(s *fakeStore, id types.AgentRunID, tenant, state string) AgentRun {
	s.mu.Lock()
	defer s.mu.Unlock()
	run := AgentRun{ID: id, TenantID: types.TenantID(tenant), AgentVersionID: testVersion, Purpose: testPurpose, Environment: testEnvLocal,
		State: state, StartedAt: time.Date(2026, 10, 7, 0, 0, 0, 0, time.UTC)}
	s.runs[id] = run
	s.tenants[id] = tenant
	return run
}

func runningRun(id types.AgentRunID) AgentRun {
	return AgentRun{ID: id, TenantID: testTenant, AgentVersionID: testVersion, Purpose: testPurpose, Environment: testEnvLocal, State: RunRunning,
		StartedAt: time.Date(2026, 10, 7, 0, 0, 0, 0, time.UTC)}
}

// results collects observer results.
type results struct {
	mu  sync.Mutex
	got []string
	ch  chan string
}

func newResults() *results { return &results{ch: make(chan string, 64)} }

func (r *results) observe(result string) {
	r.mu.Lock()
	r.got = append(r.got, result)
	r.mu.Unlock()
	r.ch <- result
}

func (r *results) next(t *testing.T) string {
	t.Helper()
	select {
	case got := <-r.ch:
		return got
	case <-time.After(10 * time.Second):
		t.Fatal("no consumer result within 10s")
		return ""
	}
}

// visibilityStore makes a run visible to Settle only from the given attempt on (the creating
// transaction commits after the hook enqueued the run).
type visibilityStore struct {
	*fakeStore
	mu       sync.Mutex
	attempts int
	visible  int
	seed     func()
}

func (v *visibilityStore) Settle(ctx context.Context, id types.AgentRunID) (AgentRun, error) {
	v.mu.Lock()
	v.attempts++
	if v.attempts == v.visible && v.seed != nil {
		v.seed()
	}
	v.mu.Unlock()
	return v.fakeStore.Settle(ctx, id)
}

func (v *visibilityStore) settles() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.attempts
}

func waitState(t *testing.T, s *fakeStore, id types.AgentRunID, want string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for s.state(id) != want {
		if time.Now().After(deadline) {
			t.Fatalf("run %s state %q, want %q", id, s.state(id), want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestAdoptAuthorizes (F10): Adopt re-authorizes like Start; without an actor, with a role that
// lacks agent.manage, for another tenant's run or with agp.core off it is refused and the
// adapter is never reached. Through the consumer every refusal is observed as refused.
func TestAdoptAuthorizes(t *testing.T) {
	for _, tc := range []struct {
		name string
		ctx  func(t *testing.T) context.Context
		run  AgentRun
		pack func(context.Context) bool
		want error
	}{
		{"no_actor", func(t *testing.T) context.Context { return testContext(t, testTenant, "") }, runningRun(testRun), packOn, ErrUnauthenticated},
		{"wrong_role", func(t *testing.T) context.Context { return testContext(t, testTenant, "reviewer") }, runningRun(testRun), packOn, ErrForbidden},
		{"foreign_tenant", func(t *testing.T) context.Context { return testContext(t, otherTenant, "operator") }, runningRun(testRun), packOn, ErrNotFound},
		{"pack_off", func(t *testing.T) context.Context { return testContext(t, testTenant, "operator") }, runningRun(testRun), packOff, ErrNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := &journal{}
			store := newFakeStore(j)
			seedRun(store, testRun, testTenant, RunRunning)
			adapter := &mockAdapter{j: j, log: NewEventLog()}
			m := newMockManager(t, adapter, store, tc.pack)
			if err := m.Adopt(tc.ctx(t), tc.run); !errors.Is(err, tc.want) {
				t.Fatalf("Adopt = %v, want %v", err, tc.want)
			}
			res := newResults()
			c, err := NewConsumer(m, 4, 1, WithObserver(res.observe), WithVisibility(time.Second, time.Millisecond))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { c.Run(ctx); close(done) }()
			if err := c.Enqueue(tc.ctx(t), tc.run); err != nil {
				t.Fatal(err)
			}
			if got := res.next(t); got != "refused" {
				t.Fatalf("consumer result %q, want refused", got)
			}
			cancel()
			<-done
			if n := j.count("adapter:start:" + testRun); n != 0 {
				t.Fatalf("adapter reached %d times: %v", n, j.snapshot())
			}
			if store.state(testRun) != RunRunning {
				t.Fatalf("refused adoption changed the run: %s", store.state(testRun))
			}
		})
	}
	t.Run("invalid_run", func(t *testing.T) {
		j := &journal{}
		m := newMockManager(t, &mockAdapter{j: j, log: NewEventLog()}, newFakeStore(j), packOn)
		ctx := testContext(t, testTenant, "operator")
		bad := runningRun("not-a-uuid")
		ended := runningRun(testRun)
		ended.State = RunSucceeded
		for _, run := range []AgentRun{bad, ended} {
			if err := m.Adopt(ctx, run); !errors.Is(err, ErrInvalid) {
				t.Fatalf("Adopt(%s/%s) = %v, want ErrInvalid", run.ID, run.State, err)
			}
		}
		if len(j.snapshot()) != 0 {
			t.Fatalf("invalid adoption had side effects: %v", j.snapshot())
		}
	})
}

// TestAdoptEndedRunNotStarted (F11): a run that ended before adoption is ErrPrecondition and the
// adapter is never called.
func TestAdoptEndedRunNotStarted(t *testing.T) {
	j := &journal{}
	store := newFakeStore(j)
	seedRun(store, testRun, testTenant, RunCancelled)
	m := newMockManager(t, &mockAdapter{j: j, log: NewEventLog()}, store, packOn)
	if err := m.Adopt(testContext(t, testTenant, "operator"), runningRun(testRun)); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("Adopt of an ended run = %v, want ErrPrecondition", err)
	}
	if n := j.count("adapter:start:" + testRun); n != 0 {
		t.Fatalf("adapter started an ended run: %v", j.snapshot())
	}
	if store.state(testRun) != RunCancelled {
		t.Fatalf("ended run changed to %s", store.state(testRun))
	}
}

// TestAdoptAdapterStartFailure (F11): an adapter Start error ends the run failed and is
// ErrUnavailable.
func TestAdoptAdapterStartFailure(t *testing.T) {
	j := &journal{}
	store := newFakeStore(j)
	seedRun(store, testRun, testTenant, RunRunning)
	m := newMockManager(t, &mockAdapter{j: j, log: NewEventLog(), startErr: errors.New("adapter down")}, store, packOn)
	if err := m.Adopt(testContext(t, testTenant, "operator"), runningRun(testRun)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Adopt = %v, want ErrUnavailable", err)
	}
	if store.state(testRun) != RunFailed || j.count("store:end:failed") != 1 {
		t.Fatalf("failed start not persisted: state=%s %v", store.state(testRun), j.snapshot())
	}
}

// TestConsumerAdoptsAfterCommit (F6): a run enqueued before its creating transaction commits is
// retried until Settle sees it, then started once and supervised to its terminal state.
func TestConsumerAdoptsAfterCommit(t *testing.T) {
	j := &journal{}
	inner := newFakeStore(j)
	store := &visibilityStore{fakeStore: inner, visible: 3}
	store.seed = func() { seedRun(inner, testRun, testTenant, RunRunning) }
	m := newMockManager(t, &mockAdapter{j: j, log: NewEventLog(), finish: EventSucceeded}, store, packOn)
	res := newResults()
	c, err := NewConsumer(m, 8, 2, WithObserver(res.observe), WithVisibility(10*time.Second, time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	if err := c.Enqueue(testContext(t, testTenant, "operator"), runningRun(testRun)); err != nil {
		t.Fatal(err)
	}
	if got := res.next(t); got != "adopted" {
		t.Fatalf("consumer result %q, want adopted", got)
	}
	if store.settles() < 3 {
		t.Fatalf("adopted after %d Settle attempts, want the invisible run retried", store.settles())
	}
	waitState(t, inner, testRun, RunSucceeded)
	if n := j.count("adapter:start:" + testRun); n != 1 {
		t.Fatalf("adapter started %d times", n)
	}
	m.Wait()
	cancel()
	<-done
}

// TestConsumerAbandonsInvisibleRun (F7): a run whose creating transaction never commits (a
// rolled-back start) is retried only until the visibility wait, then abandoned; the adapter is
// never reached.
func TestConsumerAbandonsInvisibleRun(t *testing.T) {
	j := &journal{}
	store := &visibilityStore{fakeStore: newFakeStore(j)}
	m := newMockManager(t, &mockAdapter{j: j, log: NewEventLog()}, store, packOn)
	res := newResults()
	c, err := NewConsumer(m, 8, 1, WithObserver(res.observe), WithVisibility(50*time.Millisecond, 5*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	if err := c.Enqueue(testContext(t, testTenant, "operator"), runningRun(testRun)); err != nil {
		t.Fatal(err)
	}
	if got := res.next(t); got != "abandoned" {
		t.Fatalf("consumer result %q, want abandoned", got)
	}
	if store.settles() < 2 {
		t.Fatalf("abandoned after %d attempts, want retries until the wait", store.settles())
	}
	if n := j.count("adapter:start:" + testRun); n != 0 {
		t.Fatalf("adapter reached for an invisible run: %v", j.snapshot())
	}
	cancel()
	<-done
}

// TestConsumerQueueFull (F8): Enqueue never blocks; a full queue is ErrUnavailable and observed
// as queue_full. The capacity and worker bounds are validated.
func TestConsumerQueueFull(t *testing.T) {
	j := &journal{}
	m := newMockManager(t, &mockAdapter{j: j, log: NewEventLog()}, newFakeStore(j), packOn)
	for _, bad := range [][2]int{{0, 1}, {4097, 1}, {1, 0}, {1, 33}} {
		if _, err := NewConsumer(m, bad[0], bad[1]); !errors.Is(err, ErrInvalid) {
			t.Fatalf("NewConsumer(%d, %d) = %v, want ErrInvalid", bad[0], bad[1], err)
		}
	}
	if _, err := NewConsumer(nil, 1, 1); !errors.Is(err, ErrInvalid) {
		t.Fatalf("NewConsumer(nil) = %v", err)
	}
	res := newResults()
	c, err := NewConsumer(m, 1, 1, WithObserver(res.observe))
	if err != nil {
		t.Fatal(err)
	}
	ctx := testContext(t, testTenant, "operator")
	if err := c.Enqueue(ctx, runningRun(testRun)); err != nil {
		t.Fatal(err)
	}
	errs := make(chan error, 1)
	go func() { errs <- c.Enqueue(ctx, runningRun(testRun2)) }()
	select {
	case err := <-errs:
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Enqueue on a full queue = %v, want ErrUnavailable", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Enqueue blocked on a full queue")
	}
	if got := res.next(t); got != "queue_full" {
		t.Fatalf("result %q, want queue_full", got)
	}
	if c.Depth() != 1 {
		t.Fatalf("depth %d, want 1", c.Depth())
	}
}

// TestConsumerStopsOnCancel (F12): Run returns once ctx is done and its workers exited; a run
// still queued stays running (no durable supervision) and a later Enqueue is ErrUnavailable.
func TestConsumerStopsOnCancel(t *testing.T) {
	j := &journal{}
	store := newFakeStore(j)
	seedRun(store, testRun, testTenant, RunRunning)
	m := newMockManager(t, &mockAdapter{j: j, log: NewEventLog()}, store, packOn)
	c, err := NewConsumer(m, 4, 4)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Enqueue(testContext(t, testTenant, "operator"), runningRun(testRun)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
	if err := c.Enqueue(testContext(t, testTenant, "operator"), runningRun(testRun2)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Enqueue after stop = %v, want ErrUnavailable", err)
	}
	if store.state(testRun) != RunRunning || j.count("adapter:start:"+testRun) != 0 {
		t.Fatalf("a queued run was processed after stop: %s %v", store.state(testRun), j.snapshot())
	}
}
