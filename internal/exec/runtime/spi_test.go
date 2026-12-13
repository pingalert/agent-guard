package runtime

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

const (
	testTenant   = "01999999-0000-7000-8000-000000000001"
	otherTenant  = "01999999-0000-7000-8000-000000000002"
	testVersion  = "01999999-0000-7000-8000-0000000000c1"
	testRun      = "01999999-0000-7000-8000-0000000000e1"
	testRun2     = "01999999-0000-7000-8000-0000000000e2"
	testMissing  = "01999999-0000-7000-8000-0000000000ff"
	testActor    = "01999999-0000-7000-8000-0000000000aa"
	testRequest  = "01999999-0000-7000-8000-0000000000b1"
	testTraceID  = "0123456789abcdef0123456789abcdef"
	testSpanID   = "0123456789abcdef"
	testPurpose  = "evaluate"
	testEnvLocal = "local"
)

// journal records the global order of store and adapter side effects.
type journal struct {
	mu      sync.Mutex
	entries []string
}

func (j *journal) add(entry string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.entries = append(j.entries, entry)
}

func (j *journal) snapshot() []string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return append([]string(nil), j.entries...)
}

func (j *journal) count(entry string) int {
	n := 0
	for _, got := range j.snapshot() {
		if got == entry {
			n++
		}
	}
	return n
}

// fakeStore mirrors the Postgres store contract in memory: idempotent Start by key,
// row-locked End that is a no-op on a terminal run, Resume replay by key.
type fakeStore struct {
	mu      sync.Mutex
	j       *journal
	ids     []string
	runs    map[types.AgentRunID]AgentRun
	tenants map[types.AgentRunID]string
	keys    map[string]string // tenant:key -> "start:<run>" | "end:<run>" | "resume:<run>"
	skip    bool              // simulate a store that never persists
	// afterStart runs after a run is committed and before Start returns (outside the lock).
	afterStart func(AgentRun)
	// endGate blocks End for a state until the channel is closed (before taking the lock).
	endGate map[string]chan struct{}
	// TaintLost: taintLostFail fails that many calls with ErrUnavailable; taintLostBlock makes
	// that many calls wait until their context is done (or taintLostRelease is closed) and return the
	// context's error; taintLostState, when set, answers the run with that state and writes nothing.
	// taintLostCalls records every call.
	taintLostFail    int
	taintLostBlock   int
	taintLostRelease chan struct{}
	taintLostState   string
	taintLostCalls   []taintLostCall
}

// taintLostCall is one recorded TaintLost call: its key and the actor's principal and role.
type taintLostCall struct {
	key, principal, role string
}

func newFakeStore(j *journal, ids ...string) *fakeStore {
	return &fakeStore{j: j, ids: ids, runs: map[types.AgentRunID]AgentRun{}, tenants: map[types.AgentRunID]string{}, keys: map[string]string{}}
}

func (s *fakeStore) Start(ctx context.Context, req StartRequest, adapter string) (AgentRun, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	scope, _ := tenancy.FromContext(ctx)
	if prior, ok := s.keys[scope.TenantID+":"+req.IdempotencyKey]; ok {
		for id, run := range s.runs {
			if prior == "start:"+string(id) && run.AgentVersionID == req.AgentVersionID {
				return run, true, nil
			}
		}
		return AgentRun{}, false, ErrConflict
	}
	if req.AgentVersionID == testMissing {
		return AgentRun{}, false, ErrNotFound
	}
	if len(s.ids) == 0 {
		return AgentRun{}, false, ErrUnavailable
	}
	id := types.AgentRunID(s.ids[0])
	s.ids = s.ids[1:]
	run := AgentRun{ID: id, TenantID: types.TenantID(scope.TenantID), AgentVersionID: req.AgentVersionID, Purpose: req.Purpose,
		Environment: req.Environment, State: RunRunning, StartedAt: time.Date(2026, 9, 29, 0, 0, 0, 0, time.UTC)}
	if s.skip {
		return run, false, nil
	}
	s.runs[id] = run
	s.tenants[id] = scope.TenantID
	s.keys[scope.TenantID+":"+req.IdempotencyKey] = "start:" + string(id)
	s.j.add("store:start:" + adapter)
	if hook := s.afterStart; hook != nil {
		s.mu.Unlock()
		hook(run)
		s.mu.Lock()
	}
	return run, false, nil
}

func (s *fakeStore) lookup(ctx context.Context, id types.AgentRunID) (AgentRun, error) {
	scope, _ := tenancy.FromContext(ctx)
	run, ok := s.runs[id]
	if !ok || s.tenants[id] != scope.TenantID {
		return AgentRun{}, ErrNotFound
	}
	return run, nil
}

func (s *fakeStore) Get(ctx context.Context, id types.AgentRunID) (AgentRun, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lookup(ctx, id)
}

func (s *fakeStore) End(ctx context.Context, id types.AgentRunID, state, key string, sideEffect func(AgentRun) (string, error)) (AgentRun, bool, error) {
	if gate, ok := s.endGate[state]; ok {
		<-gate
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	run, err := s.lookup(ctx, id)
	if err != nil {
		return AgentRun{}, false, err
	}
	if !Live(run.State) { // a taint_lost run ends like a running one
		return run, false, nil
	}
	scope, _ := tenancy.FromContext(ctx)
	if _, used := s.keys[scope.TenantID+":"+key]; used {
		return AgentRun{}, false, ErrConflict
	}
	if sideEffect != nil {
		outcome, err := sideEffect(run)
		if err != nil {
			return AgentRun{}, false, err
		}
		if outcome != "" {
			state = outcome
		}
	}
	ended := run.StartedAt.Add(time.Second)
	run.State, run.EndedAt = state, &ended
	s.runs[id] = run
	s.keys[scope.TenantID+":"+key] = "end:" + string(id)
	s.j.add("store:end:" + state)
	return run, true, nil
}

// Settle takes the store lock, so it waits for an in-flight End to finish.
func (s *fakeStore) Settle(ctx context.Context, id types.AgentRunID) (AgentRun, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lookup(ctx, id)
}

func (s *fakeStore) Resume(ctx context.Context, id types.AgentRunID, key string, sideEffect func(AgentRun) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	run, err := s.lookup(ctx, id)
	if err != nil {
		return err
	}
	scope, _ := tenancy.FromContext(ctx)
	if prior, used := s.keys[scope.TenantID+":"+key]; used {
		if prior == "resume:"+string(id) {
			return nil
		}
		return ErrConflict
	}
	if run.State != RunRunning {
		return ErrPrecondition
	}
	if err := sideEffect(run); err != nil {
		return err
	}
	s.keys[scope.TenantID+":"+key] = "resume:" + string(id)
	s.j.add("store:resume")
	return nil
}

// TaintLost mirrors PostgresRunStore.TaintLost: a key used for this run's mark replays (the run as
// stored now), a key of another mutation is ErrConflict, a run not running is returned unchanged.
func (s *fakeStore) TaintLost(ctx context.Context, id types.AgentRunID, key string) (AgentRun, bool, error) {
	actor, _ := actorFrom(ctx)
	s.mu.Lock()
	s.taintLostCalls = append(s.taintLostCalls, taintLostCall{key: key, principal: actor.PrincipalID, role: actor.Role})
	block := s.taintLostBlock > 0
	if block {
		s.taintLostBlock--
	}
	fail := !block && s.taintLostFail > 0
	if fail {
		s.taintLostFail--
	}
	release := s.taintLostRelease
	s.mu.Unlock()
	if block {
		select {
		case <-ctx.Done():
		case <-release:
		}
		if ctx.Err() != nil {
			return AgentRun{}, false, ctx.Err()
		}
		return AgentRun{}, false, ErrUnavailable
	}
	if fail {
		return AgentRun{}, false, ErrUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	run, err := s.lookup(ctx, id)
	if err != nil {
		return AgentRun{}, false, err
	}
	scope, _ := tenancy.FromContext(ctx)
	if prior, used := s.keys[scope.TenantID+":"+key]; used {
		if prior == "taint_lost:"+string(id) {
			return run, false, nil
		}
		return AgentRun{}, false, ErrConflict
	}
	if s.taintLostState != "" {
		run.State = s.taintLostState
		return run, false, nil
	}
	if run.State != RunRunning {
		return run, false, nil
	}
	run.State = RunTaintLost
	s.runs[id] = run
	s.keys[scope.TenantID+":"+key] = "taint_lost:" + string(id)
	s.j.add("store:taint_lost")
	return run, true, nil
}

// taintLostCallsSnapshot returns the recorded TaintLost calls.
func (s *fakeStore) taintLostCallsSnapshot() []taintLostCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]taintLostCall(nil), s.taintLostCalls...)
}

// setState sets a stored run's state, as another component's committed change would.
func (s *fakeStore) setState(id types.AgentRunID, state string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	run := s.runs[id]
	run.State = state
	s.runs[id] = run
}

func (s *fakeStore) state(id types.AgentRunID) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.runs[id].State
}

// mockAdapter is the SPI mock: it records every call and streams through an EventLog.
type mockAdapter struct {
	j        *journal
	log      *EventLog
	startErr error
	finish   EventType // emitted right after started when set
}

func (a *mockAdapter) Start(_ context.Context, run AgentRun) error {
	a.j.add("adapter:start:" + string(run.ID))
	if a.startErr != nil {
		return a.startErr
	}
	if err := a.log.Open(run.ID); err != nil {
		return err
	}
	if _, err := a.log.Append(run.ID, EventStarted, nil); err != nil {
		return err
	}
	if a.finish != "" {
		_, err := a.log.Append(run.ID, a.finish, nil)
		return err
	}
	return nil
}

func (a *mockAdapter) Resume(_ context.Context, run AgentRun, input map[string]string) error {
	a.j.add("adapter:resume:" + string(run.ID))
	_, err := a.log.Append(run.ID, EventResumed, map[string]string{"input_keys": fmt.Sprint(len(input))})
	return err
}

func (a *mockAdapter) Cancel(_ context.Context, run AgentRun) error {
	a.j.add("adapter:cancel:" + string(run.ID))
	// Contract: unknown or already-ended runs are a no-op.
	if last, ok := a.log.Last(run.ID); !ok || last.Terminal() {
		return nil
	}
	_, err := a.log.Append(run.ID, EventCancelled, nil)
	return err
}

func (a *mockAdapter) Events(ctx context.Context, id types.AgentRunID) (<-chan RuntimeEvent, error) {
	return a.log.Subscribe(ctx, id)
}

func testContext(t *testing.T, tenant, role string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: testActor, Role: role, RequestID: testRequest, TraceID: testTraceID, SpanID: testSpanID})
}

func startRequest(key string) StartRequest {
	return StartRequest{TenantID: testTenant, AgentVersionID: testVersion, Purpose: testPurpose, Environment: testEnvLocal, IdempotencyKey: key}
}

func packOn(context.Context) bool  { return true }
func packOff(context.Context) bool { return false }

func newMockManager(t *testing.T, adapter Adapter, store RunStore, pack func(context.Context) bool) *Manager {
	t.Helper()
	registry := NewRegistry()
	if err := registry.Register("mock", func() (Adapter, error) { return adapter, nil }); err != nil {
		t.Fatal(err)
	}
	manager, err := registry.NewManager("mock", store, WithPack(pack))
	if err != nil {
		t.Fatal(err)
	}
	return manager
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestSPIMock(t *testing.T) {
	var _ Runtime = (*Manager)(nil)
	j := &journal{}
	store := newFakeStore(j, testRun, testRun2)
	adapter := &mockAdapter{j: j, log: NewEventLog()}
	manager := newMockManager(t, adapter, store, packOn)
	ctx := testContext(t, testTenant, "operator")

	run, err := manager.Start(ctx, startRequest("start-1"))
	if err != nil {
		t.Fatal(err)
	}
	if run.ID != testRun || run.State != RunRunning || run.TenantID != testTenant || run.AgentVersionID != testVersion {
		t.Fatalf("unexpected run %+v", run)
	}
	// The AgentRun is persisted before the adapter is asked to execute it.
	if got, want := j.snapshot(), []string{"store:start:mock", "adapter:start:" + testRun}; !equal(got, want) {
		t.Fatalf("start order = %v, want %v", got, want)
	}
	// A retried Start with the same key replays the run and never dispatches twice.
	replay, err := manager.Start(ctx, startRequest("start-1"))
	if err != nil || replay.ID != run.ID {
		t.Fatalf("replay = %+v, %v", replay, err)
	}
	if j.count("adapter:start:"+testRun) != 1 || j.count("store:start:mock") != 1 {
		t.Fatalf("replay dispatched again: %v", j.snapshot())
	}

	events, err := manager.Events(ctx, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if first := <-events; first.Type != EventStarted || first.RunID != run.ID || first.Seq != 1 {
		t.Fatalf("first event = %+v", first)
	}
	if err = manager.Resume(ctx, ResumeRequest{TenantID: testTenant, RunID: run.ID, Input: map[string]string{"answer": "yes"}, IdempotencyKey: "resume-1"}); err != nil {
		t.Fatal(err)
	}
	if next := <-events; next.Type != EventResumed || next.Seq != 2 {
		t.Fatalf("resume event = %+v", next)
	}
	// A replayed Resume is not re-dispatched.
	if err = manager.Resume(ctx, ResumeRequest{TenantID: testTenant, RunID: run.ID, IdempotencyKey: "resume-1"}); err != nil {
		t.Fatal(err)
	}
	if j.count("adapter:resume:"+testRun) != 1 {
		t.Fatalf("resume replay dispatched again: %v", j.snapshot())
	}
	if err = manager.Cancel(ctx, CancelRequest{TenantID: testTenant, RunID: run.ID, Reason: "operator", IdempotencyKey: "cancel-1"}); err != nil {
		t.Fatal(err)
	}
	// The stream ends after the terminal event.
	var last RuntimeEvent
	for event := range events {
		last = event
	}
	if last.Type != EventCancelled || !last.Terminal() {
		t.Fatalf("last event = %+v", last)
	}
	manager.Wait()
	if store.state(run.ID) != RunCancelled {
		t.Fatalf("state = %s", store.state(run.ID))
	}

	// Resume of a terminal run is FAILED_PRECONDITION; unknown and foreign runs are 404.
	if err = manager.Resume(ctx, ResumeRequest{TenantID: testTenant, RunID: run.ID, IdempotencyKey: "resume-2"}); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("resume terminal = %v", err)
	}
	if _, err = manager.Events(ctx, testMissing); !errors.Is(err, ErrNotFound) {
		t.Fatalf("events missing = %v", err)
	}
	if _, err = manager.Events(testContext(t, otherTenant, "admin"), run.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("events foreign = %v", err)
	}
	if _, err = manager.Start(ctx, StartRequest{TenantID: testTenant, AgentVersionID: testMissing, Purpose: testPurpose, Environment: testEnvLocal, IdempotencyKey: "start-missing"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("start missing version = %v", err)
	}
}

func TestSPIMockDeniesBeforeSideEffect(t *testing.T) {
	good := startRequest("deny-1")
	noActor, _ := tenancy.WithTenant(context.Background(), testTenant)
	for _, tc := range []struct {
		name string
		ctx  context.Context
		pack func(context.Context) bool
		req  StartRequest
		want error
	}{
		{"pack-off", testContext(t, testTenant, "admin"), packOff, good, ErrNotFound},
		{"nil-pack", testContext(t, testTenant, "admin"), nil, good, ErrNotFound},
		{"no-tenant", WithActor(context.Background(), Actor{PrincipalID: testActor, Role: "admin", RequestID: testRequest, TraceID: testTraceID, SpanID: testSpanID}), packOn, good, ErrUnauthenticated},
		{"no-actor", noActor, packOn, good, ErrUnauthenticated},
		{"forbidden-role", testContext(t, testTenant, "reviewer"), packOn, good, ErrForbidden},
		{"foreign-tenant", testContext(t, otherTenant, "admin"), packOn, good, ErrNotFound},
		{"bad-version", testContext(t, testTenant, "admin"), packOn, StartRequest{TenantID: testTenant, AgentVersionID: "v1", Purpose: testPurpose, Environment: testEnvLocal, IdempotencyKey: "deny-2"}, ErrInvalid},
		{"bad-purpose", testContext(t, testTenant, "admin"), packOn, StartRequest{TenantID: testTenant, AgentVersionID: testVersion, Purpose: "Bad Purpose", Environment: testEnvLocal, IdempotencyKey: "deny-3"}, ErrInvalid},
		{"legacy-prod", testContext(t, testTenant, "admin"), packOn, StartRequest{TenantID: testTenant, AgentVersionID: testVersion, Purpose: testPurpose, Environment: "prod", IdempotencyKey: "deny-4"}, ErrInvalid},
		{"credential-key", testContext(t, testTenant, "admin"), packOn, StartRequest{TenantID: testTenant, AgentVersionID: testVersion, Purpose: testPurpose, Environment: testEnvLocal, IdempotencyKey: "token-abc"}, ErrInvalid},
		{"empty-key", testContext(t, testTenant, "admin"), packOn, StartRequest{TenantID: testTenant, AgentVersionID: testVersion, Purpose: testPurpose, Environment: testEnvLocal}, ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := &journal{}
			manager := newMockManager(t, &mockAdapter{j: j, log: NewEventLog()}, newFakeStore(j, testRun), tc.pack)
			_, err := manager.Start(tc.ctx, tc.req)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			err = manager.Cancel(tc.ctx, CancelRequest{TenantID: tc.req.TenantID, RunID: testRun, IdempotencyKey: "deny-cancel"})
			if err == nil {
				t.Fatal("cancel was not denied")
			}
			if got := j.snapshot(); len(got) != 0 {
				t.Fatalf("side effects before deny: %v", got)
			}
		})
	}
}

func TestSPIMockAdapterStartFailureEndsRunFailed(t *testing.T) {
	j := &journal{}
	store := newFakeStore(j, testRun)
	manager := newMockManager(t, &mockAdapter{j: j, log: NewEventLog(), startErr: errors.New("adapter down")}, store, packOn)
	_, err := manager.Start(testContext(t, testTenant, "operator"), startRequest("start-fail"))
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v", err)
	}
	if store.state(testRun) != RunFailed {
		t.Fatalf("state = %s, want failed", store.state(testRun))
	}
}

func TestSPIMockTerminalEventPersistsEnd(t *testing.T) {
	for _, finish := range []EventType{EventSucceeded, EventFailed} {
		j := &journal{}
		store := newFakeStore(j, testRun)
		manager := newMockManager(t, &mockAdapter{j: j, log: NewEventLog(), finish: finish}, store, packOn)
		ctx := testContext(t, testTenant, "operator")
		if _, err := manager.Start(ctx, startRequest("start-finish")); err != nil {
			t.Fatal(err)
		}
		manager.Wait()
		want := map[EventType]string{EventSucceeded: RunSucceeded, EventFailed: RunFailed}[finish]
		if store.state(testRun) != want {
			t.Fatalf("%s: state = %s", finish, store.state(testRun))
		}
		// Cancelling a run that already ended is a no-op without adapter or store side effects.
		if err := manager.Cancel(ctx, CancelRequest{TenantID: testTenant, RunID: testRun, IdempotencyKey: "cancel-after-end"}); err != nil {
			t.Fatal(err)
		}
		if j.count("adapter:cancel:"+testRun) != 0 || store.state(testRun) != want {
			t.Fatalf("cancel after end had side effects: %v", j.snapshot())
		}
	}
}

func TestCancelIdempotent(t *testing.T) {
	j := &journal{}
	store := newFakeStore(j, testRun, testRun2)
	adapter := &mockAdapter{j: j, log: NewEventLog()}
	manager := newMockManager(t, adapter, store, packOn)
	ctx := testContext(t, testTenant, "operator")
	run, err := manager.Start(ctx, startRequest("start-cancel"))
	if err != nil {
		t.Fatal(err)
	}
	if err = manager.Cancel(ctx, CancelRequest{TenantID: testTenant, RunID: run.ID, Reason: "operator", IdempotencyKey: "cancel-1"}); err != nil {
		t.Fatal(err)
	}
	first, err := manager.Get(ctx, run.ID)
	if err != nil || first.State != RunCancelled || first.EndedAt == nil {
		t.Fatalf("after first cancel = %+v, %v", first, err)
	}
	before := j.snapshot()
	// A second Cancel (retried key or a new key) returns the same run and has no side effect.
	for _, key := range []string{"cancel-1", "cancel-2"} {
		if err = manager.Cancel(ctx, CancelRequest{TenantID: testTenant, RunID: run.ID, Reason: "operator", IdempotencyKey: key}); err != nil {
			t.Fatalf("second cancel %s = %v", key, err)
		}
	}
	again, err := manager.Get(ctx, run.ID)
	if err != nil || again.ID != first.ID || again.State != RunCancelled || !again.EndedAt.Equal(*first.EndedAt) {
		t.Fatalf("second cancel changed the run: %+v vs %+v (%v)", again, first, err)
	}
	if got := j.snapshot(); !equal(got, before) {
		t.Fatalf("second cancel had side effects: %v -> %v", before, got)
	}
	// Second Cancel must not start a new run.
	if j.count("store:start:mock") != 1 || j.count("adapter:start:"+testRun2) != 0 || j.count("adapter:cancel:"+testRun) != 1 || j.count("store:end:cancelled") != 1 {
		t.Fatalf("cancel side effects: %v", j.snapshot())
	}
	if _, err = manager.Get(ctx, testRun2); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a second run exists: %v", err)
	}
	// Cancel of an unknown or foreign run is an indistinguishable 404.
	if err = manager.Cancel(ctx, CancelRequest{TenantID: testTenant, RunID: testMissing, IdempotencyKey: "cancel-missing"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cancel missing = %v", err)
	}
	foreign := testContext(t, otherTenant, "admin")
	if err = manager.Cancel(foreign, CancelRequest{TenantID: otherTenant, RunID: run.ID, IdempotencyKey: "cancel-foreign"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cancel foreign = %v", err)
	}
	// Concurrent cancels of a running run collapse to exactly one transition.
	run2, err := manager.Start(ctx, startRequest("start-cancel-2"))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := manager.Cancel(ctx, CancelRequest{TenantID: testTenant, RunID: run2.ID, IdempotencyKey: fmt.Sprintf("cancel-race-%d", i)}); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	if j.count("store:end:cancelled") != 2 || j.count("adapter:cancel:"+testRun2) != 1 {
		t.Fatalf("concurrent cancels not collapsed: %v", j.snapshot())
	}
	manager.Wait()
}

func TestUnknownAdapterNameErrors(t *testing.T) {
	registry := NewRegistry()
	if _, err := registry.Open("noop"); !errors.Is(err, ErrUnknownAdapter) {
		t.Fatalf("open unknown = %v", err)
	}
	if _, err := registry.NewManager("missing", newFakeStore(&journal{}), WithPack(packOn)); !errors.Is(err, ErrUnknownAdapter) {
		t.Fatalf("manager unknown = %v", err)
	}
	factory := func() (Adapter, error) { return &mockAdapter{j: &journal{}, log: NewEventLog()}, nil }
	for _, bad := range []string{"", "Noop", "open-ai", "../noop", "1noop", "a_very_long_adapter_name_beyond_limit"} {
		if err := registry.Register(bad, factory); !errors.Is(err, ErrInvalid) {
			t.Fatalf("register %q = %v", bad, err)
		}
	}
	if err := registry.Register("noop", nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil factory = %v", err)
	}
	if err := registry.Register("noop", factory); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register("noop", factory); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate = %v", err)
	}
	if got := registry.Names(); !equal(got, []string{"noop"}) {
		t.Fatalf("names = %v", got)
	}
	failing := func() (Adapter, error) { return nil, errors.New("boom") }
	if err := registry.Register("broken", failing); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Open("broken"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("broken factory = %v", err)
	}
}

func TestErrorV1Mapping(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		code   platformv1.ErrorCodeV1
	}{
		{ErrInvalid, 400, platformv1.ErrorCodeV1_ERROR_CODE_V1_INVALID_ARGUMENT},
		{ErrUnknownAdapter, 400, platformv1.ErrorCodeV1_ERROR_CODE_V1_INVALID_ARGUMENT},
		{ErrUnauthenticated, 401, platformv1.ErrorCodeV1_ERROR_CODE_V1_UNAUTHENTICATED},
		{ErrForbidden, 403, platformv1.ErrorCodeV1_ERROR_CODE_V1_PERMISSION_DENIED},
		{ErrNotFound, 404, platformv1.ErrorCodeV1_ERROR_CODE_V1_NOT_FOUND},
		{ErrConflict, 409, platformv1.ErrorCodeV1_ERROR_CODE_V1_ALREADY_EXISTS},
		{ErrPrecondition, 412, platformv1.ErrorCodeV1_ERROR_CODE_V1_FAILED_PRECONDITION},
		{ErrUnavailable, 503, platformv1.ErrorCodeV1_ERROR_CODE_V1_UNAVAILABLE},
		{errors.New("postgres: relation agent_runs secret detail"), 503, platformv1.ErrorCodeV1_ERROR_CODE_V1_UNAVAILABLE},
	} {
		status, body := ToErrorV1(tc.err, testRequest)
		if status != tc.status || body.GetCode() != tc.code || body.GetRequestId() != testRequest {
			t.Fatalf("%v -> %d %v", tc.err, status, body)
		}
		if body.GetMessage() == "" || len(body.GetMessage()) > 40 {
			t.Fatalf("message leaks or is empty: %q", body.GetMessage())
		}
	}
}

func TestEventLogReplaysAndCloses(t *testing.T) {
	log := NewEventLog()
	if _, err := log.Subscribe(context.Background(), testRun); !errors.Is(err, ErrNotFound) {
		t.Fatalf("subscribe unknown = %v", err)
	}
	if err := log.Open(testRun); err != nil {
		t.Fatal(err)
	}
	if err := log.Open(testRun); err != nil {
		t.Fatalf("reopen must be idempotent: %v", err)
	}
	if _, err := log.Append(testRun, EventType("run.bogus"), nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown type = %v", err)
	}
	if _, err := log.Append(testRun, EventStarted, map[string]string{"k": "v"}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	early, err := log.Subscribe(ctx, testRun)
	if err != nil {
		t.Fatal(err)
	}
	if e := <-early; e.Type != EventStarted || e.Data["k"] != "v" {
		t.Fatalf("replay = %+v", e)
	}
	if _, err = log.Append(testRun, EventSucceeded, nil); err != nil {
		t.Fatal(err)
	}
	if e := <-early; e.Type != EventSucceeded || e.Seq != 2 {
		t.Fatalf("follow = %+v", e)
	}
	if _, ok := <-early; ok {
		t.Fatal("stream not closed after terminal event")
	}
	cancel()
	if _, err = log.Append(testRun, EventOutput, nil); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("append after terminal = %v", err)
	}
	late, err := log.Subscribe(context.Background(), testRun)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for range late {
		n++
	}
	if n != 2 {
		t.Fatalf("late subscriber saw %d events", n)
	}
	// A cancelled subscriber context closes a stream that never terminates.
	if err = log.Open(testRun2); err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	open, err := log.Subscribe(ctx2, testRun2)
	if err != nil {
		t.Fatal(err)
	}
	cancel2()
	select {
	case _, ok := <-open:
		if ok {
			t.Fatal("unexpected event")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stream not closed on context cancel")
	}
}

// gatedAdapter blocks inside Start until released, opening the window between the
// AgentRun commit and the adapter starting it. With cancelGate set, Cancel also
// signals entry and blocks until released.
type gatedAdapter struct {
	*mockAdapter
	entered       chan struct{}
	release       chan struct{}
	cancelEntered chan struct{}
	cancelGate    chan struct{}
	cancelOnce    sync.Once
}

func (a *gatedAdapter) Start(ctx context.Context, run AgentRun) error {
	close(a.entered)
	<-a.release
	return a.mockAdapter.Start(ctx, run)
}

func (a *gatedAdapter) Cancel(ctx context.Context, run AgentRun) error {
	// Only the first Cancel (the caller's) is gated.
	a.cancelOnce.Do(func() {
		if a.cancelGate != nil {
			close(a.cancelEntered)
			<-a.cancelGate
		}
	})
	return a.mockAdapter.Cancel(ctx, run)
}

// waitReturns fails the test if Manager.Wait does not return, i.e. a supervisor leaked.
func waitReturns(t *testing.T, manager *Manager) {
	t.Helper()
	done := make(chan struct{})
	go func() { manager.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Manager.Wait did not return: a run supervisor leaked")
	}
}

func lastAdapterEvent(t *testing.T, log *EventLog, id types.AgentRunID) EventType {
	t.Helper()
	last, ok := log.Last(id)
	if !ok {
		t.Fatal("adapter has no events for the run")
	}
	return last.Type
}

// TestStartCancelRaceHonorsCancel: a Cancel that reaches the adapter while
// adapter.Start is still pending (the run is committed and replayable) must stop the
// adapter run, whether the Cancel has committed or is still in flight when Start
// re-checks the run.
func TestStartCancelRaceHonorsCancel(t *testing.T) {
	for _, inFlight := range []bool{false, true} {
		t.Run(map[bool]string{false: "cancel-committed", true: "cancel-in-flight"}[inFlight], func(t *testing.T) {
			j := &journal{}
			store := newFakeStore(j, testRun)
			log := NewEventLog()
			adapter := &gatedAdapter{mockAdapter: &mockAdapter{j: j, log: log}, entered: make(chan struct{}), release: make(chan struct{})}
			if inFlight {
				adapter.cancelEntered, adapter.cancelGate = make(chan struct{}), make(chan struct{})
			}
			manager := newMockManager(t, adapter, store, packOn)
			ctx := testContext(t, testTenant, "operator")

			started := make(chan error, 1)
			go func() {
				_, err := manager.Start(ctx, startRequest("start-race"))
				started <- err
			}()
			<-adapter.entered
			// The committed run is already visible to a retried Start.
			replay, err := manager.Start(ctx, startRequest("start-race"))
			if err != nil || replay.ID != testRun {
				t.Fatalf("replay = %+v, %v", replay, err)
			}
			cancel := func() error {
				return manager.Cancel(ctx, CancelRequest{TenantID: testTenant, RunID: testRun, IdempotencyKey: "cancel-race"})
			}
			if !inFlight {
				// Cancel commits entirely before the adapter has started the run.
				if err = cancel(); err != nil {
					t.Fatal(err)
				}
				close(adapter.release)
			} else {
				// Cancel's adapter call happens before adapter.Start, and its transition is
				// still uncommitted while Start finishes and re-checks the run.
				cancelled := make(chan error, 1)
				go func() { cancelled <- cancel() }()
				<-adapter.cancelEntered
				close(adapter.release)
				close(adapter.cancelGate)
				if err = <-cancelled; err != nil {
					t.Fatal(err)
				}
			}
			if err = <-started; err != nil {
				t.Fatal(err)
			}
			waitReturns(t, manager)
			if store.state(testRun) != RunCancelled || lastAdapterEvent(t, log, testRun) != EventCancelled {
				t.Fatalf("store=%s adapter=%s: cancelled run still executing", store.state(testRun), lastAdapterEvent(t, log, testRun))
			}
		})
	}
}

// TestCancelCommittedBeforeAdapterStartIsHonored: a Cancel committed by another
// Manager (another process) before adapter.Start runs must still stop the run.
func TestCancelCommittedBeforeAdapterStartIsHonored(t *testing.T) {
	j := &journal{}
	store := newFakeStore(j, testRun)
	log := NewEventLog()
	adapter := &mockAdapter{j: j, log: log}
	manager := newMockManager(t, adapter, store, packOn)
	other := newMockManager(t, adapter, store, packOn)
	ctx := testContext(t, testTenant, "operator")
	store.afterStart = func(run AgentRun) {
		if err := other.Cancel(ctx, CancelRequest{TenantID: testTenant, RunID: run.ID, IdempotencyKey: "cancel-early"}); err != nil {
			t.Error(err)
		}
	}
	run, err := manager.Start(ctx, startRequest("start-early-cancel"))
	if err != nil {
		t.Fatal(err)
	}
	waitReturns(t, manager)
	if store.state(run.ID) != RunCancelled || lastAdapterEvent(t, log, run.ID) != EventCancelled {
		t.Fatalf("store=%s adapter=%s: cancelled run still executing", store.state(run.ID), lastAdapterEvent(t, log, run.ID))
	}
}

// TestCancelAfterAdapterFinishedKeepsOutcome: when the adapter has already ended the
// run, a Cancel that wins the row lock persists the adapter's outcome, not cancelled.
func TestCancelAfterAdapterFinishedKeepsOutcome(t *testing.T) {
	for _, finish := range []EventType{EventSucceeded, EventFailed} {
		want := map[EventType]string{EventSucceeded: RunSucceeded, EventFailed: RunFailed}[finish]
		j := &journal{}
		store := newFakeStore(j, testRun)
		gate := make(chan struct{})
		store.endGate = map[string]chan struct{}{want: gate}
		log := NewEventLog()
		manager := newMockManager(t, &mockAdapter{j: j, log: log, finish: finish}, store, packOn)
		ctx := testContext(t, testTenant, "operator")
		if _, err := manager.Start(ctx, startRequest("start-finished")); err != nil {
			t.Fatal(err)
		}
		// The supervisor's End(want) is held at the gate; Cancel reaches the row first.
		if err := manager.Cancel(ctx, CancelRequest{TenantID: testTenant, RunID: testRun, IdempotencyKey: "cancel-late"}); err != nil {
			t.Fatal(err)
		}
		close(gate)
		waitReturns(t, manager)
		if got := store.state(testRun); got != want || lastAdapterEvent(t, log, testRun) != finish {
			t.Fatalf("%s: store=%s adapter=%s: persisted state disagrees with the adapter outcome", finish, got, lastAdapterEvent(t, log, testRun))
		}
		if j.count("store:end:"+want) != 1 || j.count("store:end:cancelled") != 0 {
			t.Fatalf("%s: transitions %v", finish, j.snapshot())
		}
	}
}
