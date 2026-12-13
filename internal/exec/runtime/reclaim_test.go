package runtime

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Reclaim unit tests. Each case seeds testRun running in a fakeStore, under the
// expired lease of a dead supervisor at epoch 1, and reclaims through a Manager with supervisorB.

// reclaimStore wraps fakeStore: it notes the key and actor of every End and fails the next endFail
// Ends with ErrUnavailable.
type reclaimStore struct {
	*fakeStore
	mu      sync.Mutex
	endFail int
	keys    []string
	actors  []Actor
}

func (s *reclaimStore) End(ctx context.Context, id types.AgentRunID, state, key string, sideEffect func(AgentRun) (string, error)) (AgentRun, bool, error) {
	actor, _ := actorFrom(ctx)
	s.mu.Lock()
	s.keys = append(s.keys, key)
	s.actors = append(s.actors, actor)
	fail := s.endFail > 0
	if fail {
		s.endFail--
	}
	s.mu.Unlock()
	if fail {
		return AgentRun{}, false, ErrUnavailable
	}
	return s.fakeStore.End(ctx, id, state, key, sideEffect)
}

type reclaimFx struct {
	j      *journal
	store  *reclaimStore
	events *fakeEventStore
	leases *memLeases
	m      *Manager
	obs    *stampObserver
}

func newReclaimFx(t *testing.T) *reclaimFx {
	t.Helper()
	fx := &reclaimFx{j: &journal{}, obs: &stampObserver{}}
	fs := newFakeStore(fx.j)
	seedRun(fs, testRun, testTenant, RunRunning)
	fx.store = &reclaimStore{fakeStore: fs}
	fx.events = newFakeEventStore(fx.j)
	fx.leases = newMemLeases(fx.j, fs)
	fx.leases.set(testRun, supervisorDead, 1, time.Now().Add(-time.Second))
	registry := NewRegistry()
	if err := registry.Register("mock", func() (Adapter, error) { return &mockAdapter{j: fx.j, log: NewEventLog()}, nil }); err != nil {
		t.Fatal(err)
	}
	m, err := registry.NewManager("mock", fx.store, WithPack(packOn), WithEventStore(fx.events), WithLease(fx.leases, supervisorB, 30*time.Second, nil))
	if err != nil {
		t.Fatal(err)
	}
	fx.m = m
	return fx
}

// seed records an event of testRun directly in the event store.
func (fx *reclaimFx) seed(seq int, typ EventType) {
	fx.events.mu.Lock()
	defer fx.events.mu.Unlock()
	fx.events.rows[eventKey{testTenant, testRun, seq}] = RuntimeEvent{RunID: testRun, Seq: seq, Type: typ, At: time.Now().UTC()}
}

func (fx *reclaimFx) reclaim() int { return fx.m.ReclaimOnce(context.Background(), fx.obs.observe) }

func (fx *reclaimFx) recorded() []RuntimeEvent { return fx.events.recorded(testTenant, testRun) }

func (fx *reclaimFx) failedEvents() int {
	n := 0
	for _, e := range fx.recorded() {
		if e.Type == EventFailed {
			n++
		}
	}
	return n
}

func supervisorLost(e RuntimeEvent) bool {
	return e.Type == EventFailed && len(e.Data) == 1 && e.Data["reason"] == ReasonSupervisorLost
}

// TestReclaimEndsExpiredRun (F10, F11): an expired run is ended failed after run.failed
// supervisor_lost is recorded at the last seq + 1, by the reclaim principal under its own key.
func TestReclaimEndsExpiredRun(t *testing.T) {
	t.Run("after_the_record", func(t *testing.T) {
		fx := newReclaimFx(t)
		fx.seed(1, EventStarted)
		fx.seed(2, EventOutput)
		if n := fx.reclaim(); n != 1 {
			t.Fatalf("ReclaimOnce = %d, want 1", n)
		}
		if got := fx.obs.results(); !equal(got, []string{ReclaimEndedFailed}) {
			t.Fatalf("observer = %v", got)
		}
		rec := fx.recorded()
		if len(rec) != 3 || rec[2].Seq != 3 || !supervisorLost(rec[2]) {
			t.Fatalf("record = %s %v, want run.failed supervisor_lost at seq 3", eventTypes(rec), rec)
		}
		snap := fx.j.snapshot()
		appended, ended := indexOf(snap, "events:append:3:run.failed"), indexOf(snap, "store:end:failed")
		if appended < 0 || ended < 0 || appended > ended {
			t.Fatalf("journal %v: want the reason recorded before the end", snap)
		}
		if s := fx.store.state(testRun); s != RunFailed {
			t.Fatalf("run state = %s", s)
		}
		fx.store.mu.Lock()
		keys, actors := append([]string(nil), fx.store.keys...), append([]Actor(nil), fx.store.actors...)
		fx.store.mu.Unlock()
		if len(keys) != 1 || keys[0] != "runtime/reclaim/"+testRun {
			t.Fatalf("end keys = %v", keys)
		}
		if actors[0].PrincipalID != "00000000-0000-7000-8000-000000004175" || actors[0].Role != "system" {
			t.Fatalf("end actor = %+v, want the reclaim principal with role system", actors[0])
		}
		if actors[0].RequestID == testRequest || actors[0].TraceID == "" || actors[0].SpanID == "" {
			t.Fatalf("end actor ids = %+v, want fresh ones", actors[0])
		}
	})
	t.Run("empty_record", func(t *testing.T) {
		fx := newReclaimFx(t)
		if n := fx.reclaim(); n != 1 {
			t.Fatalf("ReclaimOnce = %d, want 1", n)
		}
		rec := fx.recorded()
		if len(rec) != 1 || rec[0].Seq != 1 || !supervisorLost(rec[0]) {
			t.Fatalf("record = %s %v, want run.failed supervisor_lost at seq 1", eventTypes(rec), rec)
		}
		if s := fx.store.state(testRun); s != RunFailed {
			t.Fatalf("run state = %s", s)
		}
	})
	t.Run("record_full", func(t *testing.T) {
		fx := newReclaimFx(t)
		fx.seed(MaxRunEventSeq, EventOutput)
		if n := fx.reclaim(); n != 1 {
			t.Fatalf("ReclaimOnce = %d, want 1", n)
		}
		if got := fx.obs.results(); !equal(got, []string{ReclaimEndedFailed}) {
			t.Fatalf("observer = %v", got)
		}
		if hasPrefix(fx.j.snapshot(), "events:append:") || len(fx.recorded()) != 1 {
			t.Fatalf("appended to a full record: %v", fx.j.snapshot())
		}
		if s := fx.store.state(testRun); s != RunFailed {
			t.Fatalf("run state = %s", s)
		}
	})
}

// TestReclaimEndsFromRecord (F12): a record ending in a terminal event ends the run in that state
// and appends nothing.
func TestReclaimEndsFromRecord(t *testing.T) {
	for _, c := range []struct {
		event EventType
		state string
	}{{EventSucceeded, RunSucceeded}, {EventCancelled, RunCancelled}, {EventFailed, RunFailed}} {
		t.Run(string(c.event), func(t *testing.T) {
			fx := newReclaimFx(t)
			fx.seed(1, EventStarted)
			fx.seed(2, c.event)
			if n := fx.reclaim(); n != 1 {
				t.Fatalf("ReclaimOnce = %d, want 1", n)
			}
			if got := fx.obs.results(); !equal(got, []string{ReclaimEndedFromRecord}) {
				t.Fatalf("observer = %v", got)
			}
			if s := fx.store.state(testRun); s != c.state {
				t.Fatalf("run state = %s, want %s", s, c.state)
			}
			if hasPrefix(fx.j.snapshot(), "events:append:") || len(fx.recorded()) != 2 {
				t.Fatalf("appended to a record that holds the end: %v", fx.j.snapshot())
			}
		})
	}
}

// TestReclaimLeavesClaimedRun (F13, F26): a listed run whose claim is refused, or a pair naming
// another tenant, is taken: nothing ended or appended. Without a lease store nothing is called.
func TestReclaimLeavesClaimedRun(t *testing.T) {
	t.Run("renewed_meanwhile", func(t *testing.T) {
		fx := newReclaimFx(t)
		fx.leases.set(testRun, supervisorA, 1, time.Now().Add(time.Hour))
		fx.leases.listed = []ExpiredRun{{TenantID: testTenant, RunID: testRun}}
		if n := fx.reclaim(); n != 0 {
			t.Fatalf("ReclaimOnce = %d, want 0", n)
		}
		if got := fx.obs.results(); !equal(got, []string{ReclaimTaken}) {
			t.Fatalf("observer = %v", got)
		}
		if snap := fx.j.snapshot(); hasPrefix(snap, "store:end") || hasPrefix(snap, "events:append:") {
			t.Fatalf("a refused claim ended or recorded: %v", snap)
		}
		if l := fx.leases.lease(testRun); l.supervisor != supervisorA || l.epoch != 1 {
			t.Fatalf("lease = %+v, want A's at epoch 1", l)
		}
		if s := fx.store.state(testRun); s != RunRunning {
			t.Fatalf("run state = %s", s)
		}
	})
	t.Run("pair_of_another_tenant", func(t *testing.T) {
		fx := newReclaimFx(t)
		fx.leases.listed = []ExpiredRun{{TenantID: otherTenant, RunID: testRun}}
		if n := fx.reclaim(); n != 0 {
			t.Fatalf("ReclaimOnce = %d, want 0", n)
		}
		if got := fx.obs.results(); !equal(got, []string{ReclaimTaken}) {
			t.Fatalf("observer = %v", got)
		}
		if snap := fx.j.snapshot(); hasPrefix(snap, "store:end") || hasPrefix(snap, "events:append:") {
			t.Fatalf("a foreign pair ended or recorded: %v", snap)
		}
		if len(fx.recorded()) != 0 || len(fx.events.recorded(otherTenant, testRun)) != 0 {
			t.Fatal("a foreign pair recorded an event")
		}
		if s := fx.store.state(testRun); s != RunRunning {
			t.Fatalf("run state = %s", s)
		}
	})
	t.Run("without_lease", func(t *testing.T) {
		fx := newReclaimFx(t)
		m := newEventManager(t, &mockAdapter{j: fx.j, log: NewEventLog()}, fx.store, fx.events, nil, packOn)
		if n := m.ReclaimOnce(context.Background(), fx.obs.observe); n != 0 {
			t.Fatalf("ReclaimOnce without a lease store = %d", n)
		}
		if got := fx.obs.results(); len(got) != 0 {
			t.Fatalf("observer = %v", got)
		}
		if snap := fx.j.snapshot(); hasPrefix(snap, "lease:") || hasPrefix(snap, "store:end") || hasPrefix(snap, "events:") {
			t.Fatalf("a Manager without a lease store reclaimed: %v", snap)
		}
	})
}

// TestReclaimErrorPaths (F25): each failure is one error and writes nothing it should not; a run
// whose end failed after its reason was recorded ends on a later sweep from that record.
func TestReclaimErrorPaths(t *testing.T) {
	fx := newReclaimFx(t)
	step := func(what string, want int, results ...string) {
		t.Helper()
		before := len(fx.obs.results())
		if n := fx.reclaim(); n != want {
			t.Fatalf("%s: ReclaimOnce = %d, want %d", what, n, want)
		}
		if got := fx.obs.results()[before:]; !equal(got, results) {
			t.Fatalf("%s: observer = %v, want %v", what, got, results)
		}
	}

	fx.leases.expiredErr = ErrUnavailable
	step("list fails", 0, ReclaimError)
	if claims, _ := fx.leases.counts(); claims != 0 {
		t.Fatalf("list fails: %d claims", claims)
	}
	fx.leases.expiredErr = nil

	fx.leases.failClaims(1)
	step("claim unavailable", 0, ReclaimError)
	if l := fx.leases.lease(testRun); l.supervisor != supervisorDead || l.epoch != 1 {
		t.Fatalf("claim unavailable: lease = %+v", l)
	}
	if hasPrefix(fx.j.snapshot(), "store:end") {
		t.Fatal("claim unavailable: the run was ended")
	}

	fx.events.listErr = ErrUnavailable
	step("record unreadable", 0, ReclaimError)
	if snap := fx.j.snapshot(); hasPrefix(snap, "events:append:") || hasPrefix(snap, "store:end") {
		t.Fatalf("record unreadable: appended or ended: %v", snap)
	}
	fx.events.listErr = nil
	fx.leases.advance(31 * time.Second) // the lease the failed reclaim took expires

	fx.store.mu.Lock()
	fx.store.endFail = 1
	fx.store.mu.Unlock()
	step("end fails", 0, ReclaimError)
	if n := fx.failedEvents(); n != 1 || !supervisorLost(fx.recorded()[0]) {
		t.Fatalf("end fails: record = %s, want one run.failed supervisor_lost", eventTypes(fx.recorded()))
	}
	if s := fx.store.state(testRun); s != RunRunning {
		t.Fatalf("end fails: run state = %s", s)
	}

	fx.leases.advance(31 * time.Second)
	step("retried", 1, ReclaimEndedFromRecord)
	if s := fx.store.state(testRun); s != RunFailed {
		t.Fatalf("retried: run state = %s", s)
	}
	if n := fx.failedEvents(); n != 1 {
		t.Fatalf("retried: %d run.failed events, want 1", n)
	}
}
