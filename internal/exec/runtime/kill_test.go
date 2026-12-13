package runtime

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// snapshotChecker decides with kill.Evaluate over its records and records every subject; err set
// answers no decision. Its records may change between calls.
type snapshotChecker struct {
	mu      sync.Mutex
	records []kill.KillRecord
	err     error
	seen    []kill.Subject
}

func (c *snapshotChecker) Check(_ context.Context, s kill.Subject) (kill.Decision, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seen = append(c.seen, s)
	if c.err != nil {
		return kill.Decision{}, c.err
	}
	return kill.Evaluate(kill.KillSnapshotV1{TenantID: s.TenantID, Entries: c.records}, s, time.Now()), nil
}

func (c *snapshotChecker) set(records ...kill.KillRecord) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.records = records
}

const (
	testAgent   = "01999999-0000-7000-8000-0000000000a5"
	runtimeKill = "01999999-0000-7000-8000-0000000000f5"
)

func runtimeLiveKill(scope kill.Scope, scopeID string) kill.KillRecord {
	return kill.KillRecord{ID: runtimeKill, TenantID: testTenant, Scope: scope, ScopeID: scopeID, CreatedAt: time.Now().Add(-time.Minute).UTC()}
}

// fixedAgentOf answers testAgent for every version.
func fixedAgentOf(context.Context, types.AgentVersionID) (types.AgentID, error) {
	return testAgent, nil
}

// killManager is newMockManager's manager with the kill guard over checker and agentOf.
func killManager(t *testing.T, adapter Adapter, store RunStore, checker kill.Checker, agentOf AgentOf) *Manager {
	t.Helper()
	guard, err := kill.NewGuard(checker)
	if err != nil {
		t.Fatal(err)
	}
	registry := NewRegistry()
	if err = registry.Register("mock", func() (Adapter, error) { return adapter, nil }); err != nil {
		t.Fatal(err)
	}
	manager, err := registry.NewManager("mock", store, WithPack(packOn), WithKillGuard(guard, agentOf))
	if err != nil {
		t.Fatal(err)
	}
	return manager
}

// TestKillGuardAtRuntimeStartPoints: the runtime decides a run's agent (looked up from its
// version), version and purpose before Start persists it, before Adopt starts a run persisted elsewhere
// (a killed agent's run ends cancelled, no decision ends it failed) and before Resume hands it input; a
// tool kill does not apply; a failed or missing agent lookup, or a guard that cannot decide, refuses.
func TestKillGuardAtRuntimeStartPoints(t *testing.T) {
	ctx := testContext(t, testTenant, "operator")
	type rig struct {
		j       *journal
		store   *fakeStore
		checker *snapshotChecker
		m       *Manager
	}
	setup := func(t *testing.T, agentOf AgentOf, records ...kill.KillRecord) rig {
		t.Helper()
		r := rig{j: &journal{}, checker: &snapshotChecker{records: records}}
		r.store = newFakeStore(r.j, testRun, testRun2)
		r.m = killManager(t, &mockAdapter{j: r.j, log: NewEventLog()}, r.store, r.checker, agentOf)
		// A run a broken guard let start never ends here; fail in seconds instead of hanging
		// until the go test timeout.
		t.Cleanup(func() {
			done := make(chan struct{})
			go func() { r.m.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Error("a run was still in flight 10 s after the subtest ended")
			}
		})
		return r
	}
	noStart := func(t *testing.T, r rig) {
		t.Helper()
		if n := r.j.count("store:start:mock"); n != 0 || len(r.j.snapshot()) != 0 {
			t.Fatalf("refused Start reached the store or the adapter: %v", r.j.snapshot())
		}
	}
	agentKill := runtimeLiveKill(kill.ScopeAgent, testAgent)

	t.Run("1 Start, agent killed", func(t *testing.T) {
		r := setup(t, fixedAgentOf, agentKill)
		if _, err := r.m.Start(ctx, startRequest("kill-1")); !errors.Is(err, ErrForbidden) || !errors.Is(err, kill.ErrKilled) {
			t.Fatalf("Start = %v, want ErrForbidden and kill.ErrKilled", err)
		}
		noStart(t, r)
	})
	t.Run("2 Start, tool kill", func(t *testing.T) {
		r := setup(t, fixedAgentOf, runtimeLiveKill(kill.ScopeTool, "github.pr.merge"))
		run, err := r.m.Start(ctx, startRequest("kill-2"))
		if err != nil {
			t.Fatalf("Start with a tool kill = %v", err)
		}
		_ = r.m.Cancel(ctx, CancelRequest{TenantID: testTenant, RunID: run.ID, IdempotencyKey: "kill-2-cancel"})
	})
	t.Run("3 Start, agent lookup fails", func(t *testing.T) {
		r := setup(t, func(context.Context, types.AgentVersionID) (types.AgentID, error) { return "", errors.New("down") })
		if _, err := r.m.Start(ctx, startRequest("kill-3")); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Start = %v, want ErrUnavailable", err)
		}
		noStart(t, r)
	})
	t.Run("4 Start, version not the tenant's", func(t *testing.T) {
		r := setup(t, func(context.Context, types.AgentVersionID) (types.AgentID, error) { return "", ErrNotFound })
		if _, err := r.m.Start(ctx, startRequest("kill-4")); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Start = %v, want ErrNotFound", err)
		}
		noStart(t, r)
	})
	t.Run("5 Adopt, agent killed", func(t *testing.T) {
		r := setup(t, fixedAgentOf, agentKill)
		seedRun(r.store, testRun, testTenant, RunRunning)
		if err := r.m.Adopt(ctx, runningRun(testRun)); !errors.Is(err, ErrForbidden) {
			t.Fatalf("Adopt = %v, want ErrForbidden", err)
		}
		if n := r.j.count("adapter:start:" + testRun); n != 0 {
			t.Fatal("the adapter started a killed agent's run")
		}
		if got := r.store.state(testRun); got != RunCancelled {
			t.Fatalf("stored state = %s, want cancelled", got)
		}
	})
	t.Run("6 Adopt, checker errors", func(t *testing.T) {
		r := setup(t, fixedAgentOf)
		r.checker.err = errors.New("kills unreadable")
		seedRun(r.store, testRun, testTenant, RunRunning)
		if err := r.m.Adopt(ctx, runningRun(testRun)); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Adopt = %v, want ErrUnavailable", err)
		}
		if n := r.j.count("adapter:start:" + testRun); n != 0 {
			t.Fatal("the adapter started a run without a kill decision")
		}
		if got := r.store.state(testRun); got != RunFailed {
			t.Fatalf("stored state = %s, want failed", got)
		}
	})
	t.Run("7 Resume, agent killed", func(t *testing.T) {
		r := setup(t, fixedAgentOf)
		run, err := r.m.Start(ctx, startRequest("kill-7"))
		if err != nil {
			t.Fatal(err)
		}
		r.checker.set(agentKill)
		if err = r.m.Resume(ctx, ResumeRequest{TenantID: testTenant, RunID: run.ID, Input: map[string]string{"answer": "yes"}, IdempotencyKey: "kill-7-resume"}); !errors.Is(err, ErrForbidden) {
			t.Fatalf("Resume = %v, want ErrForbidden", err)
		}
		if n := r.j.count("adapter:resume:" + string(run.ID)); n != 0 {
			t.Fatal("the adapter took input for a killed agent's run")
		}
		_ = r.m.Cancel(ctx, CancelRequest{TenantID: testTenant, RunID: run.ID, IdempotencyKey: "kill-7-cancel"})
	})
	t.Run("8 subject", func(t *testing.T) {
		r := setup(t, fixedAgentOf)
		run, err := r.m.Start(ctx, startRequest("kill-8"))
		if err != nil {
			t.Fatal(err)
		}
		want := []kill.Subject{{TenantID: testTenant, AgentID: testAgent, AgentVersionID: testVersion, Purpose: testPurpose,
			NotApplicable: []kill.Scope{kill.ScopeTool}}}
		if !reflect.DeepEqual(r.checker.seen, want) {
			t.Fatalf("subjects = %+v, want %+v", r.checker.seen, want)
		}
		_ = r.m.Cancel(ctx, CancelRequest{TenantID: testTenant, RunID: run.ID, IdempotencyKey: "kill-8-cancel"})
	})
	t.Run("10 installed without an agent lookup", func(t *testing.T) {
		r := setup(t, nil)
		if _, err := r.m.Start(ctx, startRequest("kill-10")); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Start = %v, want ErrUnavailable", err)
		}
		noStart(t, r)
	})
	t.Run("11 Adopt, version not the tenant's", func(t *testing.T) {
		r := setup(t, func(context.Context, types.AgentVersionID) (types.AgentID, error) { return "", ErrNotFound })
		seedRun(r.store, testRun, testTenant, RunRunning)
		if err := r.m.Adopt(ctx, runningRun(testRun)); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Adopt = %v, want ErrNotFound", err)
		}
		if n := r.j.count("adapter:start:" + testRun); n != 0 {
			t.Fatal("the adapter started a run of a foreign version")
		}
		if got := r.store.state(testRun); got != RunFailed {
			t.Fatalf("stored state = %s, want failed", got)
		}
	})
}
