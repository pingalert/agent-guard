package main

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/runtime/script"
	"github.com/pingalert/agent-guard/internal/exec/runtime"
	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/modules/governance/invoke"
	"github.com/pingalert/agent-guard/internal/shared/entitlement"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

func demoScript(t *testing.T) script.Script {
	t.Helper()
	raw, err := readBounded(filepath.Join("testdata", "runtime-demo-script.json"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := script.ParseFixture(raw)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestRuntimeComposedOnlyWhenSet (F5): with CONTROL_API_RUNTIME unset nothing is composed and
// no run-start hook exists; noop and script compose the registry, the manager and a running
// consumer that the boot cleanup stops; a runtime without a database is refused.
func TestRuntimeComposedOnlyWhenSet(t *testing.T) {
	db, _ := fakeEntDB(t)
	t.Run("unset", func(t *testing.T) {
		d := &deps{cfg: config{environment: "local"}, db: db, metrics: newCompositionMetrics()}
		if err := d.composeCompletion(&boot{}); err != nil {
			t.Fatal(err)
		}
		if d.runtime != nil || d.runtimeStartHook() != nil {
			t.Fatal("runtime composed with CONTROL_API_RUNTIME unset")
		}
	})
	for _, name := range []string{"noop", "script"} {
		t.Run(name, func(t *testing.T) {
			d := &deps{cfg: config{environment: "local", completion: completionConfig{runtime: name, runtimeScript: demoScript(t)}}, db: db,
				metrics: newCompositionMetrics()}
			b := &boot{}
			if err := d.composeCompletion(b); err != nil {
				t.Fatal(err)
			}
			if d.runtime == nil || d.runtime.name != name || d.runtime.manager == nil || d.runtime.consumer == nil || d.runtimeStartHook() == nil {
				t.Fatalf("runtime %s not composed: %+v", name, d.runtime)
			}
			if len(b.cleanup) == 0 {
				t.Fatal("no cleanup registered for the consumer")
			}
			closed := make(chan struct{})
			go func() { b.close(); close(closed) }()
			select {
			case <-closed:
			case <-time.After(5 * time.Second):
				t.Fatal("boot cleanup did not stop the consumer")
			}
			if err := d.runtime.consumer.Enqueue(context.Background(), runtime.AgentRun{}); err == nil {
				t.Fatal("consumer accepts runs after shutdown")
			}
		})
	}
	t.Run("no_database", func(t *testing.T) {
		d := &deps{cfg: config{environment: "local", completion: completionConfig{runtime: "noop"}}, metrics: newCompositionMetrics()}
		if err := d.composeCompletion(&boot{}); err == nil {
			t.Fatal("runtime composed without a database")
		}
	})
}

func hookContext(t *testing.T) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	return agent.WithActor(ctx, agent.Actor{PrincipalID: principalA, Role: "operator", RequestID: "01900000-0000-7000-8000-0000000000b9",
		TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", IdempotencyKey: "start-1", Environment: "local"})
}

func agentRun() agent.AgentRun {
	return agent.AgentRun{ID: types.AgentRunID("01900000-0000-7000-8000-0000000000e1"), TenantID: types.TenantID(tenantA),
		AgentVersionID: types.AgentVersionID("01900000-0000-7000-8000-0000000000c1"), Purpose: "evaluate", Environment: "local",
		State: "running", StartedAt: time.Now().UTC()}
}

// TestRuntimeHookQueueFull503 (F8): the run-start hook never blocks; with the consumer's queue
// full (or without a verified actor) it returns agent.ErrUnavailable, so the start is 503 and
// nothing commits, and the refusal is counted as queue_full.
func TestRuntimeHookQueueFull503(t *testing.T) {
	db, _ := fakeEntDB(t)
	d := &deps{cfg: config{environment: "local", completion: completionConfig{runtime: "noop"}}, db: db, metrics: newCompositionMetrics()}
	if err := d.registerCompletionMetrics(); err != nil {
		t.Fatal(err)
	}
	rc, err := d.newRuntimeComposition(1, 1) // never started: the queue fills
	if err != nil {
		t.Fatal(err)
	}
	d.runtime = rc
	hook := d.runtimeHook()
	if err := hook(hookContext(t), agentRun()); err != nil {
		t.Fatalf("first start = %v", err)
	}
	if rc.consumer.Depth() != 1 {
		t.Fatalf("queue depth %d", rc.consumer.Depth())
	}
	done := make(chan error, 1)
	go func() { done <- hook(hookContext(t), agentRun()) }()
	select {
	case err := <-done:
		if !errors.Is(err, agent.ErrUnavailable) {
			t.Fatalf("queue full = %v, want agent.ErrUnavailable", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("hook blocked on a full queue")
	}
	if got := metricValue(t, d.metrics, "control_api_runtime_handoffs_total", "result", "queue_full"); got != 1 {
		t.Fatalf("queue_full counted %v", got)
	}
	if got := metricValue(t, d.metrics, "control_api_runtime_queue_depth", "", ""); got != 1 {
		t.Fatalf("queue depth gauge %v", got)
	}
	noActor, _ := tenancy.WithTenant(context.Background(), tenantA)
	if err := hook(noActor, agentRun()); !errors.Is(err, agent.ErrUnavailable) {
		t.Fatalf("no actor = %v, want agent.ErrUnavailable", err)
	}
}

// TestRuntimeHookSkipsAttachedRun: an attached run is executed by the caller's own
// process, so the run-start hook never hands it to the runtime consumer (whatever its queue
// holds, and without needing the actor); every other run is handed over as before.
func TestRuntimeHookSkipsAttachedRun(t *testing.T) {
	db, _ := fakeEntDB(t)
	d := &deps{cfg: config{environment: "local", completion: completionConfig{runtime: "script", runtimeScript: demoScript(t)}}, db: db,
		metrics: newCompositionMetrics()}
	if err := d.registerCompletionMetrics(); err != nil {
		t.Fatal(err)
	}
	rc, err := d.newRuntimeComposition(1, 1) // never started: a handed-over run stays queued
	if err != nil {
		t.Fatal(err)
	}
	d.runtime = rc
	hook := d.runtimeHook()
	attached := agentRun()
	attached.Attached = true
	for i := 0; i < 3; i++ {
		if err := hook(hookContext(t), attached); err != nil {
			t.Fatalf("attached start %d = %v", i, err)
		}
	}
	if err := hook(context.Background(), attached); err != nil {
		t.Fatalf("attached start without an actor = %v", err)
	}
	if rc.consumer.Depth() != 0 {
		t.Fatalf("an attached run was handed to the runtime (queue depth %d)", rc.consumer.Depth())
	}
	if err := hook(hookContext(t), agentRun()); err != nil || rc.consumer.Depth() != 1 {
		t.Fatalf("default start = %v, queue depth %d, want handed over", err, rc.consumer.Depth())
	}
	// The queue is now full: an attached run still starts, a default one is refused.
	if err := hook(hookContext(t), attached); err != nil {
		t.Fatalf("attached start with a full queue = %v", err)
	}
	if err := hook(hookContext(t), agentRun()); !errors.Is(err, agent.ErrUnavailable) {
		t.Fatalf("default start with a full queue = %v", err)
	}
}

// TestRuntimeBinderBindsRenewableRunTaint: with the run taint composed, every run the
// runtime drives is bound to a renewable run-taint lease (taint.WithLease) starting from the
// lease StartHook started it with, renewed through the store while bound and no longer after
// Release; without the run taint the binder refuses the run.
func TestRuntimeBinderBindsRenewableRunTaint(t *testing.T) {
	d := &deps{}
	run := agentRun()
	handed := runtime.AgentRun{ID: run.ID, TenantID: run.TenantID, AgentVersionID: run.AgentVersionID, Purpose: run.Purpose,
		Environment: run.Environment, State: run.State, StartedAt: run.StartedAt}
	if _, err := d.runTaintBinder()(hookContext(t), handed); !errors.Is(err, ErrRunTaintNotComposed) {
		t.Fatalf("binder without the run taint = %v", err)
	}
	store := &fakeRunStore{}
	rt, err := invoke.NewRunTaint(store, 300*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	d.runTaint = rt
	binding, err := d.runTaintBinder()(hookContext(t), handed)
	if err != nil {
		t.Fatal(err)
	}
	bound, ok := taint.RunFrom(binding.Bind(context.Background()))
	if !ok || bound.ID != string(run.ID) || bound.LeaseUntil.Before(run.StartedAt.Add(300*time.Millisecond)) {
		t.Fatalf("bound run %+v %v", bound, ok)
	}
	renewals := func() []fakeStart {
		store.mu.Lock()
		defer store.mu.Unlock()
		return append([]fakeStart(nil), store.renewals...)
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(renewals()) < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("renewals = %d", len(renewals()))
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := renewals()[0]; got.tenant != tenantA || got.run.ID != string(run.ID) {
		t.Fatalf("renewal %+v", got)
	}
	// The renewed lease outlives the first one.
	time.Sleep(350 * time.Millisecond)
	if current, _ := taint.RunFrom(binding.Bind(context.Background())); !current.LeaseUntil.After(time.Now()) {
		t.Fatalf("lease not renewed past the first: %v", current.LeaseUntil)
	}
	binding.Release()
	time.Sleep(50 * time.Millisecond)
	settled := len(renewals())
	time.Sleep(300 * time.Millisecond)
	if after := len(renewals()); after != settled {
		t.Fatalf("renewed after release: %d -> %d", settled, after)
	}
	// A run whose first lease already ended is refused, not bound.
	old := handed
	old.StartedAt = time.Now().Add(-time.Hour)
	if _, err = d.runTaintBinder()(hookContext(t), old); err == nil {
		t.Fatal("run past its first lease was bound")
	}
}

// TestRuntimeBinderFollowsRunTaint: the runtime manager carries the run-taint
// binder iff CONTROL_API_RUN_TAINT is on. A runtime-driven run (Adopt, as the consumer drives
// it, over the SQL spy) is refused while the switch is on and no run taint is composed (the
// binder refuses it), is adopted unbound with the switch off (nothing renews even with a run
// taint at hand), and with the switch on and the run taint composed is bound and renewed
// through the run store.
func TestRuntimeBinderFollowsRunTaint(t *testing.T) {
	adopt := func(t *testing.T, on bool, store *fakeRunStore) error {
		t.Helper()
		entDB, ents := fakeEntDB(t)
		d := &deps{cfg: config{environment: "local", runTaint: on, completion: completionConfig{runtime: "noop"}}, db: runSpyDB(t),
			ents: entitlement.NewPostgres(entDB, nil, nil, allInstall()), metrics: newCompositionMetrics(), killChecker: noKills{}, killAgentOf: fixedAgent}
		if store != nil {
			rt, err := invoke.NewRunTaint(store, 300*time.Millisecond)
			if err != nil {
				t.Fatal(err)
			}
			d.runTaint = rt
			// The binding of a noop run is never released: end its keep-alive with the test.
			t.Cleanup(func() {
				store.mu.Lock()
				store.err = taint.ErrRunTaintLost
				store.mu.Unlock()
			})
		}
		if err := d.registerCompletionMetrics(); err != nil {
			t.Fatal(err)
		}
		rc, err := d.newRuntimeComposition(1, 1)
		if err != nil {
			t.Fatal(err)
		}
		ents.set(tenantA, string(runtime.Pack), "enabled")
		ctx, err := tenancy.WithTenant(context.Background(), tenantA)
		if err != nil {
			t.Fatal(err)
		}
		ctx = runtime.WithActor(ctx, runtime.Actor{PrincipalID: principalA, Role: "operator", RequestID: "01900000-0000-7000-8000-0000000000b9",
			TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef"})
		return rc.manager.Adopt(ctx, runtime.AgentRun{ID: spyRun, TenantID: tenantA, AgentVersionID: spyVersion, Purpose: "evaluate",
			Environment: "local", State: runtime.RunRunning, StartedAt: time.Now().UTC()})
	}
	renewals := func(store *fakeRunStore) []fakeStart {
		store.mu.Lock()
		defer store.mu.Unlock()
		return append([]fakeStart(nil), store.renewals...)
	}
	t.Run("on_without_run_taint", func(t *testing.T) {
		if err := adopt(t, true, nil); !errors.Is(err, runtime.ErrUnavailable) {
			t.Fatalf("adopt with the switch on and no run taint = %v, want the binder's refusal", err)
		}
	})
	t.Run("off", func(t *testing.T) {
		if err := adopt(t, false, nil); err != nil {
			t.Fatalf("adopt with the switch off = %v", err)
		}
		store := &fakeRunStore{}
		if err := adopt(t, false, store); err != nil {
			t.Fatalf("adopt with the switch off = %v", err)
		}
		time.Sleep(400 * time.Millisecond)
		if got := renewals(store); len(got) != 0 {
			t.Fatalf("switch off: the run was bound and renewed %+v", got)
		}
	})
	t.Run("on", func(t *testing.T) {
		store := &fakeRunStore{}
		if err := adopt(t, true, store); err != nil {
			t.Fatalf("adopt with the run taint = %v", err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for len(renewals(store)) < 2 {
			if time.Now().After(deadline) {
				t.Fatalf("renewals = %d, want the bound run renewed", len(renewals(store)))
			}
			time.Sleep(10 * time.Millisecond)
		}
		if got := renewals(store)[0]; got.tenant != tenantA || got.run.ID != spyRun {
			t.Fatalf("renewal %+v", got)
		}
	})
}
