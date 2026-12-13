//go:build integration

// a run adopted and supervised by one control-api replica and cancelled through
// another replica's runtime Manager is stopped by the supervising replica's end watch
// (PostgreSQL 18.6 and Valkey 9.1.2, Testcontainers).

package main

import (
	"net/http"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/runtime"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// TestRuntimeCancelOnAnotherReplicaStopsRun (F15): replica A (the composed noop runtime) adopts a
// run started through the API; replica B, a second composition on the same database whose
// consumer never runs, cancels it. The run is cancelled at once, A's end watch stops A's adapter
// run (its run.cancelled event recorded, stopped 1 on A, 0 on B), and a run nobody cancelled
// stays running.
func TestRuntimeCancelOnAnotherReplicaStopsRun(t *testing.T) {
	old := runtimeEndWatchInterval
	runtimeEndWatchInterval = 200 * time.Millisecond // read when replica A composes its runtime
	t.Cleanup(func() { runtimeEndWatchInterval = old })
	fx := newRunTaintFx(t, false, withCompletion(t, func(c *completionConfig) { c.runtime = "noop" }))
	if fx.d.runtime == nil {
		t.Fatal("runtime not composed")
	}
	mA := fx.d.metrics
	v := fx.version(t, "runtime-endwatch", nil)
	got := fx.start(t, v.id, "rt-endwatch")
	if got.code != http.StatusCreated {
		t.Fatalf("start = %d %s", got.code, got.body)
	}
	run := runID(t, got)
	waitMetric(t, mA, "control_api_runtime_handoffs_total", "result", "adopted", 1)

	// Replica B: the same database and configuration, its own metrics, its consumer not started.
	dB := &deps{cfg: fx.d.cfg, db: fx.d.db, ents: fx.d.ents, install: fx.d.install, resolved: fx.d.resolved, metrics: newCompositionMetrics()}
	rcB, err := dB.newRuntimeComposition(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := tenancy.WithTenant(t.Context(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	ctx = runtime.WithActor(ctx, runtime.Actor{PrincipalID: principalA, Role: "admin", RequestID: "01900000-0000-7000-8000-0000000ae001",
		TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef"})
	endAudits := fx.audits(t, "agp.agent.run.end")
	if err = rcB.manager.Cancel(ctx, runtime.CancelRequest{TenantID: types.TenantID(tenantA), RunID: types.AgentRunID(run), Reason: "operator",
		IdempotencyKey: "rt-endwatch-cancel"}); err != nil {
		t.Fatalf("cancel through replica B: %v", err)
	}
	if state := runState(t, fx, run); state != "cancelled" {
		t.Fatalf("run state after B's cancel = %s", state)
	}
	waitMetric(t, mA, "control_api_runtime_end_watch_total", "result", runtime.EndWatchStopped, 1)
	deadline := time.Now().Add(15 * time.Second)
	for fx.count(t, `SELECT count(*) FROM agent_run_events WHERE agent_run_id = $1 AND event_type = 'run.cancelled'`, run) != 1 {
		if time.Now().After(deadline) {
			t.Fatal("replica A's supervisor recorded no run.cancelled event: its adapter run was not stopped")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if n := metricValue(t, dB.metrics, "control_api_runtime_end_watch_total", "result", runtime.EndWatchStopped); n != 0 {
		t.Fatalf("replica B stopped %v runs", n)
	}
	if n := fx.audits(t, "agp.agent.run.end"); n != endAudits+1 {
		t.Fatalf("agp.agent.run.end audit rows %d, want %d", n, endAudits+1)
	}

	// A run nobody cancelled stays running, and nothing more is stopped.
	other := fx.start(t, v.id, "rt-endwatch-other")
	if other.code != http.StatusCreated {
		t.Fatalf("second start = %d %s", other.code, other.body)
	}
	waitMetric(t, mA, "control_api_runtime_handoffs_total", "result", "adopted", 2)
	time.Sleep(time.Second)
	if state := runState(t, fx, runID(t, other)); state != "running" {
		t.Fatalf("second run state %s, want running", state)
	}
	if n := metricValue(t, mA, "control_api_runtime_end_watch_total", "result", runtime.EndWatchStopped); n != 1 {
		t.Fatalf("replica A stopped %v runs, want 1", n)
	}
}
