//go:build integration

// the composed control-api runtime claims and renews a supervision lease for every
// run it adopts, and its sweeper ends a run whose supervisor is gone (PostgreSQL 18.6 and Valkey
// 9.1.2, Testcontainers).

package main

import (
	"database/sql"
	"net/http"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/runtime"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// TestRuntimeLeaseAndReclaim (F21, F22): a run started through the API is adopted under this
// replica's lease at epoch 1, which its end watch keeps renewing; an orphan whose dead
// supervisor's lease expired is ended failed by the sweeper, with run.failed supervisor_lost and
// one agp.agent.run.end audit row, while the live run keeps running.
func TestRuntimeLeaseAndReclaim(t *testing.T) {
	for _, v := range []struct {
		at   *time.Duration
		test time.Duration
	}{{&runtimeEndWatchInterval, 200 * time.Millisecond}, {&runtimeLeaseTTL, 2 * time.Second}, {&runtimeReclaimInterval, 200 * time.Millisecond}} {
		old := *v.at
		*v.at = v.test // read when the runtime is composed
		t.Cleanup(func() { *v.at = old })
	}
	fx := newRunTaintFx(t, false, withCompletion(t, func(c *completionConfig) { c.runtime = "noop" }))
	if fx.d.runtime == nil {
		t.Fatal("runtime not composed")
	}
	m := fx.d.metrics
	v := fx.version(t, "runtime-lease", nil)

	got := fx.start(t, v.id, "rt-lease-live")
	if got.code != http.StatusCreated {
		t.Fatalf("start = %d %s", got.code, got.body)
	}
	live := runID(t, got)
	waitMetric(t, m, "control_api_runtime_handoffs_total", "result", "adopted", 1)
	lease := func(run string) (string, int64, time.Time) {
		t.Helper()
		var supervisor sql.NullString
		var epoch int64
		var expires sql.NullTime
		if err := fx.admin.QueryRow(`SELECT supervisor_id::text, lease_epoch, lease_expires_at FROM agent_runs WHERE id = $1`, run).
			Scan(&supervisor, &epoch, &expires); err != nil {
			t.Fatal(err)
		}
		return supervisor.String, epoch, expires.Time
	}
	supervisor, epoch, noted := lease(live)
	if !types.Valid(types.AgentRunID(supervisor)) || epoch != 1 {
		t.Fatalf("live run lease: supervisor %q, epoch %d, want a UUIDv7 at epoch 1", supervisor, epoch)
	}
	if n := metricValue(t, m, "control_api_runtime_leases_total", "result", runtime.LeaseClaimed); n != 1 {
		t.Fatalf("leases{claimed} = %v, want 1", n)
	}
	time.Sleep(3 * time.Second) // longer than the lease: only renewals keep the run
	if state := runState(t, fx, live); state != "running" {
		t.Fatalf("live run is %s after 3 s, want running", state)
	}
	if _, _, renewed := lease(live); !renewed.After(noted) {
		t.Fatalf("live run's lease expiry %s did not advance past %s", renewed, noted)
	}
	for _, c := range []struct{ name, result string }{
		{"control_api_runtime_leases_total", runtime.LeaseLost},
		{"control_api_runtime_leases_total", runtime.LeaseFenced},
		{"control_api_runtime_reclaims_total", runtime.ReclaimEndedFailed},
	} {
		if n := metricValue(t, m, c.name, "result", c.result); n != 0 {
			t.Fatalf("%s{result=%q} = %v, want 0", c.name, c.result, n)
		}
	}

	// An orphan: a running run whose supervisor (a replica that exited) let its lease expire.
	endAudits := fx.audits(t, "agp.agent.run.end")
	orphan, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	dead, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = fx.admin.Exec(`INSERT INTO agent_runs (id, tenant_id, agent_version_id, purpose, environment, state, started_at, idempotency_key)
		VALUES ($1, $2, $3, $4, $5, 'running', now(), 'rt-lease-orphan')`, orphan, tenantA, v.id, aePurpose, aeEnv); err != nil {
		t.Fatal(err)
	}
	if _, err = fx.admin.Exec(`UPDATE agent_runs SET supervisor_id = $2, lease_epoch = 1, lease_expires_at = now() - interval '1 second' WHERE id = $1`,
		orphan, dead); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for runState(t, fx, orphan) != "failed" {
		if time.Now().After(deadline) {
			t.Fatal("the orphan was not reclaimed within 5 s")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if n := metricValue(t, m, "control_api_runtime_reclaims_total", "result", runtime.ReclaimEndedFailed); n != 1 {
		t.Fatalf("reclaims{ended_failed} = %v, want 1", n)
	}
	if n := fx.count(t, `SELECT count(*) FROM agent_run_events WHERE agent_run_id = $1 AND event_type = 'run.failed' AND data->>'reason' = 'supervisor_lost'`,
		orphan); n != 1 {
		t.Fatalf("run.failed supervisor_lost events of the orphan = %d, want 1", n)
	}
	if n := fx.audits(t, "agp.agent.run.end"); n != endAudits+1 {
		t.Fatalf("agp.agent.run.end audit rows %d, want %d", n, endAudits+1)
	}
	if state := runState(t, fx, live); state != "running" {
		t.Fatalf("live run is %s, want running", state)
	}
}
