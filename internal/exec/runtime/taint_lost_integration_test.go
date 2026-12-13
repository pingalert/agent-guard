//go:build integration

// run state taint_lost (governance 0042) against PostgreSQL 18.6 with the shared fixture of
// integration_test.go. Every test uses fresh tenants of its own; the reclaim lists through tenantFilter.
package runtime_test

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/runtime"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

const (
	taintLostTenantRows    = "01999999-0000-7000-8000-0000000019b1"
	taintLostTenantStore   = "01999999-0000-7000-8000-0000000019b2"
	taintLostTenantOther   = "01999999-0000-7000-8000-0000000019b3"
	taintLostTenantReclaim = "01999999-0000-7000-8000-0000000019b4"
)

// insertStated inserts a run of tenant's version in state, with ended_at when ended, as the migration owner.
func insertStated(t *testing.T, fx *pgFixture, tenant, version, key, state string, ended bool) error {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	var endedAt any
	if ended {
		endedAt = time.Now().UTC()
	}
	_, err = fx.admin.Exec(`INSERT INTO agent_runs (id, tenant_id, agent_version_id, purpose, environment, started_at, idempotency_key, state, ended_at)
		VALUES ($1, $2, $3, 'evaluate', 'local', now() - interval '1 minute', $4, $5::agp_run_state, $6)`, id, tenant, version, key, state, endedAt)
	return err
}

// TestTaintLostRowRules (F1, F2): taint_lost is not terminal: it has no ended_at; the terminal states need one
// and running has none.
func TestTaintLostRowRules(t *testing.T) {
	fx := mustFixture(t)
	tenant := taintLostTenantRows
	version := leaseVersion(t, fx, tenant)
	if err := insertStated(t, fx, tenant, version, "taint-rows-lost", runtime.RunTaintLost, false); err != nil {
		t.Fatalf("a taint_lost row without ended_at: %v, want accepted", err)
	}
	for _, c := range []struct {
		state string
		ended bool
	}{{runtime.RunTaintLost, true}, {runtime.RunSucceeded, false}, {runtime.RunRunning, true}} {
		err := insertStated(t, fx, tenant, version, "taint-rows-"+c.state, c.state, c.ended)
		if sqlState(err) != "23514" {
			t.Fatalf("a %s row with ended_at set=%t: %v, want SQLSTATE 23514", c.state, c.ended, err)
		}
	}
}

// keysOf decodes a JSON object's keys.
func keysOf(t *testing.T, raw string) map[string]bool {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatalf("%q: %v", raw, err)
	}
	out := map[string]bool{}
	for k := range m {
		out[k] = true
	}
	return out
}

// TestRunStoreTaintLost (F8, F11-F14): a running run is marked taint_lost with an audit row and CloudEvent that
// carry no cause; the key replays; the lease of a taint_lost run is renewed at its epoch only; it takes no
// input; it ends; an ended run is never marked.
func TestRunStoreTaintLost(t *testing.T) {
	fx := mustFixture(t)
	tenant := taintLostTenantStore
	version := leaseVersion(t, fx, tenant)
	store := runtime.NewPostgresRunStore(fx.app)
	ls := runtime.NewPostgresLeaseStore(fx.app)
	ctx := actorContext(t, tenant)
	run := newRun(t, fx, tenant, version, "taint-store-start")
	if epoch, err := ls.Claim(ctx, run, leaseSupA, time.Hour); err != nil || epoch != 1 {
		t.Fatalf("claim = %d, %v", epoch, err)
	}
	audits := func() int {
		return countRows(t, fx.admin, "audit_events", "WHERE tenant_id = '"+tenant+"' AND action = 'agp.agent.run.taint_lost'")
	}
	const k1 = "runtime/taint_lost/test/k1"

	// 1. The mark.
	marked, changed, err := store.TaintLost(ctx, run, k1)
	if err != nil || !changed || marked.State != runtime.RunTaintLost {
		t.Fatalf("TaintLost = %+v %t %v", marked, changed, err)
	}
	var state string
	var endedNull bool
	if err = fx.admin.QueryRow(`SELECT state::text, ended_at IS NULL FROM agent_runs WHERE id = $1`, string(run)).Scan(&state, &endedNull); err != nil {
		t.Fatal(err)
	}
	if state != runtime.RunTaintLost || !endedNull {
		t.Fatalf("row %s ended_at NULL=%t, want taint_lost with no ended_at", state, endedNull)
	}
	if n := audits(); n != 1 {
		t.Fatalf("%d taint_lost audit rows, want 1", n)
	}
	var payload, data string
	if err = fx.admin.QueryRow(`SELECT payload_redacted::text FROM audit_events WHERE tenant_id = $1 AND action = 'agp.agent.run.taint_lost'`, tenant).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	if keys := keysOf(t, payload); !keys["state"] || !keys["purpose"] || !keys["environment"] || keys["cause"] {
		t.Fatalf("audit payload %s, want state, purpose and environment and no cause", payload)
	}
	if n := countRows(t, fx.admin, "outbox_events", "WHERE tenant_id = '"+tenant+"' AND event_type = 'agp.agent.run.taint-lost' AND idempotency_key = '"+k1+"'"); n != 1 {
		t.Fatalf("%d taint_lost outbox events with key K1, want 1", n)
	}
	if err = fx.admin.QueryRow(`SELECT (payload->'data')::text FROM outbox_events WHERE tenant_id = $1 AND idempotency_key = $2`, tenant, k1).Scan(&data); err != nil {
		t.Fatal(err)
	}
	if keys := keysOf(t, data); !keys["state"] || keys["cause"] {
		t.Fatalf("event data %s, want state and no cause", data)
	}

	// 2. Replay, a foreign key, another tenant.
	replay, changed, err := store.TaintLost(ctx, run, k1)
	if err != nil || changed || replay.State != runtime.RunTaintLost || audits() != 1 {
		t.Fatalf("replay = %+v %t %v (%d audit rows)", replay, changed, err, audits())
	}
	if _, _, err = store.TaintLost(ctx, run, "taint-store-start"); !errors.Is(err, runtime.ErrConflict) {
		t.Fatalf("the start's key = %v, want ErrConflict", err)
	}
	if _, _, err = store.TaintLost(actorContext(t, taintLostTenantOther), run, "runtime/taint_lost/test/other"); !errors.Is(err, runtime.ErrNotFound) {
		t.Fatalf("another tenant = %v, want ErrNotFound", err)
	}

	// 3. The lease of a taint_lost run.
	before := leaseOf(t, fx, run)
	renewed, err := ls.Renew(ctx, run, leaseSupA, 1, 2*time.Hour)
	if err != nil || renewed.State != runtime.RunTaintLost {
		t.Fatalf("renew of a taint_lost run = %+v %v", renewed, err)
	}
	if after := leaseOf(t, fx, run); !after.expires.Time.After(before.expires.Time) {
		t.Fatalf("renewal did not move the expiry: %s then %s", before.expires.Time, after.expires.Time)
	}
	if _, err = ls.Renew(ctx, run, leaseSupA, 2, time.Hour); !errors.Is(err, runtime.ErrLeaseLost) {
		t.Fatalf("renew of another epoch = %v, want ErrLeaseLost", err)
	}

	// 4. No input.
	called := false
	if err = store.Resume(ctx, run, "taint-store-resume", func(runtime.AgentRun) error { called = true; return nil }); !errors.Is(err, runtime.ErrPrecondition) || called {
		t.Fatalf("Resume of a taint_lost run = %v (side effect %t), want ErrPrecondition", err, called)
	}
	if n := countRows(t, fx.admin, "outbox_events", "WHERE idempotency_key = 'taint-store-resume'"); n != 0 {
		t.Fatalf("a refused resume wrote %d events", n)
	}

	// 5. The end, and no mark of an ended run.
	ended, changed, err := store.End(ctx, run, runtime.RunFailed, "taint-store-end", nil)
	if err != nil || !changed || ended.State != runtime.RunFailed || ended.EndedAt == nil {
		t.Fatalf("End of a taint_lost run = %+v %t %v", ended, changed, err)
	}
	if err = fx.admin.QueryRow(`SELECT state::text, ended_at IS NULL FROM agent_runs WHERE id = $1`, string(run)).Scan(&state, &endedNull); err != nil {
		t.Fatal(err)
	}
	if state != runtime.RunFailed || endedNull {
		t.Fatalf("row %s ended_at NULL=%t after End, want failed with ended_at", state, endedNull)
	}
	after, changed, err := store.TaintLost(ctx, run, "runtime/taint_lost/test/k2")
	if err != nil || changed || after.State != runtime.RunFailed || audits() != 1 {
		t.Fatalf("TaintLost of an ended run = %+v %t %v (%d audit rows)", after, changed, err, audits())
	}
}

// TestTaintLostRunIsReclaimed (F3): a taint_lost run whose supervisor is gone is listed as expired, claimed and
// ended failed by the reclaim, with run.failed supervisor_lost.
func TestTaintLostRunIsReclaimed(t *testing.T) {
	fx := mustFixture(t)
	ls := runtime.NewPostgresLeaseStore(fx.app)
	events := runtime.NewPostgresRunEventStore(fx.app)
	store := runtime.NewPostgresRunStore(fx.app)
	tenant := taintLostTenantReclaim
	dead := noopManager(t, store, runtime.WithEventStore(events), runtime.WithLease(ls, leaseSupDead, 500*time.Millisecond, nil))
	run := orphan(t, fx, dead, tenant, leaseVersion(t, fx, tenant), "taint-reclaim")
	if _, changed, err := store.TaintLost(actorContext(t, tenant), run, "runtime/taint_lost/test/reclaim"); err != nil || !changed {
		t.Fatalf("TaintLost = %t %v", changed, err)
	}
	expire(t, fx, run)
	filtered := filterTo(ls, tenant)
	listed, err := filtered.Expired(context.Background(), 10)
	if err != nil || len(listed) != 1 || listed[0].RunID != run {
		t.Fatalf("expired list = %+v %v, want the taint_lost run", listed, err)
	}
	var mu sync.Mutex
	var results []string
	b := noopManager(t, store, runtime.WithEventStore(events), runtime.WithLease(filtered, leaseSupB, 30*time.Second, nil))
	if n := b.ReclaimOnce(context.Background(), func(r string) { mu.Lock(); results = append(results, r); mu.Unlock() }); n != 1 {
		t.Fatalf("ReclaimOnce = %d, want 1 (results %v)", n, results)
	}
	assertReclaimed(t, fx, tenant, run)
}
