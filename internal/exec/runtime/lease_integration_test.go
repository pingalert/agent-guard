//go:build integration

// supervision leases on agent_runs (governance migration 0037) against
// PostgreSQL 18.6 with the shared fixture of integration_test.go. Every test uses fresh tenants of
// its own, and every reclaim lists through tenantFilter, so runs left by the package's other tests
// (which now carry adoption deadlines) are never touched.
package runtime_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/runtime/noop"
	"github.com/pingalert/agent-guard/internal/exec/runtime"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

const (
	leaseTenantStore   = "01999999-0000-7000-8000-0000000016a1"
	leaseTenantA       = "01999999-0000-7000-8000-0000000016a2"
	leaseTenantB       = "01999999-0000-7000-8000-0000000016a3"
	leaseTenantRows    = "01999999-0000-7000-8000-0000000016a4"
	leaseTenantList    = "01999999-0000-7000-8000-0000000016a5"
	leaseTenantRenew   = "01999999-0000-7000-8000-0000000016a6"
	leaseTenantOrphan  = "01999999-0000-7000-8000-0000000016a7"
	leaseTenantOrphan2 = "01999999-0000-7000-8000-0000000016a8"
	leaseTenantOrphan3 = "01999999-0000-7000-8000-0000000016a9"

	leaseSupA    = "01999999-0000-7000-8000-00000000d1a1"
	leaseSupB    = "01999999-0000-7000-8000-00000000d1b2"
	leaseSupDead = "01999999-0000-7000-8000-00000000d1de"
)

// leaseVersion seeds an agent and a version for tenant (ids derived from the tenant's last
// digits) and returns the version id.
func leaseVersion(t *testing.T, fx *pgFixture, tenant string) string {
	t.Helper()
	suffix := tenant[len(tenant)-2:]
	agent := "01999999-0000-7000-8000-0000000017" + suffix
	version := "01999999-0000-7000-8000-0000000018" + suffix
	seedAgentVersionOf(t, fx.app, tenant, agent, version)
	return version
}

// tenantFilter keeps only the expired runs of its tenants.
type tenantFilter struct {
	runtime.LeaseStore
	keep map[types.TenantID]bool
}

func filterTo(store runtime.LeaseStore, tenants ...string) tenantFilter {
	f := tenantFilter{LeaseStore: store, keep: map[types.TenantID]bool{}}
	for _, tenant := range tenants {
		f.keep[types.TenantID(tenant)] = true
	}
	return f
}

func (f tenantFilter) Expired(ctx context.Context, limit int) ([]runtime.ExpiredRun, error) {
	all, err := f.LeaseStore.Expired(ctx, limit)
	if err != nil {
		return nil, err
	}
	var out []runtime.ExpiredRun
	for _, e := range all {
		if f.keep[e.TenantID] {
			out = append(out, e)
		}
	}
	return out, nil
}

func noopManager(t *testing.T, store runtime.RunStore, opts ...runtime.Option) *runtime.Manager {
	t.Helper()
	registry := runtime.NewRegistry()
	if err := registry.Register(noop.Name, noop.New); err != nil {
		t.Fatal(err)
	}
	m, err := registry.NewManager(noop.Name, store, append([]runtime.Option{runtime.WithPack(packOn)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func leaseStart(tenant, version, key string) runtime.StartRequest {
	return runtime.StartRequest{TenantID: types.TenantID(tenant), AgentVersionID: types.AgentVersionID(version), Purpose: "evaluate",
		Environment: "local", IdempotencyKey: key}
}

// leaseOf reads a run's lease as the migration owner.
type leaseState struct {
	supervisor sql.NullString
	epoch      int64
	expires    sql.NullTime
}

func leaseOf(t *testing.T, fx *pgFixture, run types.AgentRunID) leaseState {
	t.Helper()
	var l leaseState
	if err := fx.admin.QueryRow(`SELECT supervisor_id::text, lease_epoch, lease_expires_at FROM agent_runs WHERE id = $1`, string(run)).
		Scan(&l.supervisor, &l.epoch, &l.expires); err != nil {
		t.Fatal(err)
	}
	return l
}

// expire moves a run's lease 1 s into the past, as the migration owner.
func expire(t *testing.T, fx *pgFixture, run types.AgentRunID) {
	t.Helper()
	if _, err := fx.admin.Exec(`UPDATE agent_runs SET lease_expires_at = now() - interval '1 second' WHERE id = $1`, string(run)); err != nil {
		t.Fatal(err)
	}
}

// insertRun inserts a run as tenancy_app bound to tenant, naming the given extra columns.
func insertRun(t *testing.T, fx *pgFixture, tenant, version, key string, extra string, values ...any) types.AgentRunID {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	cols := "id, tenant_id, agent_version_id, purpose, environment, started_at, idempotency_key"
	vals := "$1, $2, $3, 'evaluate', 'local', now() - interval '1 minute', $4"
	if extra != "" {
		cols += ", " + extra
		for i := range values {
			vals += fmt.Sprintf(", $%d", 5+i)
		}
	}
	args := append([]any{id, tenant, version, key}, values...)
	withTenantTx(t, fx.app, tenant, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO agent_runs (`+cols+`) VALUES (`+vals+`)`, args...)
		return err
	})
	return types.AgentRunID(id)
}

// TestLeaseStorePostgres (F1, F4, F14, F20): a leased Start claims epoch 1; a live lease refuses
// another claim; renewals compare the epoch; an expired lease is claimed at the next epoch;
// attached and ended runs are refused; of 8 concurrent claims exactly one wins.
func TestLeaseStorePostgres(t *testing.T) {
	fx := mustFixture(t)
	tenant := leaseTenantStore
	version := leaseVersion(t, fx, tenant)
	ls := runtime.NewPostgresLeaseStore(fx.app)
	ctx := actorContext(t, tenant)
	m := noopManager(t, runtime.NewPostgresRunStore(fx.app), runtime.WithLease(ls, leaseSupA, time.Hour, nil))

	run, err := m.Start(ctx, leaseStart(tenant, version, "lease-store-start"))
	if err != nil {
		t.Fatalf("leased start: %v", err)
	}
	first := leaseOf(t, fx, run.ID)
	if first.supervisor.String != leaseSupA || first.epoch != 1 || !first.expires.Valid {
		t.Fatalf("lease after start = %+v, want %s at epoch 1", first, leaseSupA)
	}
	if _, err = ls.Claim(ctx, run.ID, leaseSupB, time.Hour); !errors.Is(err, runtime.ErrPrecondition) {
		t.Fatalf("claim of a live lease = %v, want ErrPrecondition", err)
	}
	renewed, err := ls.Renew(ctx, run.ID, leaseSupA, 1, 2*time.Hour)
	if err != nil || renewed.ID != run.ID || renewed.State != runtime.RunRunning {
		t.Fatalf("renew = %+v, %v", renewed, err)
	}
	if after := leaseOf(t, fx, run.ID); !after.expires.Time.After(first.expires.Time) {
		t.Fatalf("renewal did not move the expiry: %s then %s", first.expires.Time, after.expires.Time)
	}
	if _, err = ls.Renew(ctx, run.ID, leaseSupA, 2, time.Hour); !errors.Is(err, runtime.ErrLeaseLost) {
		t.Fatalf("renew of another epoch = %v, want ErrLeaseLost", err)
	}

	expire(t, fx, run.ID)
	epoch, err := ls.Claim(ctx, run.ID, leaseSupB, time.Hour)
	if err != nil || epoch != 2 {
		t.Fatalf("claim after expiry = %d, %v, want epoch 2", epoch, err)
	}
	if _, err = ls.Renew(ctx, run.ID, leaseSupA, 1, time.Hour); !errors.Is(err, runtime.ErrLeaseLost) {
		t.Fatalf("old supervisor's renew after a re-claim = %v, want ErrLeaseLost", err)
	}

	attached := insertRun(t, fx, tenant, version, "lease-store-attached", "attached", true)
	if _, err = ls.Claim(ctx, attached, leaseSupA, time.Hour); !errors.Is(err, runtime.ErrPrecondition) {
		t.Fatalf("claim of an attached run = %v, want ErrPrecondition", err)
	}
	ended := newRun(t, fx, tenant, version, "lease-store-ended")
	if _, _, err = runtime.NewPostgresRunStore(fx.app).End(ctx, ended, runtime.RunSucceeded, "lease-store-ended-end", nil); err != nil {
		t.Fatal(err)
	}
	if _, err = ls.Claim(ctx, ended, leaseSupA, time.Hour); !errors.Is(err, runtime.ErrPrecondition) {
		t.Fatalf("claim of an ended run = %v, want ErrPrecondition", err)
	}

	contested := newRun(t, fx, tenant, version, "lease-store-concurrent")
	if epoch, err = ls.Claim(ctx, contested, leaseSupA, time.Hour); err != nil || epoch != 1 {
		t.Fatalf("first claim = %d, %v", epoch, err)
	}
	expire(t, fx, contested)
	const claimers = 8
	var (
		wg      sync.WaitGroup
		release = make(chan struct{})
		mu      sync.Mutex
		winners []string
		refused int
		other   []error
	)
	for i := 0; i < claimers; i++ {
		supervisor, err := types.NewUUIDv7()
		if err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-release
			got, err := ls.Claim(ctx, contested, supervisor, time.Hour)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil && got == 2:
				winners = append(winners, supervisor)
			case errors.Is(err, runtime.ErrPrecondition):
				refused++
			default:
				other = append(other, err)
			}
		}()
	}
	close(release)
	wg.Wait()
	if len(winners) != 1 || refused != claimers-1 || len(other) != 0 {
		t.Fatalf("concurrent claims: winners %v, refused %d, other %v", winners, refused, other)
	}
	if l := leaseOf(t, fx, contested); l.supervisor.String != winners[0] || l.epoch != 2 {
		t.Fatalf("contested lease = %+v, want %s at epoch 2", l, winners[0])
	}
}

// TestLeaseStoreTenancy (F15, F26): bound to another tenant, Claim and Renew of a run are
// ErrNotFound and change nothing; bound to the run's tenant they succeed.
func TestLeaseStoreTenancy(t *testing.T) {
	fx := mustFixture(t)
	versionA := leaseVersion(t, fx, leaseTenantA)
	versionB := leaseVersion(t, fx, leaseTenantB)
	runA := newRun(t, fx, leaseTenantA, versionA, "lease-tenancy-a")
	_ = newRun(t, fx, leaseTenantB, versionB, "lease-tenancy-b")
	ls := runtime.NewPostgresLeaseStore(fx.app)
	before := leaseOf(t, fx, runA)

	ctxB := actorContext(t, leaseTenantB)
	if _, err := ls.Claim(ctxB, runA, leaseSupB, time.Hour); !errors.Is(err, runtime.ErrNotFound) {
		t.Fatalf("foreign claim = %v, want ErrNotFound", err)
	}
	if _, err := ls.Renew(ctxB, runA, leaseSupB, 1, time.Hour); !errors.Is(err, runtime.ErrNotFound) {
		t.Fatalf("foreign renew = %v, want ErrNotFound", err)
	}
	if after := leaseOf(t, fx, runA); after.supervisor != before.supervisor || after.epoch != before.epoch ||
		after.expires.Valid != before.expires.Valid || !after.expires.Time.Equal(before.expires.Time) {
		t.Fatalf("foreign calls changed the lease: %+v then %+v", before, after)
	}

	ctxA := actorContext(t, leaseTenantA)
	epoch, err := ls.Claim(ctxA, runA, leaseSupA, time.Hour)
	if err != nil || epoch != 1 {
		t.Fatalf("own claim = %d, %v", epoch, err)
	}
	if run, err := ls.Renew(ctxA, runA, leaseSupA, 1, time.Hour); err != nil || run.State != runtime.RunRunning {
		t.Fatalf("own renew = %+v, %v", run, err)
	}
}

// TestLeaseRowRules (F16, F17, F18): the insert trigger owns the lease columns; an attached run
// carries no lease, and the CHECK refuses giving it one.
func TestLeaseRowRules(t *testing.T) {
	fx := mustFixture(t)
	tenant := leaseTenantRows
	version := leaseVersion(t, fx, tenant)

	fresh := newRun(t, fx, tenant, version, "lease-rows-fresh")
	var supervisor sql.NullString
	var epoch int64
	var ahead float64
	if err := fx.admin.QueryRow(`SELECT supervisor_id::text, lease_epoch, EXTRACT(EPOCH FROM lease_expires_at - now()) FROM agent_runs WHERE id = $1`,
		string(fresh)).Scan(&supervisor, &epoch, &ahead); err != nil {
		t.Fatal(err)
	}
	if supervisor.Valid || epoch != 0 || ahead < 119 || ahead > 121 {
		t.Fatalf("fresh run: supervisor %v, epoch %d, deadline %.1fs ahead, want NULL, 0, 120s", supervisor, epoch, ahead)
	}

	planted := insertRun(t, fx, tenant, version, "lease-rows-planted", "supervisor_id, lease_epoch", leaseSupA, 7)
	if l := leaseOf(t, fx, planted); l.supervisor.Valid || l.epoch != 0 || !l.expires.Valid {
		t.Fatalf("planted insert stored %+v, want NULL supervisor, epoch 0 and a deadline", l)
	}

	attached := insertRun(t, fx, tenant, version, "lease-rows-attached", "attached", true)
	if l := leaseOf(t, fx, attached); l.supervisor.Valid || l.epoch != 0 || l.expires.Valid {
		t.Fatalf("attached insert stored %+v, want NULL, 0, NULL", l)
	}

	ended := insertRun(t, fx, tenant, version, "lease-rows-ended", "state, ended_at", "succeeded", time.Now().UTC())
	if l := leaseOf(t, fx, ended); l.expires.Valid {
		t.Fatalf("ended insert stored expiry %v, want NULL", l.expires.Time)
	}

	err := tenantTx(fx.app, tenant, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE agent_runs SET supervisor_id = $2, lease_expires_at = now() WHERE id = $1`, string(attached), leaseSupA)
		return err
	})
	if sqlState(err) != "23514" {
		t.Fatalf("leasing an attached run = %v, want SQLSTATE 23514", err)
	}
}

// TestLeaseExpiredList (F19): the list holds only running, non-attached runs whose lease
// expired; tenancy_app may execute it and PUBLIC may not.
func TestLeaseExpiredList(t *testing.T) {
	fx := mustFixture(t)
	tenant := leaseTenantList
	version := leaseVersion(t, fx, tenant)
	expiredRun := newRun(t, fx, tenant, version, "lease-list-expired")
	expire(t, fx, expiredRun)
	live := newRun(t, fx, tenant, version, "lease-list-live")
	if _, err := fx.admin.Exec(`UPDATE agent_runs SET lease_expires_at = now() + interval '1 hour' WHERE id = $1`, string(live)); err != nil {
		t.Fatal(err)
	}
	endedRun := newRun(t, fx, tenant, version, "lease-list-ended")
	expire(t, fx, endedRun)
	if _, err := fx.admin.Exec(`UPDATE agent_runs SET state = 'failed', ended_at = greatest(now(), started_at) WHERE id = $1`, string(endedRun)); err != nil {
		t.Fatal(err)
	}
	_ = insertRun(t, fx, tenant, version, "lease-list-attached", "attached", true)

	got, err := filterTo(runtime.NewPostgresLeaseStore(fx.app), tenant).Expired(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].RunID != expiredRun || got[0].TenantID != types.TenantID(tenant) {
		t.Fatalf("expired list = %+v, want only %s", got, expiredRun)
	}
	var n int
	if err = fx.app.QueryRow(`SELECT count(*) FROM agent_run_leases_expired(1000)`).Scan(&n); err != nil {
		t.Fatalf("tenancy_app cannot list: %v", err)
	}
	var public bool
	if err = fx.admin.QueryRow(`SELECT has_function_privilege('public', 'agent_run_leases_expired(integer)', 'EXECUTE')`).Scan(&public); err != nil {
		t.Fatal(err)
	}
	if public {
		t.Fatal("PUBLIC may execute agent_run_leases_expired")
	}
}

// TestLeaseRenewKeepsRunFromReclaim (F3): a run whose supervisor renews every 100 ms (TTL 1 s) is
// never reclaimed by another Manager sweeping every 100 ms for 3 s.
func TestLeaseRenewKeepsRunFromReclaim(t *testing.T) {
	fx := mustFixture(t)
	tenant := leaseTenantRenew
	version := leaseVersion(t, fx, tenant)
	ls := runtime.NewPostgresLeaseStore(fx.app)
	var mu sync.Mutex
	var leasedA, reclaimedB []string
	note := func(into *[]string) func(string) {
		return func(result string) {
			mu.Lock()
			defer mu.Unlock()
			*into = append(*into, result)
		}
	}
	a := noopManager(t, runtime.NewPostgresRunStore(fx.app), runtime.WithEndWatch(100*time.Millisecond, nil),
		runtime.WithLease(ls, leaseSupA, time.Second, note(&leasedA)))
	b := noopManager(t, runtime.NewPostgresRunStore(fx.app), runtime.WithLease(filterTo(ls, tenant), leaseSupB, time.Second, nil))
	ctx := actorContext(t, tenant)
	run, err := a.Start(ctx, leaseStart(tenant, version, "lease-renew-start"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = a.Cancel(ctx, runtime.CancelRequest{TenantID: types.TenantID(tenant), RunID: run.ID, Reason: "operator", IdempotencyKey: "lease-renew-stop"})
		a.Wait()
	})
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		b.ReclaimOnce(context.Background(), note(&reclaimedB))
	}
	current, err := a.Get(ctx, run.ID)
	if err != nil || current.State != runtime.RunRunning {
		t.Fatalf("run = %+v, %v, want running", current, err)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, result := range reclaimedB {
		if strings.HasPrefix(result, "ended_") {
			t.Fatalf("B reclaimed the live run: %v", reclaimedB)
		}
	}
	if len(leasedA) != 1 || leasedA[0] != runtime.LeaseClaimed {
		t.Fatalf("A's lease observer = %v, want [claimed]", leasedA)
	}
}

// orphan starts a run through m (whose lease is never renewed: no end watch) and waits until its
// lease expired.
func orphan(t *testing.T, fx *pgFixture, m *runtime.Manager, tenant, version, key string) types.AgentRunID {
	t.Helper()
	run, err := m.Start(actorContext(t, tenant), leaseStart(tenant, version, key))
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		var expired bool
		if err = fx.admin.QueryRow(`SELECT lease_expires_at < now() FROM agent_runs WHERE id = $1`, string(run.ID)).Scan(&expired); err != nil {
			t.Fatal(err)
		}
		if expired {
			return run.ID
		}
		if time.Now().After(deadline) {
			t.Fatalf("lease of %s never expired", run.ID)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// assertReclaimed checks, as the migration owner, that run ended failed in its own tenant with
// run.failed supervisor_lost after started, one agp.agent.run.end audit row and one
// agp.agent.run.failed outbox event under runtime/reclaim/<run>.
func assertReclaimed(t *testing.T, fx *pgFixture, tenant string, run types.AgentRunID) {
	t.Helper()
	events := storedEvents(t, fx.app, tenant, run)
	if len(events) != 2 || events[0].seq != 1 || events[0].typ != "run.started" || events[1].seq != 2 || events[1].typ != "run.failed" ||
		events[1].data.String != `{"reason": "supervisor_lost"}` {
		t.Fatalf("record of %s = %s, want run.started then run.failed supervisor_lost", run, joined(events))
	}
	ended := runtime.AgentRun{ID: run, AgentVersionID: types.AgentVersionID(leaseVersionID(tenant))}
	if err := assertPersisted(fx.app, tenant, ended, runtime.RunFailed, "runtime/reclaim/"+string(run), "agp.agent.run.failed", "agp.agent.run.end"); err != nil {
		t.Fatal(err)
	}
	var audits, outbox, failed int
	if err := fx.admin.QueryRow(`SELECT
		(SELECT count(*) FROM audit_events a JOIN agent_runs r ON a.xmin::text = r.xmin::text WHERE r.id = $1 AND a.action = 'agp.agent.run.end' AND a.tenant_id = $2),
		(SELECT count(*) FROM outbox_events WHERE idempotency_key = $3 AND event_type = 'agp.agent.run.failed' AND tenant_id = $2),
		(SELECT count(*) FROM agent_run_events WHERE agent_run_id = $1 AND event_type = 'run.failed' AND tenant_id = $2)`,
		string(run), tenant, "runtime/reclaim/"+string(run)).Scan(&audits, &outbox, &failed); err != nil {
		t.Fatal(err)
	}
	if audits != 1 || outbox != 1 || failed != 1 {
		t.Fatalf("in tenant %s: %d audit rows, %d outbox events, %d run.failed rows, want 1 each", tenant, audits, outbox, failed)
	}
}

func leaseVersionID(tenant string) string {
	return "01999999-0000-7000-8000-0000000018" + tenant[len(tenant)-2:]
}

// TestReclaimEndsOrphanedRun (F10, F26): a run whose supervisor never renews is ended
// failed by another Manager's sweep, with supervisor_lost recorded, its audit row and event, and
// the reclaimer's lease at epoch 2; one sweep over two tenants' orphans ends each in its tenant.
func TestReclaimEndsOrphanedRun(t *testing.T) {
	fx := mustFixture(t)
	ls := runtime.NewPostgresLeaseStore(fx.app)
	events := runtime.NewPostgresRunEventStore(fx.app)
	a := noopManager(t, runtime.NewPostgresRunStore(fx.app), runtime.WithEventStore(events), runtime.WithLease(ls, leaseSupA, 500*time.Millisecond, nil))
	var mu sync.Mutex
	var results []string
	observe := func(result string) {
		mu.Lock()
		defer mu.Unlock()
		results = append(results, result)
	}
	observed := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), results...)
	}

	tenant := leaseTenantOrphan
	run := orphan(t, fx, a, tenant, leaseVersion(t, fx, tenant), "lease-orphan")
	b := noopManager(t, runtime.NewPostgresRunStore(fx.app), runtime.WithEventStore(events), runtime.WithLease(filterTo(ls, tenant), leaseSupB, 30*time.Second, nil))
	if n := b.ReclaimOnce(context.Background(), observe); n != 1 {
		t.Fatalf("ReclaimOnce = %d, want 1 (results %v)", n, observed())
	}
	if got := observed(); len(got) != 1 || got[0] != runtime.ReclaimEndedFailed {
		t.Fatalf("observer = %v, want [ended_failed]", got)
	}
	assertReclaimed(t, fx, tenant, run)
	if l := leaseOf(t, fx, run); l.supervisor.String != leaseSupB || l.epoch != 2 {
		t.Fatalf("lease after reclaim = %+v, want %s at epoch 2", l, leaseSupB)
	}

	t2, t3 := leaseTenantOrphan2, leaseTenantOrphan3
	run2 := orphan(t, fx, a, t2, leaseVersion(t, fx, t2), "lease-orphan-2")
	run3 := orphan(t, fx, a, t3, leaseVersion(t, fx, t3), "lease-orphan-3")
	both := noopManager(t, runtime.NewPostgresRunStore(fx.app), runtime.WithEventStore(events), runtime.WithLease(filterTo(ls, t2, t3), leaseSupB, 30*time.Second, nil))
	if n := both.ReclaimOnce(context.Background(), observe); n != 2 {
		t.Fatalf("ReclaimOnce over two tenants = %d, want 2 (results %v)", n, observed())
	}
	assertReclaimed(t, fx, t2, run2)
	assertReclaimed(t, fx, t3, run3)
	before := len(observed())
	if n := both.ReclaimOnce(context.Background(), observe); n != 0 || len(observed()) != before {
		t.Fatalf("a further sweep ended %d runs (results %v)", n, observed()[before:])
	}
}
