//go:build integration

package kill

import (
	"errors"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// TestPostgresCheckerDecidesFromTenantKills: control-api's checkers decide from the
// live kill_records of the subject's tenant only, under tenant RLS: a kill denies from its engage, an
// expired or re-enabled one does not, another tenant's kill never refuses tenant A, a subject of another
// tenant than ctx is unavailable, the run start's TxChecker decides the same on a bound transaction, and
// a read that cannot get a pooled connection answers ErrUnavailable within its bound instead of waiting.
func TestPostgresCheckerDecidesFromTenantKills(t *testing.T) {
	f := newFabric(t, 2*time.Second)
	f.seedTenant(t, tenantA)
	f.seedTenant(t, tenantB)
	r := recoveryAt{t: t, f: f, start: time.Now().UTC()}
	at := func(d time.Duration) func() time.Time { return func() time.Time { return r.start.Add(d) } }
	checker := PostgresChecker{DB: f.pg.app, Now: at(5 * time.Minute)}
	ctxA := boundTo(t, tenantA)
	x, y, z := mustID(t), mustID(t), mustID(t)
	subject := func(agent string) Subject {
		return Subject{TenantID: tenantA, AgentID: agent, NotApplicable: []Scope{ScopeAgentVersion, ScopeTool, ScopePurpose}}
	}
	decide := func(step string, c Checker, s Subject) Decision {
		t.Helper()
		d, err := c.Check(ctxA, s)
		if err != nil {
			t.Fatalf("%s: Check: %v", step, err)
		}
		return d
	}

	// 1. No kill: X is not denied.
	if d := decide("step 1", checker, subject(x)); d.Denied {
		t.Fatalf("step 1: no kill, got %+v", d)
	}

	// 2. An agent kill on X in A denies X with that kill's id and scope, and not Y.
	kx := r.engage(time.Minute, tenantA, "pg-kill-x", "agent", x, nil)
	if d := decide("step 2", checker, subject(x)); !d.Denied || d.KillID != kx.ID || d.Scope != ScopeAgent {
		t.Fatalf("step 2: X = %+v, want denied by %s at agent", d, kx.ID)
	}
	if d := decide("step 2", checker, subject(y)); d.Denied {
		t.Fatalf("step 2: Y = %+v, want not denied", d)
	}

	// 7 (before 6, while the step-2 kill is live). A TxChecker over a transaction of the app pool bound to
	// tenant A decides the same way.
	tx, err := f.pg.app.BeginTx(ctxA, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = tenancy.BindTx(ctxA, tx); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	onTx := TxChecker{Tx: tx, Now: at(5 * time.Minute)}
	if d := decide("step 7", onTx, subject(x)); !d.Denied || d.KillID != kx.ID || d.Scope != ScopeAgent {
		_ = tx.Rollback()
		t.Fatalf("step 7: X on the start tx = %+v, want denied by %s at agent", d, kx.ID)
	}
	if d := decide("step 7", onTx, subject(y)); d.Denied {
		_ = tx.Rollback()
		t.Fatalf("step 7: Y on the start tx = %+v, want not denied", d)
	}
	_ = tx.Rollback()

	// 3. A tenant kill in B does not deny A.
	r.engage(time.Minute, tenantB, "pg-kill-tenant-b", "tenant", tenantB, nil)
	if d := decide("step 3", checker, subject(y)); d.Denied {
		t.Fatalf("step 3: tenant B's kill denied A: %+v", d)
	}

	// 4. A subject of tenant B under ctx tenant A is unavailable.
	if d, err := checker.Check(ctxA, Subject{TenantID: tenantB, AgentID: y}); !errors.Is(err, ErrUnavailable) || d != (Decision{}) {
		t.Fatalf("step 4: subject of B under A = %+v, %v; want ErrUnavailable", d, err)
	}

	// 5. A kill on Z expiring 30 minutes after the start: past it, not denied; before it, denied.
	expires := r.start.Add(30 * time.Minute)
	kz := r.engage(time.Minute, tenantA, "pg-kill-z", "agent", z, &expires)
	if d := decide("step 5", PostgresChecker{DB: f.pg.app, Now: at(31 * time.Minute)}, subject(z)); d.Denied {
		t.Fatalf("step 5: expired kill denied Z: %+v", d)
	}
	if d := decide("step 5", PostgresChecker{DB: f.pg.app, Now: at(29 * time.Minute)}, subject(z)); !d.Denied || d.KillID != kz.ID {
		t.Fatalf("step 5: live kill = %+v, want denied by %s", d, kz.ID)
	}

	// 6. After the step-2 kill is acknowledged and re-enabled, X is not denied.
	r.mustAck(2*time.Minute, tenantA, "pg-kill-x-ack", kx.ID)
	r.mustReenable(3*time.Minute, tenantA, "pg-kill-x-reenable", kx)
	if d := decide("step 6", checker, subject(x)); d.Denied {
		t.Fatalf("step 6: re-enabled kill still denies X: %+v", d)
	}

	// 8 (last). The app pool limited to one connection, held by an open transaction: a bounded
	// PostgresChecker answers ErrUnavailable instead of waiting for the connection.
	f.pg.app.SetMaxOpenConns(1)
	t.Cleanup(func() { f.pg.app.SetMaxOpenConns(0) })
	held, err := f.pg.app.BeginTx(ctxA, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Rollback() }()
	type answer struct {
		d   Decision
		err error
	}
	done := make(chan answer, 1)
	go func() {
		d, err := PostgresChecker{DB: f.pg.app, Now: at(5 * time.Minute), Timeout: 200 * time.Millisecond}.Check(ctxA, subject(x))
		done <- answer{d, err}
	}()
	select {
	case got := <-done:
		if !errors.Is(got.err, ErrUnavailable) || got.d != (Decision{}) {
			t.Fatalf("step 8: held pool = %+v, %v; want ErrUnavailable", got.d, got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("step 8: Check blocked on the held one-connection pool past the test's 5 s deadline")
	}
}
