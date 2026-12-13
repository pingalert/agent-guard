//go:build integration

package kill

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// lcSetState moves a tenant's lifecycle state as the migration superuser (the transition the lifecycle API
// commits) and returns the state_changed_at it wrote.
func lcSetState(t *testing.T, f *fabric, tenant, state string, at time.Time) time.Time {
	t.Helper()
	at = at.UTC().Truncate(time.Microsecond)
	if _, err := f.pg.admin.Exec(`UPDATE tenants SET state = $2, state_changed_at = $3, lifecycle_revision = lifecycle_revision + 1 WHERE id = $1`,
		tenant, state, at); err != nil {
		t.Fatalf("set %s %s: %v", tenant, state, err)
	}
	return at
}

// lcBoundTx opens a read-write transaction of the app pool bound to the tenant ctx carries. The caller ends
// it: an open one holds the tenant row's share lock and blocks the next state change.
func lcBoundTx(t *testing.T, f *fabric, ctx context.Context) *sql.Tx {
	t.Helper()
	tx, err := f.pg.app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = tenancy.BindTx(ctx, tx); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	return tx
}

// lcOnTx runs check on a fresh bound transaction and rolls it back.
func lcOnTx[T any](t *testing.T, f *fabric, ctx context.Context, check func(*sql.Tx) T) T {
	t.Helper()
	tx := lcBoundTx(t, f, ctx)
	defer func() { _ = tx.Rollback() }()
	return check(tx)
}

// TestLifecycleEntryFromTenantState (F1 to F6, F8 to F10, F14): over Postgres, Valkey and the file
// fallback, a tenant's lifecycle state decides its lifecycle entry wherever its kills are read. Active: none.
// Suspended, offboarding and offboarded: the publisher signs the entry into the snapshot (created at the state
// change), the gateway's poller, control-api's checker and the run start's TxChecker refuse tenant_suspended,
// and admission refuses on a starter's transaction; another tenant is untouched; the entry is no kill_records
// row, so the kill API cannot acknowledge or re-enable it; resuming removes it. A state read that fails (on a
// transaction that has ended) leaves admission and the run start's checker unable to decide.
func TestLifecycleEntryFromTenantState(t *testing.T) {
	f := newFabric(t, 2*time.Second)
	f.seedTenant(t, tenantA)
	f.seedTenant(t, tenantB)
	ctx := context.Background()
	ctxA, ctxB := boundTo(t, tenantA), boundTo(t, tenantB)
	subject := func(tenant string) Subject {
		return Subject{TenantID: tenant, Tool: "dataset.read", Purpose: "support.triage"}
	}
	checker := PostgresChecker{DB: f.pg.app}
	gateway, err := NewGuard(f.gatewayPoller(t, f.dir))
	if err != nil {
		t.Fatal(err)
	}
	entries := func(step, tenant string) []KillRecord {
		t.Helper()
		snap, err := f.publisher.Publish(ctx, tenant)
		if err != nil {
			t.Fatalf("%s: publish %s: %v", step, tenant, err)
		}
		return snap.Entries
	}
	allowed := func(step string, tenantCtx context.Context, tenant string) {
		t.Helper()
		if d, err := checker.Check(tenantCtx, subject(tenant)); err != nil || d.Denied {
			t.Fatalf("%s: checker for %s = %+v %v, want allowed", step, tenant, d, err)
		}
		if err := gateway.Check(tenantCtx, subject(tenant)); err != nil {
			t.Fatalf("%s: gateway for %s = %v, want allowed", step, tenant, err)
		}
		if err := lcOnTx(t, f, tenantCtx, func(tx *sql.Tx) error { return AdmitTx(tenantCtx, tx, tenant) }); err != nil {
			t.Fatalf("%s: admission for %s = %v, want nil", step, tenant, err)
		}
	}
	suspended := func(step string, since time.Time) {
		t.Helper()
		want := LifecycleEntry(tenantA, since)
		type decided struct {
			d   Decision
			err error
		}
		onTx := lcOnTx(t, f, ctxA, func(tx *sql.Tx) decided {
			d, err := TxChecker{Tx: tx}.Check(ctxA, subject(tenantA))
			return decided{d, err}
		})
		own, ownErr := checker.Check(ctxA, subject(tenantA))
		for name, got := range map[string]decided{"checker": {own, ownErr}, "tx checker": onTx} {
			if got.err != nil || !got.d.Denied || !got.d.Suspended || got.d.Scope != ScopeTenant || got.d.KillID != want.ID {
				t.Fatalf("%s: %s = %+v %v, want suspended by %s", step, name, got.d, got.err, want.ID)
			}
		}
		var denied *DeniedError
		if err := gateway.Check(ctxA, subject(tenantA)); !errors.As(err, &denied) || denied.Reason != ReasonTenantSuspended || denied.KillID != want.ID {
			t.Fatalf("%s: gateway = %v, want tenant_suspended", step, err)
		}
		if err := lcOnTx(t, f, ctxA, func(tx *sql.Tx) error { return AdmitTx(ctxA, tx, tenantA) }); !errors.As(err, &denied) || denied.Reason != ReasonTenantSuspended ||
			denied.KillID != want.ID || denied.Scope != ScopeTenant {
			t.Fatalf("%s: admission = %v, want tenant_suspended", step, err)
		}
	}

	// 1. Both active: no entry anywhere. A tenant without a tenants row has none either.
	if got := entries("1", tenantA); len(got) != 0 {
		t.Fatalf("1: active tenant's snapshot = %+v", got)
	}
	const noRow = "01999999-0000-7000-8000-00000000000c"
	if got := entries("1", noRow); len(got) != 0 {
		t.Fatalf("1: snapshot of a tenant without a row = %+v", got)
	}
	time.Sleep(1100 * time.Millisecond) // past half the 2 s TTL: the gateway re-polls
	allowed("1", ctxA, tenantA)
	allowed("1", boundTo(t, noRow), noRow)

	// 2. A suspended: the signed entry, every reader refuses A, B is untouched.
	since := lcSetState(t, f, tenantA, "suspended", time.Now().Add(-time.Minute))
	got := entries("2", tenantA)
	if len(got) != 1 || got[0].ID != LifecycleEntryID(tenantA) || got[0].Scope != ScopeTenant || got[0].ScopeID != tenantA ||
		got[0].Reason != ReasonTenantSuspended || got[0].ActorPrincipalID != LifecyclePrincipal || !got[0].CreatedAt.Equal(since) {
		t.Fatalf("2: suspended tenant's snapshot = %+v", got)
	}
	time.Sleep(1100 * time.Millisecond)
	suspended("2", since)
	if got := entries("2", tenantB); len(got) != 0 {
		t.Fatalf("2: tenant B's snapshot = %+v", got)
	}
	allowed("2", ctxB, tenantB)
	if err := lcOnTx(t, f, ctxB, func(tx *sql.Tx) error { return AdmitTx(ctxB, tx, tenantA) }); !errors.Is(err, ErrGuardUnavailable) {
		t.Fatalf("2: admission of A on B's transaction = %v, want ErrGuardUnavailable", err)
	}

	// 3. The entry is no kill: no row, and the kill API neither acknowledges nor re-enables it.
	var rows int
	if err := f.pg.admin.QueryRow(`SELECT count(*) FROM kill_records WHERE id = $1`, LifecycleEntryID(tenantA)).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("3: kill_records rows of the entry = %d %v", rows, err)
	}
	r := recoveryAt{t: t, f: f, start: time.Now().UTC()}
	if err := r.ack(0, tenantA, "lc-ack-1", LifecycleEntryID(tenantA)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("3: acknowledge of the entry = %v, want ErrNotFound", err)
	}
	if err := r.reenable(0, tenantA, "lc-reenable-1", LifecycleEntry(tenantA, since)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("3: re-enable of the entry = %v, want ErrNotFound", err)
	}
	suspended("3", since)

	// 4. A resumed: the entry is gone everywhere.
	lcSetState(t, f, tenantA, "active", time.Now())
	if got := entries("4", tenantA); len(got) != 0 {
		t.Fatalf("4: resumed tenant's snapshot = %+v", got)
	}
	time.Sleep(1100 * time.Millisecond)
	allowed("4", ctxA, tenantA)

	// 5. A offboarding: refused again.
	since = lcSetState(t, f, tenantA, "offboarding", time.Now())
	if got := entries("5", tenantA); len(got) != 1 || got[0].ID != LifecycleEntryID(tenantA) {
		t.Fatalf("5: offboarding tenant's snapshot = %+v", got)
	}
	time.Sleep(1100 * time.Millisecond)
	suspended("5", since)

	// 6. A offboarded: still refused.
	since = lcSetState(t, f, tenantA, "offboarded", time.Now())
	if got := entries("6", tenantA); len(got) != 1 || got[0].ID != LifecycleEntryID(tenantA) {
		t.Fatalf("6: offboarded tenant's snapshot = %+v", got)
	}
	time.Sleep(1100 * time.Millisecond)
	suspended("6", since)

	// 7. A state read that fails (the bound transaction has ended): admission and the run start's checker
	// cannot decide.
	ended := lcBoundTx(t, f, ctxA)
	if err := ended.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := AdmitTx(ctxA, ended, tenantA); !errors.Is(err, ErrGuardUnavailable) || errors.Is(err, ErrKilled) {
		t.Fatalf("7: admission on an ended transaction = %v, want ErrGuardUnavailable", err)
	}
	if d, err := (TxChecker{Tx: ended}).Check(ctxA, subject(tenantA)); !errors.Is(err, ErrUnavailable) || d.Denied {
		t.Fatalf("7: tx checker on an ended transaction = %+v %v, want ErrUnavailable", d, err)
	}
}

// TestLifecycleAdmissionSerializesWithSuspend: the run start's TxChecker and AdmitTx hold the
// tenant row FOR SHARE until their transaction ends, so a suspend committed meanwhile waits for the start, and
// the next start sees it; control-api's other checker takes no lock.
func TestLifecycleAdmissionSerializesWithSuspend(t *testing.T) {
	f := newFabric(t, 2*time.Second)
	f.seedTenant(t, tenantA)
	ctxA := boundTo(t, tenantA)
	subject := Subject{TenantID: tenantA, Tool: "dataset.read", Purpose: "support.triage"}
	for _, tc := range []struct {
		name  string
		start func(tx *sql.Tx) error
		locks bool
	}{
		{"tx checker", func(tx *sql.Tx) error {
			d, err := TxChecker{Tx: tx}.Check(ctxA, subject)
			if err == nil && d.Denied {
				err = errors.New("denied")
			}
			return err
		}, true},
		{"admission", func(tx *sql.Tx) error { return AdmitTx(ctxA, tx, tenantA) }, true},
		{"checker", func(*sql.Tx) error {
			d, err := PostgresChecker{DB: f.pg.app}.Check(ctxA, subject)
			if err == nil && d.Denied {
				err = errors.New("denied")
			}
			return err
		}, false},
	} {
		lcSetState(t, f, tenantA, "active", time.Now())
		tx := lcBoundTx(t, f, ctxA)
		t.Cleanup(func() { _ = tx.Rollback() })
		if err := tc.start(tx); err != nil {
			t.Fatalf("%s: active start = %v", tc.name, err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := f.pg.admin.Exec(`UPDATE tenants SET state = 'suspended', state_changed_at = now() WHERE id = $1`, tenantA)
			done <- err
		}()
		select {
		case err := <-done:
			if tc.locks {
				t.Fatalf("%s: the suspend committed while the start's transaction was open (%v)", tc.name, err)
			}
		case <-time.After(500 * time.Millisecond):
			if !tc.locks {
				t.Fatalf("%s: the suspend waited on a checker that takes no lock", tc.name)
			}
		}
		if err := tx.Commit(); err != nil {
			t.Fatalf("%s: commit: %v", tc.name, err)
		}
		if tc.locks {
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("%s: suspend: %v", tc.name, err)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("%s: the suspend did not commit within 5 s of the start's commit", tc.name)
			}
		}
		if err := lcOnTx(t, f, ctxA, tc.start); err == nil {
			t.Fatalf("%s: a start after the suspend was admitted", tc.name)
		}
	}
}
