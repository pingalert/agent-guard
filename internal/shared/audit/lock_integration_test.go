//go:build integration

package audit

import (
	"errors"
	"reflect"
	"testing"

	"github.com/lib/pq"
)

// AppendTx tells a LockObserver about the tenant's hash-chain lock: Waiting before the
// request and Acquired after it, once per AppendTx, with the request's error when the lock was not
// taken. The lock stays per tenant and is still taken before the head lookup.

type recordingObserver struct{ calls []string }

func (o *recordingObserver) Waiting() { o.calls = append(o.calls, "waiting") }

func (o *recordingObserver) Acquired(err error) {
	if err != nil {
		o.calls = append(o.calls, "refused")
		return
	}
	o.calls = append(o.calls, "acquired")
}

func probe() Event {
	return Event{Actor: "test", Action: "lock.probe", Resource: "org", Outcome: "allowed"}
}

func TestAppendTxReportsTheChainLock(t *testing.T) {
	_, app := auditDB(t)

	// Uncontended: one wait, then the lock.
	obs := &recordingObserver{}
	ctx, tx := scoped(t, app, tenantOne)
	if _, err := (AuditWriter{}).AppendTx(WithLockObserver(ctx, obs), tx, probe()); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"waiting", "acquired"}; !reflect.DeepEqual(obs.calls, want) {
		t.Fatalf("uncontended calls = %v, want %v", obs.calls, want)
	}

	// Another transaction holds tenant one's chain lock.
	holderCtx, holder := scoped(t, app, tenantOne)
	if _, err := holder.ExecContext(holderCtx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", tenantOne); err != nil {
		t.Fatal(err)
	}

	// Tenant one past the lock timeout: refused with 55P03, the observer told, nothing written.
	obs = &recordingObserver{}
	ctx, tx = scoped(t, app, tenantOne)
	if _, err := tx.ExecContext(ctx, "SELECT set_config('lock_timeout', '200ms', true)"); err != nil {
		t.Fatal(err)
	}
	_, err := (AuditWriter{}).AppendTx(WithLockObserver(ctx, obs), tx, probe())
	var pqErr *pq.Error
	if !errors.As(err, &pqErr) || pqErr.Code != "55P03" {
		t.Fatalf("append under a held chain lock = %v, want lock_not_available (55P03)", err)
	}
	if want := []string{"waiting", "refused"}; !reflect.DeepEqual(obs.calls, want) {
		t.Fatalf("refused calls = %v, want %v", obs.calls, want)
	}

	// Tenant two is not serialised behind tenant one: its lock is its own.
	obs = &recordingObserver{}
	ctx, tx = scoped(t, app, tenantTwo)
	if _, err = tx.ExecContext(ctx, "SELECT set_config('lock_timeout', '200ms', true)"); err != nil {
		t.Fatal(err)
	}
	if _, err = (AuditWriter{}).AppendTx(WithLockObserver(ctx, obs), tx, probe()); err != nil {
		t.Fatalf("tenant two waited on tenant one's lock: %v", err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"waiting", "acquired"}; !reflect.DeepEqual(obs.calls, want) {
		t.Fatalf("tenant two calls = %v, want %v", obs.calls, want)
	}
	if err = holder.Rollback(); err != nil {
		t.Fatal(err)
	}

	// Tenant one's chain holds only its committed row.
	ctx, tx = scoped(t, app, tenantOne)
	var n int
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM audit_events WHERE action = 'lock.probe'").Scan(&n); err != nil || n != 1 {
		t.Fatalf("tenant one probe rows = %d (%v), want 1", n, err)
	}
}
