//go:build integration

package migrate

// shared 0030: audit_stream_cursors. FORCE RLS and the application role's grants; a
// cursor born active, untried and at its start; the CHECKs on position, state, counts and the reason
// vocabulary; the identity columns fixed, the counts forward only, nothing deleted; down drops it all.

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/lib/pq"
)

const (
	scTenantA = "01940000-0000-7000-8000-0000000030a1"
	scTenantB = "01940000-0000-7000-8000-0000000030b1"
	scSubA    = "01940000-0000-7000-8000-0000000030c1"
	scSubB    = "01940000-0000-7000-8000-0000000030c2"
)

// TestAuditStreamCursorsMigration (M1 to M5).
func TestAuditStreamCursorsMigration(t *testing.T) {
	db := emptyDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r := Runner{DB: db}
	installFixture(t, r, func(m Migration) bool {
		return !(m.Module == "shared" && m.Version >= 30) && !(m.Module == "governance" && m.Version >= 54)
	})
	if ledgerHas(ctx, t, db, "shared", 30) || !ledgerHas(ctx, t, db, "shared", 29) {
		t.Fatal("fixture is not at shared 29")
	}

	// 1. Up applies 0030.
	if err := r.Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}
	if !ledgerHas(ctx, t, db, "shared", 30) {
		t.Fatal("ledger lacks shared 30")
	}

	// 2. Row security and grants.
	var enabled, forced bool
	if err := db.QueryRowContext(ctx, `SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = 'audit_stream_cursors'`).
		Scan(&enabled, &forced); err != nil || !enabled || !forced {
		t.Fatalf("rls %t forced %t: %v", enabled, forced, err)
	}
	for _, c := range []struct {
		query string
		want  bool
	}{
		{`SELECT has_table_privilege('tenancy_app', 'audit_stream_cursors', 'SELECT')`, true},
		{`SELECT has_table_privilege('tenancy_app', 'audit_stream_cursors', 'INSERT')`, true},
		{`SELECT has_table_privilege('tenancy_app', 'audit_stream_cursors', 'DELETE')`, false},
		{`SELECT has_table_privilege('tenancy_app', 'audit_stream_cursors', 'TRUNCATE')`, false},
		{`SELECT has_column_privilege('tenancy_app', 'audit_stream_cursors', 'cursor_sequence', 'UPDATE')`, true},
		{`SELECT has_column_privilege('tenancy_app', 'audit_stream_cursors', 'state', 'UPDATE')`, true},
		{`SELECT has_column_privilege('tenancy_app', 'audit_stream_cursors', 'halted_at', 'UPDATE')`, true},
		{`SELECT has_column_privilege('tenancy_app', 'audit_stream_cursors', 'tenant_id', 'UPDATE')`, false},
		{`SELECT has_column_privilege('tenancy_app', 'audit_stream_cursors', 'subscription_id', 'UPDATE')`, false},
		{`SELECT has_column_privilege('tenancy_app', 'audit_stream_cursors', 'start_sequence', 'UPDATE')`, false},
		{`SELECT has_column_privilege('tenancy_app', 'audit_stream_cursors', 'created_at', 'UPDATE')`, false},
		{`SELECT has_function_privilege('tenancy_app', 'audit_stream_cursors_guard()', 'EXECUTE')`, false},
	} {
		var got bool
		if err := db.QueryRowContext(ctx, c.query).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != c.want {
			t.Fatalf("%s = %t, want %t", c.query, got, c.want)
		}
	}

	// 3. As tenancy_app bound to A: a cursor is born active, untried and at its start whatever the insert
	// names; B's rows are neither visible nor writable.
	asApp := func(tenant string, fn func(*sql.Tx) error) error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err := tx.ExecContext(ctx, `SET LOCAL ROLE tenancy_app`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `SELECT set_config('app.tenant_id', $1, true)`, tenant); err != nil {
			return err
		}
		if err := fn(tx); err != nil {
			return err
		}
		return tx.Commit()
	}
	insert := func(tenant, sub string) error {
		return asApp(tenant, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO audit_stream_cursors (tenant_id, subscription_id, start_sequence, cursor_sequence,
				state, attempts, last_status, reason, batches_delivered, events_delivered, created_at, available_at, halted_at)
				VALUES ($1, $2, 7, 99, 'halted', 5, 503, 'receiver_unavailable', 3, 30, now() - interval '1 day',
				now() + interval '1 day', now())`, tenant, sub)
			return err
		})
	}
	if err := insert(scTenantA, scSubA); err != nil {
		t.Fatalf("insert as A: %v", err)
	}
	var (
		state, reason              string
		start, cursor, batches, ev int64
		attempts, status           int
		due, halted                bool
	)
	if err := db.QueryRowContext(ctx, `SELECT state, reason, start_sequence, cursor_sequence, batches_delivered, events_delivered, attempts,
		last_status, available_at <= now(), halted_at IS NOT NULL FROM audit_stream_cursors WHERE subscription_id = $1`, scSubA).
		Scan(&state, &reason, &start, &cursor, &batches, &ev, &attempts, &status, &due, &halted); err != nil {
		t.Fatal(err)
	}
	if state != "active" || reason != "" || start != 7 || cursor != 7 || batches != 0 || ev != 0 || attempts != 0 || status != 0 || !due || halted {
		t.Fatalf("admitted row: %s %q start %d cursor %d counts %d %d attempts %d status %d due %t halted %t",
			state, reason, start, cursor, batches, ev, attempts, status, due, halted)
	}
	if err := insert(scTenantA, scSubB); err != nil {
		t.Fatalf("second insert as A: %v", err)
	}
	if err := insert(scTenantB, scSubA); err != nil {
		t.Fatalf("insert as B: %v", err)
	}
	refused := func(what string, err error, code string) {
		t.Helper()
		var pqErr *pq.Error
		if !errors.As(err, &pqErr) || string(pqErr.Code) != code {
			t.Fatalf("%s = %v, want SQLSTATE %s", what, err, code)
		}
	}
	refused("A writes B's row", asApp(scTenantA, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO audit_stream_cursors (tenant_id, subscription_id, start_sequence, cursor_sequence)
			VALUES ($1, $2, 0, 0)`, scTenantB, scSubB)
		return err
	}), "42501")
	var seen int
	if err := asApp(scTenantA, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT count(*) FROM audit_stream_cursors`).Scan(&seen)
	}); err != nil || seen != 2 {
		t.Fatalf("A sees %d rows (%v), want its own 2", seen, err)
	}
	if err := asApp(scTenantA, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE audit_stream_cursors SET state = 'halted', halted_at = now() WHERE tenant_id = $1`, scTenantB)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 0 {
			return errors.New("A updated B's row")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 4. The CHECKs and the guard (on the superuser pool, which RLS does not bind).
	exec := func(q string, args ...any) error {
		_, err := db.ExecContext(ctx, q, args...)
		return err
	}
	where := ` WHERE tenant_id = '` + scTenantA + `' AND subscription_id = '` + scSubA + `'`
	if err := exec(`UPDATE audit_stream_cursors SET cursor_sequence = 50, batches_delivered = 1, events_delivered = 43` + where); err != nil {
		t.Fatalf("advance: %v", err)
	}
	if err := exec(`UPDATE audit_stream_cursors SET cursor_sequence = 20` + where); err != nil {
		t.Fatalf("rewind above the start: %v", err)
	}
	refused("cursor below start", exec(`UPDATE audit_stream_cursors SET cursor_sequence = 6`+where), "23514")
	refused("halted without halted_at", exec(`UPDATE audit_stream_cursors SET state = 'halted'`+where), "23514")
	refused("halted_at while active", exec(`UPDATE audit_stream_cursors SET halted_at = now()`+where), "23514")
	refused("unknown state", exec(`UPDATE audit_stream_cursors SET state = 'paused'`+where), "23514")
	refused("receiver text as reason", exec(`UPDATE audit_stream_cursors SET reason = 'HTTP 500 from receiver'`+where), "23514")
	refused("subscription_deleted reason", exec(`UPDATE audit_stream_cursors SET reason = 'subscription_deleted'`+where), "23514")
	refused("attempts over 100", exec(`UPDATE audit_stream_cursors SET attempts = 101`+where), "23514")
	refused("status over 599", exec(`UPDATE audit_stream_cursors SET last_status = 600`+where), "23514")
	if err := exec(`UPDATE audit_stream_cursors SET state = 'halted', halted_at = now(), reason = 'receiver_rejected', last_status = 400` + where); err != nil {
		t.Fatalf("halt: %v", err)
	}
	refused("start moved", exec(`UPDATE audit_stream_cursors SET start_sequence = 1`+where), "42501")
	refused("subscription moved", exec(`UPDATE audit_stream_cursors SET subscription_id = '`+scSubB+`'`+where), "42501")
	refused("created_at moved", exec(`UPDATE audit_stream_cursors SET created_at = now() - interval '1 year'`+where), "42501")
	refused("batches backwards", exec(`UPDATE audit_stream_cursors SET batches_delivered = 0`+where), "42501")
	refused("events backwards", exec(`UPDATE audit_stream_cursors SET events_delivered = 0`+where), "42501")
	refused("delete", exec(`DELETE FROM audit_stream_cursors`+where), "42501")
	refused("truncate", exec(`TRUNCATE audit_stream_cursors`), "42501")

	// 5. Down drops the table and both functions; up brings them back empty.
	down, err := EmbeddedSQL("0030_audit_stream_cursors.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	if err := exec(string(down)); err != nil {
		t.Fatalf("down: %v", err)
	}
	var left int
	if err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM pg_class WHERE relname = 'audit_stream_cursors')
		+ (SELECT count(*) FROM pg_proc WHERE proname IN ('audit_stream_cursors_admit', 'audit_stream_cursors_guard'))`).Scan(&left); err != nil || left != 0 {
		t.Fatalf("after down %d objects remain (%v)", left, err)
	}
	up, err := EmbeddedSQL("0030_audit_stream_cursors.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	if err := exec(string(up)); err != nil {
		t.Fatalf("up again: %v", err)
	}
	var rows int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_stream_cursors`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("rows after up again = %d (%v)", rows, err)
	}
}
