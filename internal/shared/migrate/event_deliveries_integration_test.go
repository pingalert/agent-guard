//go:build integration

package migrate

// governance 0044: event_delivery_fanout and event_deliveries. FORCE RLS and the
// application role's grants; a delivery's subscription in its own tenant; rows born pending and untried;
// one first delivery per subscription and event and one pending replay per original; a settled delivery
// final; nothing deleted.

import (
	"context"
	"testing"
	"time"
)

const (
	edTenantA = "01940000-0000-7000-8000-0000000044a1"
	edTenantB = "01940000-0000-7000-8000-0000000044b1"
	edSubA    = "01940000-0000-7000-8000-0000000044c1"
	edSubB    = "01940000-0000-7000-8000-0000000044c2"
	edOutbox  = "01940000-0000-7000-8000-0000000044d1"
	edOutbox2 = "01940000-0000-7000-8000-0000000044d2"
)

// TestEventDeliveriesMigration (F1, F3, F7, F10, F14).
func TestEventDeliveriesMigration(t *testing.T) {
	db := emptyDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r := Runner{DB: db}
	installFixture(t, r, func(m Migration) bool {
		return m.Module == "shared" || (m.Module == "governance" && m.Version <= 43)
	})
	if ledgerHas(ctx, t, db, "governance", 44) || !ledgerHas(ctx, t, db, "governance", 43) {
		t.Fatal("fixture is not at governance 43")
	}

	// 1. Up applies 0044.
	if err := r.Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}
	if !ledgerHas(ctx, t, db, "governance", 44) {
		t.Fatal("ledger lacks governance 44")
	}

	// 2. Row security and grants.
	for _, table := range []string{"event_deliveries", "event_delivery_fanout"} {
		var enabled, forced bool
		if err := db.QueryRowContext(ctx, `SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = $1`, table).
			Scan(&enabled, &forced); err != nil {
			t.Fatal(err)
		}
		if !enabled || !forced {
			t.Fatalf("%s rls %t forced %t", table, enabled, forced)
		}
	}
	for _, c := range []struct {
		query string
		want  bool
	}{
		{`SELECT has_table_privilege('tenancy_app', 'event_deliveries', 'SELECT')`, true},
		{`SELECT has_table_privilege('tenancy_app', 'event_deliveries', 'INSERT')`, true},
		{`SELECT has_table_privilege('tenancy_app', 'event_deliveries', 'DELETE')`, false},
		{`SELECT has_table_privilege('tenancy_app', 'event_delivery_fanout', 'INSERT')`, true},
		{`SELECT has_table_privilege('tenancy_app', 'event_delivery_fanout', 'UPDATE')`, false},
		{`SELECT has_table_privilege('tenancy_app', 'event_delivery_fanout', 'DELETE')`, false},
		{`SELECT has_column_privilege('tenancy_app', 'event_deliveries', 'state', 'UPDATE')`, true},
		{`SELECT has_column_privilege('tenancy_app', 'event_deliveries', 'available_at', 'UPDATE')`, true},
		{`SELECT has_column_privilege('tenancy_app', 'event_deliveries', 'subscription_id', 'UPDATE')`, false},
		{`SELECT has_column_privilege('tenancy_app', 'event_deliveries', 'outbox_id', 'UPDATE')`, false},
		{`SELECT has_column_privilege('tenancy_app', 'event_deliveries', 'replay_of', 'UPDATE')`, false},
	} {
		var got bool
		if err := db.QueryRowContext(ctx, c.query).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != c.want {
			t.Fatalf("%s = %t, want %t", c.query, got, c.want)
		}
	}

	// 3. A delivery's subscription is in its own tenant; rows are born pending and untried.
	for _, sub := range []struct{ id, tenant string }{{edSubA, edTenantA}, {edSubB, edTenantB}} {
		if _, err := db.ExecContext(ctx, `INSERT INTO event_subscriptions (id, tenant_id, event_types, endpoint, secret_ref, format, state,
			created_by, created_at) VALUES ($1, $2, '{platform.kill.engaged}', 'https://hooks.example.com/x', $3, 'cloudevents',
			'active', $1, now())`, sub.id, sub.tenant, "tenants/"+sub.tenant+"/event-subscriptions/hooks-signing"); err != nil {
			t.Fatal(err)
		}
	}
	// insert adds one delivery; a state other than pending is born settled.
	insert := func(tenant, sub, outbox, replayOf, state string, attempts int) error {
		_, err := db.ExecContext(ctx, `INSERT INTO event_deliveries (id, tenant_id, subscription_id, outbox_id, event_type, replay_of,
			state, attempts, settled_at) VALUES (uuidv7(), $1, $2, $3, 'platform.kill.engaged', nullif($4, '')::uuid, $5, $6,
			CASE WHEN $5 = 'pending' THEN NULL ELSE now() END)`, tenant, sub, outbox, replayOf, state, attempts)
		return err
	}
	if err := insert(edTenantA, edSubA, edOutbox, "", "pending", 0); err != nil {
		t.Fatalf("valid delivery refused: %v", err)
	}
	if got := sqlState(insert(edTenantA, edSubB, edOutbox2, "", "pending", 0)); got != "23503" {
		t.Fatalf("another tenant's subscription: SQLSTATE %q, want 23503", got)
	}
	if got := sqlState(insert(edTenantA, edSubA, edOutbox2, "", "delivered", 0)); got != "23514" {
		t.Fatalf("a delivery born delivered: SQLSTATE %q, want 23514", got)
	}
	if got := sqlState(insert(edTenantA, edSubA, edOutbox2, "", "pending", 1)); got != "23514" {
		t.Fatalf("a delivery born tried: SQLSTATE %q, want 23514", got)
	}
	if got := sqlState(insert(edTenantA, edSubA, edOutbox, "", "pending", 0)); got != "23505" {
		t.Fatalf("a second first delivery: SQLSTATE %q, want 23505", got)
	}
	var first string
	if err := db.QueryRowContext(ctx, `SELECT id::text FROM event_deliveries WHERE tenant_id = $1 AND replay_of IS NULL`, edTenantA).Scan(&first); err != nil {
		t.Fatal(err)
	}

	// 4. One pending replay per original.
	if err := insert(edTenantA, edSubA, edOutbox, first, "pending", 0); err != nil {
		t.Fatalf("a replay: %v", err)
	}
	if got := sqlState(insert(edTenantA, edSubA, edOutbox, first, "pending", 0)); got != "23505" {
		t.Fatalf("a second pending replay: SQLSTATE %q, want 23505", got)
	}
	if _, err := db.ExecContext(ctx, `UPDATE event_deliveries SET reason = 'smtp error 550' WHERE replay_of = $1`, first); sqlState(err) != "23514" {
		t.Fatalf("an open reason: %v", err)
	}

	// 5. A settled delivery is final; nothing is deleted.
	for _, step := range []struct{ name, stmt, code string }{
		{"identity edit", `UPDATE event_deliveries SET outbox_id = '` + edOutbox2 + `' WHERE id = $1`, "42501"},
		{"pending -> dead", `UPDATE event_deliveries SET state = 'dead', reason = 'receiver_rejected', attempts = 1, last_status = 400, settled_at = now() WHERE id = $1`, ""},
		{"dead -> pending", `UPDATE event_deliveries SET state = 'pending', settled_at = NULL WHERE id = $1`, "42501"},
		{"dead reason edit", `UPDATE event_deliveries SET reason = '' WHERE id = $1`, "42501"},
		{"delete", `DELETE FROM event_deliveries WHERE id = $1`, "42501"},
	} {
		_, err := db.ExecContext(ctx, step.stmt, first)
		if got := sqlState(err); got != step.code || (step.code == "" && err != nil) {
			t.Fatalf("%s: SQLSTATE %q (%v), want %q", step.name, got, err, step.code)
		}
	}
	if _, err := db.ExecContext(ctx, `TRUNCATE event_deliveries`); sqlState(err) != "42501" {
		t.Fatalf("truncate: %v", err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE event_deliveries SET state = 'delivered', settled_at = NULL WHERE replay_of IS NOT NULL`); sqlState(err) != "23514" {
		t.Fatalf("settled without settled_at: %v", err)
	}

	// 6. Fan-out marks are one per event.
	if _, err := db.ExecContext(ctx, `INSERT INTO event_delivery_fanout (tenant_id, outbox_id) VALUES ($1, $2)`, edTenantA, edOutbox); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO event_delivery_fanout (tenant_id, outbox_id) VALUES ($1, $2)`, edTenantA, edOutbox); sqlState(err) != "23505" {
		t.Fatalf("a second mark: %v", err)
	}

	// 7. As tenancy_app bound to B, A's rows are invisible and can be neither updated nor written.
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SET LOCAL ROLE tenancy_app`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.tenant_id', $1, true)`, edTenantB); err != nil {
		t.Fatal(err)
	}
	var seen int
	if err := tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM event_deliveries) + (SELECT count(*) FROM event_delivery_fanout)`).Scan(&seen); err != nil || seen != 0 {
		t.Fatalf("bound to B, A's rows visible: %d %v", seen, err)
	}
	res, err := tx.ExecContext(ctx, `UPDATE event_deliveries SET attempts = 1 WHERE tenant_id = $1`, edTenantA)
	if err != nil {
		t.Fatalf("bound to B, an update of A's rows: %v", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 0 {
		t.Fatalf("bound to B, an update of A's rows changed %d (%v)", n, err)
	}
	if _, err := tx.ExecContext(ctx, `SAVEPOINT s`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO event_delivery_fanout (tenant_id, outbox_id) VALUES ($1, $2)`, edTenantA, edOutbox2); sqlState(err) != "42501" {
		t.Fatalf("bound to B, a mark for A: %v", err)
	}
	if _, err := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT s`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO event_deliveries (id, tenant_id, subscription_id, outbox_id, event_type)
		VALUES (uuidv7(), $1, $2, $3, 'platform.kill.engaged')`, edTenantA, edSubA, edOutbox2); sqlState(err) != "23503" {
		t.Fatalf("bound to B, a delivery for A: %v, want SQLSTATE 23503 (A's subscription is not visible)", err)
	}
}
