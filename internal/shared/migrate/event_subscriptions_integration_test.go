//go:build integration

package migrate

// governance 0038: event_subscriptions. FORCE RLS and the application role's grants;
// the CHECKs that keep endpoints https and secret references in the row's tenant namespace; the guard that
// keeps rows retained and immutable but for active -> deleted; and the cap of 20 active rows per tenant,
// also under a race.

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"
)

const (
	esTenantA  = "01940000-0000-7000-8000-0000000038a1"
	esTenantB  = "01940000-0000-7000-8000-0000000038b1"
	esTenantC  = "01940000-0000-7000-8000-0000000038c1"
	esCreator  = "01940000-0000-7000-8000-0000000038d1"
	esEndpoint = "https://hooks.example.com/ent/events"
)

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

type esRow struct {
	tenant, state, secretRef, endpoint, types, format string
}

// esRef is the secret reference of name in tenant's namespace.
func esRef(tenant, name string) string { return "tenants/" + tenant + "/event-subscriptions/" + name }

// esInsert inserts one row with defaults (types {platform.kill.engaged}, format cloudevents, a fresh id, a
// constant creator, deleted_at set when the state is deleted).
func esInsert(ctx context.Context, db execer, r esRow) error {
	if r.state == "" {
		r.state = "active"
	}
	if r.secretRef == "" {
		r.secretRef = esRef(r.tenant, "hooks-signing")
	}
	if r.endpoint == "" {
		r.endpoint = esEndpoint
	}
	if r.types == "" {
		r.types = "{platform.kill.engaged}"
	}
	if r.format == "" {
		r.format = "cloudevents"
	}
	_, err := db.ExecContext(ctx, `INSERT INTO event_subscriptions (id, tenant_id, event_types, endpoint, secret_ref, format, state,
		created_by, created_at, deleted_at) VALUES (gen_random_uuid(), $1, $2::text[], $3, $4, $5, $6, $7, now(),
		CASE WHEN $6 = 'deleted' THEN now() END)`, r.tenant, r.types, r.endpoint, r.secretRef, r.format, r.state, esCreator)
	return err
}

func esActive(ctx context.Context, t *testing.T, db *sql.DB, tenant string) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM event_subscriptions WHERE tenant_id = $1 AND state = 'active'`, tenant).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestEventSubscriptionsMigration (F1, F5, F6, F8, F14).
func TestEventSubscriptionsMigration(t *testing.T) {
	db := emptyDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r := Runner{DB: db}
	installFixture(t, r, func(m Migration) bool {
		return m.Module == "shared" || (m.Module == "governance" && m.Version <= 37)
	})
	if ledgerHas(ctx, t, db, "governance", 38) || !ledgerHas(ctx, t, db, "governance", 37) {
		t.Fatal("fixture is not at governance 37")
	}

	// 1. Up applies 0038 once.
	if err := r.Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}
	if !ledgerHas(ctx, t, db, "governance", 38) {
		t.Fatal("ledger lacks governance 38")
	}
	var ledger, again int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM public.platform_migration_ledger`).Scan(&ledger); err != nil {
		t.Fatal(err)
	}
	if err := r.Up(ctx); err != nil {
		t.Fatalf("second up: %v", err)
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM public.platform_migration_ledger`).Scan(&again); err != nil {
		t.Fatal(err)
	}
	if again != ledger {
		t.Fatalf("second up changed the ledger: %d -> %d", ledger, again)
	}

	// 2. Row security and grants.
	var enabled, forced bool
	if err := db.QueryRowContext(ctx, `SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = 'event_subscriptions'`).
		Scan(&enabled, &forced); err != nil {
		t.Fatal(err)
	}
	if !enabled || !forced {
		t.Fatalf("event_subscriptions rls %t forced %t", enabled, forced)
	}
	for _, c := range []struct {
		query string
		want  bool
	}{
		{`SELECT has_table_privilege('tenancy_app', 'event_subscriptions', 'SELECT')`, true},
		{`SELECT has_table_privilege('tenancy_app', 'event_subscriptions', 'INSERT')`, true},
		{`SELECT has_table_privilege('tenancy_app', 'event_subscriptions', 'DELETE')`, false},
		{`SELECT has_column_privilege('tenancy_app', 'event_subscriptions', 'state', 'UPDATE')`, true},
		{`SELECT has_column_privilege('tenancy_app', 'event_subscriptions', 'deleted_at', 'UPDATE')`, true},
		{`SELECT has_column_privilege('tenancy_app', 'event_subscriptions', 'endpoint', 'UPDATE')`, false},
		{`SELECT has_column_privilege('tenancy_app', 'event_subscriptions', 'secret_ref', 'UPDATE')`, false},
		{`SELECT has_column_privilege('tenancy_app', 'event_subscriptions', 'event_types', 'UPDATE')`, false},
	} {
		var got bool
		if err := db.QueryRowContext(ctx, c.query).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != c.want {
			t.Fatalf("%s = %t, want %t", c.query, got, c.want)
		}
	}

	// 3. CHECKs and the admit trigger.
	if err := esInsert(ctx, db, esRow{tenant: esTenantA}); err != nil {
		t.Fatalf("valid row refused: %v", err)
	}
	var rowA string
	if err := db.QueryRowContext(ctx, `SELECT id::text FROM event_subscriptions WHERE tenant_id = $1`, esTenantA).Scan(&rowA); err != nil {
		t.Fatal(err)
	}
	for name, row := range map[string]esRow{
		"another tenant's prefix": {tenant: esTenantA, secretRef: esRef(esTenantB, "hooks-signing")},
		"a platform secret":       {tenant: esTenantA, secretRef: "database-url"},
		"a .. in the name":        {tenant: esTenantA, secretRef: esRef(esTenantA, "a..b")},
		"an http endpoint":        {tenant: esTenantA, endpoint: "http://hooks.example.com/x"},
		"a query":                 {tenant: esTenantA, endpoint: "https://hooks.example.com/x?a=1"},
		"no event types":          {tenant: esTenantA, types: "{}"},
		"format xml":              {tenant: esTenantA, format: "xml"},
		"born deleted":            {tenant: esTenantA, state: "deleted"},
	} {
		if got := sqlState(esInsert(ctx, db, row)); got != "23514" {
			t.Fatalf("%s: SQLSTATE %q, want 23514", name, got)
		}
	}

	// 4. Retained and immutable but for active -> deleted.
	for _, step := range []struct{ name, stmt, code string }{
		{"endpoint edit", `UPDATE event_subscriptions SET endpoint = 'https://other.example.com/x' WHERE id = $1`, "42501"},
		{"endpoint edit with the deletion", `UPDATE event_subscriptions SET state = 'deleted', deleted_at = now(),
			endpoint = 'https://other.example.com/x' WHERE id = $1`, "42501"},
		{"active -> deleted", `UPDATE event_subscriptions SET state = 'deleted', deleted_at = now() WHERE id = $1`, ""},
		{"deleted -> active", `UPDATE event_subscriptions SET state = 'active', deleted_at = NULL WHERE id = $1`, "42501"},
		{"delete", `DELETE FROM event_subscriptions WHERE id = $1`, "42501"},
	} {
		_, err := db.ExecContext(ctx, step.stmt, rowA)
		if got := sqlState(err); got != step.code || (step.code == "" && err != nil) {
			t.Fatalf("%s: SQLSTATE %q (%v), want %q", step.name, got, err, step.code)
		}
	}
	if _, err := db.ExecContext(ctx, `TRUNCATE event_subscriptions`); sqlState(err) != "42501" {
		t.Fatalf("truncate: %v", err)
	}
	var state, endpoint string
	if err := db.QueryRowContext(ctx, `SELECT state, endpoint FROM event_subscriptions WHERE id = $1`, rowA).Scan(&state, &endpoint); err != nil {
		t.Fatal(err)
	}
	if state != "deleted" || endpoint != esEndpoint {
		t.Fatalf("row after the refused edits: %s %s", state, endpoint)
	}

	// 5. The cap counts active rows only.
	for i := 0; i < 20; i++ {
		if err := esInsert(ctx, db, esRow{tenant: esTenantA, secretRef: esRef(esTenantA, fmt.Sprintf("s%d", i))}); err != nil {
			t.Fatalf("active row %d: %v", i+1, err)
		}
	}
	if got := sqlState(esInsert(ctx, db, esRow{tenant: esTenantA})); got != "54000" {
		t.Fatalf("21st active row: SQLSTATE %q, want 54000", got)
	}
	if _, err := db.ExecContext(ctx, `UPDATE event_subscriptions SET state = 'deleted', deleted_at = now()
		WHERE id = (SELECT id FROM event_subscriptions WHERE tenant_id = $1 AND state = 'active' LIMIT 1)`, esTenantA); err != nil {
		t.Fatal(err)
	}
	if err := esInsert(ctx, db, esRow{tenant: esTenantA}); err != nil {
		t.Fatalf("insert after a deletion: %v", err)
	}
	if err := esInsert(ctx, db, esRow{tenant: esTenantB}); err != nil {
		t.Fatalf("tenant B while A is full: %v", err)
	}
	if n := esActive(ctx, t, db, esTenantA); n != 20 {
		t.Fatalf("tenant A has %d active rows", n)
	}

	// 6. The cap holds under a race: the second admission waits on the first's lock.
	for i := 0; i < 19; i++ {
		if err := esInsert(ctx, db, esRow{tenant: esTenantC}); err != nil {
			t.Fatal(err)
		}
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	tx1, err := conn.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx1.Rollback()
	if err := esInsert(ctx, tx1, esRow{tenant: esTenantC}); err != nil {
		t.Fatalf("20th row: %v", err)
	}
	second := make(chan error, 1)
	go func() { second <- esInsert(ctx, db, esRow{tenant: esTenantC}) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var waiting int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND wait_event = 'advisory'`).
			Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the second admission never waited on the cap lock")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := tx1.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-second:
		if got := sqlState(err); got != "54000" {
			t.Fatalf("raced 21st row: SQLSTATE %q (%v), want 54000", got, err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the raced admission did not finish")
	}
	if n := esActive(ctx, t, db, esTenantC); n != 20 {
		t.Fatalf("tenant C has %d active rows, want 20", n)
	}
}
