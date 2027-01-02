//go:build integration

package migrate

// Console P0-5, shared 0033: setup_state. FORCE RLS and its policy; the application role's grants (SELECT,
// INSERT, UPDATE of four columns; no DELETE or TRUNCATE); the CHECKs; a row starts open, changes while open and is
// frozen once finished, for every role; no delete or truncate; role_mappings_setup_guard refuses a source 'setup'
// revision once the tenant's setup is finished; down drops it all.

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"
)

const (
	ssTenantA = "01940000-0000-7000-8000-0000000033a1"
	ssTenantB = "01940000-0000-7000-8000-0000000033a2"
	ssAdmin   = "01940000-0000-7000-8000-0000000033a3"
	ssTenantC = "01940000-0000-7000-8000-0000000033a4"
	ssChange  = "01940000-0000-7000-8000-0000000033a5"
)

// TestSetupStateMigration (Review Focus 3).
func TestSetupStateMigration(t *testing.T) {
	db := emptyDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	r := Runner{DB: db}
	installFixture(t, r, func(m Migration) bool { return !(m.Module == "shared" && m.Version >= 33) })
	if ledgerHas(ctx, t, db, "shared", 33) || !ledgerHas(ctx, t, db, "shared", 32) {
		t.Fatal("fixture is not at shared 32")
	}
	if err := r.Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}
	if !ledgerHas(ctx, t, db, "shared", 33) {
		t.Fatal("ledger lacks shared 33")
	}

	// 1. Row security, forced, with the tenant policy.
	var enabled, forced bool
	var policy string
	if err := db.QueryRowContext(ctx, `SELECT c.relrowsecurity, c.relforcerowsecurity, p.qual FROM pg_class c
		JOIN pg_policies p ON p.tablename = c.relname AND p.policyname = 'setup_state_tenant_isolation' WHERE c.relname = 'setup_state'`).
		Scan(&enabled, &forced, &policy); err != nil {
		t.Fatal(err)
	}
	if !enabled || !forced || !strings.Contains(policy, "app.tenant_id") {
		t.Fatalf("setup_state rls %t forced %t policy %q", enabled, forced, policy)
	}

	// 2. Grants.
	for q, want := range map[string]bool{
		`SELECT has_table_privilege('tenancy_app', 'setup_state', 'SELECT')`:                 true,
		`SELECT has_table_privilege('tenancy_app', 'setup_state', 'INSERT')`:                 true,
		`SELECT has_table_privilege('tenancy_app', 'setup_state', 'DELETE')`:                 false,
		`SELECT has_table_privilege('tenancy_app', 'setup_state', 'TRUNCATE')`:               false,
		`SELECT has_column_privilege('tenancy_app', 'setup_state', 'steps', 'UPDATE')`:       true,
		`SELECT has_column_privilege('tenancy_app', 'setup_state', 'finished_at', 'UPDATE')`: true,
		`SELECT has_column_privilege('tenancy_app', 'setup_state', 'finished_by', 'UPDATE')`: true,
		`SELECT has_column_privilege('tenancy_app', 'setup_state', 'updated_at', 'UPDATE')`:  true,
		`SELECT has_column_privilege('tenancy_app', 'setup_state', 'tenant_id', 'UPDATE')`:   false,
		`SELECT has_table_privilege('public', 'setup_state', 'SELECT')`:                      false,
		`SELECT has_function_privilege('tenancy_app', 'setup_state_guard()', 'EXECUTE')`:     false,
		`SELECT has_function_privilege('public', 'role_mappings_setup_guard()', 'EXECUTE')`:  false,
	} {
		var got bool
		if err := db.QueryRowContext(ctx, q).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("%s = %t, want %t", q, got, want)
		}
	}

	exec := func(q string, args ...any) error {
		_, err := db.ExecContext(ctx, q, args...)
		return err
	}
	refused := func(what string, err error, code string) {
		t.Helper()
		if got := rbCode(err); got != code {
			t.Fatalf("%s = %v, want SQLSTATE %s", what, err, code)
		}
	}

	// 3. CHECKs and the open start.
	insert := `INSERT INTO setup_state (tenant_id, steps, finished_at, finished_by) VALUES ($1, $2::jsonb, $3, $4)`
	refused("array steps", exec(insert, ssTenantA, `[]`, nil, nil), "23514")
	refused("steps over 4096 bytes", exec(insert, ssTenantA, `{"x":"`+strings.Repeat("y", 4096)+`"}`, nil, nil), "23514")
	// setup_state_guard (BEFORE INSERT) runs before the CHECKs, so the half-finished CHECK is reached with
	// finished_at NULL here, and below by an UPDATE of an open row.
	refused("half finished (finished_by only)", exec(insert, ssTenantA, `{}`, nil, ssAdmin), "23514")
	refused("born finished", exec(insert, ssTenantA, `{}`, time.Now(), ssAdmin), "42501")
	if err := exec(insert, ssTenantA, `{"identity":{"status":"pending"}}`, nil, nil); err != nil {
		t.Fatalf("open insert: %v", err)
	}
	refused("half finished (finished_at only)", exec(`UPDATE setup_state SET finished_at = now() WHERE tenant_id = $1`, ssTenantA), "23514")

	// 4. Tenant isolation as tenancy_app; the application writes its own tenant's row.
	if err := rbApp(t, db, ssTenantB, func(ctx context.Context, tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM setup_state`).Scan(&n); err != nil || n != 0 {
			t.Fatalf("tenant B sees %d rows (%v)", n, err)
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO setup_state (tenant_id, steps) VALUES ($1, '{}') ON CONFLICT (tenant_id) DO NOTHING`, ssTenantB)
		return err
	}); err != nil {
		t.Fatalf("tenant B insert: %v", err)
	}
	if err := rbApp(t, db, ssTenantB, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO setup_state (tenant_id, steps) VALUES ($1, '{}')`, ssTenantA)
		return err
	}); rbCode(err) != "42501" {
		t.Fatalf("tenant B writes tenant A's row: %v, want 42501", err)
	}
	// Bound to B, an UPDATE naming A's row touches nothing, and A stays open.
	var touched int64
	if err := rbApp(t, db, ssTenantB, func(ctx context.Context, tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE setup_state SET finished_at = now(), finished_by = $2 WHERE tenant_id = $1`, ssTenantA, ssAdmin)
		if err != nil {
			return err
		}
		touched, err = res.RowsAffected()
		return err
	}); err != nil || touched != 0 {
		t.Fatalf("tenant B finished tenant A's setup: %d rows (%v)", touched, err)
	}
	var stillOpen bool
	if err := db.QueryRowContext(ctx, `SELECT finished_at IS NULL FROM setup_state WHERE tenant_id = $1`, ssTenantA).Scan(&stillOpen); err != nil || !stillOpen {
		t.Fatalf("tenant A open after tenant B's update: %v (%v)", stillOpen, err)
	}

	// 5. The guard, for the superuser too: open rows change; a finished row never does; no row is removed.
	if err := exec(`UPDATE setup_state SET steps = '{"identity":{"status":"done"}}' WHERE tenant_id = $1`, ssTenantA); err != nil {
		t.Fatalf("update an open row: %v", err)
	}
	refused("move a row to another tenant", exec(`UPDATE setup_state SET tenant_id = $2 WHERE tenant_id = $1`, ssTenantA, ssTenantB), "42501")

	// A setup revision passes while the setup is open.
	rmIns := `INSERT INTO role_mappings (tenant_id, revision, document, digest, source, change_id, created_by) VALUES ($1, $2, '{"groups":{}}', $3, $4, $5::uuid, $6::uuid)`
	if err := exec(rmIns, ssTenantA, 1, rmDigest, "seed", nil, nil); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if err := exec(rmIns, ssTenantA, 2, rmDigest, "setup", nil, ssAdmin); err != nil {
		t.Fatalf("setup revision while open: %v", err)
	}
	if err := exec(`UPDATE setup_state SET finished_at = now(), finished_by = $2 WHERE tenant_id = $1`, ssTenantA, ssAdmin); err != nil {
		t.Fatalf("finish: %v", err)
	}
	for name, q := range map[string]string{
		"reopen":       `UPDATE setup_state SET finished_at = NULL, finished_by = NULL WHERE tenant_id = $1`,
		"change steps": `UPDATE setup_state SET steps = '{}' WHERE tenant_id = $1`,
		"touch":        `UPDATE setup_state SET updated_at = now() WHERE tenant_id = $1`,
		"delete":       `DELETE FROM setup_state WHERE tenant_id = $1`,
	} {
		refused(name, exec(q, ssTenantA), "42501")
	}
	refused("truncate", exec(`TRUNCATE setup_state`), "42501")

	// 6. role_mappings_setup_guard: no setup revision once finished (other sources are governance 0054's guard's to judge and
	// are not exercised here); an open tenant's setup revision lands.
	refused("setup revision after finish", exec(rmIns, ssTenantA, 3, rmDigest, "setup", nil, ssAdmin), "42501")
	if err := exec(rmIns, ssTenantB, 1, rmDigest, "seed", nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := exec(`DELETE FROM setup_state WHERE tenant_id = $1`, ssTenantB); rbCode(err) != "42501" {
		t.Fatalf("delete an open row: %v, want 42501", err)
	}
	if err := exec(rmIns, ssTenantB, 2, rmDigest, "setup", nil, ssAdmin); err != nil {
		t.Fatalf("setup revision for an open tenant: %v", err)
	}
	// Once maker-checker changed a tenant's mapping (a change_request revision), no setup revision lands, even
	// with setup open (tenant C never wrote setup). The fixture row skips 0031's and governance 0054's triggers
	// (session_replication_role replica, superuser); the CHECKs still apply.
	if err := exec(rmIns, ssTenantC, 1, rmDigest, "seed", nil, nil); err != nil {
		t.Fatal(err)
	}
	fixtureTx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixtureTx.ExecContext(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
		t.Fatal(err)
	}
	if _, err := fixtureTx.ExecContext(ctx, rmIns, ssTenantC, 2, rmDigest, "change_request", ssChange, ssAdmin); err != nil {
		t.Fatalf("change_request fixture: %v", err)
	}
	if err := fixtureTx.Commit(); err != nil {
		t.Fatal(err)
	}
	refused("setup revision after a change request", exec(rmIns, ssTenantC, 3, rmDigest, "setup", nil, ssAdmin), "42501")
	var trig string
	if err := db.QueryRowContext(ctx, `SELECT tgname FROM pg_trigger WHERE tgrelid = 'role_mappings'::regclass AND tgname = 'role_mappings_setup_guard' AND tgenabled = 'O'`).Scan(&trig); err != nil {
		t.Fatalf("role_mappings_setup_guard: %v", err)
	}

	// 7. Down drops the table, both functions and the trigger; up again.
	var down []byte
	down, err = EmbeddedSQL("0033_setup_state.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	if err := exec(string(down)); err != nil {
		t.Fatalf("down: %v", err)
	}
	var left int
	if err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM pg_class WHERE relname = 'setup_state')
		+ (SELECT count(*) FROM pg_proc WHERE proname IN ('setup_state_guard', 'role_mappings_setup_guard'))
		+ (SELECT count(*) FROM pg_trigger WHERE tgname = 'role_mappings_setup_guard')`).Scan(&left); err != nil || left != 0 {
		t.Fatalf("after down %d objects remain (%v)", left, err)
	}
	up, err := EmbeddedSQL("0033_setup_state.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	if err := exec(string(up)); err != nil {
		t.Fatalf("up again: %v", err)
	}
}
