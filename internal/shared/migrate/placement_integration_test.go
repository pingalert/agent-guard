//go:build integration

package migrate

// (NT4) migrate integration tests (test-only companion): governance
// 0014_hybrid_work_production (ledger guard, item expires_at and descriptor cap), applied by the
// real runner over PostgreSQL 18.6.

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"
)

const (
	plTenant  = "01990000-0000-7000-8000-0000000000a1"
	plTenantB = "01990000-0000-7000-8000-0000000000a2"
)

func placementDB(t *testing.T) *sql.DB {
	t.Helper()
	db := emptyDB(t)
	if err := (Runner{DB: db, LockTimeout: 30 * time.Second}).Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	var governance int
	if err := db.QueryRow(`SELECT coalesce(max(version) FILTER (WHERE module = 'governance'), 0)
		FROM platform_migration_ledger`).Scan(&governance); err != nil {
		t.Fatal(err)
	}
	if governance < 14 {
		t.Fatalf("runner applied governance %d, want >= 14", governance)
	}
	return db
}

// TestHybridWorkProductionMigration: governance 0014's ledger moves only enqueued -> expired
// (nothing else changes, nothing is deleted) and is RLS-forced with SELECT/INSERT/UPDATE(state)
// grants; existing work items never expire (expires_at 'infinity'); a descriptor must be an
// object of at most 64 KiB.
func TestHybridWorkProductionMigration(t *testing.T) {
	db := placementDB(t)
	exec := func(q string, args ...any) error { _, err := db.Exec(q, args...); return err }
	if err := exec(`INSERT INTO hybrid_dataplanes (tenant_id, dataplane_id, display_name, state, created_at) VALUES ($1, 'edge-eu-1', 'Edge', 'active', now())`, plTenant); err != nil {
		t.Fatal(err)
	}
	item := "01990000-0000-7000-8000-0000000000e1"
	if err := exec(`INSERT INTO hybrid_work_items (tenant_id, id, dataplane_id, capability, environment, issued_at) VALUES ($1, $2, 'edge-eu-1', 'crm.contacts.lookup', 'hybrid-dp', now())`, plTenant, item); err != nil {
		t.Fatal(err)
	}
	var infinite bool
	if err := db.QueryRow(`SELECT expires_at = 'infinity' AND descriptor IS NULL FROM hybrid_work_items WHERE id = $1`, item).Scan(&infinite); err != nil || !infinite {
		t.Fatalf("existing item expires: %v", err)
	}
	big := `{"k":"` + strings.Repeat("x", 70000) + `"}`
	for name, d := range map[string]string{"array": `[]`, "oversized": big} {
		if err := exec(`UPDATE hybrid_work_items SET descriptor = $2::jsonb WHERE id = $1`, item, d); err == nil {
			t.Fatalf("%s descriptor accepted", name)
		}
	}
	source := "01990000-0000-7000-8000-0000000000f1"
	if err := exec(`INSERT INTO hybrid_work_production (tenant_id, source_kind, source_id, dataplane_id, item_count, state, lease_until, created_at)
		VALUES ($1, 'eval_run', $2, 'edge-eu-1', 3, 'enqueued', now() + interval '1 hour', now())`, plTenant, source); err != nil {
		t.Fatal(err)
	}
	if err := exec(`INSERT INTO hybrid_work_production (tenant_id, source_kind, source_id, dataplane_id, item_count, state, lease_until, created_at)
		VALUES ($1, 'eval_run', $2, 'edge-eu-1', 4, 'enqueued', now() + interval '1 hour', now())`, plTenant, source); err == nil {
		t.Fatal("second ledger row for one source accepted")
	}
	for name, q := range map[string]string{
		"count changed":     `UPDATE hybrid_work_production SET state = 'expired', item_count = 9 WHERE source_id = $1`,
		"dataplane changed": `UPDATE hybrid_work_production SET dataplane_id = 'edge-us-1' WHERE source_id = $1`,
		"deleted":           `DELETE FROM hybrid_work_production WHERE source_id = $1`,
		"unknown state":     `UPDATE hybrid_work_production SET state = 'done' WHERE source_id = $1`,
	} {
		if err := exec(q, source); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	// the tenant policy, as tenancy_app bound to another tenant: tenant A's row is
	// invisible, cannot be inserted for tenant A, and cannot be updated.
	asTenantB := func(fn func(*sql.Tx) error) error {
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if _, err := tx.Exec(`SET LOCAL ROLE tenancy_app`); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(`SELECT set_config('app.tenant_id', $1, true)`, plTenantB); err != nil {
			t.Fatal(err)
		}
		return fn(tx)
	}
	if err := asTenantB(func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM hybrid_work_production`).Scan(&n); err != nil {
			return err
		}
		if n != 0 {
			t.Fatalf("tenant B sees %d ledger rows of tenant A", n)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := asTenantB(func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO hybrid_work_production (tenant_id, source_kind, source_id, dataplane_id, item_count, state, lease_until, created_at)
			VALUES ($1, 'eval_run', '01990000-0000-7000-8000-0000000000f2', 'edge-eu-1', 3, 'enqueued', now() + interval '1 hour', now())`, plTenant)
		return err
	}); err == nil {
		t.Fatal("tenant B inserted a tenant-A ledger row")
	}
	if err := asTenantB(func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE hybrid_work_production SET state = 'expired' WHERE source_id = $1`, source)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 0 {
			t.Fatalf("tenant B updated %d tenant-A ledger rows", n)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := exec(`UPDATE hybrid_work_production SET state = 'expired' WHERE source_id = $1`, source); err != nil {
		t.Fatalf("enqueued -> expired refused: %v", err)
	}
	if err := exec(`UPDATE hybrid_work_production SET state = 'enqueued' WHERE source_id = $1`, source); err == nil {
		t.Fatal("expired -> enqueued accepted")
	}
	var forced bool
	if err := db.QueryRow(`SELECT relforcerowsecurity FROM pg_class WHERE relname = 'hybrid_work_production'`).Scan(&forced); err != nil || !forced {
		t.Fatalf("RLS not forced: %v", err)
	}
	var privs string
	if err := db.QueryRow(`SELECT string_agg(privilege_type, ',' ORDER BY privilege_type) FROM information_schema.role_table_grants
		WHERE table_name = 'hybrid_work_production' AND grantee = 'tenancy_app'`).Scan(&privs); err != nil || privs != "INSERT,SELECT" {
		t.Fatalf("table grants %q %v", privs, err)
	}
	var cols string
	if err := db.QueryRow(`SELECT string_agg(column_name, ',' ORDER BY column_name) FROM information_schema.column_privileges
		WHERE table_name = 'hybrid_work_production' AND grantee = 'tenancy_app' AND privilege_type = 'UPDATE'`).Scan(&cols); err != nil || cols != "state" {
		t.Fatalf("update grants %q %v", cols, err)
	}
}
