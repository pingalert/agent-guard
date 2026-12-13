//go:build integration

package migrate

// governance 0050: shadow_connectors. FORCE RLS and the application role's grants; the CHECKs that
// keep the kind http_inventory, the settings one https endpoint and the credential reference in the row's tenant
// namespace; the admit trigger (born live, at most 50 live rows per tenant); the guard that keeps rows retained, the
// kind, settings, reference and creation immutable, and a deleted row frozen; and the down and up scripts.

import (
	"context"
	"database/sql"
	"testing"
	"time"
)

const (
	shcTenantA  = "01970000-0000-7000-8000-0000000050a1"
	shcTenantB  = "01970000-0000-7000-8000-0000000050b1"
	shcCreator  = "01970000-0000-7000-8000-0000000050c1"
	shcEndpoint = `{"endpoint":"https://saas-inventory.example.com/v1/inventory/saas_agents"}`
)

type shcRow struct {
	tenant, kind, name, config, authRef string
	disabled, deleted                   bool
}

// shcRef is the credential reference of name in tenant's namespace.
func shcRef(tenant, name string) string { return "tenants/" + tenant + "/shadow-connectors/" + name }

// shcInsert inserts one row with defaults (http_inventory, a name, the endpoint, the tenant's inventory-feed reference,
// enabled unless disabled, deleted_at set when deleted) and returns its id.
func shcInsert(ctx context.Context, db *sql.DB, r shcRow) (string, error) {
	if r.kind == "" {
		r.kind = "http_inventory"
	}
	if r.name == "" {
		r.name = "Sales copilots"
	}
	if r.config == "" {
		r.config = shcEndpoint
	}
	if r.authRef == "" {
		r.authRef = shcRef(r.tenant, "inventory-feed")
	}
	var id string
	err := db.QueryRowContext(ctx, `INSERT INTO shadow_connectors (id, tenant_id, kind, name, enabled, config, auth_ref,
		created_by, created_at, updated_by, updated_at, deleted_at) VALUES (gen_random_uuid(), $1, $2::agp_shadow_kind, $3, $4,
		$5::jsonb, $6, $7, now(), $7, now(), CASE WHEN $8 THEN now() END) RETURNING id::text`,
		r.tenant, r.kind, r.name, !r.disabled, r.config, r.authRef, shcCreator, r.deleted).Scan(&id)
	return id, err
}

// TestShadowConnectorsMigration: governance 49 to 50; row security, grants, CHECKs, the admit trigger and its cap,
// the guard; down and up as raw SQL.
func TestShadowConnectorsMigration(t *testing.T) {
	db := emptyDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r := Runner{DB: db}
	installFixture(t, r, func(m Migration) bool {
		return m.Module == "shared" || (m.Module == "governance" && m.Version <= 49)
	})
	if ledgerHas(ctx, t, db, "governance", 50) || !ledgerHas(ctx, t, db, "governance", 49) {
		t.Fatal("fixture is not at governance 49")
	}

	// 1. Up applies 0050 once.
	if err := r.Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}
	if !ledgerHas(ctx, t, db, "governance", 50) {
		t.Fatal("ledger lacks governance 50")
	}

	// 2. Row security and grants: the application role reads, inserts and changes only the mutable columns.
	var enabled, forced bool
	if err := db.QueryRowContext(ctx, `SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = 'shadow_connectors'`).
		Scan(&enabled, &forced); err != nil {
		t.Fatal(err)
	}
	if !enabled || !forced {
		t.Fatalf("shadow_connectors rls %t forced %t", enabled, forced)
	}
	for _, c := range []struct {
		query string
		want  bool
	}{
		{`SELECT has_table_privilege('tenancy_app', 'shadow_connectors', 'SELECT')`, true},
		{`SELECT has_table_privilege('tenancy_app', 'shadow_connectors', 'INSERT')`, true},
		{`SELECT has_table_privilege('tenancy_app', 'shadow_connectors', 'DELETE')`, false},
		{`SELECT has_table_privilege('tenancy_app', 'shadow_connectors', 'TRUNCATE')`, false},
		{`SELECT has_column_privilege('tenancy_app', 'shadow_connectors', 'name', 'UPDATE')`, true},
		{`SELECT has_column_privilege('tenancy_app', 'shadow_connectors', 'enabled', 'UPDATE')`, true},
		{`SELECT has_column_privilege('tenancy_app', 'shadow_connectors', 'deleted_at', 'UPDATE')`, true},
		{`SELECT has_column_privilege('tenancy_app', 'shadow_connectors', 'kind', 'UPDATE')`, false},
		{`SELECT has_column_privilege('tenancy_app', 'shadow_connectors', 'config', 'UPDATE')`, false},
		{`SELECT has_column_privilege('tenancy_app', 'shadow_connectors', 'auth_ref', 'UPDATE')`, false},
		{`SELECT has_column_privilege('tenancy_app', 'shadow_connectors', 'tenant_id', 'UPDATE')`, false},
		{`SELECT has_column_privilege('tenancy_app', 'shadow_connectors', 'created_by', 'UPDATE')`, false},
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
	rowA, err := shcInsert(ctx, db, shcRow{tenant: shcTenantA})
	if err != nil {
		t.Fatalf("valid row refused: %v", err)
	}
	for name, row := range map[string]shcRow{
		"another tenant's reference":  {tenant: shcTenantA, authRef: shcRef(shcTenantB, "inventory-feed")},
		"another namespace":           {tenant: shcTenantA, authRef: "tenants/" + shcTenantA + "/event-subscriptions/inventory-feed"},
		"a platform secret":           {tenant: shcTenantA, authRef: "database-url"},
		"a .. in the name":            {tenant: shcTenantA, authRef: shcRef(shcTenantA, "a..b")},
		"kind cloud_agent":            {tenant: shcTenantA, kind: "cloud_agent"},
		"an http endpoint":            {tenant: shcTenantA, config: `{"endpoint":"http://saas-inventory.example.com/a"}`},
		"an endpoint with a query":    {tenant: shcTenantA, config: `{"endpoint":"https://saas-inventory.example.com/a?page=1"}`},
		"a second settings key":       {tenant: shcTenantA, config: `{"endpoint":"https://saas-inventory.example.com/a","auth":"x"}`},
		"no endpoint":                 {tenant: shcTenantA, config: `{}`},
		"an endpoint that is no text": {tenant: shcTenantA, config: `{"endpoint":["https://saas-inventory.example.com/a"]}`},
		"a control character":         {tenant: shcTenantA, name: "Sales\ncopilots"},
		"born deleted":                {tenant: shcTenantA, disabled: true, deleted: true},
		"deleted and enabled":         {tenant: shcTenantA, deleted: true},
	} {
		if _, err := shcInsert(ctx, db, row); sqlState(err) != "23514" {
			t.Fatalf("%s: SQLSTATE %q (%v), want 23514", name, sqlState(err), err)
		}
	}

	// 4. Retained; kind, settings, reference and creation immutable; a deleted row frozen.
	for _, step := range []struct{ name, stmt, code string }{
		{"settings edit", `UPDATE shadow_connectors SET config = '{"endpoint":"https://other.example.com/a"}' WHERE id = $1`, "42501"},
		{"reference edit", `UPDATE shadow_connectors SET auth_ref = 'tenants/` + shcTenantA + `/shadow-connectors/other-feed' WHERE id = $1`, "42501"},
		{"creator edit", `UPDATE shadow_connectors SET created_by = updated_by, created_at = created_at - interval '1 day' WHERE id = $1`, "42501"},
		{"rename and disable", `UPDATE shadow_connectors SET name = 'Sales agents', enabled = false, updated_at = now() WHERE id = $1`, ""},
		{"delete while enabled", `UPDATE shadow_connectors SET enabled = true, deleted_at = now() WHERE id = $1`, "23514"},
		{"hard delete", `DELETE FROM shadow_connectors WHERE id = $1`, "42501"},
		{"soft delete", `UPDATE shadow_connectors SET enabled = false, deleted_at = now() WHERE id = $1`, ""},
		{"rename after delete", `UPDATE shadow_connectors SET name = 'Again' WHERE id = $1`, "42501"},
		{"undelete", `UPDATE shadow_connectors SET deleted_at = NULL WHERE id = $1`, "42501"},
		{"hard delete after delete", `DELETE FROM shadow_connectors WHERE id = $1`, "42501"},
	} {
		_, err := db.ExecContext(ctx, step.stmt, rowA)
		if got := sqlState(err); got != step.code || (step.code == "" && err != nil) {
			t.Fatalf("%s: SQLSTATE %q (%v), want %q", step.name, got, err, step.code)
		}
	}
	if _, err := db.ExecContext(ctx, `TRUNCATE shadow_connectors`); sqlState(err) != "42501" {
		t.Fatalf("truncate: %v", err)
	}
	var name string
	var sameConfig, live bool
	if err := db.QueryRowContext(ctx, `SELECT name, config = $2::jsonb, deleted_at IS NULL FROM shadow_connectors WHERE id = $1`, rowA, shcEndpoint).
		Scan(&name, &sameConfig, &live); err != nil {
		t.Fatal(err)
	}
	if name != "Sales agents" || !sameConfig || live {
		t.Fatalf("row after the refused edits: %s same settings %t live %t", name, sameConfig, live)
	}

	// 5. The cap counts a tenant's live rows only.
	var firstB string
	for i := 0; i < 50; i++ {
		id, err := shcInsert(ctx, db, shcRow{tenant: shcTenantB, disabled: i%2 == 0})
		if err != nil {
			t.Fatalf("live row %d: %v", i+1, err)
		}
		if i == 0 {
			firstB = id
		}
	}
	if _, err := shcInsert(ctx, db, shcRow{tenant: shcTenantB}); sqlState(err) != "54000" {
		t.Fatalf("51st live row: SQLSTATE %q (%v), want 54000", sqlState(err), err)
	}
	if _, err := shcInsert(ctx, db, shcRow{tenant: shcTenantA}); err != nil {
		t.Fatalf("tenant A while B is full: %v", err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE shadow_connectors SET enabled = false, deleted_at = now() WHERE id = $1`, firstB); err != nil {
		t.Fatal(err)
	}
	if _, err := shcInsert(ctx, db, shcRow{tenant: shcTenantB}); err != nil {
		t.Fatalf("insert after a deletion: %v", err)
	}

	// 6. The down script, then the up script, as raw SQL (Runner.Down refuses every module down).
	for _, step := range []struct {
		file    string
		present bool
	}{
		{"sql/modules/governance/0050_shadow_connectors.down.sql", false},
		{"sql/modules/governance/0050_shadow_connectors.up.sql", true},
	} {
		body, err := migrationFiles.ReadFile(step.file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.ExecContext(ctx, string(body)); err != nil {
			t.Fatalf("%s: %v", step.file, err)
		}
		var table bool
		var functions int
		if err = db.QueryRowContext(ctx, `SELECT to_regclass('public.shadow_connectors') IS NOT NULL,
			(SELECT count(*) FROM pg_proc WHERE proname IN ('shadow_connectors_admit', 'shadow_connectors_guard'))`).Scan(&table, &functions); err != nil {
			t.Fatal(err)
		}
		if table != step.present || (functions == 2) != step.present {
			t.Fatalf("after %s: table %t functions %d, want present %t", step.file, table, functions, step.present)
		}
	}
}
