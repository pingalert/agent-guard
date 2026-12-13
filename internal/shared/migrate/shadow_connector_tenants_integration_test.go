//go:build integration

package migrate

// (O-1), governance 0051: shadow_connector_tenants, the scheduled shadow-discovery job's
// tenant list. Who may call it (shadow_sync_app, and a login in it; never tenancy_app alone, PUBLIC or a role without
// a grant), what it returns (each tenant with an enabled, live connector once; no tenant whose connectors are all
// disabled or deleted; uuids only), its shape (SECURITY DEFINER, search_path pinned, row security off), and the down
// and up scripts.

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"
)

const (
	sctLive      = "01970000-0000-7000-8000-0000000051a1" // one enabled connector
	sctDisabled  = "01970000-0000-7000-8000-0000000051b1" // disabled connectors only
	sctDeleted   = "01970000-0000-7000-8000-0000000051c1" // a deleted connector only
	sctMixed     = "01970000-0000-7000-8000-0000000051d1" // one disabled, one deleted, two enabled
	sctSuspended = "01970000-0000-7000-8000-0000000051e1" // one enabled connector, the tenant suspended
)

// sctCall calls the function as role, in its own transaction, and returns the ids or the SQLSTATE.
func sctCall(ctx context.Context, t *testing.T, db *sql.DB, role string) ([]string, string) {
	t.Helper()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err = tx.ExecContext(ctx, `SET LOCAL ROLE `+role); err != nil {
		t.Fatal(err)
	}
	rows, err := tx.QueryContext(ctx, `SELECT t::text FROM public.shadow_connector_tenants() AS t`)
	if err != nil {
		return nil, sqlState(err)
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, sqlState(err)
	}
	return ids, ""
}

// TestShadowConnectorTenantsMigration: governance 50 to 51.
func TestShadowConnectorTenantsMigration(t *testing.T) {
	db := emptyDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r := Runner{DB: db}
	installFixture(t, r, func(m Migration) bool {
		return m.Module == "shared" || (m.Module == "governance" && m.Version <= 50)
	})
	if ledgerHas(ctx, t, db, "governance", 51) || !ledgerHas(ctx, t, db, "governance", 50) {
		t.Fatal("fixture is not at governance 50")
	}

	// 1. Up applies 0051 once.
	if err := r.Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}
	if !ledgerHas(ctx, t, db, "governance", 51) {
		t.Fatal("ledger lacks governance 51")
	}

	// 2. The role and the function's shape: a NOLOGIN role that bypasses nothing; SECURITY DEFINER, search_path pinned,
	// row security off, a set of uuids and no argument.
	var login, bypass bool
	if err := db.QueryRowContext(ctx, `SELECT rolcanlogin, rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication
		FROM pg_roles WHERE rolname = 'shadow_sync_app'`).Scan(&login, &bypass); err != nil {
		t.Fatalf("role shadow_sync_app: %v", err)
	}
	if login || bypass {
		t.Fatalf("shadow_sync_app login %t privileged %t, want NOLOGIN and nothing else", login, bypass)
	}
	var definer, set bool
	var result, config string
	if err := db.QueryRowContext(ctx, `SELECT p.prosecdef, p.proretset, pg_get_function_result(p.oid), array_to_string(p.proconfig, ',')
		FROM pg_proc p WHERE p.oid = 'public.shadow_connector_tenants()'::regprocedure`).Scan(&definer, &set, &result, &config); err != nil {
		t.Fatal(err)
	}
	if !definer || !set || result != "SETOF uuid" || config != "search_path=pg_catalog,row_security=off" {
		t.Fatalf("function: definer %t set %t result %q config %q", definer, set, result, config)
	}

	// 3. Who may call it. The control-api stand-in is a member of tenancy_app alone; the job's stand-in of tenancy_app
	// and shadow_sync_app. A role without a grant stands for PUBLIC.
	for _, stmt := range []string{
		`CREATE ROLE sct_control NOLOGIN IN ROLE tenancy_app`,
		`CREATE ROLE sct_job NOLOGIN IN ROLE tenancy_app, shadow_sync_app`,
		`CREATE ROLE sct_nobody NOLOGIN`,
	} {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		role string
		want bool
	}{
		{"tenancy_app", false}, {"sct_control", false}, {"sct_nobody", false}, {"shadow_sync_app", true}, {"sct_job", true},
	} {
		var got bool
		if err := db.QueryRowContext(ctx, `SELECT has_function_privilege($1, 'public.shadow_connector_tenants()', 'EXECUTE')`, c.role).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != c.want {
			t.Fatalf("EXECUTE for %s = %t, want %t", c.role, got, c.want)
		}
	}
	var publicExec bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_proc p, aclexplode(p.proacl) a
		WHERE p.oid = 'public.shadow_connector_tenants()'::regprocedure AND a.grantee = 0)`).Scan(&publicExec); err != nil {
		t.Fatal(err)
	}
	if publicExec {
		t.Fatal("PUBLIC holds a privilege on shadow_connector_tenants()")
	}
	var grants int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM information_schema.role_table_grants WHERE grantee = 'shadow_sync_app'`).Scan(&grants); err != nil {
		t.Fatal(err)
	}
	if grants != 0 {
		t.Fatalf("shadow_sync_app holds %d table privileges, want none", grants)
	}

	// 4. What it returns, read as the job's role: each active tenant with an enabled, live connector, once, in id
	// order; a tenant whose connectors are all disabled or deleted, and a suspended tenant, are not listed. Calls by
	// tenancy_app alone and by the control-api stand-in are refused (42501).
	tenantRow := func(tenant, state string) {
		if _, err := db.ExecContext(ctx, `INSERT INTO organizations (id, name, tenant_id) VALUES ($1, $2, $1)`, tenant, "sct-"+tenant); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `INSERT INTO tenants (id, organization_id, slug, state, tenant_id) VALUES ($1, $1, $2, $3, $1)`,
			tenant, "sct-"+tenant, state); err != nil {
			t.Fatal(err)
		}
	}
	for _, tenant := range []string{sctLive, sctDisabled, sctDeleted, sctMixed} {
		tenantRow(tenant, "active")
	}
	tenantRow(sctSuspended, "suspended")
	insert := func(tenant string, disabled bool) string {
		id, err := shcInsert(ctx, db, shcRow{tenant: tenant, disabled: disabled})
		if err != nil {
			t.Fatalf("insert for %s: %v", tenant, err)
		}
		return id
	}
	softDelete := func(id string) {
		if _, err := db.ExecContext(ctx, `UPDATE shadow_connectors SET enabled = false, deleted_at = now() WHERE id = $1`, id); err != nil {
			t.Fatal(err)
		}
	}
	insert(sctLive, false)
	insert(sctDisabled, true)
	insert(sctDisabled, true)
	softDelete(insert(sctDeleted, false))
	insert(sctMixed, true)
	softDelete(insert(sctMixed, false))
	insert(sctMixed, false)
	insert(sctMixed, false)
	insert(sctSuspended, false)
	if ids, code := sctCall(ctx, t, db, "sct_job"); code != "" || strings.Join(ids, ",") != sctLive+","+sctMixed {
		t.Fatalf("job role reads %v (SQLSTATE %q), want [%s %s]", ids, code, sctLive, sctMixed)
	}
	for _, role := range []string{"tenancy_app", "sct_control", "sct_nobody"} {
		if ids, code := sctCall(ctx, t, db, role); code != "42501" {
			t.Fatalf("%s reads %v (SQLSTATE %q), want 42501", role, ids, code)
		}
	}

	// 5. The down script, then the up script, as raw SQL (Runner.Down refuses every module down).
	for _, step := range []struct {
		file    string
		present bool
	}{
		{"sql/modules/governance/0051_shadow_connector_tenants.down.sql", false},
		{"sql/modules/governance/0051_shadow_connector_tenants.up.sql", true},
	} {
		body, err := migrationFiles.ReadFile(step.file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.ExecContext(ctx, string(body)); err != nil {
			t.Fatalf("%s: %v", step.file, err)
		}
		var function, role bool
		if err = db.QueryRowContext(ctx, `SELECT to_regprocedure('public.shadow_connector_tenants()') IS NOT NULL,
			EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'shadow_sync_app')`).Scan(&function, &role); err != nil {
			t.Fatal(err)
		}
		if function != step.present || role != step.present {
			t.Fatalf("after %s: function %t role %t, want present %t", step.file, function, role, step.present)
		}
	}
}
