//go:build integration

package migrate

// Shared migration 0034_install_tenant_guard: tenancy.holds_other_tenant(exclude) answers, for the application role,
// whether a tenant other than exclude has a tenants row, a kill record or an audit event; it is SECURITY DEFINER with
// a pinned search_path, executable by tenancy_app and not by PUBLIC, and it refuses (42501) when its owner cannot
// see every row.

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"
)

const (
	guardTenantA = "0199b034-0000-7000-8000-00000000a001"
	guardTenantB = "0199b034-0000-7000-8000-00000000b002"
	guardTenantC = "0199b034-0000-7000-8000-00000000c003"
)

// guardHolds calls the function as tenancy_app bound to tenant (row security on).
func guardHolds(t *testing.T, db *sql.DB, tenant string, exclude any) bool {
	t.Helper()
	var holds bool
	if err := rbApp(t, db, tenant, func(ctx context.Context, tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT tenancy.holds_other_tenant($1::uuid)`, exclude).Scan(&holds)
	}); err != nil {
		t.Fatalf("holds_other_tenant as tenancy_app: %v", err)
	}
	return holds
}

// guardAudit appends one chained audit event for tenant as the superuser, bound to tenant.
func guardAudit(ctx context.Context, t *testing.T, db *sql.DB, tenant, id string) {
	t.Helper()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `SELECT set_config('app.tenant_id', $1, true)`, tenant); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit_events (id, tenant_id, occurred_at, actor, action, resource, outcome, request_id,
		trace_id, policy_bundle, payload_redacted, previous_hash, event_hash)
		SELECT $1::uuid, $2::uuid, at, 'system:test', 'auth.login', 'session', 'success', 'r', 't', 'p', '{}', repeat('0', 64),
			audit_crypto.audit_hash($1::uuid, $2::uuid, at, 'system:test', 'auth.login', 'session', 'success', 'r', 't', 'p', '{}', repeat('0', 64))
		FROM (SELECT date_trunc('milliseconds', now()) AS at) n`, id, tenant); err != nil {
		t.Fatalf("audit event: %v", err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func TestInstallTenantGuardMigration(t *testing.T) {
	db := emptyDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := (Runner{DB: db}).Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}
	if !ledgerHas(ctx, t, db, "shared", 34) {
		t.Fatal("ledger lacks shared 34")
	}

	// 1. SECURITY DEFINER, pinned search_path, EXECUTE for tenancy_app only.
	var definer bool
	var config []string
	if err := db.QueryRowContext(ctx, `SELECT p.prosecdef, coalesce(p.proconfig, '{}') FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
		WHERE n.nspname = 'tenancy' AND p.proname = 'holds_other_tenant'`).Scan(&definer, pq.Array(&config)); err != nil {
		t.Fatal(err)
	}
	if !definer || strings.Join(config, ",") != "search_path=pg_catalog" {
		t.Fatalf("holds_other_tenant definer %t config %v", definer, config)
	}
	var app, public bool
	if err := db.QueryRowContext(ctx, `SELECT has_function_privilege('tenancy_app', 'tenancy.holds_other_tenant(uuid)', 'EXECUTE'),
		EXISTS (SELECT 1 FROM pg_proc p, aclexplode(p.proacl) a WHERE p.proname = 'holds_other_tenant' AND a.grantee = 0)`).Scan(&app, &public); err != nil {
		t.Fatal(err)
	}
	if !app || public {
		t.Fatalf("EXECUTE: tenancy_app %t, PUBLIC %t (want true, false)", app, public)
	}

	// 2. An empty database holds no other tenant; a null exclude answers true.
	if guardHolds(t, db, guardTenantA, guardTenantA) {
		t.Fatal("an empty database holds another tenant")
	}
	if !guardHolds(t, db, guardTenantA, nil) {
		t.Fatal("a null exclude answered false")
	}

	// 3. Each table counts, on either side of exclude, and exclude's own rows never do. Row security binds the
	// caller to A, so these rows are invisible to it outside the function.
	guardAudit(ctx, t, db, guardTenantA, "0199b034-0000-7000-8000-0000000000a1")
	if guardHolds(t, db, guardTenantA, guardTenantA) {
		t.Fatal("A's own audit event counts as another tenant's")
	}
	guardAudit(ctx, t, db, guardTenantB, "0199b034-0000-7000-8000-0000000000b1")
	if !guardHolds(t, db, guardTenantA, guardTenantA) {
		t.Fatal("an audit event of rowless tenant B (above A) is not seen")
	}
	if !guardHolds(t, db, guardTenantC, guardTenantC) {
		t.Fatal("audit events of tenants below C are not seen")
	}
	if !guardHolds(t, db, guardTenantB, guardTenantB) {
		t.Fatal("A's audit event is not seen from B")
	}
	// A fresh database holding only C's kill record and row: C is not "another tenant" to itself.
	fresh := emptyDB(t)
	if err := (Runner{DB: fresh}).Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}
	if _, err := fresh.ExecContext(ctx, `INSERT INTO kill_records (id, tenant_id, scope, scope_id, reason, actor_principal_id, created_at,
		idempotency_key, request_sha256) VALUES ('0199b034-0000-7000-8000-0000000000c1', $1::uuid, 'tenant', $1::text, 'drill', $1::uuid, now(), 'k1', repeat('0', 64))`,
		guardTenantC); err != nil {
		t.Fatal(err)
	}
	if guardHolds(t, fresh, guardTenantC, guardTenantC) {
		t.Fatal("C's own kill record counts as another tenant's")
	}
	if !guardHolds(t, fresh, guardTenantA, guardTenantA) {
		t.Fatal("a kill record of rowless tenant C is not seen")
	}
	if _, err := fresh.ExecContext(ctx, `INSERT INTO organizations (id, name, tenant_id) VALUES ('0199b034-0000-7000-8000-0000000000d1', 'Org', $1)`, guardTenantC); err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.ExecContext(ctx, `INSERT INTO tenants (id, organization_id, slug, state, tenant_id) VALUES ($1, '0199b034-0000-7000-8000-0000000000d1', 'c', 'active', $1)`, guardTenantC); err != nil {
		t.Fatal(err)
	}
	if guardHolds(t, fresh, guardTenantC, guardTenantC) {
		t.Fatal("C's own tenants row counts as another tenant's")
	}
	if _, err := fresh.ExecContext(ctx, `DELETE FROM kill_records`); err != nil {
		t.Fatal(err)
	}
	if !guardHolds(t, fresh, guardTenantB, guardTenantB) {
		t.Fatal("tenant C's row is not seen from B")
	}

	// 4. An owner that can read the tables but does not bypass row security would see no row and answer false: the
	// function refuses instead of answering. (Tenant C's row is there, so a true answer is the right one.)
	if _, err := fresh.ExecContext(ctx, `CREATE ROLE guard_owner NOLOGIN; GRANT USAGE ON SCHEMA tenancy TO guard_owner;
		GRANT SELECT ON public.tenants, public.kill_records, public.audit_events TO guard_owner;
		ALTER FUNCTION tenancy.holds_other_tenant(uuid) OWNER TO guard_owner`); err != nil {
		t.Fatal(err)
	}
	var holds bool
	err := fresh.QueryRowContext(ctx, `SELECT tenancy.holds_other_tenant($1::uuid)`, guardTenantA).Scan(&holds)
	var pqErr *pq.Error
	if !errors.As(err, &pqErr) || pqErr.Code != "42501" {
		t.Fatalf("an owner without BYPASSRLS answered %t (%v), want 42501", holds, err)
	}
}
