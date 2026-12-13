//go:build integration

package migrate

// shared migration 0026_role_bindings: forced RLS, the application role's grants (SELECT,
// INSERT, UPDATE of the two revoke columns only), tenant isolation, the one-way revoke trigger, the CHECKs and
// FKs, the live unique index, and a down that drops the table and its function.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/lib/pq"
)

const (
	rbTenantA = "0199b026-0000-7000-8000-00000000000a"
	rbTenantB = "0199b026-0000-7000-8000-00000000000b"
	rbUserA   = "0199b026-0000-7000-8000-0000000000a1"
	rbGroupA  = "0199b026-0000-7000-8000-0000000000a2"
	rbUserB   = "0199b026-0000-7000-8000-0000000000b1"
	rbAdmin   = "0199b026-0000-7000-8000-0000000000ad"
)

var rbSeq int

// rbID is a fresh UUIDv7-shaped id.
func rbID() string {
	rbSeq++
	return fmt.Sprintf("0199b026-0000-7000-8000-%012x", 0x100000+rbSeq)
}

// rbCode is the SQLSTATE of err, or "".
func rbCode(err error) string {
	var pe *pq.Error
	if errors.As(err, &pe) {
		return string(pe.Code)
	}
	return ""
}

// rbApp runs fn as tenancy_app, bound to tenant (unbound when tenant is empty), and commits when fn succeeds.
func rbApp(t *testing.T, db *sql.DB, tenant string, fn func(ctx context.Context, tx *sql.Tx) error) error {
	t.Helper()
	ctx := context.Background()
	if tenant != "" {
		var err error
		if ctx, err = tenancy.WithTenant(ctx, tenant); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SET LOCAL ROLE tenancy_app`); err != nil {
		t.Fatal(err)
	}
	if tenant != "" {
		if err := tenancy.BindTx(ctx, tx); err != nil {
			t.Fatal(err)
		}
	}
	if err := fn(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// rbInsert inserts a live binding as tenancy_app bound to tenant.
func rbInsert(t *testing.T, db *sql.DB, tenant, id, subjectKind, subject, role, scopeKind, group string) error {
	t.Helper()
	return rbApp(t, db, tenant, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO role_bindings (id, tenant_id, subject_kind, subject_id, role, scope_kind, scope_group_id, created_by)
			VALUES ($1::uuid, $2::uuid, $3, $4::uuid, $5, $6, $7::uuid, $8::uuid)`, id, tenant, subjectKind, subject, role, scopeKind, group, rbAdmin)
		return err
	})
}

// rbExec runs one statement as tenancy_app bound to tenant.
func rbExec(t *testing.T, db *sql.DB, tenant, query string, args ...any) error {
	t.Helper()
	return rbApp(t, db, tenant, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, query, args...)
		return err
	})
}

// rbCount counts the role_bindings rows tenancy_app sees, bound to tenant.
func rbCount(t *testing.T, db *sql.DB, tenant string) int {
	t.Helper()
	var n int
	if err := rbApp(t, db, tenant, func(ctx context.Context, tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT count(*) FROM role_bindings`).Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestRoleBindingsMigration (F25).
func TestRoleBindingsMigration(t *testing.T) {
	db := emptyDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	r := Runner{DB: db}
	if err := r.Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}
	if !ledgerHas(ctx, t, db, "shared", 26) {
		t.Fatal("ledger lacks shared 26")
	}

	// 1. Row security, forced (tenancy_app does not own the table, so only the catalog shows FORCE).
	var enabled, forced bool
	if err := db.QueryRowContext(ctx, `SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = 'role_bindings'`).
		Scan(&enabled, &forced); err != nil {
		t.Fatal(err)
	}
	if !enabled || !forced {
		t.Fatalf("role_bindings rls %t forced %t", enabled, forced)
	}

	// 2. Grants: SELECT and INSERT, UPDATE of revoked_by and revoked_at only; no DELETE or TRUNCATE.
	for _, c := range []struct {
		query string
		want  bool
	}{
		{`SELECT has_table_privilege('tenancy_app', 'role_bindings', 'SELECT')`, true},
		{`SELECT has_table_privilege('tenancy_app', 'role_bindings', 'INSERT')`, true},
		{`SELECT has_table_privilege('tenancy_app', 'role_bindings', 'DELETE')`, false},
		{`SELECT has_table_privilege('tenancy_app', 'role_bindings', 'TRUNCATE')`, false},
		{`SELECT has_table_privilege('tenancy_app', 'role_bindings', 'UPDATE')`, false},
		{`SELECT has_column_privilege('tenancy_app', 'role_bindings', 'revoked_by', 'UPDATE')`, true},
		{`SELECT has_column_privilege('tenancy_app', 'role_bindings', 'revoked_at', 'UPDATE')`, true},
		{`SELECT has_column_privilege('tenancy_app', 'role_bindings', 'role', 'UPDATE')`, false},
		{`SELECT has_column_privilege('tenancy_app', 'role_bindings', 'subject_id', 'UPDATE')`, false},
		{`SELECT has_column_privilege('tenancy_app', 'role_bindings', 'scope_group_id', 'UPDATE')`, false},
		{`SELECT has_column_privilege('tenancy_app', 'role_bindings', 'tenant_id', 'UPDATE')`, false},
	} {
		var got bool
		if err := db.QueryRowContext(ctx, c.query).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != c.want {
			t.Fatalf("%s = %t, want %t", c.query, got, c.want)
		}
	}

	// Fixtures, as the owner: a SCIM user and group in tenant A, a SCIM user in tenant B.
	for _, p := range []struct{ id, tenant, kind, name string }{
		{rbUserA, rbTenantA, "user", "ua"}, {rbGroupA, rbTenantA, "group", ""}, {rbUserB, rbTenantB, "user", "ub"},
	} {
		if _, err := db.ExecContext(ctx, `INSERT INTO principals (id, tenant_id, external_id, kind, user_name, active) VALUES ($1::uuid, $2::uuid, $3, $4, $5, true)`,
			p.id, p.tenant, "ext-"+p.id, p.kind, p.name); err != nil {
			t.Fatal(err)
		}
	}

	// 3. A live binding inserts; tenancy_app may not delete, truncate or update another column.
	first := rbID()
	if err := rbInsert(t, db, rbTenantA, first, "principal", rbUserA, "agent-owner", "agent_set", rbGroupA); err != nil {
		t.Fatalf("valid binding refused: %v", err)
	}
	for name, query := range map[string]string{
		"delete":        `DELETE FROM role_bindings WHERE id = $1::uuid`,
		"update role":   `UPDATE role_bindings SET role = 'operator' WHERE id = $1::uuid`,
		"update group":  `UPDATE role_bindings SET scope_group_id = scope_group_id WHERE id = $1::uuid`,
		"update tenant": `UPDATE role_bindings SET tenant_id = tenant_id WHERE id = $1::uuid`,
	} {
		if err := rbExec(t, db, rbTenantA, query, first); rbCode(err) != "42501" {
			t.Fatalf("%s as tenancy_app: %v, want 42501", name, err)
		}
	}
	if err := rbExec(t, db, rbTenantA, `TRUNCATE role_bindings`); rbCode(err) != "42501" {
		t.Fatalf("truncate as tenancy_app: %v, want 42501", err)
	}

	// 4. Isolation: an unbound session sees nothing, tenant B sees none of A's rows.
	if n := rbCount(t, db, ""); n != 0 {
		t.Fatalf("unbound session sees %d rows", n)
	}
	if n := rbCount(t, db, rbTenantB); n != 0 {
		t.Fatalf("tenant B sees %d of tenant A's rows", n)
	}
	if n := rbCount(t, db, rbTenantA); n != 1 {
		t.Fatalf("tenant A sees %d rows, want 1", n)
	}
	if err := rbInsert(t, db, rbTenantB, rbID(), "principal", rbUserB, "agent-owner", "agent_set", rbGroupA); rbCode(err) != "23503" {
		t.Fatalf("tenant B binding to tenant A's group: %v, want 23503", err)
	}
	if err := rbInsert(t, db, rbTenantA, rbID(), "principal", rbUserB, "agent-owner", "agent_set", rbGroupA); rbCode(err) != "23503" {
		t.Fatalf("tenant A binding of tenant B's user: %v, want 23503", err)
	}

	// 5. CHECKs and FKs.
	if err := rbInsert(t, db, rbTenantA, rbID(), "user", rbUserA, "agent-owner", "agent_set", rbGroupA); rbCode(err) != "23514" {
		t.Fatalf("unknown subject kind: %v, want 23514", err)
	}
	if err := rbInsert(t, db, rbTenantA, rbID(), "principal", rbUserA, "agent-owner", "tool_set", rbGroupA); rbCode(err) != "23514" {
		t.Fatalf("unknown scope kind: %v, want 23514", err)
	}
	if err := rbInsert(t, db, rbTenantA, rbID(), "principal", rbUserA, "superuser", "agent_set", rbGroupA); rbCode(err) != "23503" {
		t.Fatalf("unknown role: %v, want 23503", err)
	}

	// 6. The live unique index refuses a duplicate live binding.
	if err := rbInsert(t, db, rbTenantA, rbID(), "principal", rbUserA, "agent-owner", "agent_set", rbGroupA); rbCode(err) != "23505" {
		t.Fatalf("duplicate live binding: %v, want 23505", err)
	}

	// 7. The revoke is one-way: it needs both columns, happens once and is never undone.
	if err := rbExec(t, db, rbTenantA, `UPDATE role_bindings SET revoked_at = now() WHERE id = $1::uuid`, first); rbCode(err) != "23514" {
		t.Fatalf("revoke without revoked_by: %v, want 23514", err)
	}
	if err := rbExec(t, db, rbTenantA, `UPDATE role_bindings SET revoked_by = $2::uuid, revoked_at = now() WHERE id = $1::uuid`, first, rbAdmin); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	var revokedBy, revokedAt sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT revoked_by::text, revoked_at::text FROM role_bindings WHERE id = $1::uuid`, first).Scan(&revokedBy, &revokedAt); err != nil {
		t.Fatal(err)
	}
	if revokedBy.String != rbAdmin || !revokedAt.Valid {
		t.Fatalf("revoke set revoked_by %v revoked_at %v", revokedBy, revokedAt)
	}
	if err := rbExec(t, db, rbTenantA, `UPDATE role_bindings SET revoked_by = $2::uuid, revoked_at = now() WHERE id = $1::uuid`, first, rbAdmin); rbCode(err) != "23514" {
		t.Fatalf("second revoke: %v, want 23514", err)
	}
	if err := rbExec(t, db, rbTenantA, `UPDATE role_bindings SET revoked_by = NULL, revoked_at = NULL WHERE id = $1::uuid`, first); rbCode(err) != "23514" {
		t.Fatalf("un-revoke: %v, want 23514", err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE role_bindings SET revoked_by = NULL, revoked_at = NULL WHERE id = $1::uuid`, first); rbCode(err) != "23514" {
		t.Fatalf("un-revoke as the owner: %v, want 23514", err)
	}

	// 8. After the revoke the same binding may be created again.
	if err := rbInsert(t, db, rbTenantA, rbID(), "principal", rbUserA, "agent-owner", "agent_set", rbGroupA); err != nil {
		t.Fatalf("bind again after revoke: %v", err)
	}
	if n := rbCount(t, db, rbTenantA); n != 2 {
		t.Fatalf("tenant A sees %d rows, want 2 (the revoked one is kept)", n)
	}

	// 9. Down, on an emptied table, drops the table and the function; up brings them back.
	if _, err := db.ExecContext(ctx, `DELETE FROM role_bindings`); err != nil {
		t.Fatal(err)
	}
	down, err := EmbeddedSQL("0026_role_bindings.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, string(down)); err != nil {
		t.Fatalf("down: %v", err)
	}
	var table, function bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('public.role_bindings') IS NOT NULL, EXISTS (SELECT 1 FROM pg_proc WHERE proname = 'role_bindings_revoke_once')`).
		Scan(&table, &function); err != nil {
		t.Fatal(err)
	}
	if table || function {
		t.Fatalf("after down: table %t function %t", table, function)
	}
	up, err := EmbeddedSQL("0026_role_bindings.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, string(up)); err != nil {
		t.Fatalf("up after down: %v", err)
	}
}
