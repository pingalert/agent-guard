//go:build integration

package migrate

// Console P0-3, shared migration 0031_role_mappings: forced RLS and its policy, the application role's
// grants (SELECT and INSERT only), the append-only guard (no UPDATE, DELETE or TRUNCATE by any role; no revision
// past the latest + 1; one at or below it is a key collision), every CHECK, and one row per change request.

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"
)

var rmSeq int

// rmID is a fresh UUIDv7-shaped id.
func rmID() string {
	rmSeq++
	return fmt.Sprintf("0199b031-0000-7000-8000-%012x", 0x100000+rmSeq)
}

const rmDigest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// rmInsert inserts one row as the superuser (RLS bypassed; the guard trigger and the CHECKs still apply).
func rmInsert(ctx context.Context, db *sql.DB, tenant string, revision int, document, digest, source string, change, actor any) error {
	_, err := db.ExecContext(ctx, `INSERT INTO role_mappings (tenant_id, revision, document, digest, source, change_id, created_by)
		VALUES ($1::uuid, $2, $3::jsonb, $4, $5, $6::uuid, $7::uuid)`, tenant, revision, document, digest, source, change, actor)
	return err
}

// TestRoleMappingsMigration (F12, F13).
func TestRoleMappingsMigration(t *testing.T) {
	db := emptyDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := (Runner{DB: db}).Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}
	if !ledgerHas(ctx, t, db, "shared", 31) {
		t.Fatal("ledger lacks shared 31")
	}

	// 1. Row security, forced, with the tenant policy.
	var enabled, forced bool
	if err := db.QueryRowContext(ctx, `SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = 'role_mappings'`).Scan(&enabled, &forced); err != nil {
		t.Fatal(err)
	}
	var policy string
	if err := db.QueryRowContext(ctx, `SELECT qual FROM pg_policies WHERE tablename = 'role_mappings' AND policyname = 'role_mappings_tenant_isolation'`).Scan(&policy); err != nil {
		t.Fatal(err)
	}
	if !enabled || !forced || !strings.Contains(policy, "app.tenant_id") {
		t.Fatalf("role_mappings rls %t forced %t policy %q", enabled, forced, policy)
	}

	// 2. Grants: SELECT and INSERT only.
	for privilege, want := range map[string]bool{"SELECT": true, "INSERT": true, "UPDATE": false, "DELETE": false, "TRUNCATE": false} {
		var got bool
		if err := db.QueryRowContext(ctx, `SELECT has_table_privilege('tenancy_app', 'role_mappings', $1)`, privilege).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("tenancy_app %s = %t, want %t", privilege, got, want)
		}
	}

	// 3. Tenant isolation as tenancy_app.
	a, b := rmID(), rmID()
	if err := rbApp(t, db, a, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO role_mappings (tenant_id, revision, document, digest, source) VALUES ($1, 1, '{}', $2, 'seed')`, a, rmDigest)
		return err
	}); err != nil {
		t.Fatalf("tenancy_app seed: %v", err)
	}
	var n int
	if err := rbApp(t, db, b, func(ctx context.Context, tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT count(*) FROM role_mappings`).Scan(&n)
	}); err != nil || n != 0 {
		t.Fatalf("tenant B sees %d rows (%v)", n, err)
	}

	// 4. The guard, for the superuser too.
	if _, err := db.ExecContext(ctx, `UPDATE role_mappings SET digest = $2 WHERE tenant_id = $1`, a, strings.Repeat("b", 64)); rbCode(err) != "42501" {
		t.Fatalf("update: %v, want 42501", err)
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM role_mappings WHERE tenant_id = $1`, a); rbCode(err) != "42501" {
		t.Fatalf("delete: %v, want 42501", err)
	}
	if _, err := db.ExecContext(ctx, `TRUNCATE role_mappings`); rbCode(err) != "42501" {
		t.Fatalf("truncate: %v, want 42501", err)
	}
	if err := rmInsert(ctx, db, a, 3, `{}`, rmDigest, "setup", nil, rmID()); rbCode(err) != "40001" {
		t.Fatalf("revision 3 after 1: %v, want 40001", err)
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM role_mappings WHERE tenant_id = $1`, a).Scan(&n); err != nil || n != 1 {
		t.Fatalf("%d rows of tenant A after the guard (%v), want 1", n, err)
	}
	// A revision at or below the latest is a key collision, never 40001: a writer that lost a race gets 0 rows
	// through ON CONFLICT DO NOTHING, a plain insert 23505.
	res, err := db.ExecContext(ctx, `INSERT INTO role_mappings (tenant_id, revision, document, digest, source, created_by)
		VALUES ($1, 1, '{}', $2, 'setup', $3) ON CONFLICT (tenant_id, revision) DO NOTHING`, a, rmDigest, rmID())
	if err != nil {
		t.Fatalf("revision 1 again, on conflict do nothing: %v", err)
	}
	if affected, err := res.RowsAffected(); err != nil || affected != 0 {
		t.Fatalf("revision 1 again, on conflict do nothing: %d rows (%v), want 0", affected, err)
	}
	if err := rmInsert(ctx, db, a, 1, `{}`, rmDigest, "setup", nil, rmID()); rbCode(err) != "23505" {
		t.Fatalf("revision 1 again: %v, want 23505", err)
	}

	// 5. Every CHECK, each on a fresh tenant at a revision the guard admits.
	seedThenSeed := rmID()
	if err := rmInsert(ctx, db, seedThenSeed, 1, `{}`, rmDigest, "setup", nil, rmID()); err != nil {
		t.Fatal(err)
	}
	big := `{"k":"` + strings.Repeat("x", 131072) + `"}`
	for name, c := range map[string]struct {
		tenant         string
		revision       int
		document       string
		digest, source string
		change, actor  any
	}{
		"source other":                  {rmID(), 1, `{}`, rmDigest, "other", nil, rmID()},
		"seed with an actor":            {rmID(), 1, `{}`, rmDigest, "seed", nil, rmID()},
		"seed at revision 2":            {seedThenSeed, 2, `{}`, rmDigest, "seed", nil, nil},
		"setup without an actor":        {rmID(), 1, `{}`, rmDigest, "setup", nil, nil},
		"change request without change": {rmID(), 1, `{}`, rmDigest, "change_request", nil, rmID()},
		"uppercase digest":              {rmID(), 1, `{}`, strings.ToUpper(rmDigest), "setup", nil, rmID()},
		"array document":                {rmID(), 1, `[]`, rmDigest, "setup", nil, rmID()},
		"document over 128 KiB":         {rmID(), 1, big, rmDigest, "setup", nil, rmID()},
	} {
		if err := rmInsert(ctx, db, c.tenant, c.revision, c.document, c.digest, c.source, c.change, c.actor); rbCode(err) != "23514" {
			t.Fatalf("%s: %v, want 23514", name, err)
		}
	}

	// 6. One row per change request, with governance 0054's change guard off (it refuses a change_request
	// row without its approved role_mapping change request; role_mapping_changes_integration_test.go).
	if _, err := db.ExecContext(ctx, `ALTER TABLE role_mappings DISABLE TRIGGER role_mappings_change_guard`); err != nil {
		t.Fatal(err)
	}
	tenant, change := rmID(), rmID()
	if err := rmInsert(ctx, db, tenant, 1, `{}`, rmDigest, "change_request", change, rmID()); err != nil {
		t.Fatal(err)
	}
	if err := rmInsert(ctx, db, tenant, 2, `{}`, rmDigest, "change_request", change, rmID()); rbCode(err) != "23505" {
		t.Fatalf("a second row for one change: %v, want 23505", err)
	}
}
