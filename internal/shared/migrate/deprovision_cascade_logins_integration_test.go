//go:build integration

package migrate

// Governance 0056_deprovision_cascade_logins over a database that holds cascades of the release before: a pending and a
// completed row, in two tenants with the same login, stay as they are; the older release's statements still insert one
// row for a deactivation and complete it; and a second part of a deactivation is one more row.

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/lib/pq"
)

func TestDeprovisionCascadeLoginsMigration(t *testing.T) {
	db := emptyDB(t)
	ctx := context.Background()
	installFixture(t, Runner{DB: db}, func(m Migration) bool { return !(m.Module == "governance" && m.Version >= 56) })
	if ledgerHas(ctx, t, db, "governance", 56) {
		t.Fatal("the fixture already holds governance 56")
	}
	person := func(tenant string) string {
		t.Helper()
		id := rbID()
		if _, err := db.ExecContext(ctx, `INSERT INTO principals (id, tenant_id, external_id, kind, user_name, active, deactivated_at)
			VALUES ($1, $2, $3, 'user', $3, false, now())`, id, tenant, "ext-"+id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	const login, other = "0199b026-0000-7000-8000-0000000000d1", "0199b026-0000-7000-8000-0000000000d2"
	older := func(tenant, scim string, login any) string {
		t.Helper()
		id := rbID()
		if err := rbApp(t, db, tenant, func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO principal_deprovision_cascades (id, tenant_id, scim_principal_id, deactivated_at,
				login_principal_id, sessions_revoked, created_at) SELECT $1, tenant_id, id, deactivated_at, $3, 0, now() FROM principals WHERE id = $2
				ON CONFLICT DO NOTHING`, id, scim, login)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	complete := func(tenant, id, evidence string) error {
		return rbApp(t, db, tenant, func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE principal_deprovision_cascades SET state = 'completed', completed_at = now(), evidence = $2::jsonb,
				evidence_sha256 = $3 WHERE id = $1 AND state = 'pending'`, id, evidence, strings.Repeat("a", 64))
			return err
		})
	}
	type stored struct {
		id, tenant string
		before     string
	}
	const document = `{"version": "1", "steps": {}}`
	var rows []stored
	old := `SELECT to_jsonb(c) - 'login_principal_ids' - 'unclear_login_ids' - 'part' - 'steps_done' FROM principal_deprovision_cascades c WHERE id = $1`
	for _, tenant := range []string{rbTenantA, rbTenantB} {
		done := older(tenant, person(tenant), login)
		if err := complete(tenant, done, document); err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{done, older(tenant, person(tenant), login), older(tenant, person(tenant), nil)} {
			row := stored{id: id, tenant: tenant}
			if err := db.QueryRowContext(ctx, old, id).Scan(&row.before); err != nil {
				t.Fatal(err)
			}
			rows = append(rows, row)
		}
	}
	if err := (Runner{DB: db}).Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}
	if !ledgerHas(ctx, t, db, "governance", 56) {
		t.Fatal("ledger lacks governance 56")
	}
	for _, row := range rows {
		var after string
		var untold bool
		if err := db.QueryRowContext(ctx, old, row.id).Scan(&after); err != nil || after != row.before {
			t.Errorf("a row of the release before changed from %s to %s (%v)", row.before, after, err)
		}
		if err := db.QueryRowContext(ctx, `SELECT login_principal_ids IS NULL AND unclear_login_ids IS NULL AND part = 1 AND steps_done = '{}'
			FROM principal_deprovision_cascades WHERE id = $1`, row.id).Scan(&untold); err != nil || !untold {
			t.Errorf("a row of the release before says more than it knew (%v)", err)
		}
	}
	for _, i := range []int{1, 2, 4, 5} { // the pending ones, by an older worker
		if err := complete(rows[i].tenant, rows[i].id, document); err != nil {
			t.Errorf("an older worker completes a row of the release before: %v", err)
		}
	}
	// An older control API, after the migration: one row for a deactivation, however often it asks.
	left := person(rbTenantA)
	first := older(rbTenantA, left, login)
	older(rbTenantA, left, login)
	part := func(tenant string, part int, logins ...string) (string, error) {
		id := rbID()
		return id, rbApp(t, db, tenant, func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO principal_deprovision_cascades (id, tenant_id, scim_principal_id, deactivated_at, login_principal_id,
				sessions_revoked, created_at, login_principal_ids, unclear_login_ids, part) SELECT $1, tenant_id, id, deactivated_at, $3, 0, now(), $4::uuid[], '{}', $5
				FROM principals WHERE id = $2`, id, left, logins[0], pq.Array(logins), part)
			return err
		})
	}
	if _, err := part(rbTenantA, 1, other); rbCode(err) != "23505" {
		t.Errorf("a second first part: %v, want 23505", err)
	}
	second, err := part(rbTenantA, 2, other, login)
	if err != nil {
		t.Fatalf("a further part: %v", err)
	}
	var ids string
	if err := db.QueryRowContext(ctx, `SELECT string_agg(id::text, ' ' ORDER BY part) FROM principal_deprovision_cascades WHERE scim_principal_id = $1`, left).Scan(&ids); err != nil || ids != first+" "+second {
		t.Errorf("the deactivation has the rows %s (%v), want %s and %s", ids, err, first, second)
	}
	if err := complete(rbTenantA, second, document); rbCode(err) != "23514" {
		t.Errorf("a document that does not list the two logins: %v, want 23514", err)
	}
	if err := complete(rbTenantA, second, `{"version": "2", "login_principal_ids": ["`+login+`", "`+other+`"], "unclear_login_principal_ids": [], "steps": {}}`); rbCode(err) != "23514" {
		t.Errorf("a document with the logins in another order: %v, want 23514", err)
	}
	if err := complete(rbTenantA, second, `{"version": "2", "login_principal_ids": ["`+other+`", "`+login+`"], "unclear_login_principal_ids": ["`+first+`"], "steps": {}}`); rbCode(err) != "23514" {
		t.Errorf("a document that names an unclear login the row does not have: %v, want 23514", err)
	}
	if err := complete(rbTenantA, second, `{"version": "2", "login_principal_ids": ["`+other+`", "`+login+`"], "unclear_login_principal_ids": [], "steps": {}}`); err != nil {
		t.Errorf("a document that lists the two logins: %v", err)
	}
	for column, want := range map[string]bool{"steps_done": true, "last_attempt_at": true, "login_principal_ids": false, "unclear_login_ids": false, "part": false} {
		var got bool
		if err := db.QueryRowContext(ctx, `SELECT has_column_privilege('tenancy_app', 'principal_deprovision_cascades', $1, 'UPDATE')`, column).Scan(&got); err != nil || got != want {
			t.Errorf("the application role updates %s: %t (%v), want %t", column, got, err, want)
		}
	}
}
