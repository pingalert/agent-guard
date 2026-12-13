// Package rlsprobe holds the cross-tenant UPDATE probes of row-level-security policies (
//) shared by integration tests. It imports no tenancy code (the tenancy package's
// own tests use it), and binds a tenant exactly as tenancy.BindTx does.
package rlsprobe

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/lib/pq"
)

// TenantUpdate is one cross-tenant UPDATE probe of a row-level-security policy (
//). Count and Update carry the same exact predicate, so the owner count proves the
// predicate matches an eligible row and the owner UPDATE proves the transition is legal; only then
// does a foreign UPDATE that succeeds with zero rows say anything about the policy.
type TenantUpdate struct {
	// Table is the table under test; its UPDATE policies are opened by the mutant check.
	Table string
	// Count is "SELECT count(*) FROM <table> WHERE <predicate>".
	Count string
	// Update is "UPDATE <table> SET ... WHERE <the same predicate>": a legal transition of the
	// owner's eligible row.
	Update string
	// CountArgs are Count's arguments; UpdateArgs are Update's (nil: CountArgs).
	CountArgs, UpdateArgs []any
}

func (p TenantUpdate) updateArgs() []any {
	if p.UpdateArgs != nil {
		return p.UpdateArgs
	}
	return p.CountArgs
}

// TenantDBs are the two connections a probe needs: App is the application role (subject to
// forced RLS); Admin owns the schema and is used only to read back committed state and to run the
// permissive-policy mutant.
type TenantDBs struct {
	App, Admin *sql.DB
}

// beginTenant opens an App transaction bound to tenant exactly as tenancy.BindTx binds one.
func (d TenantDBs) beginTenant(tenant string) (*sql.Tx, error) {
	tx, err := d.App.Begin()
	if err != nil {
		return nil, err
	}
	if _, err = tx.Exec(`SELECT set_config('app.tenant_id', $1, true)`, tenant); err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	return tx, nil
}

// count runs p.Count as tenant in a read that is rolled back.
func (d TenantDBs) count(tenant string, p TenantUpdate) (int, error) {
	tx, err := d.beginTenant(tenant)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var n int
	err = tx.QueryRow(p.Count, p.CountArgs...).Scan(&n)
	return n, err
}

// update runs p.Update as tenant and rolls it back, returning the rows it affected.
func (d TenantDBs) update(tenant string, p TenantUpdate) (int64, error) {
	tx, err := d.beginTenant(tenant)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.Exec(p.Update, p.updateArgs()...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// AssertTenantUpdateIsolated runs the matrix for one mutable table:
//
//  1. as owner, Count is exactly 1 (the predicate matches one eligible row);
//  2. as owner, Update succeeds and affects exactly 1 row (a legal transition), then rolls back;
//  3. as owner, Count is 1 again (the rollback left the row eligible);
//  4. as foreign, the identical Update succeeds with no SQL error and affects 0 rows, and Count
//     is 0 (RLS, not a constraint, a trigger or a privilege, is what stops it);
//  5. with every UPDATE policy of Table opened to true (committed by Admin, restored before
//     returning), the same foreign Update affects the row: the probe is not vacuous.
func AssertTenantUpdateIsolated(t testing.TB, dbs TenantDBs, owner, foreign string, p TenantUpdate) {
	t.Helper()
	if n, err := dbs.count(owner, p); err != nil || n != 1 {
		t.Fatalf("%s: the exact predicate matches %d owner rows, want 1 (%v)", p.Table, n, err)
	}
	if n, err := dbs.update(owner, p); err != nil || n != 1 {
		t.Fatalf("%s: the owner's legal UPDATE affected %d rows, want 1 (%v)", p.Table, n, err)
	}
	if n, err := dbs.count(owner, p); err != nil || n != 1 {
		t.Fatalf("%s: after rollback the predicate matches %d owner rows, want 1 (%v)", p.Table, n, err)
	}
	if n, err := dbs.update(foreign, p); err != nil || n != 0 {
		t.Fatalf("%s: the foreign UPDATE affected %d rows, want 0 with no error (%v)", p.Table, n, err)
	}
	if n, err := dbs.count(foreign, p); err != nil || n != 0 {
		t.Fatalf("%s: the foreign tenant sees %d owner rows, want 0 (%v)", p.Table, n, err)
	}
	restore, err := openUpdatePolicies(dbs.Admin, p.Table)
	if err != nil {
		t.Fatalf("%s: open the policies: %v", p.Table, err)
	}
	restored := false
	// A Fatalf between open and restore must not leave the policies open on the shared test database.
	t.Cleanup(func() {
		if !restored {
			_ = restore()
		}
	})
	n, mutantErr := dbs.update(foreign, p)
	restored = true
	if err := restore(); err != nil {
		t.Fatalf("%s: restore the policies: %v", p.Table, err)
	}
	if mutantErr != nil || n < 1 {
		t.Fatalf("%s: with the policies open the foreign UPDATE affected %d rows (%v): the probe would not catch a leak", p.Table, n, mutantErr)
	}
	if n, err := dbs.count(owner, p); err != nil || n != 1 {
		t.Fatalf("%s: after the mutant the predicate matches %d owner rows, want 1 (%v)", p.Table, n, err)
	}
}

// AssertTenantUpdateDenied is the append-only posture for one table: the owner sees its row
// (Count is 1), the application role holds no UPDATE privilege on column, and the identical
// Update is refused 42501 for the owner and for the foreign tenant alike. A privilege denial is
// not tenant isolation; the foreign tenant's Count of 0 is.
func AssertTenantUpdateDenied(t testing.TB, dbs TenantDBs, owner, foreign, column string, p TenantUpdate) {
	t.Helper()
	if n, err := dbs.count(owner, p); err != nil || n != 1 {
		t.Fatalf("%s: the exact predicate matches %d owner rows, want 1 (%v)", p.Table, n, err)
	}
	var allowed bool
	if err := dbs.App.QueryRow(`SELECT has_column_privilege(current_user, $1, $2, 'UPDATE')`, p.Table, column).Scan(&allowed); err != nil || allowed {
		t.Fatalf("%s: application UPDATE privilege on %s = %v (%v), want none", p.Table, column, allowed, err)
	}
	for _, tenant := range []string{owner, foreign} {
		if _, err := dbs.update(tenant, p); !PermissionDenied(err) {
			t.Fatalf("%s: UPDATE as %s = %v, want permission denied (42501)", p.Table, tenant, err)
		}
	}
	if n, err := dbs.count(foreign, p); err != nil || n != 0 {
		t.Fatalf("%s: the foreign tenant sees %d owner rows, want 0 (%v)", p.Table, n, err)
	}
}

// PermissionDenied reports a PostgreSQL insufficient_privilege (42501) error.
func PermissionDenied(err error) bool {
	var pg *pq.Error
	return errors.As(err, &pg) && pg.Code == "42501"
}

// openUpdatePolicies replaces the USING and WITH CHECK expressions of every policy of table that
// applies to UPDATE (FOR UPDATE or FOR ALL) with true, commits, and returns the function that
// restores the original expressions.
func openUpdatePolicies(admin *sql.DB, table string) (func() error, error) {
	type policy struct{ name, using, check string }
	rows, err := admin.Query(`SELECT polname, coalesce(pg_get_expr(polqual, polrelid), ''), coalesce(pg_get_expr(polwithcheck, polrelid), '')
		FROM pg_policy WHERE polrelid = $1::regclass AND polcmd IN ('w', '*') AND polpermissive`, table)
	if err != nil {
		return nil, err
	}
	var policies []policy
	for rows.Next() {
		var p policy
		if err = rows.Scan(&p.name, &p.using, &p.check); err != nil {
			_ = rows.Close()
			return nil, err
		}
		policies = append(policies, p)
	}
	_ = rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(policies) == 0 {
		return nil, fmt.Errorf("no permissive UPDATE policy on %s", table)
	}
	alter := func(p policy, using, check string) string {
		q := `ALTER POLICY ` + pq.QuoteIdentifier(p.name) + ` ON ` + pq.QuoteIdentifier(table)
		var parts []string
		if using != "" {
			parts = append(parts, ` USING (`+using+`)`)
		}
		if check != "" {
			parts = append(parts, ` WITH CHECK (`+check+`)`)
		}
		return q + strings.Join(parts, "")
	}
	exec := func(statements []string) error {
		tx, err := admin.Begin()
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		for _, s := range statements {
			if _, err := tx.Exec(s); err != nil {
				return err
			}
		}
		return tx.Commit()
	}
	var open, restore []string
	for _, p := range policies {
		openCheck := ""
		if p.check != "" {
			openCheck = "true"
		}
		open = append(open, alter(p, "true", openCheck))
		restore = append(restore, alter(p, p.using, p.check))
	}
	if err = exec(open); err != nil {
		return nil, err
	}
	return func() error { return exec(restore) }, nil
}
