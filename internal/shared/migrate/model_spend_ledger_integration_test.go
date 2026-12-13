//go:build integration

package migrate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/lib/pq"
)

// TestModelSpendLedgerMigration (shared 0022): the trigger applies every entry to its tenant's balance under
// tenancy_app and refuses a reservation over its limit (EHM01); malformed entries and a negative balance are 23514;
// tenancy_app cannot write a balance, insert a correction, or update or delete an entry; both tables are tenant-scoped
// under FORCE RLS; entries are immutable for the owner too; the owner's corrections apply with the tenant bound; and
// the balance equals the sum and count of its entries.
func TestModelSpendLedgerMigration(t *testing.T) {
	db := emptyDB(t)
	ctx := context.Background()
	if err := (Runner{DB: db, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		t.Fatal(err)
	}
	const (
		tenantT = "01999999-0000-7000-8000-00000000c001"
		tenantU = "01999999-0000-7000-8000-00000000c002"
	)
	entries := 0
	entryID := func() string {
		entries++
		return fmt.Sprintf("01999999-0000-7000-8000-0000000c%04x", entries)
	}
	// spendTx runs fn in one transaction on the admin connection: as tenancy_app when app is set, with app.tenant_id
	// bound to tenant unless it is empty. It commits only when fn succeeds.
	spendTx := func(app bool, tenant string, fn func(tx *sql.Tx) error) error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if app {
			if _, err := tx.ExecContext(ctx, "SET LOCAL ROLE tenancy_app"); err != nil {
				t.Fatal(err)
			}
		}
		if tenant != "" {
			if _, err := tx.ExecContext(ctx, "SELECT set_config('app.tenant_id', $1, true)", tenant); err != nil {
				t.Fatal(err)
			}
		}
		if err := fn(tx); err != nil {
			return err
		}
		return tx.Commit()
	}
	exec := func(query string, args ...any) func(tx *sql.Tx) error {
		return func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, query, args...)
			return err
		}
	}
	const insertEntry = `INSERT INTO model_spend_ledger (tenant_id, id, kind, micros, limit_micros) VALUES ($1, $2, $3, $4, $5)`
	entry := func(tenant, kind string, micros int64, limit any) func(tx *sql.Tx) error {
		return exec(insertEntry, tenant, entryID(), kind, micros, limit)
	}
	ok := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	refused := func(what string, err error, code string) {
		t.Helper()
		var pqErr *pq.Error
		if !errors.As(err, &pqErr) || string(pqErr.Code) != code {
			t.Fatalf("%s = %v, want SQLSTATE %s", what, err, code)
		}
	}
	// balance reads a tenant's balance as the owner (RLS bypassed).
	balance := func(tenant string) (int64, int64) {
		t.Helper()
		var spent, revision int64
		if err := db.QueryRowContext(ctx, "SELECT spent_micros, revision FROM model_spend_balances WHERE tenant_id = $1", tenant).
			Scan(&spent, &revision); err != nil {
			t.Fatalf("balance of %s: %v", tenant, err)
		}
		return spent, revision
	}
	wantBalance := func(what, tenant string, spent, revision int64) {
		t.Helper()
		if gotSpent, gotRevision := balance(tenant); gotSpent != spent || gotRevision != revision {
			t.Fatalf("%s: balance = %d at revision %d, want %d at revision %d", what, gotSpent, gotRevision, spent, revision)
		}
	}

	// The gateway's writes, as tenancy_app bound to T: the trigger applies under tenancy_app (M8).
	ok("tenancy_app creates T's balance", spendTx(true, tenantT, exec("INSERT INTO model_spend_balances (tenant_id) VALUES ($1)", tenantT)))
	ok("reserve 600", spendTx(true, tenantT, entry(tenantT, "reserve", 600, 1000)))
	wantBalance("after reserve 600", tenantT, 600, 1)
	var appSpent, appRevision int64
	ok("tenancy_app reads T's balance", spendTx(true, tenantT, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, "SELECT spent_micros, revision FROM model_spend_balances WHERE tenant_id = $1", tenantT).
			Scan(&appSpent, &appRevision)
	}))
	if appSpent != 600 || appRevision != 1 {
		t.Fatalf("tenancy_app reads %d at revision %d, want 600 at 1", appSpent, appRevision)
	}
	// Over the limit (M1): EHM01, nothing changes, no row.
	overID := entryID()
	refused("reserve 500 over 1000", spendTx(true, tenantT, exec(insertEntry, tenantT, overID, "reserve", 500, 1000)), "EHM01")
	wantBalance("after the refused reserve", tenantT, 600, 1)
	var overRows int
	ok("count the refused entry", db.QueryRowContext(ctx, "SELECT count(*) FROM model_spend_ledger WHERE id = $1", overID).Scan(&overRows))
	if overRows != 0 {
		t.Fatalf("the refused reservation left %d rows", overRows)
	}
	ok("adjust -100", spendTx(true, tenantT, entry(tenantT, "adjust", -100, nil)))
	wantBalance("after adjust -100", tenantT, 500, 2)
	refused("adjust -600 below zero (M11)", spendTx(true, tenantT, entry(tenantT, "adjust", -600, nil)), "23514")
	wantBalance("after the refused adjust", tenantT, 500, 2)

	// Malformed entries (M10).
	refused("reserve without a limit", spendTx(true, tenantT, entry(tenantT, "reserve", 100, nil)), "23514")
	refused("adjust with a limit", spendTx(true, tenantT, entry(tenantT, "adjust", 100, 1000)), "23514")
	refused("micros 0", spendTx(true, tenantT, entry(tenantT, "adjust", 0, nil)), "23514")

	// Forging as tenancy_app (M2, M6, M7).
	refused("tenancy_app correction", spendTx(true, tenantT, entry(tenantT, "correction", -100, nil)), "42501")
	refused("tenancy_app updates a balance", spendTx(true, tenantT, exec("UPDATE model_spend_balances SET spent_micros = 0 WHERE tenant_id = $1", tenantT)), "42501")
	refused("tenancy_app inserts spent_micros", spendTx(true, tenantT, exec("INSERT INTO model_spend_balances (tenant_id, spent_micros) VALUES ($1, 0)", tenantT)), "42501")
	wantBalance("after the forging attempts", tenantT, 500, 2)
	privileges := []struct {
		query string
		want  bool
	}{
		{"SELECT has_table_privilege('tenancy_app', 'model_spend_ledger', 'UPDATE')", false},
		{"SELECT has_table_privilege('tenancy_app', 'model_spend_ledger', 'DELETE')", false},
		{"SELECT has_table_privilege('tenancy_app', 'model_spend_ledger', 'TRUNCATE')", false},
		{"SELECT has_table_privilege('tenancy_app', 'model_spend_balances', 'UPDATE')", false},
		{"SELECT has_column_privilege('tenancy_app', 'model_spend_balances', 'tenant_id', 'INSERT')", true},
		{"SELECT has_column_privilege('tenancy_app', 'model_spend_balances', 'spent_micros', 'INSERT')", false},
		{"SELECT has_function_privilege('public', 'public.model_spend_apply()', 'EXECUTE')", false},
	}
	for _, p := range privileges {
		var got bool
		ok(p.query, db.QueryRowContext(ctx, p.query).Scan(&got))
		if got != p.want {
			t.Fatalf("%s = %v, want %v", p.query, got, p.want)
		}
	}

	// Catalogue (M8, M13, M14).
	var definer bool
	var config sql.NullString
	ok("pg_proc", db.QueryRowContext(ctx, "SELECT prosecdef, proconfig::text FROM pg_proc WHERE oid = 'public.model_spend_apply()'::regprocedure").
		Scan(&definer, &config))
	if !definer || config.String != "{search_path=pg_catalog}" {
		t.Fatalf("model_spend_apply: prosecdef %v, proconfig %q; want true, {search_path=pg_catalog}", definer, config.String)
	}
	var roles string
	ok("pg_policies", db.QueryRowContext(ctx, "SELECT roles::text FROM pg_policies WHERE policyname = 'model_spend_ledger_gateway_kinds'").Scan(&roles))
	if roles != "{tenancy_app}" {
		t.Fatalf("model_spend_ledger_gateway_kinds roles = %s, want {tenancy_app}", roles)
	}

	// Tenancy (M3, M4, M9).
	refused("bound to T, an entry for U", spendTx(true, tenantT, entry(tenantU, "reserve", 100, 1000)), "42501")
	refused("bound to U, a balance for T", spendTx(true, tenantU, exec("INSERT INTO model_spend_balances (tenant_id) VALUES ($1)", tenantT)), "42501")
	refused("unbound balance insert", spendTx(true, "", exec("INSERT INTO model_spend_balances (tenant_id) VALUES ($1)", tenantU)), "42501")
	refused("unbound reserve", spendTx(true, "", entry(tenantU, "reserve", 100, 1000)), "42501")
	for _, table := range []string{"model_spend_balances", "model_spend_ledger"} {
		var n int
		ok("bound to U, count "+table, spendTx(true, tenantU, func(tx *sql.Tx) error {
			return tx.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&n)
		}))
		if n != 0 {
			t.Fatalf("bound to U, %s shows %d rows of T", table, n)
		}
	}
	refused("bound to U with no balance row, a reserve", spendTx(true, tenantU, entry(tenantU, "reserve", 100, 1000)), "EHM02")

	// As the owner (M5): entries are immutable, corrections apply with the tenant bound.
	refused("owner UPDATE", spendTx(false, "", exec("UPDATE model_spend_ledger SET micros = micros WHERE tenant_id = $1", tenantT)), "42501")
	refused("owner DELETE", spendTx(false, "", exec("DELETE FROM model_spend_ledger WHERE tenant_id = $1", tenantT)), "42501")
	refused("owner TRUNCATE", spendTx(false, "", exec("TRUNCATE model_spend_ledger")), "42501")
	ok("owner correction +250", spendTx(false, tenantT, entry(tenantT, "correction", 250, nil)))
	wantBalance("after correction +250", tenantT, 750, 3)
	ok("owner correction -250", spendTx(false, tenantT, entry(tenantT, "correction", -250, nil)))
	wantBalance("after correction -250", tenantT, 500, 4)
	ok("reserve 400 after the corrections", spendTx(true, tenantT, entry(tenantT, "reserve", 400, 1000)))
	wantBalance("after reserve 400", tenantT, 900, 5)

	// The invariant, read as the owner.
	var sum, count int64
	ok("sum", db.QueryRowContext(ctx, "SELECT coalesce(sum(micros), 0), count(*) FROM model_spend_ledger WHERE tenant_id = $1", tenantT).Scan(&sum, &count))
	if spent, revision := balance(tenantT); sum != 900 || count != 5 || spent != sum || revision != count {
		t.Fatalf("ledger sum %d count %d, balance %d revision %d; want 900 and 5 for both", sum, count, spent, revision)
	}
	var drift int
	ok("drift check", db.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT b.tenant_id FROM model_spend_balances b LEFT JOIN
		(SELECT tenant_id, sum(micros) s, count(*) n FROM model_spend_ledger GROUP BY tenant_id) l USING (tenant_id)
		WHERE b.spent_micros <> coalesce(l.s, 0) OR b.revision <> coalesce(l.n, 0)) d`).Scan(&drift))
	if drift != 0 {
		t.Fatalf("drift check returns %d tenants", drift)
	}
}
