//go:build integration

package migrate

// Shared 0036: login_principals. FORCE RLS and the application role's grants (insert, read, and change of the directory
// entry only); the first principal of an identity stands; the copied user names are cleared, real names and groups are
// not, and the runbook's repair does the same in one tenant; down drops the table.

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	lpTenant = "01940000-0000-7000-8000-0000000036a1"
	lpOther  = "01940000-0000-7000-8000-0000000036a2"
	lpFirst  = "01940000-0000-7000-8000-0000000036b1"
	lpSecond = "01940000-0000-7000-8000-0000000036b2"
)

// TestLoginPrincipalsMigration .
func TestLoginPrincipalsMigration(t *testing.T) {
	db := emptyDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r := Runner{DB: db}
	installFixture(t, r, func(m Migration) bool { return !(m.Module == "shared" && m.Version >= 36) })
	if ledgerHas(ctx, t, db, "shared", 36) || !ledgerHas(ctx, t, db, "shared", 35) {
		t.Fatal("fixture is not at shared 35")
	}
	people := []struct{ id, kind, user, name, want string }{
		{"01940000-0000-7000-8000-0000000036c1", "user", "ruth@corp.example", "ruth@corp.example", ""},
		{"01940000-0000-7000-8000-0000000036c2", "user", "Ruth.New", " ruth.new ", ""},
		{"01940000-0000-7000-8000-0000000036c3", "user", "ruth.new", "ruth.old", ""}, // the copy of an earlier user name
		{"01940000-0000-7000-8000-0000000036c4", "user", "ruth", "Ruth Placeholder", "Ruth Placeholder"},
		{"01940000-0000-7000-8000-0000000036c5", "group", "", "operators", "operators"},
	}
	for _, p := range people {
		if _, err := db.ExecContext(ctx, `INSERT INTO principals (id, tenant_id, external_id, kind, user_name, display_name, active)
			VALUES ($1::uuid, $2, 'ext-' || $1::text, $3, $4, $5, true)`, p.id, lpTenant, p.kind, p.user, p.name); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}
	if !ledgerHas(ctx, t, db, "shared", 36) {
		t.Fatal("ledger lacks shared 36")
	}
	for _, p := range people {
		var got string
		if err := db.QueryRowContext(ctx, `SELECT display_name FROM principals WHERE id = $1`, p.id).Scan(&got); err != nil || got != p.want {
			t.Fatalf("%s %s named %q is now %q (%v), want %q", p.kind, p.user, p.name, got, err, p.want)
		}
	}

	// The runbook's repair, its text as it stands, in one tenant: as the application role, and as a database owner who is
	// neither a superuser nor bypasses row-level security. It counts the logins, removes them and nothing else, and finds
	// none the second time. Another tenant's stored login stays.
	runbook, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "runbooks", "scim-provisioning.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, repair, found := strings.Cut(string(runbook), "\n### After the upgrade: remove stored logins")
	_, repair, inFence := strings.Cut(repair, "```sql\n")
	repair, _, closed := strings.Cut(repair, "```")
	if !found || !inFence || !closed || strings.Count(repair, "<tenant>") != 3 {
		t.Fatalf("the runbook's repair is not where it was: %q", repair)
	}
	if _, err = db.ExecContext(ctx, `CREATE ROLE ordinary_owner NOLOGIN NOSUPERUSER NOBYPASSRLS; GRANT USAGE ON SCHEMA public TO ordinary_owner;
		ALTER TABLE principals OWNER TO ordinary_owner; GRANT SELECT, INSERT, UPDATE ON principals TO tenancy_app`); err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, `INSERT INTO principals (id, tenant_id, external_id, kind, user_name, display_name, active)
		VALUES ('01940000-0000-7000-8000-0000000036c6', $1, 'ext-c6', 'user', 'zoe', 'zoe.old', true)`, lpOther); err != nil {
		t.Fatal(err)
	}
	operator, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer operator.Close()
	for _, role := range []string{"tenancy_app", "ordinary_owner"} {
		if _, err = db.ExecContext(ctx, `UPDATE principals SET display_name = CASE user_name WHEN 'ruth' THEN 'Ruth Placeholder' ELSE 'ruth.old' END
			WHERE kind = 'user' AND tenant_id = $1`, lpTenant); err != nil {
			t.Fatal(err)
		}
		if _, err = operator.ExecContext(ctx, `SET ROLE `+role); err != nil {
			t.Fatal(err)
		}
		for _, want := range []int{3, 0} {
			var people, logins int
			for _, statement := range strings.Split(strings.TrimSpace(strings.ReplaceAll(repair, "<tenant>", lpTenant)), ";") {
				if strings.HasPrefix(strings.TrimSpace(statement), "SELECT") {
					err = operator.QueryRowContext(ctx, statement).Scan(&people, &logins)
				} else {
					_, err = operator.ExecContext(ctx, statement)
				}
				if err != nil {
					t.Fatalf("the runbook's repair as %s: %v", role, err)
				}
			}
			if people != 4 || logins != want {
				t.Fatalf("the repair as %s counts %d people and %d logins, want 4 and %d", role, people, logins, want)
			}
		}
		if _, err = operator.ExecContext(ctx, `RESET ROLE`); err != nil {
			t.Fatal(err)
		}
		var left, names, foreign int
		if err = db.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE display_name = 'ruth.old'), count(*) FILTER (WHERE display_name IN ('Ruth Placeholder', 'operators')),
			count(*) FILTER (WHERE tenant_id = $1 AND display_name = 'zoe.old') FROM principals`, lpOther).Scan(&left, &names, &foreign); err != nil || left != 0 || names != 2 || foreign != 1 {
			t.Fatalf("after the repair as %s %d logins are left, %d names and %d of the other tenant's logins stand (%v), want 0, 2 and 1", role, left, names, foreign, err)
		}
	}

	var enabled, forced bool
	if err := db.QueryRowContext(ctx, `SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = 'login_principals'`).
		Scan(&enabled, &forced); err != nil || !enabled || !forced {
		t.Fatalf("login_principals rls: enabled %t forced %t (%v)", enabled, forced, err)
	}
	for privilege, want := range map[string]bool{"SELECT": true, "INSERT": true, "UPDATE": false, "DELETE": false, "TRUNCATE": false} {
		var got bool
		if err := db.QueryRowContext(ctx, `SELECT has_table_privilege('tenancy_app', 'login_principals', $1)`, privilege).Scan(&got); err != nil || got != want {
			t.Fatalf("tenancy_app %s = %t (%v), want %t", privilege, got, err, want)
		}
	}

	for column, want := range map[string]bool{"directory_id": true, "principal_id": false, "tenant_id": false, "issuer": false, "subject": false, "protocol": false} {
		var got bool
		if err := db.QueryRowContext(ctx, `SELECT has_column_privilege('tenancy_app', 'login_principals', $1, 'UPDATE')`, column).Scan(&got); err != nil || got != want {
			t.Fatalf("tenancy_app UPDATE of %s = %t (%v), want %t", column, got, err, want)
		}
	}

	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	exec := func(q string, args ...any) error {
		_, err := conn.ExecContext(ctx, q, args...)
		return err
	}
	insert := `INSERT INTO login_principals (tenant_id, issuer, subject, protocol, principal_id) VALUES ($1, 'https://idp.example', 'subject-1', $2, $3)
		ON CONFLICT (tenant_id, issuer, subject) DO NOTHING`
	for _, q := range []string{`SET ROLE tenancy_app`, `SELECT set_config('app.tenant_id', '` + lpTenant + `', false)`} {
		if err = exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if exec(insert, lpTenant, "ldap", lpFirst) == nil {
		t.Fatal("an unknown protocol is stored")
	}
	if err = exec(insert, lpTenant, "oidc", lpFirst); err != nil {
		t.Fatal(err)
	}
	if err = exec(insert, lpTenant, "oidc", lpSecond); err != nil {
		t.Fatal(err)
	}
	if exec(insert, lpOther, "oidc", lpSecond) == nil {
		t.Fatal("a row of another tenant is stored")
	}
	var id string
	if err = conn.QueryRowContext(ctx, `SELECT principal_id::text FROM login_principals`).Scan(&id); err != nil || id != lpFirst {
		t.Fatalf("the identity's principal is %s (%v), want the first one, %s", id, err, lpFirst)
	}
	if err = exec(`SELECT set_config('app.tenant_id', '` + lpOther + `', false)`); err != nil {
		t.Fatal(err)
	}
	var seen int
	if err = conn.QueryRowContext(ctx, `SELECT count(*) FROM login_principals`).Scan(&seen); err != nil || seen != 0 {
		t.Fatalf("another tenant sees %d rows (%v)", seen, err)
	}
	// The one change the application role may make stays in its tenant, also without a WHERE.
	changed, err := conn.ExecContext(ctx, `UPDATE login_principals SET directory_id = '01940000-0000-7000-8000-0000000036c6'`)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := changed.RowsAffected(); n != 0 {
		t.Fatalf("another tenant changes %d rows", n)
	}
	if err = exec(`RESET ROLE`); err != nil {
		t.Fatal(err)
	}
	var untouched bool
	if err = conn.QueryRowContext(ctx, `SELECT directory_id IS NULL FROM login_principals`).Scan(&untouched); err != nil || !untouched {
		t.Fatalf("another tenant changed the row's entry (%v)", err)
	}
	down, err := EmbeddedSQL("0036_login_principals.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	if err = exec(string(down)); err != nil {
		t.Fatalf("down: %v", err)
	}
	var gone bool
	if err = conn.QueryRowContext(ctx, `SELECT to_regclass('public.login_principals') IS NULL`).Scan(&gone); err != nil || !gone {
		t.Fatalf("down left login_principals (%v)", err)
	}
}

// TestLoginPrincipalsMigrationMeetsALock: with 50,000 people, a transaction that holds one person's row for longer than
// the bound fails the migration, which leaves no table, no ledger row and every name as it was; when the row is free the
// same migration succeeds. The log has the time it took.
func TestLoginPrincipalsMigrationMeetsALock(t *testing.T) {
	db := emptyDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
	defer cancel()
	r := Runner{DB: db}
	installFixture(t, r, func(m Migration) bool { return !(m.Module == "shared" && m.Version >= 36) })
	if _, err := db.ExecContext(ctx, `INSERT INTO principals (id, tenant_id, external_id, kind, user_name, display_name, active)
		SELECT ('01940000-0000-7000-8000-' || lpad(to_hex(n), 12, '0'))::uuid, CASE WHEN n % 2 = 0 THEN $1::uuid ELSE $2::uuid END, 'ext-' || n, 'user',
			'person' || n || '@corp.example', 'person' || n || '@corp.example', true FROM generate_series(1, 50000) n`, lpTenant, lpOther); err != nil {
		t.Fatal(err)
	}
	holder, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback() }()
	if _, err = holder.ExecContext(ctx, `SELECT 1 FROM principals WHERE external_id = 'ext-49999' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	state := func() (table sql.NullString, named int) {
		t.Helper()
		if err := db.QueryRowContext(ctx, `SELECT to_regclass('public.login_principals')::text, (SELECT count(*) FROM principals WHERE display_name <> '')`).Scan(&table, &named); err != nil {
			t.Fatal(err)
		}
		return table, named
	}
	waiting, stop := context.WithTimeout(ctx, 25*time.Second)
	defer stop()
	start := time.Now()
	if err = r.Up(waiting); err == nil || time.Since(start) > 20*time.Second {
		t.Fatalf("a migration that meets a lock ends after %s with %v, want an error after about 10s", time.Since(start).Round(time.Second), err)
	}
	if table, named := state(); table.Valid || named != 50000 || ledgerHas(ctx, t, db, "shared", 36) {
		t.Fatalf("the failed migration left the table %q and %d of 50000 names", table.String, named)
	}
	if err = holder.Rollback(); err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	if err = r.Up(ctx); err != nil {
		t.Fatalf("the repeated migration: %v", err)
	}
	t.Logf("50,000 people: the migration took %s", time.Since(start).Round(10*time.Millisecond))
	if table, named := state(); !table.Valid || named != 0 || !ledgerHas(ctx, t, db, "shared", 36) {
		t.Fatalf("the repeated migration left the table %q and %d names", table.String, named)
	}
}
