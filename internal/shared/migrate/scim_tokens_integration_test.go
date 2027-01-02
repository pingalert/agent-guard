//go:build integration

package migrate

// Shared 0032: scim_tokens. FORCE RLS and the application role's grants; the CHECKs; a revoked row
// frozen; scim_token_tenant a pinned SECURITY DEFINER lookup for tenancy_app only, returning revoked rows' tenants
// too; down drops it all.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"
)

const (
	stTenantA = "01940000-0000-7000-8000-0000000032a1"
	stAdminA  = "01940000-0000-7000-8000-0000000032a2"
	stTokenA  = "01940000-0000-7000-8000-0000000032a3"
	stTokenB  = "01940000-0000-7000-8000-0000000032a4"
)

func stDigest(word string) string {
	sum := sha256.Sum256([]byte(word))
	return hex.EncodeToString(sum[:])
}

// TestScimTokensMigration .
func TestScimTokensMigration(t *testing.T) {
	db := emptyDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r := Runner{DB: db}
	installFixture(t, r, func(m Migration) bool { return !(m.Module == "shared" && m.Version >= 32) })
	if ledgerHas(ctx, t, db, "shared", 32) || !ledgerHas(ctx, t, db, "shared", 31) {
		t.Fatal("fixture is not at shared 31")
	}
	if err := r.Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}
	if !ledgerHas(ctx, t, db, "shared", 32) {
		t.Fatal("ledger lacks shared 32")
	}

	var enabled, forced bool
	if err := db.QueryRowContext(ctx, `SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = 'scim_tokens'`).
		Scan(&enabled, &forced); err != nil || !enabled || !forced {
		t.Fatalf("scim_tokens rls: enabled %t forced %t (%v)", enabled, forced, err)
	}
	for _, c := range []struct {
		query string
		want  bool
	}{
		{`SELECT has_table_privilege('tenancy_app', 'scim_tokens', 'SELECT')`, true},
		{`SELECT has_table_privilege('tenancy_app', 'scim_tokens', 'INSERT')`, true},
		{`SELECT has_table_privilege('tenancy_app', 'scim_tokens', 'DELETE')`, false},
		{`SELECT has_table_privilege('tenancy_app', 'scim_tokens', 'TRUNCATE')`, false},
		{`SELECT has_column_privilege('tenancy_app', 'scim_tokens', 'revoked_at', 'UPDATE')`, true},
		{`SELECT has_column_privilege('tenancy_app', 'scim_tokens', 'revoked_by', 'UPDATE')`, true},
		{`SELECT has_column_privilege('tenancy_app', 'scim_tokens', 'last_used_at', 'UPDATE')`, true},
		{`SELECT has_column_privilege('tenancy_app', 'scim_tokens', 'token_sha256', 'UPDATE')`, false},
		{`SELECT has_column_privilege('tenancy_app', 'scim_tokens', 'tenant_id', 'UPDATE')`, false},
		{`SELECT has_column_privilege('tenancy_app', 'scim_tokens', 'label', 'UPDATE')`, false},
		{`SELECT has_table_privilege('public', 'scim_tokens', 'SELECT')`, false},
		{`SELECT has_function_privilege('tenancy_app', 'scim_tokens_guard()', 'EXECUTE')`, false},
	} {
		var got bool
		if err := db.QueryRowContext(ctx, c.query).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != c.want {
			t.Fatalf("scim_tokens grant: %s = %t, want %t", c.query, got, c.want)
		}
	}

	exec := func(q string, args ...any) error {
		_, err := db.ExecContext(ctx, q, args...)
		return err
	}
	refused := func(what string, err error, code string) {
		t.Helper()
		var pqErr *pq.Error
		if !errors.As(err, &pqErr) || string(pqErr.Code) != code {
			t.Fatalf("%s = %v, want SQLSTATE %s", what, err, code)
		}
	}
	insert := `INSERT INTO scim_tokens (id, tenant_id, token_sha256, label, created_by, revoked_at, revoked_by) VALUES ($1, $2, $3, $4, $5, $6, $7)`
	refused("non-hex digest", exec(insert, stTokenA, stTenantA, "placeholder-scim-token", "x", stAdminA, nil, nil), "23514")
	refused("empty label", exec(insert, stTokenA, stTenantA, stDigest("placeholder-scim-token-a"), "", stAdminA, nil, nil), "23514")
	refused("long label", exec(insert, stTokenA, stTenantA, stDigest("placeholder-scim-token-a"), strings.Repeat("x", 65), stAdminA, nil, nil), "23514")
	refused("half revoked", exec(insert, stTokenA, stTenantA, stDigest("placeholder-scim-token-a"), "x", stAdminA, time.Now(), nil), "23514")
	if err := exec(insert, stTokenA, stTenantA, stDigest("placeholder-scim-token-a"), "a", stAdminA, nil, nil); err != nil {
		t.Fatalf("insert: %v", err)
	}
	if err := exec(insert, stTokenB, stTenantA, stDigest("placeholder-scim-token-b"), "b", stAdminA, nil, nil); err != nil {
		t.Fatalf("insert: %v", err)
	}
	if err := exec(`UPDATE scim_tokens SET last_used_at = now() WHERE id = $1`, stTokenA); err != nil {
		t.Fatalf("usage on a live row: %v", err)
	}
	if err := exec(`UPDATE scim_tokens SET revoked_at = now(), revoked_by = $2 WHERE id = $1`, stTokenA, stAdminA); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	for name, q := range map[string]string{
		"revoked_at": `UPDATE scim_tokens SET revoked_at = now() WHERE id = $1`, "last_used_at": `UPDATE scim_tokens SET last_used_at = now() WHERE id = $1`,
		"revoked_by": `UPDATE scim_tokens SET revoked_by = revoked_by WHERE id = $1`,
	} {
		if err := exec(q, stTokenA); err == nil {
			t.Fatalf("revoked row changed: %s", name)
		}
	}

	var definer bool
	var returns, config string
	var appExec, publicExec bool
	if err := db.QueryRowContext(ctx, `SELECT p.prosecdef, p.prorettype::regtype::text, coalesce(array_to_string(p.proconfig, ','), ''),
		has_function_privilege('tenancy_app', p.oid, 'EXECUTE'), has_function_privilege('public', p.oid, 'EXECUTE')
		FROM pg_proc p WHERE p.proname = 'scim_token_tenant'`).Scan(&definer, &returns, &config, &appExec, &publicExec); err != nil {
		t.Fatal(err)
	}
	if !definer || returns != "uuid" || config != "search_path=pg_catalog,row_security=off" || !appExec || publicExec {
		t.Fatalf("scim_token_tenant shape: definer %t returns %s config %q tenancy_app %t public %t", definer, returns, config, appExec, publicExec)
	}
	var tenant *string
	if err := db.QueryRowContext(ctx, `SELECT scim_token_tenant($1)::text`, stDigest("placeholder-scim-token-a")).Scan(&tenant); err != nil ||
		tenant == nil || *tenant != stTenantA {
		t.Fatalf("scim_token_tenant of a revoked row = %v (%v)", tenant, err)
	}

	down, err := EmbeddedSQL("0032_scim_tokens.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	if err := exec(`DELETE FROM scim_tokens`); err != nil {
		t.Fatal(err)
	}
	if err := exec(string(down)); err != nil {
		t.Fatalf("down: %v", err)
	}
	var left int
	if err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM pg_class WHERE relname = 'scim_tokens')
		+ (SELECT count(*) FROM pg_proc WHERE proname IN ('scim_token_tenant', 'scim_tokens_guard'))`).Scan(&left); err != nil || left != 0 {
		t.Fatalf("after down %d objects remain (%v)", left, err)
	}
	up, err := EmbeddedSQL("0032_scim_tokens.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	if err := exec(string(up)); err != nil {
		t.Fatalf("up again: %v", err)
	}
}
