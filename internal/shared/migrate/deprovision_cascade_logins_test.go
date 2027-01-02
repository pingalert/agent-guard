package migrate

import (
	"strings"
	"testing"
)

// TestDeprovisionCascadeLoginsStatement: what governance 0056 must say, read from the embedded file (no database): a
// bounded lock wait, a default that leaves an older control API's row the first part, the new columns among those that
// never change, the completion rule, and no more than the one grant.
func TestDeprovisionCascadeLoginsStatement(t *testing.T) {
	raw, err := migrationFiles.ReadFile("sql/modules/governance/0056_deprovision_cascade_logins.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	var code []string
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "--") {
			code = append(code, line)
		}
	}
	sql := strings.Join(code, "\n")
	for _, want := range []string{
		"SET LOCAL lock_timeout = '10s';",
		"ADD COLUMN part smallint NOT NULL DEFAULT 1,",
		"UNIQUE (tenant_id, scim_principal_id, deactivated_at, part);",
		"LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS",
		"NEW.login_principal_ids, NEW.unclear_login_ids, NEW.part)",
		"OLD.login_principal_ids, OLD.unclear_login_ids, OLD.part) THEN",
		"(cardinality(NEW.login_principal_ids) > 1 OR cardinality(NEW.unclear_login_ids) > 0)",
		"IS DISTINCT FROM (to_jsonb(NEW.login_principal_ids), to_jsonb(NEW.unclear_login_ids)) THEN",
		"GRANT UPDATE (steps_done) ON principal_deprovision_cascades TO tenancy_app;",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("0056 lacks %q", want)
		}
	}
	if n := strings.Count(sql, "GRANT "); n != 1 {
		t.Errorf("0056 has %d grants, want the one", n)
	}
	for _, never := range []string{"DROP COLUMN", "DROP TABLE", "UPDATE principal_deprovision_cascades SET"} {
		if strings.Contains(sql, never) {
			t.Errorf("0056 holds %q: it only expands", never)
		}
	}
}
