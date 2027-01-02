package migrate

import (
	"strings"
	"testing"
)

// TestHITLApprovalApproversStatement: what governance 0055 must say, read from the embedded file (no database): a
// bounded lock wait, forced row security, no way for any role to update or delete a record, and the guard's four checks.
func TestHITLApprovalApproversStatement(t *testing.T) {
	raw, err := migrationFiles.ReadFile("sql/modules/governance/0055_hitl_approval_approvers.up.sql")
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
		"PRIMARY KEY (tenant_id, approval_id, approver_principal_id, step)",
		"cardinality(directory_ids) <= 16",
		"LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS",
		"BEFORE INSERT OR UPDATE OR DELETE ON hitl_approval_approvers",
		"WHERE id = NEW.approval_id AND tenant_id = NEW.tenant_id;",
		"c.tenant_id = NEW.tenant_id AND c.approval_id = NEW.approval_id AND c.approver_principal_id = NEW.approver_principal_id",
		"req.decider_principal_id IS DISTINCT FROM NEW.approver_principal_id",
		"p.id = e.id AND p.tenant_id = NEW.tenant_id AND p.kind = 'user'",
		"REVOKE ALL ON FUNCTION agp_hitl_approval_approver_guard() FROM PUBLIC;",
		"GRANT EXECUTE ON FUNCTION agp_hitl_approval_approver_guard() TO tenancy_app;",
		"ALTER TABLE hitl_approval_approvers ENABLE ROW LEVEL SECURITY;",
		"ALTER TABLE hitl_approval_approvers FORCE ROW LEVEL SECURITY;",
		"REVOKE ALL ON hitl_approval_approvers FROM PUBLIC;",
		"GRANT SELECT, INSERT ON hitl_approval_approvers TO tenancy_app;",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("0055 lacks %q", want)
		}
	}
	if n := strings.Count(sql, "GRANT "); n != 2 {
		t.Errorf("0055 has %d grants, want the two", n)
	}
	if n := strings.Count(sql, "tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid"); n != 2 {
		t.Errorf("0055 names the bound tenant %d times, want USING and WITH CHECK", n)
	}
}
