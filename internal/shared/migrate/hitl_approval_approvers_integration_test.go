//go:build integration

package migrate

// Governance 0055_hitl_approval_approvers: forced RLS with the tenant policy, the application role's grants (SELECT
// and INSERT only), tenant isolation, the CHECKs, one record per approver, request and step, no record for an approval
// that was there before, and the guard: a record belongs to an approval of its tenant, names users of its directory,
// and no role updates or deletes one.

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/lib/pq"
)

func TestHITLApprovalApproversMigration(t *testing.T) {
	db := emptyDB(t)
	ctx := context.Background()
	installFixture(t, Runner{DB: db}, func(m Migration) bool { return !(m.Module == "governance" && m.Version >= 55) })
	if ledgerHas(ctx, t, db, "governance", 55) {
		t.Fatal("the fixture already holds governance 55")
	}
	request := func(tenant string) string {
		t.Helper()
		id := rbID()
		if _, err := db.ExecContext(ctx, `INSERT INTO hitl_approval_requests (id, tenant_id, agent_run_id, capability, tool_version, resource_type,
			resource_id, environment, args_ref, args_sha256, risk_score, requester_principal_id, created_at, expires_at, idempotency_key, request_sha256)
			VALUES ($1,$2,$3,'payments.refund.execute',1,'refund',$3,'staging',$4,$5,40,$6,now(),now() + interval '1 hour',$7,$5)`,
			id, tenant, rbID(), "tenants/"+tenant+"/hitl/approvals/"+id+"/invocation.json", strings.Repeat("b", 64), rbUserA, "approvers-"+id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	first, other := request(rbTenantA), request(rbTenantB)
	if err := (Runner{DB: db}).Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}
	if !ledgerHas(ctx, t, db, "governance", 55) {
		t.Fatal("ledger lacks governance 55")
	}
	var rows int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM hitl_approval_approvers`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("records after the migration = %d %v, want none", rows, err)
	}
	var enabled, forced bool
	var policy string
	if err := db.QueryRowContext(ctx, `SELECT c.relrowsecurity, c.relforcerowsecurity, p.qual FROM pg_class c
		JOIN pg_policies p ON p.tablename = c.relname WHERE c.relname = 'hitl_approval_approvers'`).Scan(&enabled, &forced, &policy); err != nil {
		t.Fatal(err)
	}
	if !enabled || !forced || !strings.Contains(policy, "app.tenant_id") {
		t.Fatalf("rls %t forced %t policy %q", enabled, forced, policy)
	}
	for privilege, want := range map[string]bool{"SELECT": true, "INSERT": true, "UPDATE": false, "DELETE": false, "TRUNCATE": false} {
		var got bool
		if err := db.QueryRowContext(ctx, `SELECT has_table_privilege('tenancy_app', 'hitl_approval_approvers', $1)`, privilege).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("tenancy_app %s = %t, want %t", privilege, got, want)
		}
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	person := func(tenant, kind string) string {
		t.Helper()
		id := rbID()
		exec(`INSERT INTO principals (id, tenant_id, external_id, kind, user_name, display_name, active) VALUES ($1,$2,$3,$4,$3,'Person',true)`, id, tenant, "ext-"+id, kind)
		return id
	}
	user, group, foreign := person(rbTenantA, "user"), person(rbTenantA, "group"), person(rbTenantB, "user")
	const coApprover, decider = "0199b026-0000-7000-8000-0000000000c1", "0199b026-0000-7000-8000-0000000000c2"
	for approval, tenant := range map[string]string{first: rbTenantA, other: rbTenantB} {
		exec(`INSERT INTO hitl_approval_co_approvals (tenant_id, approval_id, approver_principal_id, call_digest, decided_at, idempotency_key)
			VALUES ($1,$2,$3,$4,now(),$5)`, tenant, approval, coApprover, strings.Repeat("d", 64), "co-"+approval)
	}
	type record struct {
		bound, tenant, approval, approver, step, matched string
		entries                                          []string
	}
	insert := func(r record) error {
		return rbApp(t, db, r.bound, func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO hitl_approval_approvers (tenant_id, approval_id, approver_principal_id, step, directory_ids, matched_by, recorded_at)
				VALUES ($1,$2,$3,$4,$5::uuid[],$6,now())`, r.tenant, r.approval, r.approver, r.step, pq.Array(r.entries), r.matched)
			return err
		})
	}
	good := record{rbTenantA, rbTenantA, first, coApprover, "co_approval", "external_id", []string{user}}
	many := make([]string, 17)
	for i := range many {
		many[i] = user
	}
	var texts []string
	for _, c := range []struct {
		name, code string
		change     func(*record)
	}{
		{"an unknown way to match", "23514", func(r *record) { r.matched = "email" }},
		{"no entry but a match", "23514", func(r *record) { r.entries = []string{} }},
		{"an entry but no match", "23514", func(r *record) { r.matched = "none" }},
		{"an unknown step", "23514", func(r *record) { r.step = "denial" }},
		{"17 entries", "23514", func(r *record) { r.entries = many }},
		{"a request that does not exist", "23503", func(r *record) { r.approval = rbID() }},
		{"another tenant's request under one's own tenant", "23503", func(r *record) { r.approval = other }},
		// The guard runs before the policy's check and does not see tenant B's request.
		{"another tenant's record", "23503", func(r *record) { r.tenant, r.approval, r.entries, r.matched = rbTenantB, other, []string{}, "none" }},
		{"somebody who did not co-approve", "23514", func(r *record) { r.approver = decider }},
		{"a decision on a pending request", "23514", func(r *record) { r.step = "approval" }},
		{"an entry nobody has", "23503", func(r *record) { r.entries = []string{user, rbID()} }},
		{"another tenant's entry", "23503", func(r *record) { r.entries = []string{foreign} }},
		{"a group", "23503", func(r *record) { r.entries = []string{group} }},
	} {
		r := good
		c.change(&r)
		err := insert(r)
		if rbCode(err) != c.code {
			t.Fatalf("%s: %v, want %s", c.name, err, c.code)
		}
		if strings.Contains(c.name, "request that does not exist") || strings.Contains(c.name, "another tenant's request") {
			texts = append(texts, err.Error())
		}
	}
	if len(texts) != 2 || texts[0] != texts[1] {
		t.Fatalf("no request and another tenant's request answer %q, want one text", texts)
	}
	// A temporary table of the application role does not stand in for the directory: Postgres would search it first.
	if err := rbApp(t, db, rbTenantA, func(ctx context.Context, tx *sql.Tx) error {
		nobody := rbID()
		if _, err := tx.ExecContext(ctx, `CREATE TEMPORARY TABLE principals (id uuid, tenant_id uuid, kind text) ON COMMIT DROP`); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO pg_temp.principals VALUES ($1, $2, 'user')`, nobody, rbTenantA); err != nil {
			t.Fatal(err)
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO hitl_approval_approvers (tenant_id, approval_id, approver_principal_id, step, directory_ids, matched_by, recorded_at)
			VALUES ($1,$2,$3,'co_approval',$4::uuid[],'external_id',now())`, rbTenantA, first, coApprover, pq.Array([]string{nobody}))
		return err
	}); rbCode(err) != "23503" {
		t.Fatalf("an entry only a temporary principals table has: %v, want 23503", err)
	}
	if err := insert(good); err != nil {
		t.Fatal(err)
	}
	if err := insert(good); rbCode(err) != "23505" {
		t.Fatalf("a second record of one step: %v, want 23505", err)
	}
	exec(`UPDATE hitl_approval_requests SET state = 'approved', decider_principal_id = $2, decided_at = now() WHERE id = $1`, first, decider)
	decision := good
	decision.step = "approval"
	if err := insert(decision); rbCode(err) != "23514" {
		t.Fatalf("a decision by somebody else: %v, want 23514", err)
	}
	decision.approver = decider
	if err := insert(decision); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{`UPDATE hitl_approval_approvers SET recorded_at = now()`, `DELETE FROM hitl_approval_approvers`} {
		if _, err := db.ExecContext(ctx, stmt); rbCode(err) != "40001" {
			t.Fatalf("%s as the owner: %v, want 40001", stmt, err)
		}
	}
	if err := rbApp(t, db, rbTenantB, func(ctx context.Context, tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT count(*) FROM hitl_approval_approvers`).Scan(&rows)
	}); err != nil || rows != 0 {
		t.Fatalf("tenant B reads %d records of tenant A (%v), want none", rows, err)
	}
}
