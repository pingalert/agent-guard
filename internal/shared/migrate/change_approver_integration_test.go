//go:build integration

package migrate

// shared 0020 and governance 0032: change-approver is the checker of every
// maker-checker kind and an auditor never checks. Decisions recorded before 0032
// stay as history; the database refuses every new decision by another role.

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/lib/pq"
	"gopkg.in/yaml.v3"
)

const (
	approverTenant = "01930000-0000-7000-8000-0000000000a1"
	approverMaker  = "01930000-0000-7000-8000-0000000000b1"
	approverOther  = "01930000-0000-7000-8000-0000000000b2"
	legacyL1       = "01930000-0000-7000-8000-0000000000c1"
	legacyL2       = "01930000-0000-7000-8000-0000000000c2"
	legacyL3       = "01930000-0000-7000-8000-0000000000c3"
	pendingL4      = "01930000-0000-7000-8000-0000000000c4"
	pendingL5      = "01930000-0000-7000-8000-0000000000c5"
	newAuditorRow  = "01930000-0000-7000-8000-0000000000c6"
	newControlRow  = "01930000-0000-7000-8000-0000000000c7"
)

// sodRow is one sod_change_requests row, valid under governance 0016: a decided row carries its
// checker, decision time and evidence; an executed row its execution time.
type sodRow struct {
	id, kind, makerRole, checkerRole, state, execution string
}

func insertSodRow(ctx context.Context, db *sql.DB, r sodRow) error {
	_, err := db.ExecContext(ctx, `INSERT INTO sod_change_requests (id, tenant_id, kind, subject, payload, payload_digest,
		maker_principal_id, maker_role, checker_principal_id, checker_role, state, execution_state, evidence_ref, evidence_sha256,
		created_at, expires_at, decided_at, executed_at, idempotency_key, request_sha256)
	VALUES ($1::uuid, $2::uuid, $3, 'change:' || $1, '{}'::jsonb, repeat('a', 64), $4::uuid, $5,
		CASE WHEN $7::text = 'pending' THEN NULL ELSE $6::uuid END, NULLIF($8::text, ''), $7, $9,
		CASE WHEN $7::text = 'pending' THEN NULL ELSE 'tenants/' || $2 || '/sod/' || $2 || '/' || $1 || '.json' END,
		CASE WHEN $7::text = 'pending' THEN NULL ELSE repeat('e', 64) END,
		now() - interval '1 hour', now() + interval '71 hours',
		CASE WHEN $7::text = 'pending' THEN NULL ELSE now() END,
		CASE WHEN $9::text = 'waiting' THEN NULL ELSE now() END,
		'key-' || $1, repeat('b', 64))`,
		r.id, approverTenant, r.kind, approverMaker, r.makerRole, approverOther, r.state, r.checkerRole, r.execution)
	return err
}

// decideRow records an approval of a pending row by checker role.
func decideRow(ctx context.Context, db *sql.DB, id, role string) error {
	_, err := db.ExecContext(ctx, `UPDATE sod_change_requests SET state = 'approved', checker_principal_id = $2::uuid,
		checker_role = $3, decided_at = now(), evidence_ref = 'tenants/' || tenant_id::text || '/sod/' || tenant_id::text || '/' || id::text || '.json',
		evidence_sha256 = repeat('e', 64) WHERE id = $1::uuid`, id, approverOther, role)
	return err
}

// requireTriggerRefusal: SQLSTATE 23514 with the 0032 trigger's own message (a CHECK
// constraint raises 23514 too, so the message tells the trigger apart).
func requireTriggerRefusal(t *testing.T, err error, role, what string) {
	t.Helper()
	var pe *pq.Error
	want := "checker role " + role + " may not decide a change request"
	if !errors.As(err, &pe) || pe.Code != "23514" || pe.Message != want {
		t.Fatalf("%s: %v, want 23514 %q", what, err, want)
	}
}

func rowState(ctx context.Context, t *testing.T, db *sql.DB, id string) (state, checker, execution, evidence string) {
	t.Helper()
	if err := db.QueryRowContext(ctx, `SELECT state, coalesce(checker_role, ''), execution_state, coalesce(evidence_ref, '') || ':' || coalesce(evidence_sha256, '')
		FROM sod_change_requests WHERE id = $1::uuid`, id).Scan(&state, &checker, &execution, &evidence); err != nil {
		t.Fatal(err)
	}
	return state, checker, execution, evidence
}

func ledgerHas(ctx context.Context, t *testing.T, db *sql.DB, module string, version int) bool {
	t.Helper()
	var ok bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM public.platform_migration_ledger WHERE module = $1 AND version = $2 AND NOT dirty)`,
		module, version).Scan(&ok); err != nil {
		t.Fatal(err)
	}
	return ok
}

// TestChangeApproverMigrationKeepsHistory: a database at shared 19 and governance 31 holding
// decisions by an auditor and an adjudicator upgrades; those rows stay as recorded and an
// approved one still executes; afterwards only a change-approver (or a security lead, on its
// own kinds) decides, on update and on insert.
func TestChangeApproverMigrationKeepsHistory(t *testing.T) {
	db := emptyDB(t)
	ctx := context.Background()
	r := Runner{DB: db}
	installFixture(t, r, func(m Migration) bool {
		return (m.Module == "shared" && m.Version <= 19) || (m.Module == "governance" && m.Version <= 31)
	})
	if ledgerHas(ctx, t, db, "shared", 20) || ledgerHas(ctx, t, db, "governance", 32) {
		t.Fatal("fixture already holds shared 20 or governance 32")
	}
	legacy := []sodRow{
		{id: legacyL1, kind: "policy_change", makerRole: "operator", checkerRole: "auditor", state: "approved", execution: "waiting"},
		{id: legacyL2, kind: "kill_recovery", makerRole: "operator", checkerRole: "auditor", state: "rejected", execution: "waiting"},
		{id: legacyL3, kind: "benchmark_change", makerRole: "admin", checkerRole: "adjudicator", state: "approved", execution: "recorded"},
		{id: pendingL4, kind: "policy_change", makerRole: "admin", state: "pending", execution: "waiting"},
		{id: pendingL5, kind: "audit_admin", makerRole: "admin", state: "pending", execution: "waiting"},
	}
	before := map[string][4]string{}
	for _, row := range legacy {
		if err := insertSodRow(ctx, db, row); err != nil {
			t.Fatalf("legacy row %s: %v", row.id, err)
		}
		s, c, e, ev := rowState(ctx, t, db, row.id)
		before[row.id] = [4]string{s, c, e, ev}
	}
	if err := r.Up(ctx); err != nil {
		t.Fatalf("up over legacy decisions: %v", err)
	}
	if !ledgerHas(ctx, t, db, "shared", 20) || !ledgerHas(ctx, t, db, "governance", 32) {
		t.Fatal("ledger lacks shared 20 or governance 32")
	}
	for _, id := range []string{legacyL1, legacyL2, legacyL3} {
		s, c, e, ev := rowState(ctx, t, db, id)
		if got := [4]string{s, c, e, ev}; got != before[id] {
			t.Fatalf("legacy row %s changed: %v, was %v", id, got, before[id])
		}
	}
	// An approved request recorded before the upgrade still executes as recorded.
	if _, err := db.ExecContext(ctx, `UPDATE sod_change_requests SET execution_state = 'executed', executed_at = now() WHERE id = $1::uuid`, legacyL1); err != nil {
		t.Fatalf("legacy approval does not execute: %v", err)
	}
	if _, c, e, _ := rowState(ctx, t, db, legacyL1); c != "auditor" || e != "executed" {
		t.Fatalf("L1 after execution: checker %s execution %s", c, e)
	}
	// A pending request: an auditor or an adjudicator cannot decide it; a change-approver can.
	for _, role := range []string{"auditor", "adjudicator"} {
		requireTriggerRefusal(t, decideRow(ctx, db, pendingL4, role), role, "decide L4 as "+role)
		if s, c, _, _ := rowState(ctx, t, db, pendingL4); s != "pending" || c != "" {
			t.Fatalf("L4 after a refused %s decision: %s %q", role, s, c)
		}
	}
	if err := decideRow(ctx, db, pendingL4, "change-approver"); err != nil {
		t.Fatalf("change-approver decides L4: %v", err)
	}
	if s, c, _, _ := rowState(ctx, t, db, pendingL4); s != "approved" || c != "change-approver" {
		t.Fatalf("L4 after a change-approver decision: %s %s", s, c)
	}
	// A new decided row: refused with an auditor checker, inserted with a change-approver.
	requireTriggerRefusal(t, insertSodRow(ctx, db, sodRow{id: newAuditorRow, kind: "policy_change", makerRole: "operator", checkerRole: "auditor",
		state: "approved", execution: "waiting"}), "auditor", "insert a decision by an auditor")
	if err := insertSodRow(ctx, db, sodRow{id: newControlRow, kind: "policy_change", makerRole: "operator", checkerRole: "change-approver",
		state: "approved", execution: "waiting"}); err != nil {
		t.Fatalf("insert a decision by a change-approver: %v", err)
	}
	// A security lead passes the trigger but still only checks its own kinds (0016).
	var pe *pq.Error
	if err := decideRow(ctx, db, pendingL5, "security-lead"); !errors.As(err, &pe) || pe.Constraint != "sod_change_requests_security_lead" {
		t.Fatalf("security-lead decides audit_admin: %v, want sod_change_requests_security_lead", err)
	}
	var def string
	if err := db.QueryRowContext(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'sod_change_requests_checker_role'`).Scan(&def); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(def, "change-approver") {
		t.Fatalf("sod_change_requests_checker_role = %s, want change-approver", def)
	}
}

// TestRoleDefinitionsMatchRBAC: after the migrations the role vocabulary equals the RBAC
// matrix roles, and a second Up changes nothing.
func TestRoleDefinitionsMatchRBAC(t *testing.T) {
	raw, err := os.ReadFile("../rbac/testdata/matrix.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var matrix struct {
		Roles map[string][]string `yaml:"roles"`
	}
	if err = yaml.Unmarshal(raw, &matrix); err != nil {
		t.Fatal(err)
	}
	var want []string
	for role := range matrix.Roles {
		want = append(want, role)
	}
	slices.Sort(want)
	if len(want) != 8 {
		t.Fatalf("RBAC matrix roles = %v, want 8", want)
	}
	db := emptyDB(t)
	ctx := context.Background()
	r := Runner{DB: db}
	names := func() []string {
		rows, err := db.QueryContext(ctx, `SELECT name FROM role_definitions ORDER BY name`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				t.Fatal(err)
			}
			out = append(out, name)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	for round := 1; round <= 2; round++ {
		if err := r.Up(ctx); err != nil {
			t.Fatalf("up %d: %v", round, err)
		}
		if got := names(); !slices.Equal(got, want) {
			t.Fatalf("up %d: role_definitions = %v, want %v", round, got, want)
		}
	}
}
