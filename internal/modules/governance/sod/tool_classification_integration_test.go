//go:build integration

package sod

// the tool_classification change request kind. A maker (admin or operator;
// the agent-owner since, no longer) files a request naming a held tool version and its declared class; a
// change-approver who is not the version's author approves it; the execute step records the
// approval, which governance 0034's guard accepts only from that approved, waiting request.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
)

const (
	classTenantA = "01900000-0000-7000-8000-000000000ca1"
	classTenantB = "01900000-0000-7000-8000-000000000cb1"
	classTenantC = "01900000-0000-7000-8000-000000000cc1"
	classTenantD = "01900000-0000-7000-8000-000000000cd1"
	classTenantE = "01900000-0000-7000-8000-000000000ce1"
	classTenantF = "01900000-0000-7000-8000-000000000cf1"
	agentOwner1  = "01900000-0000-7000-8000-0000000000c7"
	author1      = "01900000-0000-7000-8000-0000000000c8"
	approver2    = "01900000-0000-7000-8000-0000000000c9"

	approvalGuardMessage = "a tool classification is recorded only with its approved tool_classification change request"
)

// appExec runs one statement as tenancy_app with tenant bound and commits.
func appExec(fx *pgFixture, tenant, query string, args ...any) error {
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		return err
	}
	tx, err := fx.app.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, query, args...); err != nil {
		return err
	}
	return tx.Commit()
}

// seedTool registers a tool as tenancy_app and returns its row id.
func seedTool(t *testing.T, fx *pgFixture, tenant, id, name string) string {
	t.Helper()
	if err := appExec(fx, tenant, `INSERT INTO tools (id, tenant_id, name, description, version, created_at, updated_at, idempotency_key)
		VALUES ($1, $2, $3, 'seeded', 1, now(), now(), 'tool-' || $3)`, id, tenant, name); err != nil {
		t.Fatalf("seed tool %s: %v", name, err)
	}
	return id
}

// seedVersion records one version as tenancy_app; governance 0034's insert guard decides
// whether class (declared or held) is the right one.
func seedVersion(t *testing.T, fx *pgFixture, tenant, toolID string, ordinal int, class, risk, rev, author string) {
	t.Helper()
	if err := appExec(fx, tenant, `INSERT INTO tool_versions (id, tenant_id, tool_id, ordinal, description, json_schema, base_risk, reversibility,
		environments, classification, classified_by, created_at, idempotency_key)
		VALUES (gen_random_uuid(), $1, $2, $3, 'd', '{"type":"object"}', $4::agp_tool_base_risk, $5::agp_tool_reversibility, ARRAY['local'], $6, $7,
		now(), 'version-' || gen_random_uuid()::text)`, tenant, toolID, ordinal, risk, rev, class, author); err != nil {
		t.Fatalf("seed version %d: %v", ordinal, err)
	}
}

func classPayload(tool string, version int, risk, rev string) map[string]any {
	return map[string]any{"tool_name": tool, "tool_version": version, "base_risk": risk, "reversibility": rev}
}

// file posts a tool_classification change request and returns the status and body.
func (h *harness) file(t *testing.T, tenant, role, maker string, payload map[string]any) (int, map[string]any) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"kind": KindToolClassification, "payload": payload})
	return h.do(t, as(t, tenant, role, maker), http.MethodPost, "/v1/change-requests", string(body))
}

func requireDetails(t *testing.T, what string, code int, out map[string]any, status int, reason string) {
	t.Helper()
	if code != status || fmt.Sprint(out["details"]) != "["+reason+"]" {
		t.Fatalf("%s = %d %v, want %d %s", what, code, out, status, reason)
	}
}

func requireLastDeny(t *testing.T, fx *pgFixture, tenant string, before int, reason string) {
	t.Helper()
	rows := denyRows(t, fx, tenant)
	if len(rows) != before+1 || rows[len(rows)-1]["reason"] != reason || rows[len(rows)-1]["kind"] != string(KindToolClassification) {
		t.Fatalf("deny audit %v (had %d), want one more with %s", rows, before, reason)
	}
}

func changeRows(t *testing.T, fx *pgFixture, tenant string) int {
	t.Helper()
	var n int
	if err := fx.admin.QueryRow(`SELECT count(*) FROM sod_change_requests WHERE tenant_id = $1`, tenant).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// approvalOf reads the approval row of one version as the owner ("" when none).
func approvalOf(t *testing.T, fx *pgFixture, tenant, toolID string, ordinal int) string {
	t.Helper()
	var change, approvedBy, risk, rev string
	err := fx.admin.QueryRow(`SELECT change_request_id::text, approved_by::text, base_risk::text, reversibility::text FROM tool_version_classifications
		WHERE tenant_id = $1 AND tool_id = $2 AND ordinal = $3`, tenant, toolID, ordinal).Scan(&change, &approvedBy, &risk, &rev)
	if errors.Is(err, sql.ErrNoRows) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return change + " " + approvedBy + " " + risk + "/" + rev
}

func (h *harness) execute(t *testing.T, tenant, id string) string {
	t.Helper()
	outcome, err := (WorkflowActivities{Service: h.svc}).ExecuteChange(context.Background(), tenant, id)
	if err != nil {
		t.Fatalf("execute %s: %v", id, err)
	}
	return outcome
}

// insertDecided writes one decided tool_classification change request as the owner (valid under
// governance 0016 and 0032), bypassing the service's checks.
func insertDecided(t *testing.T, fx *pgFixture, id, tenant string, payload map[string]any, maker, checker, execution string) {
	t.Helper()
	raw, _ := json.Marshal(payload)
	if _, err := fx.admin.Exec(`INSERT INTO sod_change_requests (id, tenant_id, kind, subject, payload, payload_digest, maker_principal_id, maker_role,
		checker_principal_id, checker_role, state, execution_state, evidence_ref, evidence_sha256, created_at, expires_at, decided_at, executed_at,
		idempotency_key, request_sha256)
		VALUES ($1::uuid, $2::uuid, 'tool_classification', 'tool-class:' || ($3::jsonb->>'tool_name') || '@' || ($3::jsonb->>'tool_version'), $3::jsonb,
		repeat('a', 64), $4::uuid, 'operator', $5::uuid, 'change-approver', 'approved', $6::text,
		'tenants/' || $2::uuid::text || '/sod/' || $2::uuid::text || '/' || $1::uuid::text || '.json', repeat('e', 64),
		now() - interval '1 hour', now() + interval '71 hours', now(), CASE WHEN $6::text = 'waiting' THEN NULL ELSE now() END,
		'decided-' || $1::uuid::text, repeat('b', 64))`, id, tenant, string(raw), maker, checker, execution); err != nil {
		t.Fatalf("insert decided request %s: %v", id, err)
	}
}

// TestToolClassificationChangeRequestFlow: filing and approving need a version pending with
// exactly the payload's class; auditors and the maker never approve, nor does the version's
// author; the approved change records the approval; a deleted tool or a wrong class fails the
// execution and the version stays pending.
func TestToolClassificationChangeRequestFlow(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx)
	tenant := classTenantA
	repo := seedTool(t, fx, tenant, "01900000-0000-7000-8000-000000000d01", "repo.read_file")
	seedVersion(t, fx, tenant, repo, 1, "held", "low", "reversible", author1)
	seedVersion(t, fx, tenant, repo, 2, "declared", "high", "irreversible", author1)

	// Filing for a version that is not pending with that class: 412, audited, no row.
	for _, payload := range []map[string]any{classPayload("repo.read_file", 2, "high", "irreversible"), classPayload("repo.read_file", 1, "medium", "reversible")} {
		rows, denies := changeRows(t, fx, tenant), len(denyRows(t, fx, tenant))
		code, out := h.file(t, tenant, "operator", agentOwner1, payload)
		requireDetails(t, fmt.Sprintf("file %v", payload), code, out, http.StatusPreconditionFailed, ReasonClassificationNotPending)
		requireLastDeny(t, fx, tenant, denies, ReasonClassificationNotPending)
		if changeRows(t, fx, tenant) != rows {
			t.Fatalf("a refused request wrote a row: %v", payload)
		}
	}
	held := classPayload("repo.read_file", 1, "low", "reversible")
	// The agent-owner no longer files a classification: 403 conflicting_roles,
	// audited, no row. The same principal files A as an operator.
	rows, denies := changeRows(t, fx, tenant), len(denyRows(t, fx, tenant))
	code, out := h.file(t, tenant, "agent-owner", agentOwner1, held)
	requireDetails(t, "file as agent-owner", code, out, http.StatusForbidden, ReasonConflictingRoles)
	requireLastDeny(t, fx, tenant, denies, ReasonConflictingRoles)
	if changeRows(t, fx, tenant) != rows {
		t.Fatal("a refused agent-owner request wrote a row")
	}
	code, a := h.file(t, tenant, "operator", agentOwner1, held)
	if code != http.StatusCreated || a["subject"] != "tool-class:repo.read_file@1" || a["state"] != StatePending {
		t.Fatalf("file A = %d %v", code, a)
	}
	code, b := h.file(t, tenant, "operator", operator1, held)
	if code != http.StatusCreated {
		t.Fatalf("file B = %d %v", code, b)
	}
	idA, idB := a["id"].(string), b["id"].(string)
	code, out = h.decide(t, tenant, "auditor", auditor1, idA, "approve")
	requireDetails(t, "auditor approves A", code, out, http.StatusForbidden, ReasonConflictingRoles)
	code, out = h.decide(t, tenant, "change-approver", agentOwner1, idA, "approve")
	requireDetails(t, "maker approves A", code, out, http.StatusForbidden, ReasonSelfApproval)
	if code, out = h.decide(t, tenant, "change-approver", approver1, idA, "approve"); code != http.StatusOK || out["state"] != StateApproved {
		t.Fatalf("change-approver approves A = %d %v", code, out)
	}
	if outcome := h.execute(t, tenant, idA); outcome != ExecExecuted {
		t.Fatalf("execute A = %s", outcome)
	}
	if got := approvalOf(t, fx, tenant, repo, 1); got != idA+" "+approver1+" low/reversible" {
		t.Fatalf("approval of v1 = %q", got)
	}
	// v1 is approved: approving B and filing C are refused.
	denies = len(denyRows(t, fx, tenant))
	code, out = h.decide(t, tenant, "change-approver", approver1, idB, "approve")
	requireDetails(t, "approve B", code, out, http.StatusPreconditionFailed, ReasonClassificationNotPending)
	requireLastDeny(t, fx, tenant, denies, ReasonClassificationNotPending)
	if code, out = h.do(t, as(t, tenant, "auditor", auditor1), http.MethodGet, "/v1/change-requests/"+idB, ""); code != http.StatusOK || out["state"] != StatePending {
		t.Fatalf("B after the refused approval = %d %v", code, out)
	}
	code, out = h.file(t, tenant, "operator", operator1, held)
	requireDetails(t, "file C", code, out, http.StatusPreconditionFailed, ReasonClassificationNotPending)

	// A rejected request records nothing.
	crm := seedTool(t, fx, tenant, "01900000-0000-7000-8000-000000000d02", "crm.lookup")
	seedVersion(t, fx, tenant, crm, 1, "held", "medium", "compensable", author1)
	code, rej := h.file(t, tenant, "operator", operator1, classPayload("crm.lookup", 1, "medium", "compensable"))
	if code != http.StatusCreated {
		t.Fatalf("file for crm.lookup = %d %v", code, rej)
	}
	if code, out = h.decide(t, tenant, "change-approver", approver1, rej["id"].(string), "reject"); code != http.StatusOK || out["state"] != StateRejected {
		t.Fatalf("reject = %d %v", code, out)
	}
	if outcome := h.execute(t, tenant, rej["id"].(string)); outcome != ExecFailed || approvalOf(t, fx, tenant, crm, 1) != "" {
		t.Fatalf("a rejected request recorded an approval (execute %s)", outcome)
	}

	// The version's author never approves its class, whatever role it acts in.
	kb := seedTool(t, fx, tenant, "01900000-0000-7000-8000-000000000d03", "kb.search")
	seedVersion(t, fx, tenant, kb, 1, "held", "low", "reversible", author1)
	code, byOther := h.file(t, tenant, "operator", operator1, classPayload("kb.search", 1, "low", "reversible"))
	if code != http.StatusCreated {
		t.Fatalf("file for kb.search = %d %v", code, byOther)
	}
	denies = len(denyRows(t, fx, tenant))
	code, out = h.decide(t, tenant, "change-approver", author1, byOther["id"].(string), "approve")
	requireDetails(t, "the author approves", code, out, http.StatusForbidden, ReasonSelfApproval)
	requireLastDeny(t, fx, tenant, denies, ReasonSelfApproval)
	if code, out = h.do(t, as(t, tenant, "auditor", auditor1), http.MethodGet, "/v1/change-requests/"+byOther["id"].(string), ""); code != http.StatusOK || out["state"] != StatePending {
		t.Fatalf("after the author's approval = %d %v", code, out)
	}
	if code, out = h.decide(t, tenant, "change-approver", approver2, byOther["id"].(string), "approve"); code != http.StatusOK {
		t.Fatalf("another change-approver approves = %d %v", code, out)
	}

	// Another tenant's held version is not pending here.
	billing := seedTool(t, fx, classTenantB, "01900000-0000-7000-8000-000000000d04", "billing.lookup")
	seedVersion(t, fx, classTenantB, billing, 1, "held", "low", "reversible", author1)
	code, out = h.file(t, tenant, "operator", operator1, classPayload("billing.lookup", 1, "low", "reversible"))
	requireDetails(t, "file for another tenant's version", code, out, http.StatusPreconditionFailed, ReasonClassificationNotPending)

	// Failed execution: the tool is deleted after the approval.
	purge := seedTool(t, fx, tenant, "01900000-0000-7000-8000-000000000d05", "data.purge")
	seedVersion(t, fx, tenant, purge, 1, "held", "low", "reversible", author1)
	code, del := h.file(t, tenant, "operator", operator1, classPayload("data.purge", 1, "low", "reversible"))
	if code != http.StatusCreated {
		t.Fatalf("file for data.purge = %d %v", code, del)
	}
	if code, out = h.decide(t, tenant, "change-approver", approver1, del["id"].(string), "approve"); code != http.StatusOK {
		t.Fatalf("approve for data.purge = %d %v", code, out)
	}
	if _, err := fx.admin.Exec(`UPDATE tools SET deleted_at = now(), version = version + 1 WHERE id = $1`, purge); err != nil {
		t.Fatal(err)
	}
	if outcome := h.execute(t, tenant, del["id"].(string)); outcome != ExecFailed || approvalOf(t, fx, tenant, purge, 1) != "" {
		t.Fatalf("execute for a deleted tool = %s", outcome)
	}
	if rows := auditRows(t, fx, tenant, "agp.change.execute"); len(rows) == 0 || rows[len(rows)-1]["_outcome"] != "failed" ||
		rows[len(rows)-1]["kind"] != string(KindToolClassification) {
		t.Fatalf("execute audit = %v", rows)
	}

	// Failed execution: an approved request naming the wrong class; then a correct one executes.
	fetch := seedTool(t, fx, tenant, "01900000-0000-7000-8000-000000000d06", "web.fetch")
	seedVersion(t, fx, tenant, fetch, 1, "held", "low", "reversible", author1)
	wrong := "01900000-0000-7000-8000-000000000e01"
	insertDecided(t, fx, wrong, tenant, classPayload("web.fetch", 1, "medium", "reversible"), operator1, approver1, ExecWaiting)
	if outcome := h.execute(t, tenant, wrong); outcome != ExecFailed || approvalOf(t, fx, tenant, fetch, 1) != "" {
		t.Fatalf("execute of the wrong class = %s", outcome)
	}
	code, right := h.file(t, tenant, "operator", operator1, classPayload("web.fetch", 1, "low", "reversible"))
	if code != http.StatusCreated {
		t.Fatalf("file after a failed execution = %d %v", code, right)
	}
	if code, out = h.decide(t, tenant, "change-approver", approver1, right["id"].(string), "approve"); code != http.StatusOK {
		t.Fatalf("approve after a failed execution = %d %v", code, out)
	}
	if outcome := h.execute(t, tenant, right["id"].(string)); outcome != ExecExecuted {
		t.Fatalf("execute after a failed execution = %s", outcome)
	}
	if got := approvalOf(t, fx, tenant, fetch, 1); got != right["id"].(string)+" "+approver1+" low/reversible" {
		t.Fatalf("approval of web.fetch = %q", got)
	}
}

// TestClassificationSerializesWithVersionCreate: the execute step takes the registry's per-tool
// lock (tool-version:<tool id>, the key tool.Service.CreateVersion takes) before it records
// the approval.
func TestClassificationSerializesWithVersionCreate(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx)
	tenant := classTenantC
	tool := seedTool(t, fx, tenant, "01900000-0000-7000-8000-000000000d11", "repo.write_file")
	seedVersion(t, fx, tenant, tool, 1, "held", "low", "reversible", author1)
	code, cr := h.file(t, tenant, "operator", operator1, classPayload("repo.write_file", 1, "low", "reversible"))
	if code != http.StatusCreated {
		t.Fatalf("file = %d %v", code, cr)
	}
	id := cr["id"].(string)
	if code, out := h.decide(t, tenant, "change-approver", approver1, id, "approve"); code != http.StatusOK {
		t.Fatalf("approve = %d %v", code, out)
	}
	holder, err := fx.admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	if _, err = holder.Exec(`SELECT pg_advisory_xact_lock(hashtextextended('tool-version:' || $1::text, 0))`, tool); err != nil {
		t.Fatal(err)
	}
	type result struct {
		outcome string
		err     error
	}
	done := make(chan result, 1)
	go func() {
		outcome, err := (WorkflowActivities{Service: h.svc}).ExecuteChange(context.Background(), tenant, id)
		done <- result{outcome, err}
	}()
	select {
	case r := <-done:
		t.Fatalf("execute returned while the tool's lock was held: %v %v", r.outcome, r.err)
	case <-time.After(300 * time.Millisecond):
	}
	if err = holder.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if r.err != nil || r.outcome != ExecExecuted {
			t.Fatalf("execute after the lock = %v %v", r.outcome, r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("execute did not return within 5s of the lock's release")
	}
}

// TestClassificationApprovalGuard: as tenancy_app, an approval row is recorded only with an
// approved, waiting tool_classification request naming exactly the held version and its class,
// by that request's checker, who is not the version's author; it is never changed or removed,
// recorded once per version, and invisible to another tenant.
func TestClassificationApprovalGuard(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx)
	tenant := classTenantD
	tool := seedTool(t, fx, tenant, "01900000-0000-7000-8000-000000000d21", "repo.list_files")
	seedVersion(t, fx, tenant, tool, 1, "held", "low", "reversible", author1)
	held := classPayload("repo.list_files", 1, "low", "reversible")
	approve := func(id string) {
		t.Helper()
		if code, out := h.decide(t, tenant, "change-approver", approver1, id, "approve"); code != http.StatusOK {
			t.Fatalf("approve %s = %d %v", id, code, out)
		}
	}
	insert := func(bound, rowTenant, change, approvedBy, risk string) error {
		return appExec(fx, bound, `INSERT INTO tool_version_classifications (tenant_id, tool_id, ordinal, base_risk, reversibility, change_request_id,
			approved_by, approved_at) VALUES ($1, $2, 1, $3::agp_tool_base_risk, 'reversible', $4, $5, now())`, rowTenant, tool, risk, change, approvedBy)
	}
	requireGuard := func(err error, what string) {
		t.Helper()
		var pe *pq.Error
		if !errors.As(err, &pe) || pe.Code != "42501" || pe.Message != approvalGuardMessage {
			t.Fatalf("%s: %v, want 42501 %q", what, err, approvalGuardMessage)
		}
	}

	mustFile := func(role, maker string) map[string]any {
		t.Helper()
		code, out := h.file(t, tenant, role, maker, held)
		if code != http.StatusCreated {
			t.Fatalf("file as %s = %d %v", role, code, out)
		}
		return out
	}
	pending, matching, second := mustFile("operator", operator1), mustFile("operator", operator1), mustFile("operator", agentOwner1)
	rejected := mustFile("operator", operator1)
	if code, out := h.decide(t, tenant, "change-approver", approver1, rejected["id"].(string), "reject"); code != http.StatusOK {
		t.Fatalf("reject = %d %v", code, out)
	}
	policy := h.create(t, tenant, "operator", operator1, KindPolicyChange, map[string]any{"target": "tool_high_consequence",
		"tool_name": "repo.list_files", "tool_version": 1, "high_consequence": true}, "")
	approve(matching["id"].(string))
	approve(second["id"].(string))
	approve(policy)
	wrongClass, byAuthor, failed := "01900000-0000-7000-8000-000000000e11", "01900000-0000-7000-8000-000000000e12", "01900000-0000-7000-8000-000000000e13"
	insertDecided(t, fx, wrongClass, tenant, classPayload("repo.list_files", 1, "medium", "reversible"), operator1, approver1, ExecWaiting)
	insertDecided(t, fx, byAuthor, tenant, held, operator1, author1, ExecWaiting)
	insertDecided(t, fx, failed, tenant, held, operator1, approver1, ExecFailed)

	requireGuard(insert(tenant, tenant, "01900000-0000-7000-8000-000000000e19", approver1, "low"), "no change request")
	requireGuard(insert(tenant, tenant, pending["id"].(string), approver1, "low"), "a pending request")
	// Rejected by approver1, execution waiting, the payload matching: only its state refuses it.
	requireGuard(insert(tenant, tenant, rejected["id"].(string), approver1, "low"), "a rejected request decided by its checker")
	requireGuard(insert(tenant, tenant, policy, approver1, "low"), "an approved policy_change")
	requireGuard(insert(tenant, tenant, wrongClass, approver1, "low"), "an approved request for another class")
	requireGuard(insert(tenant, tenant, matching["id"].(string), operator1, "low"), "approved_by the maker")
	requireGuard(insert(tenant, tenant, byAuthor, author1, "low"), "approved_by the version's author")
	requireGuard(insert(tenant, tenant, failed, approver1, "low"), "an approved request whose execution failed")
	// Bound to tenant B the guard sees none of tenant A's request or version and refuses first
	// (with its own 42501, before the RLS WITH CHECK).
	requireGuard(insert(classTenantE, tenant, matching["id"].(string), approver1, "low"), "a row for tenant A written by tenant B")

	if err := insert(tenant, tenant, matching["id"].(string), approver1, "low"); err != nil {
		t.Fatalf("the approved matching request by its checker: %v", err)
	}
	for _, stmt := range []string{
		`UPDATE tool_version_classifications SET approved_at = now() WHERE tool_id = $1`,
		`DELETE FROM tool_version_classifications WHERE tool_id = $1`,
	} {
		var pe *pq.Error
		if err := appExec(fx, tenant, stmt, tool); !errors.As(err, &pe) || pe.Code != "42501" {
			t.Fatalf("%s as tenancy_app: %v, want 42501", stmt, err)
		}
		if _, err := fx.admin.Exec(stmt, tool); !errors.As(err, &pe) || pe.Code != "40001" || pe.Message != "tool classification approvals are append-only" {
			t.Fatalf("%s as the owner: %v, want 40001", stmt, err)
		}
	}
	var pe *pq.Error
	if err := insert(tenant, tenant, second["id"].(string), approver1, "low"); !errors.As(err, &pe) || pe.Code != "23505" {
		t.Fatalf("a second approval of v1: %v, want 23505", err)
	}
	for _, bound := range []string{classTenantE, tenant} {
		ctx, _ := tenancy.WithTenant(context.Background(), bound)
		tx, err := fx.app.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		if err = tenancy.BindTx(ctx, tx); err != nil {
			t.Fatal(err)
		}
		var n int
		err = tx.QueryRowContext(ctx, `SELECT count(*) FROM tool_version_classifications`).Scan(&n)
		_ = tx.Rollback()
		if err != nil {
			t.Fatal(err)
		}
		if want := map[bool]int{true: 1, false: 0}[bound == tenant]; n != want {
			t.Fatalf("tenant %s reads %d approval rows, want %d", bound, n, want)
		}
	}
}

// TestPreRollAgentOwnerClassificationExpires: a tool_classification request an
// agent-owner filed under the v1 matrix (fixture SQL, as v1 stored it) can be neither approved nor
// rejected after the roll: decideHTTP re-checks the stored maker role through CheckPair, which now
// refuses an agent-owner maker. Each attempt is 403 conflicting_roles with one more agp.change.deny
// audit row; the request stays pending with no checker and no evidence; once the clock passes its
// expires_at, a decide is 412 like any expired request.
func TestPreRollAgentOwnerClassificationExpires(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx)
	tenant := classTenantF
	repo := seedTool(t, fx, tenant, "01900000-0000-7000-8000-000000000d61", "repo.preroll")
	seedVersion(t, fx, tenant, repo, 1, "held", "low", "reversible", author1)
	now := h.clock.Now()
	const id = "01900000-0000-7000-8000-000000000e61"
	raw, _ := json.Marshal(classPayload("repo.preroll", 1, "low", "reversible"))
	expires := now.Add(71 * time.Hour)
	if _, err := fx.admin.Exec(`INSERT INTO sod_change_requests (id, tenant_id, kind, subject, payload, payload_digest, maker_principal_id, maker_role,
		state, execution_state, created_at, expires_at, idempotency_key, request_sha256)
		VALUES ($1::uuid, $2::uuid, 'tool_classification', 'tool-class:repo.preroll@1', $3::jsonb, repeat('a', 64), $4::uuid, 'agent-owner',
		'pending', 'waiting', $5, $6, 'preroll-' || $1::uuid::text, repeat('b', 64))`, id, tenant, string(raw), agentOwner1, now.Add(-time.Hour),
		expires); err != nil {
		t.Fatalf("insert the pre-roll request: %v", err)
	}
	for _, verb := range []string{"approve", "reject"} {
		denies := len(denyRows(t, fx, tenant))
		code, out := h.decide(t, tenant, "change-approver", approver1, id, verb)
		requireDetails(t, verb+" the pre-roll request", code, out, http.StatusForbidden, ReasonConflictingRoles)
		requireLastDeny(t, fx, tenant, denies, ReasonConflictingRoles)
	}
	var state string
	var checker, checkerRole, evidence sql.NullString
	if err := fx.admin.QueryRow(`SELECT state, checker_principal_id::text, checker_role, evidence_ref FROM sod_change_requests WHERE id = $1`, id).
		Scan(&state, &checker, &checkerRole, &evidence); err != nil {
		t.Fatal(err)
	}
	if state != StatePending || checker.Valid || checkerRole.Valid || evidence.Valid {
		t.Fatalf("pre-roll request after the refused decisions = %s checker=%v role=%v evidence=%v", state, checker, checkerRole, evidence)
	}
	// Past expires_at the request is decided like any expired one: 412, nothing written.
	h.clock.set(expires.Add(time.Minute))
	for _, verb := range []string{"approve", "reject"} {
		denies := len(denyRows(t, fx, tenant))
		if code, out := h.decide(t, tenant, "change-approver", approver1, id, verb); code != http.StatusPreconditionFailed {
			t.Fatalf("%s the expired pre-roll request = %d %v, want 412", verb, code, out)
		}
		if len(denyRows(t, fx, tenant)) != denies {
			t.Fatalf("%s the expired request wrote a deny row", verb)
		}
	}
}
