//go:build integration

package sod

// per-tenant maker-checker matrices above the platform floor, against Postgres 18.6 with
// governance 0045. Every test uses tenants of its own: a tenant's matrix applies to every request it files.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
)

const (
	mtTenantA = "01900000-0000-7000-8000-0000000073a1"
	mtTenantB = "01900000-0000-7000-8000-0000000073a2"
	mtTenantC = "01900000-0000-7000-8000-0000000073a3"
	mtTenantD = "01900000-0000-7000-8000-0000000073a4"
	mtTenantE = "01900000-0000-7000-8000-0000000073a5"
	mtTenantF = "01900000-0000-7000-8000-0000000073a6"
	mtTenantG = "01900000-0000-7000-8000-0000000073a7"
	mtTenantH = "01900000-0000-7000-8000-0000000073a8"
	mtTenantI = "01900000-0000-7000-8000-0000000073a9"
	mtTenantJ = "01900000-0000-7000-8000-0000000073aa"
	approver3 = "01900000-0000-7000-8000-0000000000ca"

	matrixGuardMessage     = "a tenant matrix changes only through an approved sod_matrix change request"
	coApprovalGuardMessage = "an approval needs a pending change request and a checker who is not its maker"
)

// strictDoc narrows policy_change to admin makers and requires n checkers for it and for sod_matrix.
func strictDoc(n string) map[string]any {
	return map[string]any{"policy_change": row([]string{"admin"}, n), "sod_matrix": row([]string{"admin"}, n)}
}

// fileMatrix posts a sod_matrix change request.
func (h *harness) fileMatrix(t *testing.T, tenant, role, maker string, doc map[string]any, base int) (int, map[string]any) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"kind": KindSoDMatrix, "payload": map[string]any{"matrix": doc, "base_version": base}})
	return h.do(t, as(t, tenant, role, maker), http.MethodPost, "/v1/change-requests", string(body))
}

// bootstrapMatrix files doc as the tenant's first matrix, has approver1 approve it under the floor and
// executes it.
func (h *harness) bootstrapMatrix(t *testing.T, tenant string, doc map[string]any) {
	t.Helper()
	code, out := h.fileMatrix(t, tenant, "admin", admin1, doc, 0)
	if code != http.StatusCreated {
		t.Fatalf("first matrix of %s = %d %v", tenant, code, out)
	}
	id := out["id"].(string)
	if code, out := h.decide(t, tenant, "change-approver", approver1, id, "approve"); code != http.StatusOK || out["state"] != StateApproved {
		t.Fatalf("approve the first matrix of %s = %d %v", tenant, code, out)
	}
	h.mustExecute(t, tenant, id, ExecExecuted)
}

// withKey is as with a fixed idempotency key.
func withKey(t *testing.T, tenant, role, principal, key string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: principal, Role: role, RequestID: requestID, TraceID: traceID, SpanID: spanID,
		IdempotencyKey: key, Environment: "local"})
}

// lastAudit is the latest audit row of action in tenant.
func lastAudit(t *testing.T, fx *pgFixture, tenant, action string) map[string]any {
	t.Helper()
	rows := auditRows(t, fx, tenant, action)
	if len(rows) == 0 {
		t.Fatalf("no %s audit row in %s", action, tenant)
	}
	return rows[len(rows)-1]
}

// requireBound checks the matrix keys a decision bound in its audit row.
func requireBound(t *testing.T, what string, got map[string]any, source, version, digest, required string) {
	t.Helper()
	if got["sod_matrix_source"] != source || got["sod_matrix_version"] != version || got["sod_matrix_digest"] != digest || got["required_checkers"] != required {
		t.Fatalf("%s: bound %v, want source %s version %s digest %s required %s", what, got, source, version, digest, required)
	}
}

// matrixVersions are the stored versions of tenant, read as the owner.
func matrixVersions(t *testing.T, fx *pgFixture, tenant string) []int {
	t.Helper()
	rows, err := fx.admin.Query(`SELECT version FROM sod_tenant_matrices WHERE tenant_id = $1 ORDER BY version`, tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := []int{}
	for rows.Next() {
		var v int
		if err = rows.Scan(&v); err != nil {
			t.Fatal(err)
		}
		out = append(out, v)
	}
	return out
}

func approvalRows(t *testing.T, fx *pgFixture, id string) int {
	t.Helper()
	var n int
	if err := fx.admin.QueryRow(`SELECT count(*) FROM sod_change_request_approvals WHERE change_request_id = $1`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// requestState is a change request's state, read as the owner.
func requestState(t *testing.T, fx *pgFixture, id string) string {
	t.Helper()
	var state string
	if err := fx.admin.QueryRow(`SELECT state FROM sod_change_requests WHERE id = $1`, id).Scan(&state); err != nil {
		t.Fatal(err)
	}
	return state
}

// insertChange records a change request of any kind and state as the owner (pending rows have no checker).
func insertChange(t *testing.T, fx *pgFixture, id, tenant string, kind Kind, payload map[string]any, state, execution string) {
	t.Helper()
	raw, _ := json.Marshal(payload)
	if _, err := fx.admin.Exec(`INSERT INTO sod_change_requests (id, tenant_id, kind, subject, payload, payload_digest, maker_principal_id, maker_role,
		checker_principal_id, checker_role, state, execution_state, evidence_ref, evidence_sha256, created_at, expires_at, decided_at, executed_at,
		idempotency_key, request_sha256)
		VALUES ($1::uuid, $2::uuid, $3, 'sod-matrix:tenant', $4::jsonb, repeat('a', 64), $5::uuid, 'admin',
		CASE WHEN $6::text = 'pending' THEN NULL ELSE $7::uuid END, CASE WHEN $6::text = 'pending' THEN NULL ELSE 'change-approver' END, $6, $8,
		CASE WHEN $6::text = 'pending' THEN NULL ELSE 'tenants/' || $2::uuid::text || '/sod/' || $2::uuid::text || '/' || $1::uuid::text || '.json' END,
		CASE WHEN $6::text = 'pending' THEN NULL ELSE repeat('e', 64) END,
		now() - interval '1 hour', now() + interval '71 hours', CASE WHEN $6::text = 'pending' THEN NULL ELSE now() END,
		CASE WHEN $8::text = 'waiting' THEN NULL ELSE now() END, 'inserted-' || $1::uuid::text, repeat('b', 64))`,
		id, tenant, string(kind), string(raw), admin1, state, approver1, execution); err != nil {
		t.Fatalf("insert %s change %s: %v", state, id, err)
	}
}

// requireSQLState checks a refused write's SQLSTATE and, when message is set, its text.
func requireSQLState(t *testing.T, what string, err error, code, message string) {
	t.Helper()
	var pe *pq.Error
	if !errors.As(err, &pe) || string(pe.Code) != code || (message != "" && pe.Message != message) {
		t.Fatalf("%s: %v, want %s %q", what, err, code, message)
	}
}

// entries are the log lines with message msg logged so far, decoded.
func (b *logBuffer) entries(t *testing.T, msg string) []map[string]any {
	t.Helper()
	b.mu.Lock()
	text := b.buf.String()
	b.mu.Unlock()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		var entry map[string]any
		if line == "" || json.Unmarshal([]byte(line), &entry) != nil || entry["msg"] != msg {
			continue
		}
		out = append(out, entry)
	}
	return out
}

// expire runs ExpireChange under its own 10 s context.
func (h *harness) expire(tenant, id string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return (WorkflowActivities{Service: h.svc}).ExpireChange(ctx, tenant, id)
}

// TestTenantMatrixFlow: a tenant starts at the floor; its first matrix is filed by an admin and approved under
// the floor; the matrix then narrows the makers and requires two distinct checkers, each earlier approval
// recorded while the request stays pending; a matrix change is decided under the matrix it replaces; every
// decision binds the digest, source and version of the matrix it used; another tenant stays at the floor.
func TestTenantMatrixFlow(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx)
	tenant := mtTenantA
	now := h.clock.Now()
	floorDigest := FloorMatrix().Digest()
	tight, err := ParseTenantMatrix(strictDoc("2"))
	if err != nil {
		t.Fatal(err)
	}
	tightDigest := tight.Digest()

	// 1. At the floor one change-approver approves; the request and the approval bind the floor.
	id := h.create(t, tenant, "operator", operator1, KindPolicyChange, validPayload(KindPolicyChange, now), "")
	requireBound(t, "request at the floor", lastAudit(t, fx, tenant, "agp.change.request"), MatrixSourceFloor, "0", floorDigest, "1")
	if code, out := h.decide(t, tenant, "change-approver", approver1, id, "approve"); code != http.StatusOK || out["state"] != StateApproved {
		t.Fatalf("approve at the floor = %d %v", code, out)
	}
	approved := lastAudit(t, fx, tenant, "agp.change.approve")
	requireBound(t, "approval at the floor", approved, MatrixSourceFloor, "0", floorDigest, "1")
	if approved["approvals"] != "1" {
		t.Fatalf("approval at the floor counts %v", approved["approvals"])
	}

	// 2. Only an admin files a matrix; an invalid document is 400; a stale base_version is 412, audited.
	for _, role := range []string{"operator", "auditor", "change-approver"} {
		if code, out := h.fileMatrix(t, tenant, role, operator2, strictDoc("2"), 0); code != http.StatusForbidden || fmt.Sprint(out["details"]) != "["+ReasonConflictingRoles+"]" {
			t.Fatalf("%s files a matrix = %d %v, want 403 %s", role, code, out, ReasonConflictingRoles)
		}
	}
	if code, out := h.fileMatrix(t, tenant, "admin", admin1, map[string]any{"policy_change": row([]string{"agent-owner"}, "1")}, 0); code != http.StatusBadRequest {
		t.Fatalf("an agent-owner maker in the matrix = %d %v, want 400", code, out)
	}
	before := len(denyRows(t, fx, tenant))
	if code, out := h.fileMatrix(t, tenant, "admin", admin1, strictDoc("2"), 1); code != http.StatusPreconditionFailed || fmt.Sprint(out["details"]) != "["+ReasonSoDMatrixNotApplicable+"]" {
		t.Fatalf("a matrix on base 1 = %d %v, want 412 %s", code, out, ReasonSoDMatrixNotApplicable)
	}
	denies := denyRows(t, fx, tenant)
	if len(denies) != before+1 || denies[len(denies)-1]["reason"] != ReasonSoDMatrixNotApplicable || denies[len(denies)-1]["kind"] != string(KindSoDMatrix) {
		t.Fatalf("stale base deny audit %v (had %d)", denies, before)
	}
	requireBound(t, "stale base deny", denies[len(denies)-1], MatrixSourceFloor, "0", floorDigest, "1")

	// 3. Bootstrap: the first matrix is approved under the floor by one change-approver, never the maker or an auditor.
	// An operator's request filed before it stays pending.
	early := h.create(t, tenant, "operator", operator1, KindPolicyChange, validPayload(KindPolicyChange, now), "")
	code, out := h.fileMatrix(t, tenant, "admin", admin1, strictDoc("2"), 0)
	if code != http.StatusCreated || out["subject"] != SoDMatrixSubject {
		t.Fatalf("first matrix = %d %v", code, out)
	}
	v1 := out["id"].(string)
	if code, out := h.decide(t, tenant, "change-approver", admin1, v1, "approve"); code != http.StatusForbidden || fmt.Sprint(out["details"]) != "["+ReasonSelfApproval+"]" {
		t.Fatalf("the maker approves its matrix = %d %v", code, out)
	}
	if code, out := h.decide(t, tenant, "auditor", auditor1, v1, "approve"); code != http.StatusForbidden || fmt.Sprint(out["details"]) != "["+ReasonConflictingRoles+"]" {
		t.Fatalf("an auditor approves a matrix = %d %v", code, out)
	}
	if code, out := h.decide(t, tenant, "change-approver", approver1, v1, "approve"); code != http.StatusOK || out["state"] != StateApproved {
		t.Fatalf("first matrix approved = %d %v", code, out)
	}
	h.mustExecute(t, tenant, v1, ExecExecuted)
	if got := matrixVersions(t, fx, tenant); !slices.Equal(got, []int{1}) {
		t.Fatalf("versions after the first matrix %v", got)
	}
	if executed := lastAudit(t, fx, tenant, "agp.change.execute"); executed["sod_matrix_version"] != "1" || executed["sod_matrix_digest"] != tightDigest {
		t.Fatalf("execute row of the first matrix %v, want version 1 and digest %s", executed, tightDigest)
	}
	var same bool
	var approvedBy string
	if err := fx.admin.QueryRow(`SELECT m.document = cr.payload->'matrix', m.approved_by::text FROM sod_tenant_matrices m
		JOIN sod_change_requests cr ON cr.id = m.change_request_id WHERE m.tenant_id = $1 AND m.version = 1`, tenant).Scan(&same, &approvedBy); err != nil ||
		!same || approvedBy != approver1 {
		t.Fatalf("version 1: document matches payload %t, approved by %s, %v", same, approvedBy, err)
	}

	// 4. The tenant's matrix applies: an operator no longer makes policy_change, and the deny binds version 1.
	before = len(denyRows(t, fx, tenant))
	body, _ := json.Marshal(map[string]any{"kind": KindPolicyChange, "payload": validPayload(KindPolicyChange, now)})
	if code, out := h.do(t, as(t, tenant, "operator", operator1), http.MethodPost, "/v1/change-requests", string(body)); code != http.StatusForbidden {
		t.Fatalf("operator files policy_change under the tenant matrix = %d %v", code, out)
	}
	denies = denyRows(t, fx, tenant)
	if len(denies) != before+1 || denies[len(denies)-1]["reason"] != ReasonConflictingRoles {
		t.Fatalf("narrowed maker deny audit %v", denies)
	}
	requireBound(t, "narrowed maker deny", denies[len(denies)-1], MatrixSourceTenant, "1", tightDigest, "2")
	// The operator's request filed before the matrix is decided under it: it can no longer be approved, but it
	// can still be rejected.
	if code, out := h.decide(t, tenant, "change-approver", approver1, early, "approve"); code != http.StatusForbidden || fmt.Sprint(out["details"]) != "["+ReasonConflictingRoles+"]" {
		t.Fatalf("approve an operator's request under the narrowed matrix = %d %v, want 403 %s", code, out, ReasonConflictingRoles)
	}
	if code, out := h.decide(t, tenant, "change-approver", approver1, early, "reject"); code != http.StatusOK || out["state"] != StateRejected {
		t.Fatalf("reject an operator's request under the narrowed matrix = %d %v, want 200 rejected", code, out)
	}
	// The matrix is the tenant's own: another tenant stays at the floor.
	other := h.create(t, mtTenantH, "operator", operator1, KindPolicyChange, validPayload(KindPolicyChange, now), "")
	requireBound(t, "another tenant's request", lastAudit(t, fx, mtTenantH, "agp.change.request"), MatrixSourceFloor, "0", floorDigest, "1")
	if code, out := h.decide(t, mtTenantH, "change-approver", approver1, other, "approve"); code != http.StatusOK || out["state"] != StateApproved {
		t.Fatalf("approve in another tenant = %d %v", code, out)
	}
	if got := lastAudit(t, fx, mtTenantH, "agp.change.approve"); got["approvals"] != "1" {
		t.Fatalf("another tenant's approval counts %v", got["approvals"])
	}

	// 5. Two distinct checkers: the first approval is recorded and the request stays pending.
	id2 := h.create(t, tenant, "admin", admin1, KindPolicyChange, validPayload(KindPolicyChange, now), "")
	id3 := h.create(t, tenant, "admin", admin1, KindPolicyChange, validPayload(KindPolicyChange, now), "")
	approvesBefore, signalsBefore := len(auditRows(t, fx, tenant, "agp.change.approve")), len(h.flows.signaled)
	key := nextKey()
	for range 2 { // the second is a replay of the same request
		code, out := h.do(t, withKey(t, tenant, "change-approver", approver1, key), http.MethodPost, "/v1/change-requests/"+id2+"/approve", "")
		if code != http.StatusOK || out["state"] != StatePending || out["checker_principal_id"] != nil {
			t.Fatalf("first of two approvals = %d %v, want 200 pending", code, out)
		}
	}
	if code, out := h.do(t, withKey(t, tenant, "change-approver", approver1, key), http.MethodPost, "/v1/change-requests/"+id3+"/approve", ""); code != http.StatusConflict {
		t.Fatalf("the same key on another request = %d %v, want 409", code, out)
	}
	// The recorded approval's key is never reused to reject or to file.
	if code, out := h.do(t, withKey(t, tenant, "change-approver", approver1, key), http.MethodPost, "/v1/change-requests/"+id2+"/reject", ""); code != http.StatusConflict || requestState(t, fx, id2) != StatePending {
		t.Fatalf("the recorded key on reject = %d %v, want 409 and the request pending", code, out)
	}
	createBody, _ := json.Marshal(map[string]any{"kind": KindPolicyChange, "payload": validPayload(KindPolicyChange, now)})
	if code, out := h.do(t, withKey(t, tenant, "admin", admin1, key), http.MethodPost, "/v1/change-requests", string(createBody)); code != http.StatusConflict {
		t.Fatalf("the recorded key on create = %d %v, want 409", code, out)
	}
	coRows := auditRows(t, fx, tenant, ActionCoApprove)
	if len(coRows) != 1 || coRows[0]["approvals"] != "1" || coRows[0]["checker_role"] != "change-approver" || approvalRows(t, fx, id2) != 1 {
		t.Fatalf("recorded approvals: audit %v, rows %d", coRows, approvalRows(t, fx, id2))
	}
	requireBound(t, "recorded approval", coRows[0], MatrixSourceTenant, "1", tightDigest, "2")
	if len(auditRows(t, fx, tenant, "agp.change.approve")) != approvesBefore || len(h.flows.signaled) != signalsBefore {
		t.Fatal("a recorded approval approved the request or signalled the workflow")
	}
	if code, out := h.decide(t, tenant, "change-approver", approver1, id2, "approve"); code != http.StatusConflict || approvalRows(t, fx, id2) != 1 {
		t.Fatalf("the same checker approves twice = %d %v", code, out)
	}
	if code, out := h.decide(t, tenant, "change-approver", admin1, id2, "approve"); code != http.StatusForbidden || fmt.Sprint(out["details"]) != "["+ReasonSelfApproval+"]" {
		t.Fatalf("the maker as second checker = %d %v", code, out)
	}
	code, out = h.decide(t, tenant, "change-approver", approver2, id2, "approve")
	if code != http.StatusOK || out["state"] != StateApproved || out["checker_principal_id"] != approver2 {
		t.Fatalf("second of two approvals = %d %v", code, out)
	}
	final := lastAudit(t, fx, tenant, "agp.change.approve")
	requireBound(t, "second approval", final, MatrixSourceTenant, "1", tightDigest, "2")
	if final["approvals"] != "2" {
		t.Fatalf("second approval counts %v", final["approvals"])
	}
	var ev Evidence
	if err = json.Unmarshal(h.objects.objects["sod/"+tenant+"/"+id2+".json"], &ev); err != nil ||
		!slices.Equal(ev.CoCheckers, []CoChecker{{PrincipalID: approver1, Role: "change-approver"}}) ||
		ev.CheckerPrincipalID != approver2 || ev.SoDMatrixDigest != tightDigest || ev.SoDMatrixVersion != 1 {
		t.Fatalf("evidence %+v %v", ev, err)
	}

	// 6. One checker rejects, whatever the matrix requires.
	if code, out := h.decide(t, tenant, "change-approver", approver1, id3, "approve"); code != http.StatusOK || out["state"] != StatePending {
		t.Fatalf("first approval of the third = %d %v", code, out)
	}
	if code, out := h.decide(t, tenant, "change-approver", approver2, id3, "reject"); code != http.StatusOK || out["state"] != StateRejected {
		t.Fatalf("reject after one approval = %d %v", code, out)
	}

	// 7. A matrix change is decided under the matrix it replaces: back to the floor's rows needs two checkers.
	code, out = h.fileMatrix(t, tenant, "admin", admin1, map[string]any{}, 1)
	if code != http.StatusCreated {
		t.Fatalf("matrix version 2 = %d %v", code, out)
	}
	v2 := out["id"].(string)
	if code, out := h.decide(t, tenant, "change-approver", approver1, v2, "approve"); code != http.StatusOK || out["state"] != StatePending {
		t.Fatalf("first approval of the loosening = %d %v, want pending", code, out)
	}
	if code, out := h.decide(t, tenant, "change-approver", approver3, v2, "approve"); code != http.StatusOK || out["state"] != StateApproved {
		t.Fatalf("second approval of the loosening = %d %v", code, out)
	}
	h.mustExecute(t, tenant, v2, ExecExecuted)
	if got := matrixVersions(t, fx, tenant); !slices.Equal(got, []int{1, 2}) {
		t.Fatalf("versions after the second matrix %v", got)
	}
	id4 := h.create(t, tenant, "operator", operator1, KindPolicyChange, validPayload(KindPolicyChange, now), "")
	if code, out := h.decide(t, tenant, "change-approver", approver1, id4, "approve"); code != http.StatusOK || out["state"] != StateApproved {
		t.Fatalf("approve at version 2 = %d %v", code, out)
	}
	requireBound(t, "approval at version 2", lastAudit(t, fx, tenant, "agp.change.approve"), MatrixSourceTenant, "2", floorDigest, "1")
}

// TestTenantMatrixConcurrentApprovals: two checkers approving a two-checker request at the same time serialize
// on the request (the per-subject advisory lock and the row lock, then a READ COMMITTED read of the recorded
// approvals): one approval is recorded and the other approves it, never two recorded approvals with the
// request left pending. Five rounds.
func TestTenantMatrixConcurrentApprovals(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx)
	tenant := mtTenantG
	now := h.clock.Now()
	h.bootstrapMatrix(t, tenant, strictDoc("2"))
	for round := range 5 {
		id := h.create(t, tenant, "admin", admin1, KindPolicyChange, validPayload(KindPolicyChange, now), "")
		ctxs := []context.Context{as(t, tenant, "change-approver", approver1), as(t, tenant, "change-approver", approver2)}
		errs := make([]error, len(ctxs))
		var wg sync.WaitGroup
		for i, ctx := range ctxs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, errs[i] = h.svc.Approve(ctx, id)
			}()
		}
		wg.Wait()
		if state, n := requestState(t, fx, id), approvalRows(t, fx, id); errs[0] != nil || errs[1] != nil || state != StateApproved || n != 1 {
			t.Fatalf("round %d: errors %v, %v; state %s with %d recorded approvals, want approved with 1", round, errs[0], errs[1], state, n)
		}
	}
}

// TestTenantMatrixThreeCheckers: under a matrix that requires three checkers, two recorded approvals and a
// newly granted third change-approver approve a request, and the evidence names both co-checkers with their
// roles. A request that expires at two of three keeps its recorded approvals, its expire row binds the
// required and the recorded counts, and a further approval is refused (412) without recording one.
func TestTenantMatrixThreeCheckers(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx)
	tenant := mtTenantI
	now := h.clock.Now()
	h.bootstrapMatrix(t, tenant, strictDoc("3"))
	three, err := ParseTenantMatrix(strictDoc("3"))
	if err != nil {
		t.Fatal(err)
	}
	digest := three.Digest()
	record := func(id string) {
		t.Helper()
		for i, approver := range []string{approver1, approver2} {
			code, out := h.decide(t, tenant, "change-approver", approver, id, "approve")
			if code != http.StatusOK || out["state"] != StatePending || approvalRows(t, fx, id) != i+1 {
				t.Fatalf("approval %d of three = %d %v, %d recorded", i+1, code, out, approvalRows(t, fx, id))
			}
			if got := lastAudit(t, fx, tenant, ActionCoApprove); got["approvals"] != strconv.Itoa(i+1) || got["required_checkers"] != "3" {
				t.Fatalf("recorded approval %d audit %v", i+1, got)
			}
		}
	}
	id := h.create(t, tenant, "admin", admin1, KindPolicyChange, validPayload(KindPolicyChange, now), "")
	record(id)
	if code, out := h.decide(t, tenant, "change-approver", approver3, id, "approve"); code != http.StatusOK || out["state"] != StateApproved {
		t.Fatalf("the third checker = %d %v", code, out)
	}
	final := lastAudit(t, fx, tenant, "agp.change.approve")
	requireBound(t, "third approval", final, MatrixSourceTenant, "1", digest, "3")
	if final["approvals"] != "3" {
		t.Fatalf("third approval counts %v", final["approvals"])
	}
	var ev Evidence
	want := []CoChecker{{PrincipalID: approver1, Role: "change-approver"}, {PrincipalID: approver2, Role: "change-approver"}}
	if err = json.Unmarshal(h.objects.objects["sod/"+tenant+"/"+id+".json"], &ev); err != nil || !slices.Equal(ev.CoCheckers, want) {
		t.Fatalf("evidence co-checkers %+v %v, want %+v", ev.CoCheckers, err, want)
	}

	// Expired at two of three: the window does not extend, the recorded approvals stay as history.
	late := h.create(t, tenant, "admin", admin1, KindPolicyChange, validPayload(KindPolicyChange, now), "")
	record(late)
	if state, err := h.expire(tenant, late); err != nil || state != StateExpired {
		t.Fatalf("expire at two of three = %s %v", state, err)
	}
	expired := lastAudit(t, fx, tenant, "agp.change.expire")
	requireBound(t, "expiry at two of three", expired, MatrixSourceTenant, "1", digest, "3")
	if expired["approvals"] != "2" {
		t.Fatalf("expiry counts %v recorded approvals, want 2", expired["approvals"])
	}
	if code, out := h.decide(t, tenant, "change-approver", approver3, late, "approve"); code != http.StatusPreconditionFailed || approvalRows(t, fx, late) != 2 {
		t.Fatalf("approve after expiry = %d %v, %d recorded; want 412 and 2", code, out, approvalRows(t, fx, late))
	}
}

// TestTenantMatrixStaleChanges: a matrix change filed or approved against a version that has since moved is
// refused 412; one approved on the same base as a change already executed is recorded failed at execution,
// logged with its cause class and version, and the tenant keeps the version it has.
func TestTenantMatrixStaleChanges(t *testing.T) {
	fx := mustFixture(t)
	h, logs := newLoggedHarness(t, fx)
	tenant := mtTenantE
	file := func(base int) string {
		t.Helper()
		code, out := h.fileMatrix(t, tenant, "admin", admin1, strictDoc("1"), base)
		if code != http.StatusCreated {
			t.Fatalf("file on base %d = %d %v", base, code, out)
		}
		return out["id"].(string)
	}
	approve := func(id string) {
		t.Helper()
		if code, out := h.decide(t, tenant, "change-approver", approver1, id, "approve"); code != http.StatusOK || out["state"] != StateApproved {
			t.Fatalf("approve %s = %d %v", id, code, out)
		}
	}
	refused := func(what string, from int, cause, version string) {
		t.Helper()
		lines := logs.entries(t, "sod.tenant_matrix_apply_refused")
		if len(lines) != from+3 {
			t.Fatalf("%s: %d refused apply lines, want %d", what, len(lines), from+3)
		}
		for _, line := range lines[from:] {
			if line["kind"] != string(KindSoDMatrix) || line["cause"] != cause || fmt.Sprint(line["version"]) != version {
				t.Fatalf("%s: refused apply line %v, want cause %s version %s", what, line, cause, version)
			}
		}
	}
	x, y := file(0), file(0)
	approve(x)
	approve(y)
	h.mustExecute(t, tenant, x, ExecExecuted)
	h.mustExecute(t, tenant, y, ExecFailed)
	if got := matrixVersions(t, fx, tenant); !slices.Equal(got, []int{1}) {
		t.Fatalf("versions after a stale execution %v", got)
	}
	refused("a stale base", 0, "version", "1")
	if code, out := h.fileMatrix(t, tenant, "admin", admin1, strictDoc("1"), 0); code != http.StatusPreconditionFailed {
		t.Fatalf("file on a stale base = %d %v", code, out)
	}
	w1, w2 := file(1), file(1)
	approve(w1)
	h.mustExecute(t, tenant, w1, ExecExecuted)
	if code, out := h.decide(t, tenant, "change-approver", approver1, w2, "approve"); code != http.StatusPreconditionFailed || fmt.Sprint(out["details"]) != "["+ReasonSoDMatrixNotApplicable+"]" {
		t.Fatalf("approve on a stale base = %d %v", code, out)
	}
	if code, out := h.decide(t, tenant, "change-approver", approver1, w2, "reject"); code != http.StatusOK || out["state"] != StateRejected {
		t.Fatalf("reject on a stale base = %d %v", code, out)
	}
	if got := matrixVersions(t, fx, tenant); !slices.Equal(got, []int{1, 2}) {
		t.Fatalf("versions %v", got)
	}
	// A write the store refuses (a document over its 8 KiB CHECK, from an approved request recorded past the
	// service) is recorded failed, never left approved and waiting.
	big := "01900000-0000-7000-8000-00000073e001"
	insertChange(t, fx, big, tenant, KindSoDMatrix, map[string]any{"matrix": map[string]any{"padding": strings.Repeat("x", 9000)}, "base_version": 2},
		"approved", "waiting")
	h.mustExecute(t, tenant, big, ExecFailed)
	if got := matrixVersions(t, fx, tenant); !slices.Equal(got, []int{1, 2}) {
		t.Fatalf("versions after a refused document %v", got)
	}
	refused("an oversized document", 3, "check", "3")
}

// TestSoDMatrixGuard: governance 0045's guards, written as tenancy_app bound to the tenant (UPDATE and DELETE
// as the owner, since tenancy_app holds neither), against change requests the owner inserts.
func TestSoDMatrixGuard(t *testing.T) {
	fx := mustFixture(t)
	tenant := mtTenantC
	doc := map[string]any{"policy_change": map[string]any{"makers": []string{"admin"}, "required_checkers": 2}}
	payload := func(base int) map[string]any { return map[string]any{"matrix": doc, "base_version": base} }
	ids := map[string]string{}
	for i, name := range []string{"ok", "kind", "rejected", "executed", "approver", "document", "base", "skip", "pending", "other", "otherpending"} {
		ids[name] = fmt.Sprintf("01900000-0000-7000-8000-00000073c%03d", i)
	}
	insertChange(t, fx, ids["ok"], tenant, KindSoDMatrix, payload(0), "approved", "waiting")
	insertChange(t, fx, ids["kind"], tenant, KindToolAttributes, payload(0), "approved", "waiting")
	insertChange(t, fx, ids["rejected"], tenant, KindSoDMatrix, payload(0), "rejected", "waiting")
	insertChange(t, fx, ids["executed"], tenant, KindSoDMatrix, payload(0), "approved", "executed")
	insertChange(t, fx, ids["approver"], tenant, KindSoDMatrix, payload(1), "approved", "waiting")
	insertChange(t, fx, ids["document"], tenant, KindSoDMatrix, payload(1), "approved", "waiting")
	insertChange(t, fx, ids["base"], tenant, KindSoDMatrix, payload(0), "approved", "waiting")
	insertChange(t, fx, ids["skip"], tenant, KindSoDMatrix, payload(2), "approved", "waiting")
	insertChange(t, fx, ids["pending"], tenant, KindPolicyChange, map[string]any{}, "pending", "waiting")
	insertChange(t, fx, ids["other"], mtTenantB, KindSoDMatrix, payload(0), "approved", "waiting")
	insertChange(t, fx, ids["otherpending"], mtTenantB, KindPolicyChange, map[string]any{}, "pending", "waiting")
	raw, _ := json.Marshal(doc)
	put := func(bound string, version int, document, change, approvedBy string) error {
		return appExec(fx, bound, `INSERT INTO sod_tenant_matrices (tenant_id, version, document, change_request_id, approved_by, created_at)
			VALUES ($1, $2, $3::jsonb, $4, $5, now())`, tenant, version, document, change, approvedBy)
	}
	// Refused before any version exists.
	for name, err := range map[string]error{
		"a tool_attributes request": put(tenant, 1, string(raw), ids["kind"], approver1),
		"a rejected request":        put(tenant, 1, string(raw), ids["rejected"], approver1),
		"an executed request":       put(tenant, 1, string(raw), ids["executed"], approver1),
		"no request":                put(tenant, 1, string(raw), "01900000-0000-7000-8000-00000073cfff", approver1),
		"another tenant's request":  put(tenant, 1, string(raw), ids["other"], approver1),
		"version 2 on base 0":       put(tenant, 2, string(raw), ids["base"], approver1),
		"tenant B writes for C":     put(mtTenantB, 1, string(raw), ids["ok"], approver1),
	} {
		requireSQLState(t, name, err, "42501", "")
		var pe *pq.Error
		if name != "tenant B writes for C" && errors.As(err, &pe) && pe.Message != matrixGuardMessage {
			t.Fatalf("%s: message %q", name, pe.Message)
		}
	}
	requireSQLState(t, "a document other than the payload's", put(tenant, 1, `{"policy_change":{"makers":["admin"]}}`, ids["ok"], approver1),
		"42501", matrixGuardMessage)
	requireSQLState(t, "another approver", put(tenant, 1, string(raw), ids["ok"], approver2), "42501", matrixGuardMessage)
	if err := put(tenant, 1, string(raw), ids["ok"], approver1); err != nil {
		t.Fatalf("a matching version 1: %v", err)
	}
	// Refused once version 1 exists.
	requireSQLState(t, "the approved_by of another checker", put(tenant, 2, string(raw), ids["approver"], approver2), "42501", matrixGuardMessage)
	requireSQLState(t, "version 3 skipping 2", put(tenant, 3, string(raw), ids["skip"], approver1), "40001", "a tenant matrix advances by one version")
	for name, stmt := range map[string]string{
		"update": `UPDATE sod_tenant_matrices SET approved_by = approved_by WHERE tenant_id = $1`,
		"delete": `DELETE FROM sod_tenant_matrices WHERE tenant_id = $1`,
	} {
		_, err := fx.admin.Exec(stmt, tenant)
		requireSQLState(t, "owner "+name+" of a matrix", err, "42501", "tenant matrices are never changed or removed")
	}

	// Approvals.
	approveAs := func(bound, rowTenant, change, checker, role, decided string) error {
		return appExec(fx, bound, `INSERT INTO sod_change_request_approvals (tenant_id, change_request_id, checker_principal_id, checker_role,
			sod_matrix_digest, decided_at, idempotency_key, request_sha256) VALUES ($1, $2, $3, $4, repeat('d', 64), `+decided+`, $5, repeat('c', 64))`,
			rowTenant, change, checker, role, nextKey())
	}
	approve := func(change, checker, role, decided string) error {
		return approveAs(tenant, tenant, change, checker, role, decided)
	}
	requireSQLState(t, "the maker approves", approve(ids["pending"], admin1, "change-approver", "now()"), "42501", coApprovalGuardMessage)
	requireSQLState(t, "an approved request", approve(ids["ok"], approver2, "change-approver", "now()"), "42501", coApprovalGuardMessage)
	requireSQLState(t, "after expiry", approve(ids["pending"], approver2, "change-approver", "now() + interval '72 hours'"), "42501", coApprovalGuardMessage)
	requireSQLState(t, "an auditor role", approve(ids["pending"], approver2, "auditor", "now()"), "23514", "")
	requireSQLState(t, "an approval naming tenant B's request", approve(ids["otherpending"], approver1, "change-approver", "now()"), "42501", coApprovalGuardMessage)
	requireSQLState(t, "tenant B writes an approval for C", approveAs(mtTenantB, tenant, ids["pending"], approver2, "change-approver", "now()"), "42501", "")
	if err := approve(ids["pending"], approver1, "change-approver", "now()"); err != nil {
		t.Fatalf("a matching approval: %v", err)
	}
	requireSQLState(t, "the same checker twice", approve(ids["pending"], approver1, "change-approver", "now()"), "23505", "")
	for name, stmt := range map[string]string{
		"update": `UPDATE sod_change_request_approvals SET checker_role = checker_role WHERE tenant_id = $1`,
		"delete": `DELETE FROM sod_change_request_approvals WHERE tenant_id = $1`,
	} {
		_, err := fx.admin.Exec(stmt, tenant)
		requireSQLState(t, "owner "+name+" of an approval", err, "42501", "change request approvals are never changed or removed")
	}

	// Tenant B sees none of tenant C's versions or approvals.
	var other int
	if err := func() error {
		ctx, err := tenancy.WithTenant(context.Background(), mtTenantB)
		if err != nil {
			return err
		}
		tx, err := fx.app.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if err = tenancy.BindTx(ctx, tx); err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM sod_tenant_matrices) + (SELECT count(*) FROM sod_change_request_approvals)`).Scan(&other)
	}(); err != nil || other != 0 {
		t.Fatalf("tenant B sees %d of tenant C's rows (%v)", other, err)
	}
}

// TestTenantMatrixFallback: a stored matrix whose rows no longer all parse (written here past the guard, as a
// later release that drops a kind, narrows a floor maker or lowers the maximum could leave one) is read row
// by row: the dropped kind is ignored, the makers keep only what the floor still lists, the count is clamped
// to the maximum, and every decision binds tenant_degraded with the stored version and the degraded digest;
// each degraded row is logged. The tenant still needs two checkers for policy_change and recovers with a
// sod_matrix change, after which its matrix is strict again.
func TestTenantMatrixFallback(t *testing.T) {
	fx := mustFixture(t)
	h, logs := newLoggedHarness(t, fx)
	tenant := mtTenantD
	now := h.clock.Now()
	h.bootstrapMatrix(t, tenant, strictDoc("2"))
	bad := "01900000-0000-7000-8000-00000073d001"
	insertChange(t, fx, bad, tenant, KindSoDMatrix, map[string]any{"matrix": map[string]any{}, "base_version": 1}, "approved", "executed")
	stored := `{"policy_change":{"makers":["admin","agent-owner"],"required_checkers":2},"benchmark_change":{"makers":["admin"],"required_checkers":1},` +
		`"kill_recovery":{"makers":["operator"],"required_checkers":5}}`
	tx, err := fx.admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{`SET LOCAL session_replication_role = replica`,
		`INSERT INTO sod_tenant_matrices (tenant_id, version, document, change_request_id, approved_by, created_at)
		VALUES ('` + tenant + `', 2, '` + stored + `', '` + bad + `', '` + approver1 + `', now())`} {
		if _, err = tx.Exec(stmt); err != nil {
			_ = tx.Rollback()
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	degraded, err := ParseTenantMatrix(map[string]any{"policy_change": row([]string{"admin"}, "2"), "kill_recovery": row([]string{"operator"}, "3")})
	if err != nil {
		t.Fatal(err)
	}
	degradedDigest := degraded.Digest()

	id := h.create(t, tenant, "admin", admin1, KindPolicyChange, validPayload(KindPolicyChange, now), "")
	if code, out := h.decide(t, tenant, "change-approver", approver1, id, "approve"); code != http.StatusOK || out["state"] != StatePending {
		t.Fatalf("first approval under the degraded matrix = %d %v, want 200 pending", code, out)
	}
	requireBound(t, "recorded approval under the degraded matrix", lastAudit(t, fx, tenant, ActionCoApprove), MatrixSourceDegraded, "2", degradedDigest, "2")
	if code, out := h.decide(t, tenant, "change-approver", approver2, id, "approve"); code != http.StatusOK || out["state"] != StateApproved {
		t.Fatalf("second approval under the degraded matrix = %d %v", code, out)
	}
	requireBound(t, "approval under the degraded matrix", lastAudit(t, fx, tenant, "agp.change.approve"), MatrixSourceDegraded, "2", degradedDigest, "2")
	if code, out := h.do(t, as(t, tenant, "agent-owner", operator2), http.MethodPost, "/v1/change-requests",
		`{"kind":"policy_change","payload":{"target":"tool_high_consequence","tool_name":"dataset.purge","tool_version":1,"high_consequence":true}}`); code != http.StatusForbidden {
		t.Fatalf("the degraded row's agent-owner maker = %d %v, want 403", code, out)
	}
	kinds := map[string]bool{}
	for _, line := range logs.entries(t, "sod.tenant_matrix_invalid") {
		if fmt.Sprint(line["version"]) != "2" {
			t.Fatalf("invalid-row line %v, want version 2", line)
		}
		kinds[fmt.Sprint(line["kind"])] = true
	}
	if got := slices.Sorted(maps.Keys(kinds)); !slices.Equal(got, []string{"benchmark_change", "kill_recovery", "policy_change"}) {
		t.Fatalf("logged degraded rows %v", got)
	}

	// Recovery: a sod_matrix change on base 2, decided under the degraded matrix (its sod_matrix row is the
	// floor's), writes version 3, and the next decision is under a strict matrix again.
	code, out := h.fileMatrix(t, tenant, "admin", admin1, map[string]any{}, 2)
	if code != http.StatusCreated {
		t.Fatalf("repairing matrix = %d %v", code, out)
	}
	repair := out["id"].(string)
	if code, out := h.decide(t, tenant, "change-approver", approver1, repair, "approve"); code != http.StatusOK || out["state"] != StateApproved {
		t.Fatalf("approve the repairing matrix = %d %v", code, out)
	}
	h.mustExecute(t, tenant, repair, ExecExecuted)
	if got := matrixVersions(t, fx, tenant); !slices.Equal(got, []int{1, 2, 3}) {
		t.Fatalf("versions after the repair %v", got)
	}
	next := h.create(t, tenant, "operator", operator1, KindPolicyChange, validPayload(KindPolicyChange, now), "")
	if code, out := h.decide(t, tenant, "change-approver", approver1, next, "approve"); code != http.StatusOK || out["state"] != StateApproved {
		t.Fatalf("approve after the repair = %d %v", code, out)
	}
	requireBound(t, "approval after the repair", lastAudit(t, fx, tenant, "agp.change.approve"), MatrixSourceTenant, "3", FloorMatrix().Digest(), "1")
}

// TestTenantMatrixUnreadableRefuses: when governance 0045's tables cannot be read, filing, approving,
// rejecting and expiring refuse (503 for the routes) and write nothing, not even a decision's evidence object
// or a recorded approval; nothing falls back to the floor; every refusal logs sod.tenant_matrix_unreadable
// with the table.
func TestTenantMatrixUnreadableRefuses(t *testing.T) {
	fx := mustFixture(t)
	h, logs := newLoggedHarness(t, fx)
	tenant := mtTenantF
	now := h.clock.Now()
	restore := []string{`GRANT SELECT ON sod_tenant_matrices TO tenancy_app`, `REVOKE SELECT ON sod_change_request_approvals FROM tenancy_app`,
		`GRANT SELECT ON sod_change_request_approvals TO tenancy_app`}
	t.Cleanup(func() {
		for _, stmt := range restore {
			_, _ = fx.admin.Exec(stmt)
		}
	})
	admin := func(stmts ...string) {
		t.Helper()
		for _, stmt := range stmts {
			if _, err := fx.admin.Exec(stmt); err != nil {
				t.Fatalf("%s: %v", stmt, err)
			}
		}
	}
	unreadable := func(table string) int {
		t.Helper()
		n := 0
		for _, line := range logs.entries(t, "sod.tenant_matrix_unreadable") {
			if line["table"] == table {
				n++
			}
		}
		return n
	}
	untouched := func(what, id string) {
		t.Helper()
		if _, written := h.objects.objects["sod/"+tenant+"/"+id+".json"]; written {
			t.Fatalf("%s: an evidence object was written", what)
		}
		if state := requestState(t, fx, id); state != StatePending {
			t.Fatalf("%s: state %s, want pending", what, state)
		}
	}
	// A request at the floor, and one that needs two checkers (the second tenant's matrix).
	id := h.create(t, tenant, "operator", operator1, KindPolicyChange, validPayload(KindPolicyChange, now), "")
	h.bootstrapMatrix(t, mtTenantJ, strictDoc("2"))
	pair := h.create(t, mtTenantJ, "admin", admin1, KindPolicyChange, validPayload(KindPolicyChange, now), "")

	// 1. sod_tenant_matrices unreadable: filing, approving, rejecting and expiring refuse, each logged.
	admin(`REVOKE SELECT ON sod_tenant_matrices FROM tenancy_app`)
	body, _ := json.Marshal(map[string]any{"kind": KindPolicyChange, "payload": validPayload(KindPolicyChange, now)})
	if code, out := h.do(t, as(t, tenant, "operator", operator1), http.MethodPost, "/v1/change-requests", string(body)); code != http.StatusServiceUnavailable {
		t.Fatalf("file with an unreadable matrix = %d %v, want 503", code, out)
	}
	for _, verb := range []string{"approve", "reject"} {
		if code, out := h.decide(t, tenant, "change-approver", approver1, id, verb); code != http.StatusServiceUnavailable {
			t.Fatalf("%s with an unreadable matrix = %d %v, want 503", verb, code, out)
		}
	}
	if state, err := h.expire(tenant, id); err == nil {
		t.Fatalf("expire with an unreadable matrix = %s, want an error", state)
	}
	untouched("unreadable matrix", id)
	if n := unreadable(matricesTable); n < 4 {
		t.Fatalf("unreadable matrix logged %d times, want one per refusal (4)", n)
	}
	admin(`GRANT SELECT ON sod_tenant_matrices TO tenancy_app`)

	// 2. sod_change_request_approvals unreadable: approving at the floor refuses at the key check.
	admin(`REVOKE SELECT ON sod_change_request_approvals FROM tenancy_app`)
	before := unreadable(approvalsTable)
	if code, out := h.decide(t, tenant, "change-approver", approver1, id, "approve"); code != http.StatusServiceUnavailable {
		t.Fatalf("approve with unreadable approvals = %d %v, want 503", code, out)
	}
	untouched("unreadable approvals", id)
	if unreadable(approvalsTable) <= before {
		t.Fatal("unreadable approvals at the key check not logged")
	}

	// 3. Only the recorded approvals' checkers unreadable: the key check passes, counting the approvals refuses.
	admin(`GRANT SELECT (tenant_id, change_request_id, idempotency_key, request_sha256) ON sod_change_request_approvals TO tenancy_app`)
	before = unreadable(approvalsTable)
	if code, out := h.decide(t, mtTenantJ, "change-approver", approver1, pair, "approve"); code != http.StatusServiceUnavailable {
		t.Fatalf("approve a two-checker request with unreadable approvals = %d %v, want 503", code, out)
	}
	if requestState(t, fx, pair) != StatePending || approvalRows(t, fx, pair) != 0 {
		t.Fatal("a two-checker approval with unreadable approvals changed the request or recorded an approval")
	}
	if unreadable(approvalsTable) <= before {
		t.Fatal("unreadable approvals while counting not logged")
	}
	admin(restore...)
	var requests int
	if err := fx.admin.QueryRow(`SELECT count(*) FROM sod_change_requests WHERE tenant_id = $1`, tenant).Scan(&requests); err != nil || requests != 1 {
		t.Fatalf("after the refusals: %d requests, %v", requests, err)
	}
}
