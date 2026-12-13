//go:build integration

package hitl

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestTwoApproverLookupByCallDigest: co-approvals are recorded
// only by principals other than the requester and the agent owner; the Tool Gateway lookup
// by call digest is approved only for this tenant's approved request with its token issued
// for the resume in flight, unexpired, and at least two distinct qualifying approvers.
func TestTwoApproverLookupByCallDigest(t *testing.T) {
	s := mustStack(t)
	svc := NewService(s.app, append(append([]Option{}, s.options...), WithWorkflows(quietWorkflows{}))...)
	h := NewHandler(svc)
	tenant := s.fx.TenantID
	create := func(refund string) (ApprovalRequest, string) {
		run := newID(t)
		rec := serve(t, h, filerCtx(t, tenant, s.fx.Requester, "operator", "two-"+refund), http.MethodPost, "/v1/approvals", s.createBody(t, refund, 20000, run))
		wantStatus(t, rec, http.StatusCreated, "")
		return decodeRequest(t, rec), run
	}
	coApprove := func(id, principal, key string) int {
		return serve(t, h, actorCtx(t, tenant, principal, "admin", key), http.MethodPost, "/v1/approvals/"+id+"/co-approve", nil).Code
	}
	approve := func(id, principal, key string) {
		wantStatus(t, serve(t, h, actorCtx(t, tenant, principal, "admin", key), http.MethodPost, "/v1/approvals/"+id+"/approve", nil), http.StatusOK, "")
	}
	issue := func(id string) {
		if _, err := s.admin.Exec(`UPDATE hitl_approval_requests SET token_state = 'issued', token_jti = $2 WHERE id = $1`, id, newID(t)); err != nil {
			t.Fatal(err)
		}
	}
	lookup := NewMakerCheckerLookup(s.app)
	decision := func(r ApprovalRequest, tenantID string, at time.Time) string {
		d := CallDigest(tenantID, r.AgentRunID, r.Capability, r.ToolVersion, r.ArgsSHA256)
		return lookup.Decision(context.Background(), tenantID, d, r.AgentRunID, r.Capability, r.ToolVersion, r.ArgsSHA256, at)
	}

	two, _ := create("rf_two_1")
	if code := coApprove(two.ID, s.fx.Requester, "two-co-req"); code != http.StatusForbidden {
		t.Fatalf("requester co-approve = %d, want 403", code)
	}
	if code := coApprove(two.ID, s.fx.Sponsor, "two-co-owner"); code != http.StatusForbidden {
		t.Fatalf("agent owner co-approve = %d, want 403", code)
	}
	if code := coApprove(two.ID, s.fx.SecondApprover, "two-co-1"); code != http.StatusOK {
		t.Fatalf("co-approve = %d", code)
	}
	if decision(two, tenant, time.Now()) != MakerCheckerAbsent {
		t.Fatal("pending request counted")
	}
	// another principal reusing the co-approver's key is 409 with a denied audit row.
	var conflicts int
	if code := coApprove(two.ID, s.fx.Approver, "two-co-1"); code != http.StatusConflict {
		t.Fatalf("co-approve under another principal's key = %d, want 409", code)
	}
	if err := s.admin.QueryRow(`SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'agp.approval.co-approve' AND outcome = 'denied'
		AND payload_redacted->>'reason' = 'idempotency_conflict' AND payload_redacted->>'operation' = 'co-approve'`, tenant).Scan(&conflicts); err != nil || conflicts != 1 {
		t.Fatalf("co-approve idempotency_conflict audit rows = %d %v", conflicts, err)
	}
	approve(two.ID, s.fx.Approver, "two-approve-1")
	if decision(two, tenant, time.Now()) != MakerCheckerAbsent {
		t.Fatal("approved request without an issued token counted (a record must be used once)")
	}
	issue(two.ID)
	if got := decision(two, tenant, time.Now()); got != MakerCheckerApproved {
		t.Fatalf("two independent approvers = %q, want approved", got)
	}
	if decision(two, s.fx.OtherTenantID, time.Now()) != MakerCheckerAbsent {
		t.Fatal("another tenant's lookup matched")
	}
	other := two
	other.ArgsSHA256 = strings.Repeat("f", 64)
	if decision(other, tenant, time.Now()) != MakerCheckerAbsent {
		t.Fatal("another digest matched")
	}
	if decision(two, tenant, two.ExpiresAt.Add(time.Second)) != MakerCheckerAbsent {
		t.Fatal("an expired record matched")
	}
	forged := CallDigest(tenant, two.AgentRunID, two.Capability, two.ToolVersion, two.ArgsSHA256)
	if lookup.Decision(context.Background(), tenant, forged, two.AgentRunID, two.Capability, two.ToolVersion, strings.Repeat("e", 64), time.Now()) != MakerCheckerAbsent {
		t.Fatal("a digest that does not match the call matched")
	}

	one, _ := create("rf_two_2")
	approve(one.ID, s.fx.Approver, "two-approve-2")
	issue(one.ID)
	if decision(one, tenant, time.Now()) != MakerCheckerAbsent {
		t.Fatal("a single approver counted as two")
	}
	same, _ := create("rf_two_3")
	if code := coApprove(same.ID, s.fx.Approver, "two-co-3"); code != http.StatusOK {
		t.Fatalf("co-approve = %d", code)
	}
	approve(same.ID, s.fx.Approver, "two-approve-3")
	issue(same.ID)
	if decision(same, tenant, time.Now()) != MakerCheckerAbsent {
		t.Fatal("one principal as co-approver and decider counted twice")
	}
	if _, err := s.admin.Exec(`UPDATE hitl_approval_requests SET token_state = 'consumed' WHERE id = $1`, two.ID); err != nil {
		t.Fatal(err)
	}
	if decision(two, tenant, time.Now()) != MakerCheckerAbsent {
		t.Fatal("a consumed record matched again")
	}
	if code := coApprove(two.ID, s.fx.SecondApprover+"", "two-co-late"); code != http.StatusPreconditionFailed && code != http.StatusConflict {
		t.Fatalf("co-approve after the decision = %d", code)
	}
}
