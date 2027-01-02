//go:build integration

package sod

// The change-request view against Postgres 18.6: approvals_required is what the decisions enforce, for every
// fileable row of the case table in view_test.go; every answer (create, approve, reject, get, list) carries the
// approvals recorded so far, replays included; base_document is the requesting tenant's own mapping at the base revision, read
// under row-level security. Every test uses tenants of its own.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/rbac/rolemap"
)

const (
	vwTenantA = "01900000-0000-7000-8000-0000000078a1"
	vwTenantB = "01900000-0000-7000-8000-0000000078a2"
	vwTenantC = "01900000-0000-7000-8000-0000000078a3"
	vwTenantD = "01900000-0000-7000-8000-0000000078a5"
)

// vwApprover is the i-th change-approver of the enforcement test.
func vwApprover(i int) string { return fmt.Sprintf("01900000-0000-7000-8000-0000000078c%d", i) }

// vwMaker is a maker role the floor allows for kind.
func vwMaker(kind Kind) string {
	if kind == KindAuditAdmin || kind == KindEntitlementProd {
		return "admin"
	}
	return "operator"
}

func vwApprovers(t *testing.T, what string, view map[string]any) []string {
	t.Helper()
	raw, ok := view["approver_principal_ids"].([]any)
	if !ok {
		t.Fatalf("%s: approver_principal_ids = %#v, want an array", what, view["approver_principal_ids"])
	}
	out := []string{}
	for _, item := range raw {
		s, _ := item.(string)
		out = append(out, s)
	}
	return out
}

// requireView checks a view's state, approvals and required count.
func requireView(t *testing.T, what string, code int, view map[string]any, state string, approvers []string, required int) {
	t.Helper()
	if code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("%s = %d %v", what, code, view)
	}
	if view["state"] != state || view["approvals_required"] != float64(required) || !slices.Equal(vwApprovers(t, what, view), approvers) {
		t.Fatalf("%s: state %v approvals_required %v approver_principal_ids %v, want %s %d %v", what, view["state"], view["approvals_required"],
			view["approver_principal_ids"], state, required, approvers)
	}
}

// TestApprovalsRequiredMatchesEnforcement: for each case of approvalsRequiredCases, in a tenant of its own with
// the case's matrix, the create answer says want approvals are needed and none recorded; the first want-1
// approvals, one second apart and in falling principal order, each leave the request pending, and each answer,
// the single read and the list item name every approval recorded so far, oldest first (not in principal order);
// the want-th approval decides it, and the views then keep the recorded approvals with the decider as checker. A
// recorded approver approving again is 409.
func TestApprovalsRequiredMatchesEnforcement(t *testing.T) {
	fx := mustFixture(t)
	for i, tc := range approvalsRequiredCases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, fx)
			tenant := fmt.Sprintf("01900000-0000-7000-8000-0000000079%02x", i)
			if tc.doc != nil {
				h.bootstrapMatrix(t, tenant, tc.doc)
			}
			body, _ := json.Marshal(map[string]any{"kind": tc.kind, "payload": validPayload(tc.kind, h.clock.Now())})
			code, out := h.do(t, as(t, tenant, vwMaker(tc.kind), operator1), http.MethodPost, "/v1/change-requests", string(body))
			requireView(t, "create", code, out, StatePending, []string{}, tc.want)
			id := out["id"].(string)
			recorded := []string{}
			for n := tc.want - 1; n >= 1; n-- {
				h.clock.set(h.clock.Now().Add(time.Second))
				code, out = h.decide(t, tenant, "change-approver", vwApprover(n), id, "approve")
				recorded = append(recorded, vwApprover(n))
				requireView(t, fmt.Sprintf("approval %d", len(recorded)), code, out, StatePending, recorded, tc.want)
				code, out = h.do(t, as(t, tenant, "auditor", auditor1), http.MethodGet, "/v1/change-requests/"+id, "")
				requireView(t, fmt.Sprintf("get after approval %d", len(recorded)), code, out, StatePending, recorded, tc.want)
				code, list := h.do(t, as(t, tenant, "auditor", auditor1), http.MethodGet, "/v1/change-requests?kind="+string(tc.kind)+"&state=pending", "")
				items, _ := list["items"].([]any)
				if code != http.StatusOK || len(items) != 1 {
					t.Fatalf("pending list after approval %d = %d %v", len(recorded), code, list)
				}
				requireView(t, fmt.Sprintf("list item after approval %d", len(recorded)), http.StatusOK, items[0].(map[string]any), StatePending, recorded, tc.want)
			}
			if tc.want > 1 {
				if code, out = h.decide(t, tenant, "change-approver", vwApprover(1), id, "approve"); code != http.StatusConflict {
					t.Fatalf("a recorded approver approves again = %d %v, want 409", code, out)
				}
			}
			h.clock.set(h.clock.Now().Add(time.Second))
			code, out = h.decide(t, tenant, "change-approver", vwApprover(tc.want), id, "approve")
			requireView(t, "deciding approval", code, out, StateApproved, recorded, tc.want)
			if out["checker_principal_id"] != vwApprover(tc.want) {
				t.Fatalf("deciding approval names checker %v, want %s", out["checker_principal_id"], vwApprover(tc.want))
			}
			code, list := h.do(t, as(t, tenant, "auditor", auditor1), http.MethodGet, "/v1/change-requests?kind="+string(tc.kind), "")
			items, _ := list["items"].([]any)
			if code != http.StatusOK || len(items) != 1 {
				t.Fatalf("list = %d %v", code, list)
			}
			requireView(t, "list item", http.StatusOK, items[0].(map[string]any), StateApproved, recorded, tc.want)
		})
	}
}

// TestRejectAnswerCarriesView: a rejection under a two-checker matrix answers the view with the approval
// recorded before it; a recorded approver who then rejects is both listed and the checker.
func TestRejectAnswerCarriesView(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx)
	tenant := vwTenantC
	h.bootstrapMatrix(t, tenant, map[string]any{"kill_recovery": row([]string{"operator"}, "2")})
	id := h.create(t, tenant, "operator", operator1, KindKillRecovery, validPayload(KindKillRecovery, h.clock.Now()), "")
	code, out := h.decide(t, tenant, "change-approver", vwApprover(1), id, "approve")
	requireView(t, "first approval", code, out, StatePending, []string{vwApprover(1)}, 2)
	code, out = h.decide(t, tenant, "change-approver", vwApprover(2), id, "reject")
	requireView(t, "rejection", code, out, StateRejected, []string{vwApprover(1)}, 2)

	own := h.create(t, tenant, "operator", operator1, KindKillRecovery, validPayload(KindKillRecovery, h.clock.Now()), "")
	code, out = h.decide(t, tenant, "change-approver", vwApprover(1), own, "approve")
	requireView(t, "recorded approval before its own rejection", code, out, StatePending, []string{vwApprover(1)}, 2)
	code, out = h.decide(t, tenant, "change-approver", vwApprover(1), own, "reject")
	requireView(t, "rejection by the recorded approver", code, out, StateRejected, []string{vwApprover(1)}, 2)
	if out["checker_principal_id"] != vwApprover(1) {
		t.Fatalf("rejection by the recorded approver names checker %v, want %s", out["checker_principal_id"], vwApprover(1))
	}
}

// TestReplaysCarryView: under a two-checker matrix, replaying the create, the recorded first approval and the
// deciding approval with their idempotency keys answers the full view each time.
func TestReplaysCarryView(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx)
	tenant := vwTenantD
	h.bootstrapMatrix(t, tenant, map[string]any{"kill_recovery": row([]string{"operator"}, "2")})
	body, _ := json.Marshal(map[string]any{"kind": KindKillRecovery, "payload": validPayload(KindKillRecovery, h.clock.Now())})
	code, out := h.do(t, withKey(t, tenant, "operator", operator1, "vw-replay-create"), http.MethodPost, "/v1/change-requests", string(body))
	requireView(t, "create", code, out, StatePending, []string{}, 2)
	id := out["id"].(string)
	code, out = h.do(t, withKey(t, tenant, "operator", operator1, "vw-replay-create"), http.MethodPost, "/v1/change-requests", string(body))
	requireView(t, "create replay", code, out, StatePending, []string{}, 2)
	if out["id"] != id {
		t.Fatalf("create replay answers %v, want %s", out["id"], id)
	}
	approve := func(principal, key string) (int, map[string]any) {
		return h.do(t, withKey(t, tenant, "change-approver", principal, key), http.MethodPost, "/v1/change-requests/"+id+"/approve", "")
	}
	code, out = approve(approver1, "vw-replay-approve-1")
	requireView(t, "first approval", code, out, StatePending, []string{approver1}, 2)
	code, out = approve(approver1, "vw-replay-approve-1")
	requireView(t, "approval replay", code, out, StatePending, []string{approver1}, 2)
	code, out = approve(vwApprover(2), "vw-replay-approve-2")
	requireView(t, "deciding approval", code, out, StateApproved, []string{approver1}, 2)
	code, out = approve(vwApprover(2), "vw-replay-approve-2")
	requireView(t, "deciding approval replay", code, out, StateApproved, []string{approver1}, 2)
}

func canonicalDoc(t *testing.T, doc rolemap.Document) any {
	t.Helper()
	raw, _ := json.Marshal(rmPayload(doc, 0)["document"])
	var out any
	_ = json.Unmarshal(raw, &out)
	return out
}

// TestBaseDocumentIsTenantScoped: tenant A's role_mapping change filed at its revision 1 carries A's revision 1,
// never tenant B's revision 1, in the create answer, the single read, the list item and the approve answer (after
// the approval wrote revision 2); tenant B cannot read it; a change at revision 0 carries null.
func TestBaseDocumentIsTenantScoped(t *testing.T) {
	fx := mustFixture(t)
	f := newRMFixture(t, fx, "", nil)
	ctx := rmCtx(t)
	other := rolemap.Document{Groups: map[string]string{"tenant-b-admins": "admin", "tenant-b-approvers": "change-approver"}, Precedence: []string{"admin"}}
	if ok, err := f.store.SeedIfEmpty(ctx, vwTenantA, rmSeed); !ok || err != nil {
		t.Fatalf("seed A: %v %v", ok, err)
	}
	if ok, err := f.store.SeedIfEmpty(ctx, vwTenantB, other); !ok || err != nil {
		t.Fatalf("seed B: %v %v", ok, err)
	}
	want := canonicalDoc(t, rmSeed)
	code, out := f.file(t, vwTenantA, rmProposed, 1)
	if code != http.StatusCreated || !reflect.DeepEqual(out["base_document"], want) {
		t.Fatalf("create = %d base_document %v, want %v", code, out["base_document"], want)
	}
	id := out["id"].(string)
	code, out = f.do(t, as(t, vwTenantA, "auditor", auditor1), http.MethodGet, "/v1/change-requests/"+id, "")
	if code != http.StatusOK || !reflect.DeepEqual(out["base_document"], want) {
		t.Fatalf("get = %d base_document %v, want %v", code, out["base_document"], want)
	}
	code, list := f.do(t, as(t, vwTenantA, "change-approver", approver1), http.MethodGet, "/v1/change-requests?kind=role_mapping", "")
	items, _ := list["items"].([]any)
	if code != http.StatusOK || len(items) != 1 || !reflect.DeepEqual(items[0].(map[string]any)["base_document"], want) {
		t.Fatalf("list = %d %v", code, list)
	}
	if code, out = f.do(t, as(t, vwTenantB, "auditor", auditor1), http.MethodGet, "/v1/change-requests/"+id, ""); code != http.StatusNotFound {
		t.Fatalf("tenant B reads A's change = %d %v, want 404", code, out)
	}
	code, list = f.do(t, as(t, vwTenantB, "auditor", auditor1), http.MethodGet, "/v1/change-requests?kind=role_mapping", "")
	items, _ = list["items"].([]any)
	if code != http.StatusOK {
		t.Fatalf("tenant B's list = %d %v", code, list)
	}
	for _, item := range items {
		if item.(map[string]any)["id"] == id {
			t.Fatalf("tenant B's list holds A's change %s", id)
		}
	}
	code, out = f.decide(t, vwTenantA, "change-approver", approver1, id, "approve")
	if code != http.StatusOK || out["execution_state"] != ExecExecuted || !reflect.DeepEqual(out["base_document"], want) {
		t.Fatalf("approve = %d %v, want base_document %v", code, out, want)
	}
	zero := "01900000-0000-7000-8000-0000000078a4"
	code, out = f.file(t, zero, rmProposed, 0)
	if base, present := out["base_document"]; code != http.StatusCreated || !present || base != nil {
		t.Fatalf("revision 0 create = %d base_document %v (present %v), want null", code, base, present)
	}
}
