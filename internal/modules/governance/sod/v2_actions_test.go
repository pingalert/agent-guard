package sod

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
)

// TestSoDV2ReadActions (Decided 9): GET /v1/change-requests is 403 exactly for a role
// that holds none of agent.manage, audit.read, change_request.decide and
// break_glass.approve_beyond_cap. reviewer and adjudicator are refused; auditor,
// security-lead, change-approver and agent-owner reach the (absent) database. Each 403 is an
// ErrorV1 permission-denied body. The empty role is not an actor (401).
func TestSoDV2ReadActions(t *testing.T) {
	h := NewHandler(NewService(nil, WithPack(func(context.Context) bool { return true }), WithWorkflows(&fakeWorkflows{})))
	reads := []string{rbac.AgentManage, rbac.AuditRead, rbac.ChangeRequestDecide, rbac.BreakGlassApproveBeyondCap}
	for _, role := range []string{"admin", "operator", "reviewer", "adjudicator", "agent-owner", "auditor", "security-lead", "change-approver",
		"agent", "system", "", "ADMIN"} {
		code, body := call(t, h, actorCtx(t, role, principalA), http.MethodGet, "/v1/change-requests", "")
		if role == "" {
			if code != http.StatusUnauthorized {
				t.Errorf("no role: %d, want 401", code)
			}
			continue
		}
		mayRead := slices.ContainsFunc(reads, func(action string) bool { return rbac.Allowed(role, action) })
		if (code == http.StatusForbidden) == mayRead {
			t.Errorf("role %q: GET /v1/change-requests = %d (holds a read action: %v)", role, code, mayRead)
		}
		if code == http.StatusForbidden {
			e, err := contracts.ParseErrorJSON([]byte(body))
			if err != nil || e.GetCode().String() != "ERROR_CODE_V1_PERMISSION_DENIED" {
				t.Errorf("role %q: 403 body %s is not a permission-denied ErrorV1 (%v)", role, body, err)
			}
		} else if code != http.StatusServiceUnavailable {
			t.Errorf("role %q: %d, want 503 (authorized, no database)", role, code)
		}
	}
	for role, want := range map[string]int{"reviewer": 403, "adjudicator": 403, "auditor": 503, "security-lead": 503, "change-approver": 503,
		"agent-owner": 503} {
		if code, _ := call(t, h, actorCtx(t, role, principalA), http.MethodGet, "/v1/change-requests", ""); code != want {
			t.Errorf("role %s: %d, want %d", role, code, want)
		}
	}
}

// TestSoDV2MakerActions (Decided 10): every role of every kind's maker allowlist
// holds the kind's bound action; the agent-owner no longer makes tool_classification, so a
// request it filed before the roll is refused at decide (CheckPair re-checks the maker); and a
// role added to an allowlist without the bound action still cannot make.
func TestSoDV2MakerActions(t *testing.T) {
	for _, kind := range Kinds {
		action, bound := makerActions[kind]
		if bound != (kind != KindBreakGlass && kind != KindAuditAdmin) {
			t.Errorf("%s: maker action bound=%v", kind, bound)
		}
		for _, role := range matrix[kind].Makers {
			if bound && !rbac.Allowed(role, action) {
				t.Errorf("%s maker %s does not hold %s", kind, role, action)
			}
			if err := CheckMaker(kind, Party{PrincipalID: principalA, Role: role}); err != nil {
				t.Errorf("%s maker %s: %v", kind, role, err)
			}
		}
	}
	for kind, want := range map[Kind]string{KindPolicyChange: rbac.PolicyPropose, KindEntitlementProd: rbac.EntitlementManage,
		KindKillRecovery: rbac.KillRecoverMake, KindToolClassification: rbac.ToolClassify, KindTrustedIssuer: rbac.EntitlementManage,
		KindToolAttributes: rbac.ToolClassify, KindSoDMatrix: rbac.EntitlementManage, KindRoleMapping: rbac.EntitlementManage} {
		if makerActions[kind] != want {
			t.Errorf("makerActions[%s] = %q, want %q", kind, makerActions[kind], want)
		}
	}
	if err := CheckMaker(KindToolClassification, Party{PrincipalID: principalA, Role: "agent-owner"}); !errors.Is(err, ErrConflictingRoles) {
		t.Errorf("CheckMaker(tool_classification, agent-owner) = %v, want ErrConflictingRoles", err)
	}
	// F21: a request an agent-owner filed before the roll is refused at decide, approve and
	// reject alike (decideHTTP passes capFlag false for both on this kind); an operator's is not.
	checker := Party{PrincipalID: principalB, Role: "change-approver"}
	if err := CheckPair(KindToolClassification, Party{PrincipalID: principalA, Role: "agent-owner"}, checker, false); !errors.Is(err, ErrConflictingRoles) {
		t.Errorf("CheckPair(tool_classification, agent-owner, change-approver) = %v, want ErrConflictingRoles", err)
	}
	if err := CheckPair(KindToolClassification, Party{PrincipalID: principalA, Role: "operator"}, checker, false); err != nil {
		t.Errorf("CheckPair(tool_classification, operator, change-approver) = %v, want allowed", err)
	}

	// The binding, not the allowlist alone: widen two allowlists for this test only (restored in
	// t.Cleanup). Nothing runs concurrently while matrix is widened: CheckMaker is called directly.
	saved := map[Kind]Rule{KindKillRecovery: matrix[KindKillRecovery], KindPolicyChange: matrix[KindPolicyChange],
		KindTrustedIssuer: matrix[KindTrustedIssuer]}
	t.Cleanup(func() {
		for kind, rule := range saved {
			matrix[kind] = rule
		}
	})
	widen := func(kind Kind, role string) {
		rule := matrix[kind]
		rule.Makers = append(slices.Clone(rule.Makers), role)
		matrix[kind] = rule
	}
	widen(KindKillRecovery, "admin")
	widen(KindPolicyChange, "agent-owner")
	widen(KindTrustedIssuer, "auditor")
	for _, tc := range []struct {
		kind Kind
		role string
	}{{KindKillRecovery, "admin"}, {KindPolicyChange, "agent-owner"}} {
		if err := CheckMaker(tc.kind, Party{PrincipalID: principalA, Role: tc.role}); !errors.Is(err, ErrConflictingRoles) {
			t.Errorf("widened %s, maker %s without its action: %v, want ErrConflictingRoles", tc.kind, tc.role, err)
		}
		if err := CheckMaker(tc.kind, Party{PrincipalID: principalA, Role: "operator"}); err != nil {
			t.Errorf("widened %s, maker operator: %v, want allowed", tc.kind, err)
		}
	}
	// I78: trusted_issuer makers need entitlement.manage; a widened auditor lacks it, admin holds it.
	if err := CheckMaker(KindTrustedIssuer, Party{PrincipalID: principalA, Role: "auditor"}); !errors.Is(err, ErrConflictingRoles) {
		t.Errorf("widened trusted_issuer, maker auditor without its action: %v, want ErrConflictingRoles", err)
	}
	if err := CheckMaker(KindTrustedIssuer, Party{PrincipalID: principalA, Role: "admin"}); err != nil {
		t.Errorf("CheckMaker(trusted_issuer, admin) = %v, want allowed", err)
	}
}
