package rbac

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"
)

// retiredActions are v1's data-plane actions that rbac.matrix.v2 retires.
var retiredActions = []string{"dataset.read", "dataset.write", "review.submit", "adjudication.publish"}

// nonRoles are principals that hold no action: agent principals, the in-process system
// actors, the empty role, and spellings that are not a matrix role.
var nonRoles = []string{"agent", "system", "", "ADMIN", "agent_owner", "unknown"}

// readMatrixFixture decodes testdata/matrix.yaml strictly and returns its actions, its role names in
// file order, each role's tenant-wide grants and each role's scoped grants.
func readMatrixFixture(t *testing.T) ([]string, []string, map[string][]string, map[string][]string) {
	t.Helper()
	raw, err := os.ReadFile("testdata/matrix.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Actions []string            `yaml:"actions"`
		Roles   map[string][]string `yaml:"roles"`
		Scoped  map[string][]string `yaml:"scoped"`
	}
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	decoder.KnownFields(true)
	if err := decoder.Decode(&fixture); err != nil {
		t.Fatal(err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var order []string
	top := doc.Content[0]
	for i := 0; i+1 < len(top.Content); i += 2 {
		if top.Content[i].Value != "roles" {
			continue
		}
		roles := top.Content[i+1]
		for j := 0; j+1 < len(roles.Content); j += 2 {
			order = append(order, roles.Content[j].Value)
		}
	}
	return fixture.Actions, order, fixture.Roles, fixture.Scoped
}

// TestRoleCapabilityMatrix: the reviewed YAML has the 8 roles and 23 actions of rbac.matrix.v2, in
// the order of Roles() and Actions(), every role x action of it matches Allowed, and every role x
// action of its scoped table matches AllowedScoped, both ways.
func TestRoleCapabilityMatrix(t *testing.T) {
	actions, order, roles, scoped := readMatrixFixture(t)
	if len(roles) != 8 || len(order) != 8 || len(actions) != 23 {
		t.Fatalf("matrix fixture has %d roles and %d actions, want 8 and 23", len(roles), len(actions))
	}
	for role, held := range scoped {
		if !slices.Contains(order, role) {
			t.Errorf("scoped table names %s, which is not a role of the matrix", role)
		}
		for _, action := range held {
			if !slices.Contains(actions, action) {
				t.Errorf("scoped table grants %s to %s, which is not an action of the matrix", action, role)
			}
		}
	}
	for _, role := range append(slices.Clone(order), nonRoles...) {
		for _, action := range actions {
			want := slices.Contains(scoped[role], action)
			if got := AllowedScoped(role, action); got != want {
				t.Errorf("role=%s action=%s allowedScoped=%v want=%v", role, action, got, want)
			}
		}
	}
	if !slices.Equal(actions, Actions()) {
		t.Fatalf("fixture actions %v, Actions() %v", actions, Actions())
	}
	if !slices.Equal(order, Roles()) {
		t.Fatalf("fixture roles %v, Roles() %v", order, Roles())
	}
	for role, allowed := range roles {
		for _, action := range actions {
			want := slices.Contains(allowed, action)
			if got := Allowed(role, action); got != want {
				t.Errorf("role=%s action=%s allowed=%v want=%v", role, action, got, want)
			}
		}
		for _, granted := range allowed {
			if !slices.Contains(actions, granted) {
				t.Errorf("role %s grants %s, which is not an action of the matrix", role, granted)
			}
		}
		if Allowed(role, "unpublished.action") {
			t.Errorf("%s allowed unknown action", role)
		}
	}
}

func TestUnknownRoleCannotPublish(t *testing.T) {
	for _, role := range []string{"", "publisher", "administrator", "ADMIN", "unknown"} {
		if Allowed(role, "adjudication.publish") || Allowed(role, "entitlement.manage") {
			t.Errorf("unpublished role %q authorized", role)
		}
	}
}

func TestRBACBundleMatchesReviewedRoleMatrix(t *testing.T) {
	raw, err := os.ReadFile("testdata/matrix.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if MatrixVersion != "rbac.matrix.v2" {
		t.Fatalf("MatrixVersion = %q, want rbac.matrix.v2", MatrixVersion)
	}
	want := fmt.Sprintf("rbac.matrix.v2:sha256:%x", sha256.Sum256(raw))
	if got := BundleID(); got != want {
		t.Fatalf("bundle %s want %s", got, want)
	}
	var fixture struct {
		Actions []string            `yaml:"actions"`
		Roles   map[string][]string `yaml:"roles"`
	}
	if err := yaml.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	for role, granted := range fixture.Roles {
		for _, action := range fixture.Actions {
			if Allowed(role, action) != slices.Contains(granted, action) {
				t.Fatalf("matrix/Allowed drift for %s/%s", role, action)
			}
		}
	}
}

// TestMatrixV2DefaultGrants is table B' of the spec (table B of plus
// fail-safe actions), written out by hand: the agent-owner holds none of approval.decide,
// tool.classify, riskcontext.approve and delegation.grant, nor, tenant-wide, approval.deny,
// delegation.revoke and riskcontext.reject; admin and operator hold all seven.
func TestMatrixV2DefaultGrants(t *testing.T) {
	want := map[string][]string{
		"admin": {"agent.manage", "agent.sponsor", "audit.read", "entitlement.manage", "directory.read", "tool.register",
			"tool.classify", "mcp.register", "delegation.grant", "delegation.revoke", "approval.decide", "approval.deny",
			"riskcontext.approve", "riskcontext.reject", "policy.draft", "policy.propose", "kill.engage", "a2a.grant",
			"marketplace.approve", "session.manage"},
		"operator": {"agent.manage", "directory.read", "tool.register", "tool.classify", "mcp.register", "delegation.grant",
			"delegation.revoke", "approval.decide", "approval.deny", "riskcontext.approve", "riskcontext.reject",
			"policy.draft", "policy.propose", "kill.engage", "kill.recover.make", "a2a.grant", "marketplace.approve"},
		"reviewer":    {},
		"adjudicator": {},
		"agent-owner": {"agent.manage", "directory.read", "tool.register", "mcp.register", "policy.draft", "a2a.grant",
			"marketplace.approve"},
		"auditor":         {"audit.read", "directory.read"},
		"security-lead":   {"break_glass.approve_beyond_cap", "session.manage"},
		"change-approver": {"change_request.decide"},
	}
	if len(want) != len(Roles()) {
		t.Fatalf("table B' has %d roles, Roles() %d", len(want), len(Roles()))
	}
	for _, role := range Roles() {
		grants, ok := want[role]
		if !ok {
			t.Fatalf("role %s is not in table B'", role)
		}
		if got := Capabilities(role); !slices.Equal(got, grants) {
			t.Errorf("Capabilities(%s) = %v, want %v", role, got, grants)
		}
	}
	d9 := []string{ApprovalDecide, ToolClassify, RiskContextApprove, DelegationGrant}
	for _, action := range append(d9, ApprovalDeny, DelegationRevoke, RiskContextReject) {
		if Allowed("agent-owner", action) {
			t.Errorf("agent-owner holds the decision action %s", action)
		}
		for _, role := range []string{"admin", "operator"} {
			if !Allowed(role, action) {
				t.Errorf("%s does not hold %s", role, action)
			}
		}
	}
}

// TestScopedGrants: the scoped table is exactly the agent-owner's three fail-safe
// actions; AllowedScoped never answers for a tenant-wide grant, another role or a non-role; no role
// holds an action both scoped and tenant-wide; admin and operator hold the three tenant-wide; the
// agent-owner holds none of them tenant-wide and none of four in either form.
func TestScopedGrants(t *testing.T) {
	failSafe := []string{DelegationRevoke, ApprovalDeny, RiskContextReject}
	for _, role := range append(Roles(), nonRoles...) {
		for _, action := range append(Actions(), "unpublished.action") {
			want := role == "agent-owner" && slices.Contains(failSafe, action)
			if got := AllowedScoped(role, action); got != want {
				t.Errorf("AllowedScoped(%q, %s) = %v, want %v", role, action, got, want)
			}
			if AllowedScoped(role, action) && Allowed(role, action) {
				t.Errorf("%q holds %s both scoped and tenant-wide", role, action)
			}
		}
	}
	if AllowedScoped("admin", ApprovalDecide) || AllowedScoped("operator", ApprovalDeny) {
		t.Error("AllowedScoped answers a tenant-wide grant")
	}
	for _, action := range failSafe {
		for _, role := range []string{"admin", "operator"} {
			if !Allowed(role, action) {
				t.Errorf("%s does not hold %s tenant-wide", role, action)
			}
		}
		if Allowed("agent-owner", action) {
			t.Errorf("agent-owner holds %s tenant-wide", action)
		}
	}
	for _, action := range []string{ApprovalDecide, ToolClassify, RiskContextApprove, DelegationGrant} {
		if Allowed("agent-owner", action) || AllowedScoped("agent-owner", action) {
			t.Errorf("agent-owner holds the decision action %s", action)
		}
	}
	if got, want := ScopedActions(), []string{"delegation.revoke", "approval.deny", "riskcontext.reject"}; !slices.Equal(got, want) {
		t.Errorf("ScopedActions() = %v, want %v", got, want)
	}
	if got, want := BindableRoles(), []string{"agent-owner"}; !slices.Equal(got, want) {
		t.Errorf("BindableRoles() = %v, want %v", got, want)
	}
}

// TestRetiredRolesAndActions: the four data-plane actions are gone and allowed to no role;
// reviewer and adjudicator stay accepted roles that hold nothing.
func TestRetiredRolesAndActions(t *testing.T) {
	wantRoles := []string{"admin", "operator", "reviewer", "adjudicator", "agent-owner", "auditor", "security-lead", "change-approver"}
	if !slices.Equal(Roles(), wantRoles) {
		t.Fatalf("Roles() = %v, want %v", Roles(), wantRoles)
	}
	for _, retired := range retiredActions {
		if slices.Contains(Actions(), retired) {
			t.Errorf("Actions() still holds %s", retired)
		}
		for _, role := range append(Roles(), nonRoles...) {
			if Allowed(role, retired) {
				t.Errorf("role %q is allowed retired %s", role, retired)
			}
		}
	}
	for _, role := range []string{"reviewer", "adjudicator"} {
		if got := Capabilities(role); len(got) != 0 {
			t.Errorf("Capabilities(%s) = %v, want none", role, got)
		}
		for _, action := range Actions() {
			if Allowed(role, action) {
				t.Errorf("%s is allowed %s", role, action)
			}
		}
	}
}

// TestNonRolesHoldNothing: an agent principal, a system actor, the empty role and other spellings
// hold no action; no role holds agent.run.self, the session alias kill.manage or an
// unpublished action.
func TestNonRolesHoldNothing(t *testing.T) {
	for _, role := range nonRoles {
		if got := Capabilities(role); len(got) != 0 {
			t.Errorf("Capabilities(%q) = %v, want none", role, got)
		}
		for _, action := range append(Actions(), retiredActions...) {
			if Allowed(role, action) {
				t.Errorf("non-role %q is allowed %s", role, action)
			}
		}
	}
	for _, role := range append(Roles(), nonRoles...) {
		for _, action := range []string{"agent.run.self", "kill.manage", "unpublished.action"} {
			if Allowed(role, action) {
				t.Errorf("role %q holds %s", role, action)
			}
		}
	}
}

// TestSecurityLeadRoleCapabilities (console P0-3): security-lead holds exactly
// break_glass.approve_beyond_cap and session.manage, and no other capability; no other role holds the first.
func TestSecurityLeadRoleCapabilities(t *testing.T) {
	if !Allowed("security-lead", BreakGlassApproveBeyondCap) {
		t.Fatal("security-lead must hold break_glass.approve_beyond_cap")
	}
	for _, write := range append([]string{"dataset.write", "review.submit", "adjudication.publish", "dataset.read"}, Actions()...) {
		if write != BreakGlassApproveBeyondCap && write != SessionManage && Allowed("security-lead", write) {
			t.Errorf("security-lead holds %s", write)
		}
	}
	for _, role := range []string{"admin", "operator", "reviewer", "adjudicator", "agent-owner", "auditor", "change-approver", "", "SECURITY-LEAD", "security_lead"} {
		if Allowed(role, BreakGlassApproveBeyondCap) {
			t.Errorf("role %q holds %s", role, BreakGlassApproveBeyondCap)
		}
	}
	if got := Capabilities("security-lead"); !slices.Equal(got, []string{BreakGlassApproveBeyondCap, SessionManage}) {
		t.Fatalf("security-lead capabilities = %v, want exactly [%s %s]", got, BreakGlassApproveBeyondCap, SessionManage)
	}
}

// TestChangeApproverRoleCapabilities: change-approver holds exactly
// change_request.decide, which no other role holds; it reads nothing through audit.read or
// directory.read and holds no write capability. The auditor holds exactly audit.read and
// directory.read (rbac.matrix.v2): it never decides.
func TestChangeApproverRoleCapabilities(t *testing.T) {
	if got := Capabilities("change-approver"); len(got) != 1 || got[0] != ChangeRequestDecide {
		t.Fatalf("change-approver capabilities = %v, want exactly [%s]", got, ChangeRequestDecide)
	}
	for _, capability := range append([]string{"dataset.read"}, Actions()...) {
		if capability != ChangeRequestDecide && Allowed("change-approver", capability) {
			t.Errorf("change-approver holds %s", capability)
		}
	}
	for _, role := range []string{"admin", "operator", "reviewer", "adjudicator", "agent-owner", "auditor", "security-lead", "", "CHANGE-APPROVER", "change_approver"} {
		if Allowed(role, ChangeRequestDecide) {
			t.Errorf("role %q holds %s", role, ChangeRequestDecide)
		}
	}
	if got := Capabilities("auditor"); len(got) != 2 || got[0] != AuditRead || got[1] != DirectoryRead {
		t.Fatalf("auditor capabilities = %v, want exactly [audit.read directory.read]", got)
	}
}

// TestSessionManageGrantedToAdminAndSecurityLead (console P0-3): session.manage, listing and ending another
// person's sessions, is held tenant-wide by admin and security-lead and by no other matrix role or non-role, and by
// nobody scoped.
func TestSessionManageGrantedToAdminAndSecurityLead(t *testing.T) {
	if SessionManage != "session.manage" || !slices.Contains(Actions(), SessionManage) {
		t.Fatalf("SessionManage = %q, not a matrix action", SessionManage)
	}
	for _, role := range append(Roles(), nonRoles...) {
		want := role == "admin" || role == "security-lead"
		if got := Allowed(role, SessionManage); got != want {
			t.Errorf("session.manage: Allowed(%q) = %v, want %v", role, got, want)
		}
		if AllowedScoped(role, SessionManage) {
			t.Errorf("session.manage: %q holds it scoped", role)
		}
	}
}
