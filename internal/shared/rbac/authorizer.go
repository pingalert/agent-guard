package rbac

import (
	"crypto/sha256"
	_ "embed"
	"fmt"
	"slices"
)

//go:embed testdata/matrix.yaml
var reviewedMatrix []byte

// MatrixVersion labels the reviewed matrix. BundleID and the policy reference
// of the audit envelopes (tenancy lifecycle, audit archive) carry it.
const MatrixVersion = "rbac.matrix.v2"

// BundleID binds audit decisions to the exact reviewed RBAC role matrix bytes.
func BundleID() string {
	return fmt.Sprintf("%s:sha256:%x", MatrixVersion, sha256.Sum256(reviewedMatrix))
}

// The actions of rbac.matrix.v2. A module names each check with one of these constants;
// TestCallSiteInventory pins the inventory of call sites.
const (
	// AgentManage registers agents, starts and ends their runs, and reads the governance modules.
	// It is the action of every route that no finer action below names.
	AgentManage = "agent.manage"
	// AgentSponsor re-sponsors a sponsorless agent and sets the tenant's sponsor grace.
	AgentSponsor = "agent.sponsor"
	// AuditRead reads the audit record: the trail, the decision log, the archive, run timelines.
	AuditRead = "audit.read"
	// EntitlementManage administers the tenant: packs, lifecycle, hybrid runtimes, bundles.
	EntitlementManage = "entitlement.manage"
	// DirectoryRead lists the tenant's people (GET /v1/principals), where v1 checked dataset.read.
	DirectoryRead = "directory.read"
	// ToolRegister creates, changes and deletes tools and adds tool versions.
	ToolRegister = "tool.register"
	// ToolClassify makes a tool_classification change request (sod makerActions).
	ToolClassify = "tool.classify"
	// MCPRegister records an MCP server inventory entry.
	MCPRegister = "mcp.register"
	// DelegationGrant creates delegations.
	DelegationGrant = "delegation.grant"
	// DelegationRevoke revokes a delegation: admin and operator anywhere in the tenant; an
	// agent-owner only one to an agent binding.Covers admits (rbac.AllowedScoped).
	DelegationRevoke = "delegation.revoke"
	// ApprovalDecide approves and co-approves a held tool call (HITL).
	ApprovalDecide = "approval.decide"
	// ApprovalDeny denies a held tool call; scoped for the agent-owner as DelegationRevoke.
	ApprovalDeny = "approval.deny"
	// RiskContextApprove approves a trust-score or blast-radius proposal.
	RiskContextApprove = "riskcontext.approve"
	// RiskContextReject rejects a proposal; scoped for the agent-owner, on trust proposals only.
	RiskContextReject = "riskcontext.reject"
	// PolicyDraft writes Policy Studio drafts and runs, dismisses and converts Policy Advisor proposals.
	PolicyDraft = "policy.draft"
	// PolicyPropose makes a policy_change change request (Policy Studio propose and rollback).
	PolicyPropose = "policy.propose"
	// KillEngage engages, lists, reads, acknowledges and re-enables kills.
	KillEngage = "kill.engage"
	// KillRecoverMake makes a kill_recovery change request.
	KillRecoverMake = "kill.recover.make"
	// A2AGrant creates and revokes PeerCalls.
	A2AGrant = "a2a.grant"
	// MarketplaceApprove approves a marketplace listing.
	MarketplaceApprove = "marketplace.approve"
	// BreakGlassApproveBeyondCap is the only action of the security-lead role (
	// I7): approving a break-glass grant beyond the renewal cap. It is not a write action.
	BreakGlassApproveBeyondCap = "break_glass.approve_beyond_cap"
	// ChangeRequestDecide is the action of the change-approver role: deciding a
	// maker-checker change request of a kind the SoD matrix lets the role check.
	ChangeRequestDecide = "change_request.decide"
	// SessionManage lists and ends another person's sessions (console P0-3): an incident-response action, held by
	// admin and security-lead. Anyone may list and end their own (/auth/sessions) without it.
	SessionManage = "session.manage"
)

// actions is every action of the reviewed matrix, in matrix order.
var actions = []string{AgentManage, AgentSponsor, AuditRead, EntitlementManage, DirectoryRead, ToolRegister, ToolClassify,
	MCPRegister, DelegationGrant, DelegationRevoke, ApprovalDecide, ApprovalDeny, RiskContextApprove, RiskContextReject,
	PolicyDraft, PolicyPropose, KillEngage, KillRecoverMake, A2AGrant, MarketplaceApprove, BreakGlassApproveBeyondCap,
	ChangeRequestDecide, SessionManage}

// roles is every role of the reviewed matrix, in matrix order. reviewer and adjudicator served only
// the data plane: v2 retires its actions and grants the two roles nothing.
var roles = []string{"admin", "operator", "reviewer", "adjudicator", "agent-owner", "auditor", "security-lead", "change-approver"}

// grants is the explicit tenant-wide allowlist (: agent-owner holds neither approval.decide, tool.classify,
// riskcontext.approve nor delegation.grant;: nor, tenant-wide, approval.deny, delegation.revoke or
// riskcontext.reject). A role absent here, reviewer and adjudicator included, holds nothing.
var grants = map[string][]string{
	"admin": {AgentManage, AgentSponsor, AuditRead, EntitlementManage, DirectoryRead, ToolRegister, ToolClassify, MCPRegister,
		DelegationGrant, DelegationRevoke, ApprovalDecide, ApprovalDeny, RiskContextApprove, RiskContextReject, PolicyDraft,
		PolicyPropose, KillEngage, A2AGrant, MarketplaceApprove, SessionManage},
	"operator": {AgentManage, DirectoryRead, ToolRegister, ToolClassify, MCPRegister, DelegationGrant, DelegationRevoke,
		ApprovalDecide, ApprovalDeny, RiskContextApprove, RiskContextReject, PolicyDraft, PolicyPropose, KillEngage,
		KillRecoverMake, A2AGrant, MarketplaceApprove},
	"agent-owner": {AgentManage, DirectoryRead, ToolRegister, MCPRegister, PolicyDraft, A2AGrant, MarketplaceApprove},
	"auditor":     {AuditRead, DirectoryRead},
	// security-lead never makes and never reads datasets: it approves beyond the cap and, in incident response,
	// ends another person's sessions (console P0-3).
	"security-lead": {BreakGlassApproveBeyondCap, SessionManage},
	// change-approver checks every maker-checker kind and reads only what it decides.
	"change-approver": {ChangeRequestDecide},
}

// scopedGrants are the actions a role holds only on a resource binding.Covers admits for the
// caller: an agent it sponsors, or an agent of an agent set a live role binding of its own role names. They are
// the fail-safe halves; each stops or narrows an agent's power. A scoped action is never also a tenant-wide grant
// of the same role.
var scopedGrants = map[string][]string{
	"agent-owner": {DelegationRevoke, ApprovalDeny, RiskContextReject},
}

// AllowedScoped reports whether role holds action only scoped: the call site must then check binding.Covers on
// the resource before acting. It never answers for a tenant-wide grant (Allowed).
func AllowedScoped(role, action string) bool {
	return slices.Contains(scopedGrants[role], action)
}

// ScopedActions lists every action some role holds scoped, in matrix order.
func ScopedActions() []string {
	out := []string{}
	for _, action := range actions {
		for _, held := range scopedGrants {
			if slices.Contains(held, action) {
				out = append(out, action)
				break
			}
		}
	}
	return out
}

// BindableRoles lists the roles a role binding may name, in matrix order: the roles with scoped grants.
func BindableRoles() []string {
	out := []string{}
	for _, role := range roles {
		if len(scopedGrants[role]) > 0 {
			out = append(out, role)
		}
	}
	return out
}

// Actions lists the actions of the reviewed matrix, in matrix order.
func Actions() []string { return slices.Clone(actions) }

// Roles lists the roles of the reviewed matrix, in matrix order (cmd/control-api accepts exactly these).
func Roles() []string { return slices.Clone(roles) }

// Capabilities lists the actions role holds, in matrix order (GET /auth/session advertises them).
func Capabilities(role string) []string {
	out := []string{}
	for _, action := range actions {
		if Allowed(role, action) {
			out = append(out, action)
		}
	}
	return out
}

// Allowed is an explicit allowlist. Unknown roles and actions never match.
func Allowed(role, action string) bool {
	return slices.Contains(grants[role], action)
}
