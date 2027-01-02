package main

import (
	"fmt"
	"sort"
	"testing"
)

// TestSessionCapabilities: /auth/session advertises each role's RBAC matrix
// capabilities plus kill.manage for exactly the roles the kill handler admits (operator, admin).
func TestSessionCapabilities(t *testing.T) {
	for role, want := range map[string][]string{
		// rbac.matrix.v2 (table B; table B' adds approval.deny, delegation.revoke and
		// riskcontext.reject to admin and operator), sorted, plus kill.manage for kill.engage holders. The
		// agent-owner's scoped actions are not advertised (d). Console P0-3 adds session.manage to admin and
		// security-lead.
		"admin": {"a2a.grant", "agent.manage", "agent.sponsor", "approval.decide", "approval.deny", "audit.read", "delegation.grant",
			"delegation.revoke", "directory.read", "entitlement.manage", "kill.engage", "kill.manage", "marketplace.approve", "mcp.register",
			"policy.draft", "policy.propose", "riskcontext.approve", "riskcontext.reject", "session.manage", "tool.classify", "tool.register"},
		"operator": {"a2a.grant", "agent.manage", "approval.decide", "approval.deny", "delegation.grant", "delegation.revoke", "directory.read",
			"kill.engage", "kill.manage", "kill.recover.make", "marketplace.approve", "mcp.register", "policy.draft", "policy.propose",
			"riskcontext.approve", "riskcontext.reject", "tool.classify", "tool.register"},
		"reviewer":        {},
		"adjudicator":     {},
		"agent-owner":     {"a2a.grant", "agent.manage", "directory.read", "marketplace.approve", "mcp.register", "policy.draft", "tool.register"},
		"auditor":         {"audit.read", "directory.read"},
		"security-lead":   {"break_glass.approve_beyond_cap", "session.manage"},
		"change-approver": {"change_request.decide"},
		"unknown":         {},
		"":                {},
	} {
		got := append([]string{}, sessionCapabilities(role)...)
		sort.Strings(got)
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("sessionCapabilities(%q) = %v, want %v", role, got, want)
		}
	}
}
