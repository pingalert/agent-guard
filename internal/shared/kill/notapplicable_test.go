package kill

import (
	"testing"
	"time"
)

// naKill is a live kill of tenantA at scope on scopeID (owner: the agent of an agent_version kill).
func naKill(id string, scope Scope, scopeID, owner string) KillRecord {
	return KillRecord{ID: id, TenantID: tenantA, Scope: scope, ScopeID: scopeID, AgentID: owner,
		CreatedAt: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)}
}

// TestEvaluateNotApplicable: a scope the subject lists as not applicable and has no
// value for is skipped (neither its kill nor applies); a listed scope whose value is set is
// matched as usual; a not-applicable version still meets an owned agent_version kill (Unproven);
// listing agent or tenant changes nothing; an empty list keeps.
func TestEvaluateNotApplicable(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	const otherVersion = "01999999-0000-7000-8000-0000000000b9"
	cases := []struct {
		name    string
		entries []KillRecord
		subject Subject
		want    Decision
	}{
		{"tool listed, empty: tool kill skipped",
			[]KillRecord{naKill("k-tool", ScopeTool, "x.y", "")},
			Subject{TenantID: tenantA, AgentID: agentA, AgentVersionID: agentVersionA, Purpose: "p.q", NotApplicable: []Scope{ScopeTool}},
			Decision{}},
		{"tool not listed, empty: a missing field denies Unidentified",
			[]KillRecord{naKill("k-tool", ScopeTool, "x.y", "")},
			Subject{TenantID: tenantA, AgentID: agentA, AgentVersionID: agentVersionA, Purpose: "p.q"},
			Decision{Denied: true, Scope: ScopeTool, KillID: "k-tool", Unidentified: true}},
		{"tool listed but set: matched",
			[]KillRecord{naKill("k-tool", ScopeTool, "x.y", "")},
			Subject{TenantID: tenantA, AgentID: agentA, AgentVersionID: agentVersionA, Tool: "x.y", Purpose: "p.q", NotApplicable: []Scope{ScopeTool}},
			Decision{Denied: true, Scope: ScopeTool, KillID: "k-tool"}},
		{"purpose listed, empty: purpose kill skipped",
			[]KillRecord{naKill("k-purpose", ScopePurpose, "p.q", "")},
			Subject{TenantID: tenantA, AgentID: agentA, AgentVersionID: agentVersionA, Tool: "x.y", NotApplicable: []Scope{ScopePurpose}},
			Decision{}},
		{"purpose not listed, empty: a missing field denies Unidentified",
			[]KillRecord{naKill("k-purpose", ScopePurpose, "p.q", "")},
			Subject{TenantID: tenantA, AgentID: agentA, AgentVersionID: agentVersionA, Tool: "x.y"},
			Decision{Denied: true, Scope: ScopePurpose, KillID: "k-purpose", Unidentified: true}},
		{"purpose listed but set: matched",
			[]KillRecord{naKill("k-purpose", ScopePurpose, "p.q", "")},
			Subject{TenantID: tenantA, AgentID: agentA, AgentVersionID: agentVersionA, Tool: "x.y", Purpose: "p.q", NotApplicable: []Scope{ScopePurpose}},
			Decision{Denied: true, Scope: ScopePurpose, KillID: "k-purpose"}},
		{"version listed, empty: unowned kill of another version skipped",
			[]KillRecord{naKill("k-version", ScopeAgentVersion, otherVersion, "")},
			Subject{TenantID: tenantA, AgentID: agentA, Tool: "x.y", Purpose: "p.q", NotApplicable: []Scope{ScopeAgentVersion}},
			Decision{}},
		{"version listed, empty: owned version kill denies Unproven",
			[]KillRecord{naKill("k-owned", ScopeAgentVersion, otherVersion, agentA)},
			Subject{TenantID: tenantA, AgentID: agentA, Tool: "x.y", Purpose: "p.q", NotApplicable: []Scope{ScopeAgentVersion}},
			Decision{Denied: true, Scope: ScopeAgentVersion, KillID: "k-owned", Unproven: true}},
		{"version not listed, empty: unowned kill denies Unidentified",
			[]KillRecord{naKill("k-version", ScopeAgentVersion, otherVersion, "")},
			Subject{TenantID: tenantA, AgentID: agentA, Tool: "x.y", Purpose: "p.q"},
			Decision{Denied: true, Scope: ScopeAgentVersion, KillID: "k-version", Unidentified: true}},
		{"agent listed: agent kill still denies",
			[]KillRecord{naKill("k-agent", ScopeAgent, agentA, "")},
			Subject{TenantID: tenantA, AgentID: agentA, AgentVersionID: agentVersionA, Tool: "x.y", Purpose: "p.q", NotApplicable: []Scope{ScopeAgent}},
			Decision{Denied: true, Scope: ScopeAgent, KillID: "k-agent"}},
		{"tenant listed: tenant kill still denies",
			[]KillRecord{naKill("k-tenant", ScopeTenant, tenantA, "")},
			Subject{TenantID: tenantA, AgentID: agentA, AgentVersionID: agentVersionA, Tool: "x.y", Purpose: "p.q", NotApplicable: []Scope{ScopeTenant}},
			Decision{Denied: true, Scope: ScopeTenant, KillID: "k-tenant"}},
		{"empty list: a missing tool still denies",
			[]KillRecord{naKill("k-tool", ScopeTool, "x.y", "")},
			Subject{TenantID: tenantA, AgentID: agentA, AgentVersionID: agentVersionA, Purpose: "p.q", NotApplicable: []Scope{}},
			Decision{Denied: true, Scope: ScopeTool, KillID: "k-tool", Unidentified: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Evaluate(KillSnapshotV1{TenantID: tenantA, Entries: tc.entries}, tc.subject, now)
			if got != tc.want {
				t.Fatalf("Evaluate = %+v, want %+v", got, tc.want)
			}
		})
	}
}
