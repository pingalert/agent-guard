//go:build integration

package policyadvisor

import (
	"fmt"
	"net/url"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
)

const day = 24 * time.Hour

// window is the default window's bounds as a proposal's evidence carries them.
func (w *world) window() (time.Time, time.Time) {
	return w.clock().Add(-DefaultWindowDays * day), w.clock()
}

func (w *world) query(capability, agentID, outcome, extra string) string {
	from, to := w.window()
	q := "capability=" + capability
	if agentID != "" {
		q += "&agent_id=" + agentID
	}
	q += "&outcome=" + outcome + extra
	return q + "&from=" + url.QueryEscape(from.Format(time.RFC3339Nano)) + "&to=" + url.QueryEscape(to.Format(time.RFC3339Nano))
}

// alwaysApproved seeds n calls of billing.lookup by one agent that a person approved: three on
// the world's day (the busiest), the rest on the day before.
func (w *world) alwaysApproved(agentID string, n int) []string {
	var ids []string
	for i := 0; i < n; i++ {
		at := w.ago(time.Duration(i+1) * time.Hour)
		if i >= 3 {
			at = w.ago(day + time.Duration(i)*time.Hour)
		}
		ids = append(ids, w.approved(agentID, "billing.lookup", at))
	}
	return ids
}

// TestAlwaysApprovedFiresOnExactlyItsData: five approved calls raise one proposal with the
// evidence of exactly those calls; calls of another agent below the threshold and a dry run
// change nothing.
func TestAlwaysApprovedFiresOnExactlyItsData(t *testing.T) {
	w := newWorld(t)
	agent, other := w.agent("support-agent"), w.agent("billing-agent")
	ids := w.alwaysApproved(agent, 5)
	w.alwaysApproved(other, 4)
	// A dry run is never counted, even one that would be a denial.
	w.decide(w.ago(2*time.Hour), decisionlog.Entry{Outcome: decisionlog.OutcomeAllowed, Stage: "policy", Reason: "policy_allow", Capability: "billing.lookup",
		AgentID: agent, DryRun: true})
	// A call older than the window is not in it.
	w.denied(agent, "billing.lookup", "policy", "policy_unmatched", w.ago(8*day))

	p := w.only()
	from, to := w.window()
	if p.Status != StatusOpen || p.Rule != RuleAlwaysApproved || p.Capability != "billing.lookup" || p.AgentID == nil || *p.AgentID != agent ||
		p.AgentName == nil || *p.AgentName != "support-agent" || p.Reason != nil {
		t.Fatalf("proposal %+v", p)
	}
	if p.Title != "billing.lookup is always approved for support-agent" {
		t.Fatalf("title %q", p.Title)
	}
	wantSummary := "In the last 7 days, 5 calls of billing.lookup by support-agent were held for a person, and a person approved every one. " +
		"No call was denied for another reason, and no approval request was denied or left to expire. " +
		"Proposed: a pre-approval capped at 6 calls a day, so that these calls stop waiting for a person (the busiest day had 3)."
	if p.Summary != wantSummary {
		t.Fatalf("summary %q", p.Summary)
	}
	// Twice the busiest day (three approvals on the world's day).
	if p.Action.Kind != ActionCappedPreApproval || !p.Action.Convertible ||
		!reflect.DeepEqual(params(t, p), map[string]any{"agent_id": agent, "capability": "billing.lookup", "max_per_day": float64(6)}) {
		t.Fatalf("action %+v", p.Action)
	}
	if !p.Evidence.From.Equal(from) || !p.Evidence.To.Equal(to) || p.Evidence.Counts != (Counts{Calls: 10, Allowed: 5, Denied: 5, Held: 5, Approved: 5}) {
		t.Fatalf("evidence %+v", p.Evidence)
	}
	// The five released calls, newest first.
	if !reflect.DeepEqual(p.Evidence.SampleDecisionIDs, ids) {
		t.Fatalf("samples %v, want %v", p.Evidence.SampleDecisionIDs, ids)
	}
	if want := w.query("billing.lookup", agent, "allowed", "&stage=approval"); p.Evidence.DecisionsQuery != want {
		t.Fatalf("decisions_query %q, want %q", p.Evidence.DecisionsQuery, want)
	}
	if !p.CreatedAt.Equal(to) || !p.UpdatedAt.Equal(to) || p.DismissedBy != nil || p.ConvertedBy != nil || p.DraftID != nil {
		t.Fatalf("times and decisions %+v", p)
	}
}

// TestAlwaysApprovedDoesNotFire: one short of the threshold, on dry runs, with another denial,
// and when a person denied or let expire one approval request of that agent and capability.
func TestAlwaysApprovedDoesNotFire(t *testing.T) {
	for _, tc := range []struct {
		name string
		seed func(w *world, agent string)
		want int
	}{
		{"five approved calls fire", func(w *world, agent string) { w.alwaysApproved(agent, 5) }, 1},
		{"one short of the threshold", func(w *world, agent string) { w.alwaysApproved(agent, 4) }, 0},
		{"dry runs", func(w *world, agent string) {
			for i := 1; i <= 5; i++ {
				w.held(agent, "billing.lookup", w.ago(time.Duration(i)*time.Hour))
				w.decide(w.ago(time.Duration(i)*time.Hour-time.Second), decisionlog.Entry{Outcome: decisionlog.OutcomeAllowed, Stage: "approval", Reason: "policy_allow",
					Capability: "billing.lookup", AgentID: agent, ApprovalID: newID(w.t), DryRun: true})
			}
		}, 0},
		{"holds that nobody approved", func(w *world, agent string) {
			for i := 1; i <= 6; i++ {
				w.held(agent, "billing.lookup", w.ago(time.Duration(i)*time.Hour))
			}
		}, 0},
		{"one approval that released a call counted on two rows", func(w *world, agent string) {
			// The approval id also rides on the failed row of the call it released: one approval.
			w.alwaysApproved(agent, 4)
			approval := newID(w.t)
			w.held(agent, "billing.lookup", w.ago(50*time.Minute))
			w.decide(w.ago(49*time.Minute), decisionlog.Entry{Outcome: decisionlog.OutcomeAllowed, Stage: "approval", Reason: "policy_allow",
				Capability: "billing.lookup", AgentID: agent, ApprovalID: approval})
			w.decide(w.ago(48*time.Minute), decisionlog.Entry{Outcome: decisionlog.OutcomeFailed, Stage: "executor", Reason: "executor_error",
				Capability: "billing.lookup", AgentID: agent, ApprovalID: approval})
		}, 1},
		{"a denial that is not the hold", func(w *world, agent string) {
			w.alwaysApproved(agent, 5)
			w.denied(agent, "billing.lookup", "policy", "policy_unmatched", w.ago(30*time.Minute))
		}, 0},
		{"a later denial of a call an approval released", func(w *world, agent string) {
			w.alwaysApproved(agent, 5)
			w.decide(w.ago(30*time.Minute), decisionlog.Entry{Outcome: decisionlog.OutcomeDenied, Stage: "kill", Reason: "kill_switch", Capability: "billing.lookup",
				AgentID: agent, ApprovalID: newID(w.t), KillID: newID(w.t)})
		}, 0},
		{"a person denied one approval request the agent filed", func(w *world, agent string) {
			w.alwaysApproved(agent, 5)
			w.approvalRequest(agent, newID(w.t), "billing.lookup", "denied", w.ago(3*time.Hour))
		}, 0},
		{"a person denied one approval request of a run of the agent", func(w *world, agent string) {
			w.alwaysApproved(agent, 5)
			w.approvalRequest(operator1, w.agentRun(agent), "billing.lookup", "denied", w.ago(3*time.Hour))
		}, 0},
		{"one approval request was left to expire", func(w *world, agent string) {
			w.alwaysApproved(agent, 5)
			w.approvalRequest(agent, newID(w.t), "billing.lookup", "expired", w.ago(3*time.Hour))
		}, 0},
		{"a request denied before the window, for another capability, or of another agent", func(w *world, agent string) {
			w.alwaysApproved(agent, 5)
			w.approvalRequest(agent, newID(w.t), "billing.lookup", "denied", w.ago(9*day))
			w.approvalRequest(agent, newID(w.t), "crm.export", "denied", w.ago(3*time.Hour))
			w.approvalRequest(w.agent("another-agent"), newID(w.t), "billing.lookup", "denied", w.ago(3*time.Hour))
			w.approvalRequest(operator1, w.agentRun(w.agent("a-third-agent")), "billing.lookup", "expired", w.ago(3*time.Hour))
			w.approvalRequest(agent, newID(w.t), "billing.lookup", "approved", w.ago(3*time.Hour))
		}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			tc.seed(w, w.agent("support-agent"))
			if items := w.open(); len(items) != tc.want {
				t.Fatalf("open proposals = %d, want %d: %+v", len(items), tc.want, items)
			}
		})
	}
}

// TestAlwaysApprovedCap: the proposed cap is twice the busiest day, never under MinPerDay.
func TestAlwaysApprovedCap(t *testing.T) {
	w := newWorld(t)
	agent := w.agent("support-agent")
	// Five approvals on five different days: the busiest day has one.
	for i := 0; i < 5; i++ {
		w.approved(agent, "billing.lookup", w.ago(time.Duration(i)*day+time.Hour))
	}
	if p := w.only(); params(t, p)["max_per_day"] != float64(MinPerDay) {
		t.Fatalf("cap %v, want the floor %d", params(t, p)["max_per_day"], MinPerDay)
	}
}

// clustered seeds n live denials of one capability for one caller, all with one reason.
func (w *world) clustered(agentID, capability, stage, reason string, n int) []string {
	var ids []string
	for i := 0; i < n; i++ {
		ids = append(ids, w.denied(agentID, capability, stage, reason, w.ago(time.Duration(i+1)*time.Hour)))
	}
	return ids
}

// TestClusteredDenialsFiresOnExactlyItsData: five denials sharing agent, capability and reason
// raise an explicit overlay deny for that agent, with the cluster as evidence and the agent's
// other calls of the capability in the counts.
func TestClusteredDenialsFiresOnExactlyItsData(t *testing.T) {
	w := newWorld(t)
	agent := w.agent("support-agent")
	ids := w.clustered(agent, "crm.export", "policy", "policy_unmatched", 6)
	w.allowed(agent, "crm.export", w.ago(10*time.Hour))
	w.allowed(agent, "crm.export", w.ago(11*time.Hour))
	// Another capability, another agent and another reason below the threshold.
	w.clustered(agent, "kb.search", "policy", "policy_unmatched", 4)
	w.clustered(w.agent("billing-agent"), "crm.export", "policy", "policy_unmatched", 4)
	w.clustered(agent, "crm.export", "policy", "policy_risk_high", 4)

	p := w.only()
	if p.Rule != RuleClusteredDenials || p.Capability != "crm.export" || p.AgentID == nil || *p.AgentID != agent || p.Reason == nil || *p.Reason != "policy_unmatched" {
		t.Fatalf("proposal %+v", p)
	}
	if p.Title != "crm.export keeps being denied for support-agent" {
		t.Fatalf("title %q", p.Title)
	}
	wantSummary := "In the last 7 days, support-agent was denied crm.export 6 times with the reason policy_unmatched. 2 calls of it were allowed in the same time. " +
		"Proposed: deny this agent the capability in the policy, so that the refusal is a decision and not an omission."
	if p.Summary != wantSummary {
		t.Fatalf("summary %q", p.Summary)
	}
	if p.Action.Kind != ActionOverlayDeny || !p.Action.Convertible || !reflect.DeepEqual(params(t, p), map[string]any{"capability": "crm.export", "agent_id": agent}) {
		t.Fatalf("action %+v", p.Action)
	}
	// The counts are the agent's live calls of the capability: 6 + 4 denials, 2 allowed.
	if p.Evidence.Counts != (Counts{Calls: 12, Allowed: 2, Denied: 10, Held: 0, Approved: 0}) {
		t.Fatalf("counts %+v", p.Evidence.Counts)
	}
	if !reflect.DeepEqual(p.Evidence.SampleDecisionIDs, ids[:MaxSamples]) {
		t.Fatalf("samples %v, want the five newest of the cluster %v", p.Evidence.SampleDecisionIDs, ids[:MaxSamples])
	}
	if want := w.query("crm.export", agent, "denied", "&reason=policy_unmatched"); p.Evidence.DecisionsQuery != want {
		t.Fatalf("decisions_query %q, want %q", p.Evidence.DecisionsQuery, want)
	}
}

// TestClusteredDenialsProposesRevokingTheGrant: when an active delegation still grants the agent
// the capability, the proposal is to revoke that grant (the oldest one, the one the delegation
// checker uses), and it is not convertible.
func TestClusteredDenialsProposesRevokingTheGrant(t *testing.T) {
	w := newWorld(t)
	agent := w.agent("support-agent")
	w.clustered(agent, "crm.export", "risk", "risk_exceeded", 5)
	w.grant(grant{grantee: agent, capabilities: []string{"crm.export"}, created: w.ago(2 * day)})
	oldest := w.grant(grant{grantee: agent, capabilities: []string{"kb.search", "crm.export"}, created: w.ago(20 * day)})
	// Grants that do not grant it now: revoked, expired, not yet valid, another capability, another agent.
	w.grant(grant{grantee: agent, capabilities: []string{"crm.export"}, created: w.ago(40 * day), revoked: true})
	w.grant(grant{grantee: agent, capabilities: []string{"crm.export"}, created: w.ago(40 * day), expires: w.ago(time.Hour)})
	w.grant(grant{grantee: agent, capabilities: []string{"crm.export"}, created: w.ago(40 * day), notBefore: w.clock().Add(time.Hour)})
	w.grant(grant{grantee: agent, capabilities: []string{"crm.read"}, created: w.ago(40 * day)})
	w.grant(grant{grantee: w.agent("billing-agent"), capabilities: []string{"crm.export"}, created: w.ago(40 * day)})

	// The grants are also unused permissions; this test reads the cluster's proposal.
	w.open()
	clusters := w.ofRule(RuleClusteredDenials)
	if len(clusters) != 1 {
		t.Fatalf("clustered denials proposals = %d, want 1: %+v", len(clusters), clusters)
	}
	p := clusters[0]
	if p.Rule != RuleClusteredDenials || p.Action.Kind != ActionDelegationRevoke || p.Action.Convertible ||
		!reflect.DeepEqual(params(t, p), map[string]any{"delegation_id": oldest, "capability": "crm.export"}) {
		t.Fatalf("action %+v", p.Action)
	}
	wantSummary := "In the last 7 days, support-agent was denied crm.export 5 times with the reason risk_exceeded. " +
		"An active delegation still grants the agent this capability. Proposed: revoke that grant on the delegations page."
	if p.Summary != wantSummary {
		t.Fatalf("summary %q", p.Summary)
	}
}

// TestClusteredDenialsDoesNotFire: one short of the threshold, on dry runs, for every excluded
// reason, for a stage that is not about what the caller is allowed, and for denials that do
// not share one reason or one agent.
func TestClusteredDenialsDoesNotFire(t *testing.T) {
	for _, tc := range []struct {
		name string
		seed func(w *world, agent string)
		want int
	}{
		{"five denials fire", func(w *world, agent string) { w.clustered(agent, "crm.export", "policy", "policy_unmatched", 5) }, 1},
		{"each included stage fires", func(w *world, agent string) {
			w.clustered(agent, "crm.export", "capability", "environment_not_allowed", 5)
			w.clustered(agent, "crm.read", "delegation", "delegation_capability", 5)
			w.clustered(agent, "crm.write", "risk", "risk_exceeded", 5)
			w.clustered(agent, "crm.erase", "policy", "policy_risk_high", 5)
		}, 4},
		{"one short of the threshold", func(w *world, agent string) { w.clustered(agent, "crm.export", "policy", "policy_unmatched", 4) }, 0},
		{"dry runs", func(w *world, agent string) {
			for i := 1; i <= 6; i++ {
				w.decide(w.ago(time.Duration(i)*time.Hour), decisionlog.Entry{Outcome: decisionlog.OutcomeDenied, Stage: "policy", Reason: "policy_unmatched",
					Capability: "crm.export", AgentID: agent, DryRun: true})
			}
		}, 0},
		{"every excluded reason, even decided by an included stage", func(w *world, agent string) {
			// Not the first policy gate: there the allowlist would leave them out whatever this list says.
			for i, reason := range ExcludedDenialReasons {
				w.clustered(agent, fmt.Sprintf("crm.excluded-%d", i), []string{"capability", "delegation", "risk"}[i%3], reason, 5)
			}
		}, 0},
		{"a fault reason nobody listed yet", func(w *world, agent string) {
			w.clustered(agent, "crm.a", "capability", "registry_unavailable", 5)
			w.clustered(agent, "crm.b", "risk", "scorer_timeout", 5)
			w.clustered(agent, "crm.c", "delegation", "checker_error", 5)
		}, 0},
		{"a reason of the first policy gate nobody listed yet", func(w *world, agent string) {
			// Not a fault by its name: only the allowlist keeps it out.
			w.clustered(agent, "crm.a", "policy", "policy_version_superseded", 5)
			w.clustered(agent, "crm.b", "policy", "policy_tenant_frozen", 5)
			w.clustered("", "crm.c", "policy", "policy_tenant_frozen", 5)
		}, 0},
		{"stages that are not about what the caller is allowed", func(w *world, agent string) {
			for i, stage := range []string{"identity", "arguments", "approval", "autonomy", "peer_call", "bundle", "kill", "observe", "executor", "sanitize"} {
				w.clustered(agent, fmt.Sprintf("crm.stage-%d", i), stage, "refused_here", 5)
			}
		}, 0},
		{"denials that do not share one reason", func(w *world, agent string) {
			w.clustered(agent, "crm.export", "policy", "policy_unmatched", 3)
			w.clustered(agent, "crm.export", "policy", "policy_risk_high", 3)
		}, 0},
		{"denials that do not share one agent", func(w *world, agent string) {
			w.clustered(agent, "crm.export", "policy", "policy_unmatched", 3)
			w.clustered(w.agent("billing-agent"), "crm.export", "policy", "policy_unmatched", 3)
		}, 0},
		{"denials older than the window", func(w *world, agent string) {
			for i := 0; i < 6; i++ {
				w.denied(agent, "crm.export", "policy", "policy_unmatched", w.ago(8*day+time.Duration(i)*time.Hour))
			}
		}, 0},
		{"a capability no overlay can name", func(w *world, agent string) { w.clustered(agent, "NotACapability", "capability", "no_capability", 6) }, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			tc.seed(w, w.agent("support-agent"))
			if items := w.open(); len(items) != tc.want {
				t.Fatalf("open proposals = %d, want %d: %+v", len(items), tc.want, items)
			}
		})
	}
}

// TestClusteredDenialsOfCallersThatAreNotAgents: people and services have no agent id; their
// cluster proposes a deny for every caller, and only when no caller at all was allowed the
// capability in the window.
func TestClusteredDenialsOfCallersThatAreNotAgents(t *testing.T) {
	w := newWorld(t)
	w.tool("ops.restart")
	w.clustered("", "ops.restart", "capability", "no_capability", 5)
	p := w.only()
	if p.AgentID != nil || p.AgentName != nil || p.Action.Kind != ActionOverlayDeny || !p.Action.Convertible ||
		!reflect.DeepEqual(params(t, p), map[string]any{"capability": "ops.restart", "agent_id": nil}) {
		t.Fatalf("proposal %+v", p)
	}
	if p.Title != "ops.restart keeps being denied for callers that are not agents" {
		t.Fatalf("title %q", p.Title)
	}
	wantSummary := "In the last 7 days, callers that are not agents were denied ops.restart 5 times with the reason no_capability. " +
		"No caller was allowed this capability in that time. Proposed: deny it for every caller in the policy, so that the refusal is a decision and not an omission."
	if p.Summary != wantSummary {
		t.Fatalf("summary %q", p.Summary)
	}
	if want := w.query("ops.restart", "", "denied", "&reason=no_capability"); p.Evidence.DecisionsQuery != want {
		t.Fatalf("decisions_query %q, want %q", p.Evidence.DecisionsQuery, want)
	}

	// The same cluster, but an agent is allowed the capability: denying it for everyone is not proposed.
	other := newWorld(t)
	other.tool("ops.restart")
	other.clustered("", "ops.restart", "capability", "no_capability", 5)
	other.allowed(other.agent("ops-agent"), "ops.restart", other.ago(time.Hour))
	if items := other.open(); len(items) != 0 {
		t.Fatalf("a capability in use was proposed for a deny for every caller: %+v", items)
	}
}

// TestUnusedPermissionFiresOnExactlyItsData: a capability an old active grant gives an agent,
// with no allowed live call in the window, raises one proposal that names the grant; the
// capability of the same grant that was used raises none.
func TestUnusedPermissionFiresOnExactlyItsData(t *testing.T) {
	w := newWorld(t)
	agent := w.agent("support-agent")
	id := w.grant(grant{grantee: agent, capabilities: []string{"kb.search", "crm.export"}, created: w.ago(30 * day)})
	w.decide(w.ago(time.Hour), decisionlog.Entry{Outcome: decisionlog.OutcomeAllowed, Stage: "policy", Reason: "policy_allow", Capability: "kb.search",
		AgentID: agent, DelegationID: id})
	// Not use: a dry run, a call before the window, a denial.
	w.decide(w.ago(2*time.Hour), decisionlog.Entry{Outcome: decisionlog.OutcomeAllowed, Stage: "policy", Reason: "policy_allow", Capability: "crm.export",
		AgentID: agent, DelegationID: id, DryRun: true})
	w.decide(w.ago(8*day), decisionlog.Entry{Outcome: decisionlog.OutcomeAllowed, Stage: "policy", Reason: "policy_allow", Capability: "crm.export",
		AgentID: agent, DelegationID: id})
	denials := []string{w.denied(agent, "crm.export", "risk", HoldReason, w.ago(3*time.Hour)), w.denied(agent, "crm.export", "kill", "kill_switch", w.ago(4*time.Hour))}

	p := w.only()
	if p.Rule != RuleUnusedPermission || p.Capability != "crm.export" || p.AgentID == nil || *p.AgentID != agent || p.Reason != nil {
		t.Fatalf("proposal %+v", p)
	}
	if p.Action.Kind != ActionDelegationNarrow || p.Action.Convertible || !reflect.DeepEqual(params(t, p), map[string]any{"delegation_id": id, "capability": "crm.export"}) {
		t.Fatalf("action %+v", p.Action)
	}
	if p.Title != "crm.export is delegated to support-agent but not used" {
		t.Fatalf("title %q", p.Title)
	}
	wantSummary := "An active delegation has granted support-agent the capability crm.export for more than 7 days, and no call of it was allowed in the last 7 days. " +
		"2 calls of it were denied. Proposed: narrow the delegation on the delegations page so that it no longer grants this capability."
	if p.Summary != wantSummary {
		t.Fatalf("summary %q", p.Summary)
	}
	if p.Evidence.Counts != (Counts{Calls: 2, Denied: 2, Held: 1}) || !reflect.DeepEqual(p.Evidence.SampleDecisionIDs, denials) {
		t.Fatalf("evidence %+v", p.Evidence)
	}
	if want := w.query("crm.export", agent, "allowed", ""); p.Evidence.DecisionsQuery != want {
		t.Fatalf("decisions_query %q, want %q", p.Evidence.DecisionsQuery, want)
	}
}

// TestUnusedPermissionDoesNotFire: a used capability, a grant younger than the window, a grant
// that is not active, and a grantee that is not a registered agent.
func TestUnusedPermissionDoesNotFire(t *testing.T) {
	for _, tc := range []struct {
		name string
		seed func(w *world, agent string)
		want int
	}{
		{"an old unused grant fires", func(w *world, agent string) {
			w.grant(grant{grantee: agent, capabilities: []string{"crm.export"}, created: w.ago(30 * day)})
		}, 1},
		{"one allowed live call", func(w *world, agent string) {
			w.grant(grant{grantee: agent, capabilities: []string{"crm.export"}, created: w.ago(30 * day)})
			w.allowed(agent, "crm.export", w.ago(6*day))
		}, 0},
		{"a call an approval released is use", func(w *world, agent string) {
			w.grant(grant{grantee: agent, capabilities: []string{"crm.export"}, created: w.ago(30 * day)})
			w.approved(agent, "crm.export", w.ago(time.Hour))
		}, 0},
		{"a grant younger than the window", func(w *world, agent string) {
			w.grant(grant{grantee: agent, capabilities: []string{"crm.export"}, created: w.ago(6 * day)})
		}, 0},
		{"a grant that became valid inside the window", func(w *world, agent string) {
			w.grant(grant{grantee: agent, capabilities: []string{"crm.export"}, created: w.ago(30 * day), notBefore: w.ago(2 * day)})
		}, 0},
		{"a revoked grant", func(w *world, agent string) {
			w.grant(grant{grantee: agent, capabilities: []string{"crm.export"}, created: w.ago(30 * day), revoked: true})
		}, 0},
		{"an expired grant", func(w *world, agent string) {
			w.grant(grant{grantee: agent, capabilities: []string{"crm.export"}, created: w.ago(30 * day), expires: w.ago(time.Minute)})
		}, 0},
		{"a grantee that is not a registered agent", func(w *world, agent string) {
			w.grant(grant{grantee: admin1, capabilities: []string{"crm.export"}, created: w.ago(30 * day)})
		}, 0},
		{"a deleted agent", func(w *world, agent string) {
			w.grant(grant{grantee: agent, capabilities: []string{"crm.export"}, created: w.ago(30 * day)})
			if _, err := w.fx.admin.Exec(`UPDATE agents SET deleted_at = now() WHERE id = $1`, agent); err != nil {
				w.t.Fatal(err)
			}
		}, 0},
		{"the newer of two overlapping grants is not unused when the older carried the calls", func(w *world, agent string) {
			older := w.grant(grant{grantee: agent, capabilities: []string{"crm.export"}, created: w.ago(60 * day)})
			w.grant(grant{grantee: agent, capabilities: []string{"crm.export"}, created: w.ago(30 * day)})
			w.decide(w.ago(time.Hour), decisionlog.Entry{Outcome: decisionlog.OutcomeAllowed, Stage: "policy", Reason: "policy_allow", Capability: "crm.export",
				AgentID: agent, DelegationID: older})
		}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			tc.seed(w, w.agent("support-agent"))
			if items := w.open(); len(items) != tc.want {
				t.Fatalf("open proposals = %d, want %d: %+v", len(items), tc.want, items)
			}
		})
	}
}

// TestUnusedPermissionNamesTheOldestGrant: two unused grants of one capability to one agent are
// one proposal (one fingerprint), naming the grant the delegation checker would use.
func TestUnusedPermissionNamesTheOldestGrant(t *testing.T) {
	w := newWorld(t)
	agent := w.agent("support-agent")
	w.grant(grant{grantee: agent, capabilities: []string{"crm.export"}, created: w.ago(30 * day)})
	oldest := w.grant(grant{grantee: agent, capabilities: []string{"crm.export"}, created: w.ago(60 * day)})
	if p := w.only(); params(t, p)["delegation_id"] != oldest {
		t.Fatalf("named grant %v, want the oldest %s", params(t, p)["delegation_id"], oldest)
	}
}

// capabilitiesOf is the sorted capabilities of a list of proposals.
func capabilitiesOf(items []Proposal) []string {
	out := make([]string, 0, len(items))
	for _, p := range items {
		out = append(out, p.Capability)
	}
	slices.Sort(out)
	return out
}

// TestWhichGatewayReasonsMakeACluster goes through the reasons the gateway writes, gate by gate
// (docs/operator/policy-decisions.md), as the strings themselves: five denials of each, and
// only those that mean "this caller is not allowed this" raise a proposal. The capability of
// each row names its gate and reason.
func TestWhichGatewayReasonsMakeACluster(t *testing.T) {
	w := newWorld(t)
	agent := w.agent("support-agent")
	var want []string
	for _, row := range []struct {
		stage, reason string
		clusters      bool
	}{
		{"identity", "principal_mismatch", false}, {"identity", "tenant_mismatch", false}, {"identity", "workload_identity_invalid", false},
		{"capability", "no_capability", true}, {"capability", "environment_not_allowed", true},
		{"arguments", "schema_unusable", false},
		// The first policy gate: only what the allowlist names.
		{"policy", "policy_unmatched", true}, {"policy", "policy_risk_high", true}, {"policy", "policy_risk_medium", true}, {"policy", "policy_deny", true},
		{"policy", "approval_required", false},
		{"policy", "policy_version_invalid", false}, {"policy", "policy_template_unavailable", false}, {"policy", "policy_version_rewound", false},
		{"policy", "policy_evaluator_error", false}, {"policy", "policy_bundle_missing", false}, {"policy", "policy_unknown_outcome", false},
		{"policy", "policy_invalid_input", false}, {"policy", "policy_input_not_authorization_subset", false}, {"policy", "policy_secret_in_input", false},
		{"policy", "policy_sanitized", false},
		{"delegation", "delegation_missing", true}, {"delegation", "delegation_revoked", true}, {"delegation", "delegation_expired", true},
		{"delegation", "delegation_not_yet_valid", true}, {"delegation", "delegation_capability", true}, {"delegation", "delegation_environment", true},
		{"delegation", "delegation_chain_invalid", true}, {"delegation", "delegation_depth_exceeded", true}, {"delegation", "orphan_sponsor", true},
		{"risk", "risk_exceeded", true}, {"risk", "hitl_required", false}, {"risk", "step_up_required", false}, {"risk", "risk_map_error", false},
		{"approval", "approval_invalid", false}, {"approval", "approval_reused", false}, {"approval", "approval_expired", false}, {"approval", "approval_mismatch", false},
		{"autonomy", "maker_checker_required", false}, {"autonomy", "hitl_required", false}, {"autonomy", "autonomy_policy_error", false},
		{"peer_call", "a2a_trust_tier", false}, {"bundle", "bundle_policy_denied", false}, {"kill", "kill_switch", false}, {"observe", "observe_gate", false},
		{"executor", "executor_error", false}, {"sanitize", "output_withheld", false},
		// every clustered gate is an allowlist, so a reason it starts to write later
		// raises nothing until it is listed (by exclusion these three made a cluster).
		{"capability", "capability_not_listed_yet", false}, {"delegation", "delegation_not_listed_yet", false}, {"risk", "risk_not_listed_yet", false},
	} {
		capability := "gw." + row.stage + "-" + row.reason
		if row.reason == NoCapabilityReason {
			w.tool(capability)
		}
		w.clustered(agent, capability, row.stage, row.reason, 5)
		if row.clusters {
			want = append(want, capability)
		}
	}
	slices.Sort(want)
	ran, left := w.pass()
	if got := capabilitiesOf(w.proposals(StatusOpen)); !ran || left != 0 || !slices.Equal(got, want) {
		t.Fatalf("clusters (left %d):\n got %v\nwant %v", left, got, want)
	}
	if len(want) != 16 {
		t.Fatalf("%d reasons make a cluster, want 16", len(want))
	}
}

// TestAPolicyVersionThatCannotBeEnforcedRaisesNothing: when the gateway cannot enforce the
// tenant's published policy version it refuses every call of the tenant (policy_version_invalid,
// policy_template_unavailable, policy_version_rewound). That is a platform fault and not the
// caller's: no deny and no revocation is proposed, whichever gate recorded it, whether or not a
// delegation grants the capability, for an agent and for callers that are not agents. The same
// world raises a proposal for a reason that does mean "not allowed", so the run did look.
func TestAPolicyVersionThatCannotBeEnforcedRaisesNothing(t *testing.T) {
	for _, withGrant := range []bool{false, true} {
		name := "without a grant"
		if withGrant {
			name = "with an active grant"
		}
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			agent := w.agent("support-agent")
			granted := []string{"crm.control"}
			for i, reason := range []string{"policy_version_invalid", "policy_template_unavailable", "policy_version_rewound"} {
				for _, stage := range []string{"policy", "capability", "delegation", "risk"} {
					capability := fmt.Sprintf("crm.fault-%d-%s", i, stage)
					granted = append(granted, capability)
					w.clustered(agent, capability, stage, reason, 5)
				}
				w.clustered("", fmt.Sprintf("ops.fault-%d", i), "policy", reason, 5)
			}
			w.clustered(agent, "crm.control", "policy", "policy_unmatched", 5)
			wantKind := ActionOverlayDeny
			if withGrant {
				// Granted inside the window, so the grant is not also an unused permission.
				w.grant(grant{grantee: agent, capabilities: granted, created: w.ago(time.Hour)})
				wantKind = ActionDelegationRevoke
			}
			p := w.only()
			if p.Capability != "crm.control" || p.Reason == nil || *p.Reason != "policy_unmatched" || p.Action.Kind != wantKind {
				t.Fatalf("the one proposal %+v", p)
			}
			// A second run, and one a day later, still raise nothing for the fault.
			w.advance(day)
			for i := 1; i <= 5; i++ {
				w.denied(agent, "crm.fault-0-policy", "policy", "policy_version_invalid", w.ago(time.Duration(i)*time.Minute))
			}
			if items := w.open(); len(items) != 1 || items[0].ID != p.ID {
				t.Fatalf("after a later run: %+v", items)
			}
			if n := w.count(`SELECT count(*) FROM policy_advisor_proposals WHERE tenant_id = $1`, w.tenant); n != 1 {
				t.Fatalf("%d proposal rows, want 1", n)
			}
		})
	}
}

// TestNoCapabilityClustersOnlyForARegisteredTool: the registry's refusal makes a cluster only
// for a capability the tenant's tool registry holds as a live tool. A name nobody registered,
// a deleted tool and a tool of another tenant raise nothing, for an agent and for callers that
// are not agents.
func TestNoCapabilityClustersOnlyForARegisteredTool(t *testing.T) {
	w := newWorld(t)
	agent := w.agent("support-agent")
	w.tool("crm.export")
	gone := w.tool("crm.retired")
	if _, err := w.fx.admin.Exec(`UPDATE tools SET deleted_at = now() WHERE id = $1`, gone); err != nil {
		t.Fatal(err)
	}
	w.sibling().tool("crm.elsewhere")
	for _, capability := range []string{"crm.export", "crm.retired", "crm.elsewhere", "made.up-1", "made.up-2", "made.up-3"} {
		w.clustered(agent, capability, "capability", "no_capability", 6)
	}
	w.clustered("", "made.up-1", "capability", "no_capability", 6)
	p := w.only()
	if p.Capability != "crm.export" || p.Reason == nil || *p.Reason != "no_capability" || p.AgentID == nil || *p.AgentID != agent {
		t.Fatalf("proposal %+v", p)
	}
	// Another refusal of the registry is about a tool it holds: it does not need this check.
	w.clustered(agent, "made.up-1", "capability", "environment_not_allowed", 5)
	if got := capabilitiesOf(w.open()); !slices.Equal(got, []string{"crm.export", "made.up-1"}) {
		t.Fatalf("open %v", got)
	}
}

// dismissAll dismisses every open proposal of the tenant and returns how many there were.
func (w *world) dismissAll() int {
	w.t.Helper()
	items := w.proposals(StatusOpen)
	for _, p := range items {
		w.must(operator(w.tenant), 200, "POST", "/v1/policy/advisor/proposals/"+p.ID+"/dismiss", `{"reason":"Seen."}`)
	}
	return len(items)
}

// TestDecidedProposalsLeaveRoomForTheRest: a rule with more findings than its limit raises the
// first ones and reports how many it kept back; once a person has decided those, the next run
// raises the rest. A decided finding takes no place, in any of the three rules. The limit is
// three here instead of MaxPerRule.
func TestDecidedProposalsLeaveRoomForTheRest(t *testing.T) {
	w := newWorld(t)
	w.advisor.limits.perRule = 3
	agent := w.agent("support-agent")
	var unused []string
	for i := 1; i <= 5; i++ {
		// Five findings of each rule, on capabilities of their own.
		for n := 0; n < 5; n++ {
			w.approved(agent, fmt.Sprintf("billing.lookup-%d", i), w.ago(time.Duration(n+1)*time.Hour))
		}
		w.clustered(agent, fmt.Sprintf("crm.export-%d", i), "policy", "policy_unmatched", 5)
		unused = append(unused, fmt.Sprintf("kb.search-%d", i))
	}
	w.grant(grant{grantee: agent, capabilities: unused, created: w.ago(30 * day)})
	rows := func() int {
		return w.count(`SELECT count(*) FROM policy_advisor_proposals WHERE tenant_id = $1`, w.tenant)
	}
	perRule := func(status string) map[string]int {
		out := map[string]int{}
		for _, p := range w.proposals(status) {
			out[p.Rule]++
		}
		return out
	}
	three := map[string]int{RuleAlwaysApproved: 3, RuleClusteredDenials: 3, RuleUnusedPermission: 3}

	// The first run: three of five per rule, six kept back.
	if ran, left := w.pass(); !ran || left != 6 || rows() != 9 || !reflect.DeepEqual(perRule(StatusOpen), three) {
		t.Fatalf("first run: left %d, %d rows, open %v", left, rows(), perRule(StatusOpen))
	}
	// Nothing decided: the same nine are refreshed and the same six are kept back.
	if _, left := w.pass(); left != 6 || rows() != 9 {
		t.Fatalf("second run: left %d, %d rows", left, rows())
	}
	// One decided: its place goes to the next finding of that rule.
	first := w.ofRule(RuleClusteredDenials)[0]
	w.must(operator(w.tenant), 200, "POST", "/v1/policy/advisor/proposals/"+first.ID+"/dismiss", `{"reason":"Seen."}`)
	if _, left := w.pass(); left != 5 || rows() != 10 || !reflect.DeepEqual(perRule(StatusOpen), three) {
		t.Fatalf("run after one dismissal: left %d, %d rows, open %v", left, rows(), perRule(StatusOpen))
	}
	// The whole batch decided: the next run raises what is left (one cluster, two of each other
	// rule), and nothing is kept back.
	if n := w.dismissAll(); n != 9 {
		t.Fatalf("dismissed %d, want 9", n)
	}
	rest := map[string]int{RuleAlwaysApproved: 2, RuleClusteredDenials: 1, RuleUnusedPermission: 2}
	if _, left := w.pass(); left != 0 || rows() != 15 || !reflect.DeepEqual(perRule(StatusOpen), rest) {
		t.Fatalf("run after the batch was dismissed: left %d, %d rows, open %v", left, rows(), perRule(StatusOpen))
	}
	// Every finding was raised exactly once, and a decided one never comes back.
	if n := w.dismissAll(); n != 5 {
		t.Fatalf("dismissed %d, want 5", n)
	}
	if _, left := w.pass(); left != 0 || rows() != 15 || len(w.proposals(StatusOpen)) != 0 {
		t.Fatalf("run after everything was dismissed: left %d, %d rows, %d open", left, rows(), len(w.proposals(StatusOpen)))
	}
	if n := w.count(`SELECT count(DISTINCT (rule, capability)) FROM policy_advisor_proposals WHERE tenant_id = $1 AND status = 'dismissed'`, w.tenant); n != 15 {
		t.Fatalf("%d distinct findings were raised, want 15", n)
	}
	// "Run now" answers what it always did: the limit is not part of the contract.
	if got := w.must(operator(w.tenant), 200, "POST", "/v1/policy/advisor/run", "").body; len(got) != 4 || got["created"] != float64(0) || got["open"] != float64(0) {
		t.Fatalf("run now = %v", got)
	}
}

// TestOneRunRaisesAFewNewProposalsPerAgent: one run raises at most MaxNewPerAgent new proposals
// of one rule for one agent, so one caller cannot fill the tenant's list at once; the others
// are raised by the following runs. An open proposal that is refreshed does not count, another
// agent is not held back, and the callers that are not agents count together.
func TestOneRunRaisesAFewNewProposalsPerAgent(t *testing.T) {
	// The limit as shipped: a grant of one more capability than the limit, all unused.
	w := newWorld(t)
	busy, quiet := w.agent("support-agent"), w.agent("billing-agent")
	var many []string
	for i := 0; i <= MaxNewPerAgent; i++ {
		many = append(many, fmt.Sprintf("kb.search-%02d", i))
	}
	w.grant(grant{grantee: busy, capabilities: many, created: w.ago(30 * day)})
	w.grant(grant{grantee: quiet, capabilities: []string{"crm.read", "crm.export"}, created: w.ago(30 * day)})
	byAgent := func(w *world, rule string) map[string]int {
		out := map[string]int{}
		for _, p := range w.ofRule(rule) {
			if p.AgentID != nil {
				out[*p.AgentID]++
			} else {
				out[""]++
			}
		}
		return out
	}
	if _, left := w.pass(); left != 1 || !reflect.DeepEqual(byAgent(w, RuleUnusedPermission), map[string]int{busy: MaxNewPerAgent, quiet: 2}) {
		t.Fatalf("first run: left %d, open %v", left, byAgent(w, RuleUnusedPermission))
	}
	if _, left := w.pass(); left != 0 || !reflect.DeepEqual(byAgent(w, RuleUnusedPermission), map[string]int{busy: MaxNewPerAgent + 1, quiet: 2}) {
		t.Fatalf("second run: left %d, open %v", left, byAgent(w, RuleUnusedPermission))
	}

	// The other two rules, with a limit of two: the largest clusters first.
	v := newWorld(t)
	v.advisor.limits.perAgent = 2
	busy, quiet = v.agent("support-agent"), v.agent("billing-agent")
	for i, size := range []int{5, 7, 6} {
		v.clustered(busy, fmt.Sprintf("crm.export-%d", i), "policy", "policy_unmatched", size)
		v.clustered("", fmt.Sprintf("ops.restart-%d", i), "capability", "environment_not_allowed", size)
		for n := 0; n < 5; n++ {
			v.approved(busy, fmt.Sprintf("billing.lookup-%d", i), v.ago(time.Duration(n+1)*time.Hour))
		}
	}
	v.clustered(quiet, "crm.export-0", "policy", "policy_unmatched", 5)
	if _, left := v.pass(); left != 3 || !reflect.DeepEqual(byAgent(v, RuleClusteredDenials), map[string]int{busy: 2, "": 2, quiet: 1}) ||
		!reflect.DeepEqual(byAgent(v, RuleAlwaysApproved), map[string]int{busy: 2}) {
		t.Fatalf("first run: left %d, clusters %v, always approved %v", left, byAgent(v, RuleClusteredDenials), byAgent(v, RuleAlwaysApproved))
	}
	if got := capabilitiesOf(v.ofRule(RuleClusteredDenials)); !slices.Equal(got, []string{"crm.export-0", "crm.export-1", "crm.export-2", "ops.restart-1", "ops.restart-2"}) {
		t.Fatalf("the first run did not raise the largest clusters: %v", got)
	}
	if _, left := v.pass(); left != 0 || !reflect.DeepEqual(byAgent(v, RuleClusteredDenials), map[string]int{busy: 3, "": 3, quiet: 1}) ||
		!reflect.DeepEqual(byAgent(v, RuleAlwaysApproved), map[string]int{busy: 3}) {
		t.Fatalf("second run: left %d, clusters %v, always approved %v", left, byAgent(v, RuleClusteredDenials), byAgent(v, RuleAlwaysApproved))
	}
}

// TestFingerprintInSQLIsFingerprint: the digest the rules compute to leave out decided findings
// is the digest a proposal is stored under, for an agent and for none, with and without a
// reason.
func TestFingerprintInSQLIsFingerprint(t *testing.T) {
	fx := mustFixture(t)
	agent := newID(t)
	for _, rule := range []string{RuleAlwaysApproved, RuleClusteredDenials, RuleUnusedPermission} {
		query := `SELECT ` + fingerprintSQL(rule, "$1::uuid", "$2::text", "$3::text", "$4::text")
		for _, tc := range [][4]string{
			{agent, "billing.lookup", "", ActionCappedPreApproval}, {agent, "crm.export", "policy_unmatched", ActionOverlayDeny},
			{"", "ops.restart", "no_capability", ActionOverlayDeny}, {agent, "crm.export", "risk_exceeded", ActionDelegationRevoke},
			{agent, "kb.search_v2.read-only", "", ActionDelegationNarrow},
		} {
			var id any
			if tc[0] != "" {
				id = tc[0]
			}
			var got string
			if err := fx.admin.QueryRow(query, id, tc[1], tc[2], tc[3]).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if want := Fingerprint(rule, tc[0], tc[1], tc[2], tc[3]); got != want {
				t.Fatalf("%s %v: SQL %s, Go %s", rule, tc, got, want)
			}
		}
	}
}
