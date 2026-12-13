//go:build integration

package toolgw

import (
	"database/sql"
	"net/http"
	"strings"
	"testing"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/policy"
)

type trailLink struct {
	Action, Outcome, Reason, Agent, Run, Version, ActionID, Payload string
}

// trailLinks reads every gateway audit row of a tenant with its trail link, in chain order
// (an unlinked row has empty link columns).
func trailLinks(t *testing.T, db *sql.DB, tenant string) []trailLink {
	t.Helper()
	rows, err := db.Query(`SELECT e.action, e.outcome, coalesce(e.payload_redacted->>'reason',''), coalesce(l.agent_id::text,''),
		coalesce(l.agent_run_id::text,''), coalesce(l.agent_version_id::text,''), coalesce(l.action_id::text,''), e.payload_redacted::text
		FROM audit_events e LEFT JOIN agent_trail_events l ON l.audit_event_id = e.id AND l.tenant_id = e.tenant_id AND l.occurred_at = e.occurred_at
		WHERE e.tenant_id = $1 AND e.action LIKE 'agp.tool.%' ORDER BY e.sequence`, tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []trailLink
	for rows.Next() {
		var l trailLink
		if err = rows.Scan(&l.Action, &l.Outcome, &l.Reason, &l.Agent, &l.Run, &l.Version, &l.ActionID, &l.Payload); err != nil {
			t.Fatal(err)
		}
		out = append(out, l)
	}
	return out
}

// TestAgentCallIsLinkedToItsRun: a call by an agent whose envelope names its run and
// version writes its audit row and, in the same transaction, a trail link carrying the agent,
// the run, the version and the action; the ids never enter the audit payload. A call without
// the labels is linked to the agent only, and a user's call is written exactly as before, with
// no link at all.
func TestAgentCallIsLinkedToItsRun(t *testing.T) {
	const (
		agent   = "01999999-0000-7000-8000-0000000000a1"
		run     = "01999999-0000-7000-8000-0000000000e1"
		version = "01999999-0000-7000-8000-0000000000c1"
	)
	fixture := loadDryRunFixture(t)
	fx := startPostgres(t)
	seedTools(t, fx.app, tenantA, fixture.Tools)
	installTestHooks(t)
	allowed := fixture.AllowedDryRun
	trustedAgent := &policy.TrustedContext{TenantID: tenantA, PrincipalID: agent, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT,
		RiskLevel: platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW}
	asAgent := newIntegrationGateway(t, fx, trustedAgent, nil)
	agentEnvelope := func(key string, labels map[string]any) map[string]any {
		env := envelopeFor(tenantA, allowed.Capability, allowed.Environment, allowed.RiskLevel, key)
		setPath(env, "principal.id", agent)
		setPath(env, "principal.type", "PRINCIPAL_TYPE_V1_AGENT")
		env["labels"] = labels
		return env
	}
	args := map[string]any{"dataset": "support-tickets", "limit": 3}

	// The unforked platform policy has no allow rule for an agent: the deny is the audited row.
	linked := post(t, asAgent.gw, invocation(agentEnvelope("link-1", map[string]any{"agent_run_id": run, "agent_version_id": version, "team": "support"}), allowed.ToolVersion, args, true))
	assertErrorV1(t, linked, http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
	agentOnly := post(t, asAgent.gw, invocation(agentEnvelope("link-2", map[string]any{"agent_run_id": "run-1", "team": "support"}), allowed.ToolVersion, args, true))
	assertErrorV1(t, agentOnly, http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")

	asUser := newIntegrationGateway(t, fx, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), nil)
	userEnv := envelopeFor(tenantA, allowed.Capability, allowed.Environment, allowed.RiskLevel, "link-3")
	setPath(userEnv, "principal.type", allowed.PrincipalType)
	userEnv["labels"] = map[string]any{"agent_run_id": run, "agent_version_id": version}
	if rec := post(t, asUser.gw, invocation(userEnv, allowed.ToolVersion, args, true)); rec.Code != http.StatusOK {
		t.Fatalf("user dry run = %d: %s", rec.Code, rec.Body.String())
	}

	got := trailLinks(t, fx.admin, tenantA)
	if len(got) != 3 {
		t.Fatalf("audit rows = %+v", got)
	}
	want := []trailLink{
		{Action: "agp.tool.invoke", Outcome: "denied", Reason: "policy_unmatched", Agent: agent, Run: run, Version: version, ActionID: actionID},
		{Action: "agp.tool.invoke", Outcome: "denied", Reason: "policy_unmatched", Agent: agent, ActionID: actionID},
		{Action: "agp.tool.invoke", Outcome: "allowed", Reason: "policy_allow"},
	}
	for i, w := range want {
		g := got[i]
		if g.Action != w.Action || g.Outcome != w.Outcome || g.Reason != w.Reason || g.Agent != w.Agent || g.Run != w.Run || g.Version != w.Version || g.ActionID != w.ActionID {
			t.Errorf("row %d = %+v, want %+v", i, g, w)
		}
		// The payload is what it was before: no id of any kind, redacted or not.
		for _, leaked := range []string{agent, run, version, actionID, "agent_run_id", "agent_id", "action_id", "[REDACTED]"} {
			if strings.Contains(g.Payload, leaked) {
				t.Errorf("row %d payload carries %q: %s", i, leaked, g.Payload)
			}
		}
	}
	// A link is tenant data: the application role sees none of it without a bound tenant.
	var visible int
	if err := fx.app.QueryRow(`SELECT count(*) FROM agent_trail_events`).Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("unbound tenant sees %d links: %v", visible, err)
	}
}
