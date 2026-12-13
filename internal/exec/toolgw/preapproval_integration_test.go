//go:build integration

package toolgw

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/ratelimit"
	"github.com/prometheus/client_golang/prometheus"
)

// integration: the capped pre-approval through the gateway's HTTP path on PostgreSQL
// 18.6 (the real delegation, audit and decision tables, the gateway as the RLS-bound
// application role) with its counter in Valkey 9.1.2 through the limiter's own client. The
// version rows are written as policy_version_integration_test.go says.

type preApprovalDecision struct {
	Outcome, Stage, Reason, Reasons, Capability, Agent, Risk, RiskDecision, Bundle, Delegation, AuditReason, AuditOutcome string
	DryRun, SameTx                                                                                                        bool
}

// preApprovalDecisions reads a tenant's decision rows in chain order, each with the reason and
// outcome of its audit row (for a pre-approved call the two reasons differ by design).
func preApprovalDecisions(t testing.TB, db *sql.DB, tenant string) []preApprovalDecision {
	t.Helper()
	rows, err := db.Query(`SELECT d.outcome, d.stage, d.reason, array_to_string(d.reasons, ','), d.capability, coalesce(d.agent_id::text, ''),
		coalesce(d.risk_score::text, ''), coalesce(d.risk_decision, ''), d.policy_bundle, coalesce(d.delegation_id::text, ''),
		e.payload_redacted->>'reason', e.outcome, d.dry_run, d.xmin = e.xmin
		FROM policy_decisions d JOIN audit_events e ON e.id = d.audit_event_id AND e.tenant_id = d.tenant_id AND e.action = 'agp.tool.invoke'
		AND e.policy_bundle = d.policy_bundle WHERE d.tenant_id = $1 ORDER BY e.sequence`, tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []preApprovalDecision
	for rows.Next() {
		var d preApprovalDecision
		if err = rows.Scan(&d.Outcome, &d.Stage, &d.Reason, &d.Reasons, &d.Capability, &d.Agent, &d.Risk, &d.RiskDecision, &d.Bundle, &d.Delegation,
			&d.AuditReason, &d.AuditOutcome, &d.DryRun, &d.SameTx); err != nil {
			t.Fatal(err)
		}
		out = append(out, d)
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

var preApprovalTools = []toolFixture{
	{Name: "billing.lookup", Description: "Look up an invoice", JSONSchema: readSchema, BaseRisk: "low", Reversibility: "reversible", Environments: []string{"staging"}},
	{Name: "billing.refund", Description: "Refund an invoice", JSONSchema: readSchema, BaseRisk: "low", Reversibility: "reversible", Environments: []string{"staging"}},
	{Name: "crm.export", Description: "Export contacts", JSONSchema: readSchema, BaseRisk: "low", Reversibility: "reversible", Environments: []string{"staging"}},
	{Name: "kb.search", Description: "Search the knowledge base", JSONSchema: readSchema, BaseRisk: "low", Reversibility: "reversible", Environments: []string{"staging"}},
}

// preApprovalWorld is one PostgreSQL and one Valkey behind gateways of two agents of a tenant.
// The risk gate scores by tool: billing.* 85 (approve), crm.export 100 (deny), kb.search 35.
type preApprovalWorld struct {
	db       *pgFixture
	keys     policySigning
	versions *stepClock
	day      *stepClock
	policy   *TenantPolicy
	counter  ratelimit.Counter
	executor *listenerExecutor
	tenant   string
	alice    string
	agents   map[string]http.Handler
	grants   map[string]string
	n        atomic.Int64
}

const (
	preAgentOne = "01999999-0000-7000-8000-0000000a0001"
	preAgentTwo = "01999999-0000-7000-8000-0000000a0002"
)

func newPreApprovalWorld(t *testing.T) *preApprovalWorld {
	t.Helper()
	resetHooks()
	resetP4Hooks()
	t.Cleanup(func() { resetHooks(); resetP4Hooks() })
	if err := RegisterLimiter(&allowLimiter{}); err != nil {
		t.Fatal(err)
	}
	w := &preApprovalWorld{db: startPostgres(t), keys: newPolicySigning(t), versions: newStepClock(), day: newStepClock(), tenant: newTenantID(t),
		alice: "01999999-0000-7000-8000-0000000a00a1", agents: map[string]http.Handler{}, grants: map[string]string{}}
	addr, password := startValkey(t)
	counter, err := ratelimit.NewValkeyCounter(addr, password)
	if err != nil {
		t.Fatal(err)
	}
	w.counter = counter
	w.executor = &listenerExecutor{url: newSideEffectListener(t).server.URL}
	if err = RegisterExecutor(w.executor); err != nil {
		t.Fatal(err)
	}
	if w.policy, err = NewTenantPolicy(TenantPolicyOptions{Verifier: w.keys.verifier, Source: PostgresPolicyVersions{DB: w.db.app}, Now: w.versions.Now, Logger: quietLogger()}); err != nil {
		t.Fatal(err)
	}
	seedTools(t, w.db.app, w.tenant, preApprovalTools)
	now := time.Now().UTC()
	capabilities := []string{"billing.lookup", "billing.refund", "crm.export", "kb.search"}
	for i, agent := range []string{preAgentOne, preAgentTwo} {
		sponsor := fmt.Sprintf("01999999-0000-7000-8000-0000000a05%02d", i)
		grant := fmt.Sprintf("01999999-0000-7000-8000-0000000a0d%02d", i)
		seedAgent(t, w.db.app, w.tenant, agent, sponsor)
		seedGrant(t, w.db.app, w.tenant, grant, w.alice, agent, "", sponsor, 1, capabilities, []string{"staging"}, now.Add(-time.Hour), now.Add(time.Hour))
		w.grants[agent] = grant
		gw, err := New(Options{Authenticator: fakeAuth{trusted: trustedAgent(w.tenant, agent)}, Capabilities: PostgresCapabilities{DB: w.db.app},
			Policy: platformPolicy(t), Recorder: PostgresRecorder{DB: w.db.app}, PackEnabled: func(context.Context) bool { return true },
			Registerer: prometheus.NewRegistry(), Logger: quietLogger(), IdentityPackEnabled: func(context.Context) bool { return true },
			TenantPolicy: w.policy})
		if err != nil {
			t.Fatal(err)
		}
		w.agents[agent] = WithApprovalToken(gw)
	}
	if err = InstallDelegationChecker(w.db.app); err != nil {
		t.Fatal(err)
	}
	w.install(t, w.counter)
	return w
}

// install registers the risk gate with a pre-approval counter.
func (w *preApprovalWorld) install(t *testing.T, counter ratelimit.Counter) {
	t.Helper()
	preApprovals, err := NewPreApprovals(counter, w.day.Now, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	hook := RiskGateHook{
		Scorer: func(f RiskFactors) int {
			switch f.ToolName {
			case "billing.lookup", "billing.refund":
				return 85
			case "crm.export":
				return 100
			}
			return 35
		},
		Map: loadRiskMap(t), Context: FailClosedRiskContext{}, Emitter: PostgresRiskEmitter{DB: w.db.app}, PreApprovals: preApprovals,
	}
	if err = InstallRiskGate(hook); err != nil {
		t.Fatal(err)
	}
}

func (w *preApprovalWorld) call(t testing.TB, agent, capability string, dryRun bool) *httptest.ResponseRecorder {
	t.Helper()
	env := delegatedEnvelope(agent, capability, "staging", fmt.Sprintf("d16b2-preapproval-%d", w.n.Add(1)), w.alice)
	env["tenant_id"] = w.tenant
	return post(t, w.agents[agent], invocation(env, 1, readArgs, dryRun))
}

// TestPreApprovalThroughTheGateway: under the cap an approve-band call of the named agent
// executes with no hold and is recorded as an ordinary allowed audit row whose decision row
// says pre_approval / pre_approved with the score and the band; at the cap the normal hold
// applies; a dry run consumes nothing; another agent and another capability are unaffected;
// the deny band is denied; the autonomy gate still refuses a high-consequence tool (and the
// place is used); the cap is per UTC day; an unreachable counter is the normal hold.
func TestPreApprovalThroughTheGateway(t *testing.T) {
	w := newPreApprovalWorld(t)
	allowed := []string{"billing.lookup", "billing.refund", "crm.export", "kb.search"}
	v1 := publishedRow(t, w.keys.signer, w.tenant, 1, overlayOf(allowed, preAgentOne+"/billing.lookup/2", preAgentOne+"/crm.export/5"))
	storeVersion(t, w.db.admin, w.tenant, v1)
	label := "tool-access-v1@" + v1.ContentDigest

	// A dry run first: held, and it uses none of the two places.
	assertErrorV1(t, w.call(t, preAgentOne, "billing.lookup", true), 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	// Two live calls under the cap execute; the third is held.
	for i := 1; i <= 2; i++ {
		if rec := w.call(t, preAgentOne, "billing.lookup", false); rec.Code != 200 {
			t.Fatalf("call %d under the cap = %d %s", i, rec.Code, rec.Body.String())
		}
	}
	if w.executor.calls.Load() != 2 {
		t.Fatalf("executions = %d, want 2", w.executor.calls.Load())
	}
	assertErrorV1(t, w.call(t, preAgentOne, "billing.lookup", false), 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	// Another capability of the same agent, and the same capability for another agent, have
	// no entry: held.
	assertErrorV1(t, w.call(t, preAgentOne, "billing.refund", false), 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	assertErrorV1(t, w.call(t, preAgentTwo, "billing.lookup", false), 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	// The deny band is denied, entry or not.
	assertErrorV1(t, w.call(t, preAgentOne, "crm.export", false), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	// The allow band needs nothing.
	if rec := w.call(t, preAgentOne, "kb.search", false); rec.Code != 200 {
		t.Fatalf("allow band = %d %s", rec.Code, rec.Body.String())
	}
	// The next UTC day: the cap is whole again.
	w.day.set(time.Date(2026, 10, 12, 0, 0, 0, 0, time.UTC))
	if rec := w.call(t, preAgentOne, "billing.lookup", false); rec.Code != 200 {
		t.Fatalf("first call of the next day = %d %s", rec.Code, rec.Body.String())
	}
	// The counter cannot be reached: the normal hold, never an allow, and no place is used.
	down, err := ratelimit.NewValkeyCounter("127.0.0.1:1", "unused")
	if err != nil {
		t.Fatal(err)
	}
	w.install(t, down)
	assertErrorV1(t, w.call(t, preAgentOne, "billing.lookup", false), 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	w.install(t, w.counter)
	// With the autonomy gate on, a high-consequence tool is still refused by that gate. The
	// call was counted first: it uses the day's second place.
	rig := &autonomyRig{high: true, decision: "absent"}
	t.Cleanup(resetAutonomyGate)
	if err := InstallAutonomyGate(rig.hook(t)); err != nil {
		t.Fatal(err)
	}
	assertErrorV1(t, w.call(t, preAgentOne, "billing.lookup", false), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	resetAutonomyGate()
	// So the next call is above the cap.
	assertErrorV1(t, w.call(t, preAgentOne, "billing.lookup", false), 412, "ERROR_CODE_V1_FAILED_PRECONDITION")

	row := func(agent, outcome, stage, reason, capability, risk, band, auditReason string) preApprovalDecision {
		return preApprovalDecision{Outcome: outcome, Stage: stage, Reason: reason, Reasons: reason, Capability: capability, Agent: agent, Risk: risk, RiskDecision: band,
			Bundle: label, Delegation: w.grants[agent], AuditReason: auditReason, AuditOutcome: outcome, SameTx: true}
	}
	released := row(preAgentOne, "allowed", "pre_approval", "pre_approved", "billing.lookup", "85", "approve", "policy_allow")
	held := func(agent, capability string) preApprovalDecision {
		return row(agent, "denied", "risk", "hitl_required", capability, "85", "approve", "hitl_required")
	}
	dry := held(preAgentOne, "billing.lookup")
	dry.DryRun = true
	plain := row(preAgentOne, "allowed", "policy", "policy_allow", "kb.search", "35", "allow", "policy_allow")
	plain.Reasons = "capability_allowed"
	want := []preApprovalDecision{
		dry, released, released, held(preAgentOne, "billing.lookup"),
		held(preAgentOne, "billing.refund"), held(preAgentTwo, "billing.lookup"),
		row(preAgentOne, "denied", "risk", "risk_exceeded", "crm.export", "100", "deny", "risk_exceeded"),
		plain,
		released,                            // the next day
		held(preAgentOne, "billing.lookup"), // the counter is down
		row(preAgentOne, "denied", "autonomy", "maker_checker_required", "billing.lookup", "85", "approve", "maker_checker_required"),
		held(preAgentOne, "billing.lookup"), // the day's cap is used up
	}
	got := preApprovalDecisions(t, w.db.admin, w.tenant)
	if len(got) != len(want) {
		t.Fatalf("decision rows = %d, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if !reflect.DeepEqual(got[i], want[i]) {
			t.Errorf("decision %d\n got %+v\nwant %+v", i+1, got[i], want[i])
		}
	}
	// The audit rows of a pre-approved call are the ordinary pair: the allowed invoke row,
	// then the execute row.
	audit := delegationAudit(t, w.db.admin, w.tenant)
	wantAudit := []string{
		"agp.tool.invoke:denied:hitl_required",
		"agp.tool.invoke:allowed:policy_allow", "agp.tool.execute:success:executed",
		"agp.tool.invoke:allowed:policy_allow", "agp.tool.execute:success:executed",
		"agp.tool.invoke:denied:hitl_required", "agp.tool.invoke:denied:hitl_required", "agp.tool.invoke:denied:hitl_required",
		"agp.tool.risk.threshold.exceeded:denied:risk_exceeded", "agp.tool.invoke:denied:risk_exceeded",
		"agp.tool.invoke:allowed:policy_allow", "agp.tool.execute:success:executed",
		"agp.tool.invoke:allowed:policy_allow", "agp.tool.execute:success:executed",
		"agp.tool.invoke:denied:hitl_required", "agp.tool.invoke:denied:maker_checker_required", "agp.tool.invoke:denied:hitl_required",
	}
	if !reflect.DeepEqual(audit, wantAudit) {
		t.Fatalf("audit rows = %v\nwant        %v", audit, wantAudit)
	}
	if broken := countOf(t, w.db.admin, `SELECT count(*) FROM (SELECT previous_hash, lag(event_hash) OVER (ORDER BY sequence) AS head FROM audit_events
		WHERE tenant_id = $1) chain WHERE head IS NOT NULL AND previous_hash <> head`, w.tenant); broken != 0 {
		t.Fatalf("%d audit rows do not chain to their predecessor", broken)
	}
}

// TestPreApprovalParallelCallsOnValkey: N calls at once against a cap of K, through HTTP, with
// the counter in Valkey and the rows in PostgreSQL: exactly K execute and exactly K decision
// rows say pre_approved; a second agent's own cap is counted apart.
func TestPreApprovalParallelCallsOnValkey(t *testing.T) {
	const calls, limit, otherLimit = 24, 5, 3
	w := newPreApprovalWorld(t)
	storeVersion(t, w.db.admin, w.tenant, publishedRow(t, w.keys.signer, w.tenant, 1, overlayOf([]string{"billing.lookup"},
		fmt.Sprintf("%s/billing.lookup/%d", preAgentOne, limit), fmt.Sprintf("%s/billing.lookup/%d", preAgentTwo, otherLimit))))
	var wg sync.WaitGroup
	released := map[string]*atomic.Int64{preAgentOne: {}, preAgentTwo: {}}
	var held, other atomic.Int64
	for i := 0; i < calls; i++ {
		for _, agent := range []string{preAgentOne, preAgentTwo} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				switch w.call(t, agent, "billing.lookup", false).Code {
				case 200:
					released[agent].Add(1)
				case 412:
					held.Add(1)
				default:
					other.Add(1)
				}
			}()
		}
	}
	wg.Wait()
	if released[preAgentOne].Load() != limit || released[preAgentTwo].Load() != otherLimit || held.Load() != 2*calls-limit-otherLimit || other.Load() != 0 {
		t.Fatalf("released %d and %d, held %d, other %d; want %d and %d, %d, 0", released[preAgentOne].Load(), released[preAgentTwo].Load(), held.Load(), other.Load(),
			limit, otherLimit, 2*calls-limit-otherLimit)
	}
	if w.executor.calls.Load() != limit+otherLimit {
		t.Fatalf("executions = %d, want %d", w.executor.calls.Load(), limit+otherLimit)
	}
	for agent, want := range map[string]int{preAgentOne: limit, preAgentTwo: otherLimit} {
		if n := countOf(t, w.db.admin, `SELECT count(*) FROM policy_decisions WHERE tenant_id = $1 AND agent_id = $2 AND outcome = 'allowed'
			AND stage = 'pre_approval' AND reason = 'pre_approved' AND risk_score = 85 AND risk_decision = 'approve'`, w.tenant, agent); n != want {
			t.Fatalf("pre-approved decision rows of %s = %d, want %d", agent, n, want)
		}
	}
	if n := countOf(t, w.db.admin, `SELECT count(*) FROM policy_decisions WHERE tenant_id = $1 AND outcome = 'allowed'`, w.tenant); n != limit+otherLimit {
		t.Fatalf("allowed decision rows = %d, want %d", n, limit+otherLimit)
	}
	if n := countOf(t, w.db.admin, `SELECT count(*) FROM policy_decisions WHERE tenant_id = $1 AND outcome = 'denied' AND stage = 'risk' AND reason = 'hitl_required'`,
		w.tenant); n != 2*calls-limit-otherLimit {
		t.Fatalf("held decision rows = %d, want %d", n, 2*calls-limit-otherLimit)
	}
}
