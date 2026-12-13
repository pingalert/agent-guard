//go:build integration

package toolgw

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/prometheus/client_golang/prometheus"
)

// integration: the decision log through the gateway's HTTP path against PostgreSQL 18.6
// (the real migrations: the tool registry, delegations, the audit chain, the outbox guard and
// policy_decisions with its trigger). Every agp.tool.invoke audit row has one decision row
// from the same transaction, with the facts of the gate that decided; no other audit row has
// one; and when the decision row cannot be written nothing is written and the call is 503.

type decisionRow struct {
	Outcome, Stage, Reason, Reasons, Capability, Environment, PrincipalType string
	Agent, Version, Run, Action                                             string
	Risk, RiskDecision, Bundle, Delegation, Approval, Kill                  string
	ToolVersion                                                             int
	DryRun, SameTx, RequestMatches, TraceMatches                            bool
}

// decisionRows reads a tenant's decision rows in audit-chain order, each joined to its audit
// row (SameTx: both rows were inserted by one transaction).
func decisionRows(t *testing.T, db *sql.DB, tenant string) []decisionRow {
	t.Helper()
	rows, err := db.Query(`SELECT d.outcome, d.stage, d.reason, array_to_string(d.reasons, ','), d.capability, d.environment, d.principal_type,
		coalesce(d.agent_id::text, ''), coalesce(d.agent_version_id::text, ''), coalesce(d.agent_run_id::text, ''), coalesce(d.action_id::text, ''),
		coalesce(d.risk_score::text, ''), coalesce(d.risk_decision, ''), d.policy_bundle, coalesce(d.delegation_id::text, ''),
		coalesce(d.approval_id::text, ''), coalesce(d.kill_id::text, ''), coalesce(d.tool_version, 0), d.dry_run, d.xmin = e.xmin,
		d.request_id = e.request_id, coalesce(d.trace_id, '') = e.trace_id
		FROM policy_decisions d JOIN audit_events e ON e.id = d.audit_event_id AND e.tenant_id = d.tenant_id AND e.occurred_at = d.occurred_at
		AND e.action = 'agp.tool.invoke' AND e.outcome = d.outcome AND e.policy_bundle = d.policy_bundle
		AND e.payload_redacted->>'reason' = d.reason AND e.payload_redacted->>'capability' = d.capability
		WHERE d.tenant_id = $1 ORDER BY e.sequence`, tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []decisionRow
	for rows.Next() {
		var r decisionRow
		if err = rows.Scan(&r.Outcome, &r.Stage, &r.Reason, &r.Reasons, &r.Capability, &r.Environment, &r.PrincipalType, &r.Agent, &r.Version, &r.Run,
			&r.Action, &r.Risk, &r.RiskDecision, &r.Bundle, &r.Delegation, &r.Approval, &r.Kill, &r.ToolVersion, &r.DryRun, &r.SameTx, &r.RequestMatches,
			&r.TraceMatches); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func countOf(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestDecisionRowsThroughTheGateway(t *testing.T) {
	const (
		run      = "01999999-0000-7000-8000-0000000000e1"
		version  = "01999999-0000-7000-8000-0000000000c9"
		approval = "01999999-0000-7000-8000-00000000b901"
	)
	resetHooks()
	resetP4Hooks()
	t.Cleanup(func() { resetHooks(); resetP4Hooks() })
	if err := RegisterLimiter(&allowLimiter{}); err != nil {
		t.Fatal(err)
	}
	fx := loadRefundFixture(t)
	var tools []toolFixture
	if err := json.Unmarshal(fx.Tools, &tools); err != nil {
		t.Fatal(err)
	}
	db := startPostgres(t)
	seedTools(t, db.app, tenantA, tools)
	seedAgent(t, db.app, tenantA, fx.AgentID, fx.Sponsor)
	now := time.Now().UTC()
	seedGrant(t, db.app, tenantA, fx.GrantID, fx.Alice, fx.AgentID, "", fx.Sponsor, 1, fx.Delegation.Capabilities, fx.Delegation.Environments, now.Add(-time.Hour), now.Add(time.Hour))
	if err := InstallDelegationChecker(db.app); err != nil {
		t.Fatal(err)
	}
	// The scores of the refund fixture, by tool and environment (labels do not move them here).
	riskGate := RiskGateHook{
		Scorer: func(f RiskFactors) int {
			switch {
			case f.ToolName == "payments.refund.execute" && f.Environment == "staging":
				return 85
			case f.ToolName == "payments.refund.execute":
				return 100
			}
			return 35
		},
		Map: loadRiskMap(t), Context: FailClosedRiskContext{}, Emitter: PostgresRiskEmitter{DB: db.app},
	}
	// The redeemer names its approval when it accepts a token, as cmd/tool-gw's adapter over
	// the real hitl Tokens does (cmd/tool-gw TestLocalIssuerApprovalResume covers that wiring).
	redeemer := &memRedeemer{bindings: map[string]TokenBinding{}, used: map[string]bool{}}
	redeem := func(ctx context.Context, token string, b TokenBinding) (string, error) {
		reason, err := redeemer.Redeem(ctx, token, b)
		if err == nil && reason == "" {
			RecordApproval(ctx, approval)
		}
		return reason, err
	}
	if err := InstallApprovalGate(ApprovalGateHook{Risk: riskGate, Redeem: redeem}); err != nil {
		t.Fatal(err)
	}
	fabric := newKillFabric(t)
	if err := InstallKillPoller(fabric.poller); err != nil {
		t.Fatal(err)
	}
	listener := newSideEffectListener(t)
	executor := &listenerExecutor{url: listener.server.URL}
	if err := RegisterExecutor(executor); err != nil {
		t.Fatal(err)
	}
	// every row is signed with the verdict key.
	verdictKey, err := decisionlog.ParseVerdictSeed([]byte(strings.Repeat("7b", 32)))
	if err != nil {
		t.Fatal(err)
	}
	gateway := func(trusted *policy.TrustedContext, eval *policy.Evaluator) http.Handler {
		gw, err := New(Options{Authenticator: fakeAuth{trusted: trusted}, Capabilities: PostgresCapabilities{DB: db.app}, Policy: eval,
			Recorder: PostgresRecorder{DB: db.app, Verdicts: verdictKey}, PackEnabled: func(context.Context) bool { return true }, Registerer: prometheus.NewRegistry(),
			Logger: quietLogger(), IdentityPackEnabled: func(context.Context) bool { return true }})
		if err != nil {
			t.Fatal(err)
		}
		return WithApprovalToken(gw)
	}
	// Alice calls under the unforked platform policy; her agent under one that allows it.
	alice := gateway(trustedUser(tenantA, fx.Alice, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), platformPolicy(t))
	agent := gateway(trustedAgent(tenantA, fx.AgentID), policyOf("allow", "capability_allowed"))
	bundleOf := func(eval *policy.Evaluator) string { return bundleLabel(eval) }

	call := func(handler http.Handler, env map[string]any, args any, dryRun bool, token string) *httptest.ResponseRecorder {
		t.Helper()
		raw, err := json.Marshal(invocation(env, 1, args, dryRun))
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/invoke", bytes.NewReader(raw))
		if token != "" {
			req.Header.Set(ApprovalTokenHeader, token)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	asAlice := func(capability, environment, key string) map[string]any {
		env := envelopeDoc(capability, environment, "RISK_LEVEL_V1_LOW")
		env["principal"] = map[string]any{"id": fx.Alice, "type": "PRINCIPAL_TYPE_V1_USER"}
		env["idempotency_key"] = key
		// A user's labels are never link ids: nothing but an agent has a run.
		env["labels"] = map[string]any{"agent_run_id": run, "agent_version_id": version}
		return env
	}
	asAgent := func(capability, environment, key string, labels map[string]any) map[string]any {
		env := delegatedEnvelope(fx.AgentID, capability, environment, key, fx.Alice)
		if labels != nil {
			env["labels"] = labels
		}
		return env
	}
	refund := fx.Cases[0].Arguments
	inRun := map[string]any{"agent_run_id": run, "agent_version_id": version}

	// 1. Policy allow: Alice's read executes (the allowed row, then the execute row).
	if rec := call(alice, asAlice("dataset.read", "staging", "d16a-allow"), readArgs, false, ""); rec.Code != 200 {
		t.Fatalf("policy allow = %d %s", rec.Code, rec.Body.String())
	}
	// 2. Policy deny: the platform policy has no rule for a refund.
	assertErrorV1(t, call(alice, asAlice("payments.refund.execute", "staging", "d16a-policy-deny"), refund, false, ""), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	// 3. Capability deny, as a dry run.
	assertErrorV1(t, call(alice, asAlice("nope.tool", "staging", "d16a-no-capability"), readArgs, true, ""), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	// 4. Delegation deny: the agent's grant does not name dataset.read. A run label that is not
	//    a UUIDv7 is not kept.
	assertErrorV1(t, call(agent, asAgent("dataset.read", "staging", "d16a-delegation-deny", map[string]any{"agent_run_id": "run-1", "agent_version_id": version}), readArgs, false, ""),
		403, "ERROR_CODE_V1_PERMISSION_DENIED")
	// 5. Risk hold: the refund on staging scores 85, the approve band.
	assertErrorV1(t, call(agent, asAgent("payments.refund.execute", "staging", "d16a-hold", inRun), refund, false, ""), 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	// 6. The resumed call, with the approval's capability token: it executes.
	var compact bytes.Buffer
	if err := json.Compact(&compact, refund); err != nil {
		t.Fatal(err)
	}
	redeemer.bindings["hitl1.d16a.refund"] = TokenBinding{TenantID: tenantA, PrincipalID: fx.AgentID, ActionID: actionID, Capability: "payments.refund.execute",
		ToolVersion: 1, ResourceType: "dataset", ResourceID: resourceID, Environment: "staging", Arguments: compact.Bytes()}
	if rec := call(agent, asAgent("payments.refund.execute", "staging", "d16a-resume", inRun), refund, false, "hitl1.d16a.refund"); rec.Code != 200 {
		t.Fatalf("resumed call = %d %s", rec.Code, rec.Body.String())
	}
	// 7. The token again: refused at the approval stage.
	assertErrorV1(t, call(agent, asAgent("payments.refund.execute", "staging", "d16a-reuse", inRun), refund, false, "hitl1.d16a.refund"), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	// 8. Risk deny: the refund on prod-saas scores 100 (and emits risk.threshold-exceeded).
	assertErrorV1(t, call(agent, asAgent("payments.refund.execute", "prod-saas", "d16a-risk-deny", nil), refund, false, ""), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	// 9. Kill: a tool kill on dataset.read stops Alice's next read before the first gate and the risk
	// gate: the row carries no risk score or band.
	killID := fabric.engage(t, tenantA, kill.ScopeTool, "dataset.read")
	fabric.clock.Advance(1100 * time.Millisecond)
	assertErrorV1(t, call(alice, asAlice("dataset.read", "staging", "d16a-killed"), readArgs, false, ""), 403, "ERROR_CODE_V1_PERMISSION_DENIED")

	userBundle, agentBundle := bundleOf(platformPolicy(t)), bundleOf(policyOf("allow", "capability_allowed"))
	user := func(r decisionRow) decisionRow {
		r.PrincipalType, r.Bundle, r.Action, r.ToolVersion = "user", userBundle, actionID, 1
		r.SameTx, r.RequestMatches, r.TraceMatches = true, true, true
		return r
	}
	byAgent := func(r decisionRow) decisionRow {
		r.PrincipalType, r.Bundle, r.Action, r.ToolVersion, r.Agent = "agent", agentBundle, actionID, 1, fx.AgentID
		r.SameTx, r.RequestMatches, r.TraceMatches = true, true, true
		return r
	}
	want := []decisionRow{
		user(decisionRow{Outcome: "allowed", Stage: "policy", Reason: "policy_allow", Reasons: "capability_allowed", Capability: "dataset.read", Environment: "staging",
			Risk: "35", RiskDecision: "allow"}),
		user(decisionRow{Outcome: "denied", Stage: "policy", Reason: "policy_unmatched", Reasons: "unmatched", Capability: "payments.refund.execute", Environment: "staging"}),
		user(decisionRow{Outcome: "denied", Stage: "capability", Reason: "no_capability", Reasons: "no_capability", Capability: "nope.tool", Environment: "staging", DryRun: true}),
		byAgent(decisionRow{Outcome: "denied", Stage: "delegation", Reason: "delegation_capability", Reasons: "delegation_capability", Capability: "dataset.read",
			Environment: "staging", Version: version}),
		byAgent(decisionRow{Outcome: "denied", Stage: "risk", Reason: "hitl_required", Reasons: "hitl_required", Capability: "payments.refund.execute", Environment: "staging",
			Run: run, Version: version, Risk: "85", RiskDecision: "approve", Delegation: fx.GrantID}),
		byAgent(decisionRow{Outcome: "allowed", Stage: "approval", Reason: "policy_allow", Reasons: "capability_allowed", Capability: "payments.refund.execute",
			Environment: "staging", Run: run, Version: version, Risk: "85", RiskDecision: "approve", Delegation: fx.GrantID, Approval: approval}),
		byAgent(decisionRow{Outcome: "denied", Stage: "approval", Reason: "approval_reused", Reasons: "approval_reused", Capability: "payments.refund.execute",
			Environment: "staging", Run: run, Version: version, Risk: "85", RiskDecision: "approve", Delegation: fx.GrantID}),
		byAgent(decisionRow{Outcome: "denied", Stage: "risk", Reason: "risk_exceeded", Reasons: "risk_exceeded", Capability: "payments.refund.execute", Environment: "prod-saas",
			Risk: "100", RiskDecision: "deny", Delegation: fx.GrantID}),
		user(decisionRow{Outcome: "denied", Stage: "kill", Reason: "kill_switch", Reasons: "kill_switch", Capability: "dataset.read", Environment: "staging",
			Kill: killID}),
	}
	got := decisionRows(t, db.admin, tenantA)
	if len(got) != len(want) {
		t.Fatalf("decision rows = %d, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if !reflect.DeepEqual(got[i], want[i]) {
			t.Errorf("decision %d\n got %+v\nwant %+v", i+1, got[i], want[i])
		}
	}

	// One decision row per agp.tool.invoke row and none for any other action: the two execute
	// rows and the risk threshold row have none.
	audit := delegationAudit(t, db.admin, tenantA)
	wantAudit := []string{
		"agp.tool.invoke:allowed:policy_allow", "agp.tool.execute:success:executed",
		"agp.tool.invoke:denied:policy_unmatched", "agp.tool.invoke:denied:no_capability", "agp.tool.invoke:denied:delegation_capability",
		"agp.tool.invoke:denied:hitl_required", "agp.tool.invoke:allowed:policy_allow", "agp.tool.execute:success:executed",
		"agp.tool.invoke:denied:approval_reused", "agp.tool.risk.threshold.exceeded:denied:risk_exceeded", "agp.tool.invoke:denied:risk_exceeded",
		"agp.tool.invoke:denied:kill_switch",
	}
	if !reflect.DeepEqual(audit, wantAudit) {
		t.Fatalf("audit rows = %v\nwant        %v", audit, wantAudit)
	}
	if invokes, decisions := countOf(t, db.admin, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'agp.tool.invoke'`, tenantA),
		countOf(t, db.admin, `SELECT count(*) FROM policy_decisions WHERE tenant_id = $1`, tenantA); invokes != 9 || decisions != 9 {
		t.Fatalf("invoke rows = %d, decision rows = %d, want 9 and 9", invokes, decisions)
	}
	if n := countOf(t, db.admin, `SELECT count(*) FROM policy_decisions d JOIN audit_events e ON e.id = d.audit_event_id WHERE e.action <> 'agp.tool.invoke'`); n != 0 {
		t.Fatalf("%d decision rows point at a row that is not a gateway decision", n)
	}

	// The audit row is what it was before the decision log: the same payload keys, strings
	// only, no id of any kind, and an unbroken hash chain.
	rows, err := db.admin.Query(`SELECT action, payload_redacted::text FROM audit_events WHERE tenant_id = $1 AND action LIKE 'agp.tool.%' ORDER BY sequence`, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var action, raw string
		if err = rows.Scan(&action, &raw); err != nil {
			t.Fatal(err)
		}
		payload := map[string]string{}
		if err = json.Unmarshal([]byte(raw), &payload); err != nil {
			t.Fatalf("%s payload is not an object of strings: %s", action, raw)
		}
		var keys []string
		for key := range payload {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		wantKeys := "capability dry_run envelope_sha256 environment idempotency_key_sha256 reason tool_version"
		if action == "agp.tool.execute" {
			wantKeys = "capability dry_run envelope_sha256 environment idempotency_key_sha256 output_classification output_injection_score output_labels output_sha256 reason tool_version"
		}
		if strings.Join(keys, " ") != wantKeys {
			t.Errorf("%s payload keys = %v, want %s", action, keys, wantKeys)
		}
		// The key set above is exact; no value is an id of the decision row either.
		for _, leaked := range []string{fx.AgentID, fx.GrantID, approval, killID, run, version, "[REDACTED]"} {
			if strings.Contains(raw, leaked) {
				t.Errorf("%s payload carries %q: %s", action, leaked, raw)
			}
		}
	}
	if broken := countOf(t, db.admin, `SELECT count(*) FROM (SELECT previous_hash, lag(event_hash) OVER (ORDER BY sequence) AS head FROM audit_events
		WHERE tenant_id = $1) chain WHERE head IS NOT NULL AND previous_hash <> head`, tenantA); broken != 0 {
		t.Fatalf("%d audit rows do not chain to their predecessor", broken)
	}
	// Decision rows are tenant data: the application role sees none without a bound tenant.
	if visible := countOf(t, db.app, `SELECT count(*) FROM policy_decisions`); visible != 0 {
		t.Fatalf("unbound tenant sees %d decision rows", visible)
	}
	// A token never reaches the decision log either.
	if leaks := countOf(t, db.admin, `SELECT count(*) FROM policy_decisions WHERE (to_jsonb(policy_decisions))::text LIKE '%hitl1.%'`); leaks != 0 {
		t.Fatalf("token material in %d decision rows", leaks)
	}
	// every row is signed with the verdict key over its canonical verdict; a row the policy
	// evaluated keeps the input it evaluated, and one decided before it (identity, capability,
	// arguments, the kill stage) keeps none.
	verdicts, err := db.admin.Query(`SELECT id::text, tenant_id::text, occurred_at, outcome, stage, policy_bundle, input_json::text, policy_outcome,
		signature, key_id, coalesce(alternative_tool, '') FROM policy_decisions WHERE tenant_id = $1`, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	defer verdicts.Close()
	signed, withInput := 0, 0
	for verdicts.Next() {
		var (
			id, tenant, outcome, stage, bundle, signature, keyID, alternative string
			input, policyOutcome                                              sql.NullString
			at                                                                time.Time
		)
		if err = verdicts.Scan(&id, &tenant, &at, &outcome, &stage, &bundle, &input, &policyOutcome, &signature, &keyID, &alternative); err != nil {
			t.Fatal(err)
		}
		var canonical []byte
		if input.Valid {
			withInput++
			var ok bool
			if canonical, ok = decisionlog.CanonicalInput([]byte(input.String)); !ok || !policyOutcome.Valid {
				t.Fatalf("decision %s keeps an input without its outcome: %s %v", id, input.String, policyOutcome)
			}
		} else if stage != StageIdentity && stage != StageCapability && stage != StageArguments && stage != StageKill {
			t.Errorf("decision %s at stage %s keeps no policy input", id, stage)
		}
		// Every row is a v2 verdict: the signature covers its stage too, so the same
		// row with another stage, or as a v1 verdict, does not verify.
		v := decisionlog.NewVerdict(id, tenant, at, canonical, bundle, outcome, policyOutcome.String, alternative)
		if keyID != verdictKey.KeyID() || !decisionlog.VerifyVerdict(verdictKey.PublicKey(), v.WithStage(stage), signature) {
			t.Fatalf("decision %s: signature does not verify", id)
		}
		if decisionlog.VerifyVerdict(verdictKey.PublicKey(), v, signature) || decisionlog.VerifyVerdict(verdictKey.PublicKey(), v.WithStage(stage+"x"), signature) {
			t.Fatalf("decision %s: signature verifies without its stage", id)
		}
		signed++
	}
	if signed == 0 || withInput == 0 {
		t.Fatalf("signed rows %d, rows with an input %d", signed, withInput)
	}
}

// TestDecisionWriteFailureFailsTheCall: the decision row and the audit row are one commit. When
// the decision row cannot be written (here: the application role loses INSERT on the table),
// a deny is 503 with no audit row, an allow is 503 with no audit row, no reservation of its
// idempotency key and no execution; once the table is writable the same calls go through.
func TestDecisionWriteFailureFailsTheCall(t *testing.T) {
	fixture := loadDryRunFixture(t)
	fx := startPostgres(t)
	seedTools(t, fx.app, tenantA, fixture.Tools)
	installTestHooks(t)
	listener := newSideEffectListener(t)
	executor := &listenerExecutor{url: listener.server.URL}
	if err := RegisterExecutor(executor); err != nil {
		t.Fatal(err)
	}
	ig := newIntegrationGateway(t, fx, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), nil)
	read := func(key string, dryRun bool) map[string]any {
		return invocation(envelopeFor(tenantA, "dataset.read", "staging", "RISK_LEVEL_V1_LOW", key), 1, readArgs, dryRun)
	}
	deny := func(key string) map[string]any {
		return invocation(envelopeFor(tenantA, "github.pr.merge", "prod-saas", "RISK_LEVEL_V1_LOW", key), 1, map[string]any{"owner": "acme", "repo": "platform", "pull_number": 42}, false)
	}
	counts := func() (int, int) {
		return countOf(t, fx.admin, `SELECT count(*) FROM audit_events WHERE tenant_id = $1`, tenantA),
			countOf(t, fx.admin, `SELECT count(*) FROM policy_decisions WHERE tenant_id = $1`, tenantA)
	}

	// Writable: a deny is audited with its decision row.
	assertErrorV1(t, post(t, ig.gw, deny("d16a-fail-0")), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
	if audits, decisions := counts(); audits != 1 || decisions != 1 {
		t.Fatalf("baseline: %d audit rows, %d decision rows", audits, decisions)
	}

	if _, err := fx.admin.Exec(`REVOKE INSERT ON policy_decisions FROM tenancy_app`); err != nil {
		t.Fatal(err)
	}
	restored := false
	restore := func() {
		if !restored {
			if _, err := fx.admin.Exec(`GRANT INSERT ON policy_decisions TO tenancy_app`); err != nil {
				t.Fatal(err)
			}
			restored = true
		}
	}
	t.Cleanup(restore)
	for name, body := range map[string]map[string]any{
		"deny":          deny("d16a-fail-deny"),
		"live allow":    read("d16a-fail-live", false),
		"dry-run allow": read("d16a-fail-dry", true),
		"no capability": invocation(envelopeFor(tenantA, "nope.tool", "staging", "RISK_LEVEL_V1_LOW", "d16a-fail-cap"), 1, readArgs, false),
	} {
		rec := post(t, ig.gw, body)
		assertErrorV1(t, rec, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
		if strings.Contains(rec.Body.String(), "policy_decisions") || strings.Contains(rec.Body.String(), "permission") {
			t.Fatalf("%s: the 503 names its cause: %s", name, rec.Body.String())
		}
	}
	if audits, decisions := counts(); audits != 1 || decisions != 1 {
		t.Fatalf("after four unrecordable decisions: %d audit rows, %d decision rows, want 1 and 1", audits, decisions)
	}
	if executor.calls.Load() != 0 || listener.hits.Load() != 0 {
		t.Fatalf("an unrecorded allow executed: calls=%d hits=%d", executor.calls.Load(), listener.hits.Load())
	}

	restore()
	// The key of the failed live call was never reserved: the same call now executes once.
	if rec := post(t, ig.gw, read("d16a-fail-live", false)); rec.Code != http.StatusOK {
		t.Fatalf("the call after the table is writable = %d %s", rec.Code, rec.Body.String())
	}
	assertErrorV1(t, post(t, ig.gw, read("d16a-fail-live", false)), http.StatusConflict, "ERROR_CODE_V1_ALREADY_EXISTS")
	assertErrorV1(t, post(t, ig.gw, deny("d16a-fail-deny")), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
	// allowed + execute + denied; a replayed key is refused before any row is written.
	if audits, decisions := counts(); audits != 4 || decisions != 3 || executor.calls.Load() != 1 {
		t.Fatalf("after recovery: %d audit rows, %d decision rows, %d executions, want 4, 3 and 1", audits, decisions, executor.calls.Load())
	}
	for i, row := range decisionRows(t, fx.admin, tenantA) {
		if !row.SameTx {
			t.Fatalf("decision %d was not written in its audit row's transaction", i+1)
		}
	}
}

// TestDecisionRowsOfFlaggedAndFailedCalls: one call can have three agp.tool.invoke rows, and
// each has its decision row: flagged at the delegation stage (an orphan sponsor on a
// non-privileged tool), allowed, then failed at the executor stage. All three carry the grant.
func TestDecisionRowsOfFlaggedAndFailedCalls(t *testing.T) {
	const grant = "01999999-0000-7000-8000-00000000d402"
	resetHooks()
	resetP4Hooks()
	t.Cleanup(func() { resetHooks(); resetP4Hooks() })
	if err := RegisterLimiter(&allowLimiter{}); err != nil {
		t.Fatal(err)
	}
	fx := loadRefundFixture(t)
	var tools []toolFixture
	if err := json.Unmarshal(fx.Tools, &tools); err != nil {
		t.Fatal(err)
	}
	db := startPostgres(t)
	seedTools(t, db.app, tenantA, tools)
	seedAgent(t, db.app, tenantA, fx.AgentID, fx.Sponsor)
	now := time.Now().UTC()
	// The grant's sponsor is Alice, not the agent's registry sponsor: an orphan sponsor.
	seedGrant(t, db.app, tenantA, grant, fx.Alice, fx.AgentID, "", fx.Alice, 1, []string{"dataset.read"}, []string{"staging"}, now.Add(-time.Hour), now.Add(time.Hour))
	if err := InstallDelegationChecker(db.app); err != nil {
		t.Fatal(err)
	}
	if err := RegisterExecutor(failingExecutor{}); err != nil {
		t.Fatal(err)
	}
	gw, err := New(Options{Authenticator: fakeAuth{trusted: trustedAgent(tenantA, fx.AgentID)}, Capabilities: PostgresCapabilities{DB: db.app},
		Policy: policyOf("allow", "capability_allowed"), Recorder: PostgresRecorder{DB: db.app}, PackEnabled: func(context.Context) bool { return true },
		Registerer: prometheus.NewRegistry(), Logger: quietLogger(), IdentityPackEnabled: func(context.Context) bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	assertErrorV1(t, post(t, gw, invocation(delegatedEnvelope(fx.AgentID, "dataset.read", "staging", "d16a-flagged-failed", fx.Alice), 1, readArgs, false)),
		http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")

	row := func(outcome, stage, reason, reasons string) decisionRow {
		return decisionRow{Outcome: outcome, Stage: stage, Reason: reason, Reasons: reasons, Capability: "dataset.read", Environment: "staging", PrincipalType: "agent",
			Agent: fx.AgentID, Action: actionID, Bundle: bundleLabel(policyOf("allow", "capability_allowed")), Delegation: grant, ToolVersion: 1,
			SameTx: true, RequestMatches: true, TraceMatches: true}
	}
	want := []decisionRow{
		row("flagged", "delegation", "orphan_sponsor", "orphan_sponsor"),
		row("allowed", "policy", "policy_allow", "capability_allowed"),
		row("failed", "executor", "executor_error", "executor_error"),
	}
	if got := decisionRows(t, db.admin, tenantA); !reflect.DeepEqual(got, want) {
		t.Fatalf("decision rows\n got %+v\nwant %+v", got, want)
	}
	if audit := delegationAudit(t, db.admin, tenantA); !reflect.DeepEqual(audit, []string{"agp.tool.invoke:flagged:orphan_sponsor", "agp.tool.invoke:allowed:policy_allow",
		"agp.tool.invoke:failed:executor_error"}) {
		t.Fatalf("audit rows = %v", audit)
	}
}
