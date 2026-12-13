package toolgw

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/delegation"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/policy"
)

// unit tests: the facts the gateway hands the Recorder with every agp.tool.invoke
// record (AuditRecord.Decision), gate by gate, on the in-memory recorder. The Postgres half
// (the row, its transaction with the audit row, the 503 when it cannot be written) is
// decision_integration_test.go.

const (
	grantUnit    = "01999999-0000-7000-8000-00000000d001"
	approvalUnit = "01999999-0000-7000-8000-00000000b001"
)

// lastRecord is the newest record the gateway wrote.
func lastRecord(t testing.TB, h *harness) AuditRecord {
	t.Helper()
	h.recorder.mu.Lock()
	defer h.recorder.mu.Unlock()
	if len(h.recorder.records) == 0 {
		t.Fatal("no record written")
	}
	return h.recorder.records[len(h.recorder.records)-1]
}

func recordsOf(h *harness) []AuditRecord {
	h.recorder.mu.Lock()
	defer h.recorder.mu.Unlock()
	return append([]AuditRecord(nil), h.recorder.records...)
}

// assertFacts compares one record with the expected outcome, reason and facts.
// The replay input is not compared here: TestDecisionRowsCarryThePolicyInput pins it. Nor is the segments
// source: TestSegmentsSourceOfTheBody and TestSegmentsSourceOnEveryRowFromTheAssembly pin it.
func assertFacts(t testing.TB, got AuditRecord, outcome, reason string, want DecisionFacts) {
	t.Helper()
	got.Decision.Input, got.Decision.PolicyOutcome, got.Decision.SegmentsSource = nil, "", ""
	if got.Outcome != outcome || got.Reason != reason || !reflect.DeepEqual(got.Decision, want) {
		score := "nil"
		if got.Decision.RiskScore != nil {
			score = "set"
		}
		t.Fatalf("record = %s/%s %+v (score %s)\nwant     %s/%s %+v", got.Outcome, got.Reason, got.Decision, score, outcome, reason, want)
	}
}

func scoreOf(v int) *int { return &v }

func policyOf(outcome string, reasons ...string) *policy.Evaluator {
	raw, _ := json.Marshal(reasons)
	return policy.New("unit-fixed", map[string]string{"authz.rego": "package platform.authz\n\nimport rego.v1\n\ndecision := {\"outcome\": \"" + outcome +
		"\", \"reasons\": " + string(raw) + ", \"obligations\": []}\n"})
}

type failingExecutor struct{}

func (failingExecutor) Execute(context.Context, Call) (Result, error) {
	return Result{}, errors.New("executor down")
}

// TestDecisionFactsBeforeTheP4Gates: the stage and the reasons of every decision the P3
// pipeline takes (identity binding, capability, argument schema, the first gate, kill,
// observe, the executor, the sanitizer), and the authenticated caller's type on each.
func TestDecisionFactsBeforeTheP4Gates(t *testing.T) {
	low := platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW
	user := DecisionFacts{PrincipalType: "user"}
	with := func(stage string, reasons ...string) DecisionFacts {
		f := user
		f.Stage, f.Reasons = stage, reasons
		return f
	}
	read := func() map[string]any { return envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW") }

	t.Run("identity: the envelope names another principal", func(t *testing.T) {
		h := newHarness(t, trustedUser(tenantA, principalA, low), platformPolicy(t))
		env := read()
		// The envelope claims to be an agent; the row records who authenticated: a user.
		env["principal"] = map[string]any{"id": agentA, "type": "PRINCIPAL_TYPE_V1_AGENT"}
		assertErrorV1(t, post(t, h.gw, invocation(env, 1, readArgs, false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		assertFacts(t, lastRecord(t, h), "denied", "principal_mismatch", with(StageIdentity, "principal_mismatch"))
	})
	t.Run("identity: another tenant's envelope", func(t *testing.T) {
		h := newHarness(t, trustedUser(tenantA, principalA, low), platformPolicy(t))
		env := read()
		env["tenant_id"] = tenantB
		assertErrorV1(t, post(t, h.gw, invocation(env, 1, readArgs, false)), 404, "ERROR_CODE_V1_NOT_FOUND")
		assertFacts(t, lastRecord(t, h), "denied", "tenant_mismatch", with(StageIdentity, "tenant_mismatch"))
	})
	t.Run("capability", func(t *testing.T) {
		h := newHarness(t, trustedUser(tenantA, principalA, low), platformPolicy(t))
		assertErrorV1(t, post(t, h.gw, invocation(envelopeDoc("nope.tool", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		assertFacts(t, lastRecord(t, h), "denied", "no_capability", with(StageCapability, "no_capability"))
		assertErrorV1(t, post(t, h.gw, invocation(envelopeDoc("dataset.read", "prod-saas", "RISK_LEVEL_V1_LOW"), 1, readArgs, false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		assertFacts(t, lastRecord(t, h), "denied", "environment_not_allowed", with(StageCapability, "environment_not_allowed"))
	})
	t.Run("arguments: an unusable schema", func(t *testing.T) {
		h := newHarness(t, trustedUser(tenantA, principalA, low), platformPolicy(t))
		h.caps.add(tenantA, Capability{Name: "broken.schema", ToolVersion: 1, JSONSchema: json.RawMessage(`{"type":"object","$ref":"https://example.invalid/schema.json"}`),
			BaseRisk: "low", Reversibility: "reversible", Environments: []string{"staging"}})
		assertErrorV1(t, post(t, h.gw, invocation(envelopeDoc("broken.schema", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		assertFacts(t, lastRecord(t, h), "denied", "schema_unusable", with(StageArguments, "schema_unusable"))
	})
	t.Run("policy: every reason the policy returned", func(t *testing.T) {
		h := newHarness(t, trustedUser(tenantA, principalA, low), policyOf("deny", "risk_high", "unmatched"))
		assertErrorV1(t, post(t, h.gw, invocation(read(), 1, readArgs, false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		// The recorded reason is the first with its prefix; the gate's own codes are all kept.
		assertFacts(t, lastRecord(t, h), "denied", "policy_risk_high", with(StagePolicy, "risk_high", "unmatched"))

		approve := newHarness(t, trustedUser(tenantA, principalA, low), policyOf("require_approval", "risk_medium"))
		assertErrorV1(t, post(t, approve.gw, invocation(read(), 1, readArgs, false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		assertFacts(t, lastRecord(t, approve), "denied", "approval_required", with(StagePolicy, "risk_medium"))

		// A reason outside the evaluator's vocabulary never reaches the row.
		odd := newHarness(t, trustedUser(tenantA, principalA, low), policyOf("deny", "made_up_by_a_policy"))
		assertErrorV1(t, post(t, odd.gw, invocation(read(), 1, readArgs, false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		assertFacts(t, lastRecord(t, odd), "denied", "policy_sanitized", with(StagePolicy, "sanitized"))

		missing := newHarness(t, trustedUser(tenantA, principalA, low), policy.New("empty", nil))
		assertErrorV1(t, post(t, missing.gw, invocation(read(), 1, readArgs, false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		assertFacts(t, lastRecord(t, missing), "denied", "policy_bundle_missing", with(StagePolicy, "bundle_missing"))
	})
	t.Run("policy: an allowed call keeps the policy's reason", func(t *testing.T) {
		h := newHarness(t, trustedUser(tenantA, principalA, low), platformPolicy(t))
		if rec := post(t, h.gw, invocation(read(), 1, readArgs, false)); rec.Code != 200 {
			t.Fatalf("status = %d %s", rec.Code, rec.Body.String())
		}
		assertFacts(t, lastRecord(t, h), "allowed", "policy_allow", with(StagePolicy, "capability_allowed"))
		// The completion record is an agp.tool.execute row: it carries no facts of its own.
		if len(h.recorder.executed) != 1 || len(recordsOf(h)) != 1 {
			t.Fatalf("records = %d invoke, %d execute", len(recordsOf(h)), len(h.recorder.executed))
		}
	})
	t.Run("kill: the kill that matched", func(t *testing.T) {
		h := newHarness(t, trustedUser(tenantA, principalA, low), platformPolicy(t))
		f := newKillFabric(t)
		if err := InstallKillPoller(f.poller); err != nil {
			t.Fatal(err)
		}
		killID := f.engage(t, tenantA, kill.ScopeTool, "dataset.read")
		f.clock.Advance(1100 * time.Millisecond)
		assertErrorV1(t, post(t, h.gw, invocation(read(), 1, readArgs, false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		want := with(StageKill, "kill_switch")
		want.KillID = killID
		assertFacts(t, lastRecord(t, h), "denied", "kill_switch", want)

		// A poller that names no kill (not the shared one) leaves the id absent.
		plain := newHarness(t, trustedUser(tenantA, principalA, low), platformPolicy(t))
		if err := RegisterKillPoller(killAll{}); err != nil {
			t.Fatal(err)
		}
		assertErrorV1(t, post(t, plain.gw, invocation(read(), 1, readArgs, false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		assertFacts(t, lastRecord(t, plain), "denied", "kill_switch", with(StageKill, "kill_switch"))
	})
	t.Run("observe", func(t *testing.T) {
		h := newHarness(t, trustedUser(tenantA, principalA, low), platformPolicy(t))
		if err := RegisterObserveGate(observeDeny{}); err != nil {
			t.Fatal(err)
		}
		assertErrorV1(t, post(t, h.gw, invocation(read(), 1, readArgs, false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		assertFacts(t, lastRecord(t, h), "denied", "observe_gate", with(StageObserve, "observe_gate"))
	})
	t.Run("executor and sanitizer: a failed row after the allowed one", func(t *testing.T) {
		h := newHarness(t, trustedUser(tenantA, principalA, low), platformPolicy(t))
		if err := RegisterExecutor(failingExecutor{}); err != nil {
			t.Fatal(err)
		}
		assertErrorV1(t, post(t, h.gw, invocation(read(), 1, readArgs, false)), 503, "ERROR_CODE_V1_UNAVAILABLE")
		rows := recordsOf(h)
		if len(rows) != 2 {
			t.Fatalf("records = %d", len(rows))
		}
		assertFacts(t, rows[0], "allowed", "policy_allow", with(StagePolicy, "capability_allowed"))
		assertFacts(t, rows[1], "failed", "executor_error", with(StageExecutor, "executor_error"))

		withheld := newHarness(t, trustedUser(tenantA, principalA, low), platformPolicy(t))
		withheld.executor.output = json.RawMessage(`{"a":1} trailing`)
		assertErrorV1(t, post(t, withheld.gw, invocation(read(), 1, readArgs, false)), 503, "ERROR_CODE_V1_UNAVAILABLE")
		assertFacts(t, lastRecord(t, withheld), "failed", "output_withheld", with(StageSanitize, "output_withheld"))
	})
	t.Run("a service caller", func(t *testing.T) {
		service := &policy.TrustedContext{TenantID: tenantA, PrincipalID: principalA, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE, RiskLevel: low}
		h := newHarness(t, service, platformPolicy(t))
		env := read()
		env["principal"] = map[string]any{"id": principalA, "type": "PRINCIPAL_TYPE_V1_SERVICE"}
		assertErrorV1(t, post(t, h.gw, invocation(env, 1, readArgs, false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		assertFacts(t, lastRecord(t, h), "denied", "policy_unmatched", DecisionFacts{Stage: StagePolicy, Reasons: []string{"unmatched"}, PrincipalType: "service"})
	})
}

// delegatedHarness is the P4 pipeline with the shared delegation checker over one grant from
// Alice to the agent.
func delegatedHarness(t *testing.T) (*harness, *memDelegations) {
	t.Helper()
	now := time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)
	store := &memDelegations{sponsors: map[string]string{agentP4: sponsorP}}
	store.grants = []delegation.Delegation{unitGrant(grantUnit, aliceP, agentP4, 1, "", now.Add(time.Hour))}
	h := newP4Harness(t, trustedAgent(tenantA, agentP4), true)
	if err := RegisterDelegationChecker(SharedDelegationChecker{Checker: delegation.Checker{Resolver: store, Now: func() time.Time { return now }}}); err != nil {
		t.Fatal(err)
	}
	return h, store
}

func riskHook(score int) RiskGateHook {
	return RiskGateHook{Scorer: func(RiskFactors) int { return score }, Context: FailClosedRiskContext{}, Emitter: &captureRisk{}}
}

// TestDecisionFactsOfTheP4Gates: delegation (the grant that satisfied the check, on every
// later row of the call), the workload identity verifier, the risk gate (score and band, on
// its own denies and on the rows after it), the autonomy gate, the peer-call guard and the
// bundle guard.
func TestDecisionFactsOfTheP4Gates(t *testing.T) {
	agent := func(stage string, reasons ...string) DecisionFacts {
		return DecisionFacts{Stage: stage, Reasons: reasons, PrincipalType: "agent"}
	}
	granted := func(stage string, reasons ...string) DecisionFacts {
		f := agent(stage, reasons...)
		f.DelegationID = grantUnit
		return f
	}
	merge := func(key string, chain ...string) map[string]any {
		return invocation(delegatedEnvelope(agentP4, "github.pr.merge", "staging", key, chain...), 1, mergeArgs, false)
	}
	readCall := func(key string) map[string]any {
		return invocation(delegatedEnvelope(agentP4, "dataset.read", "staging", key, aliceP), 1, readArgs, false)
	}

	t.Run("delegation: no grant, then the grant on the allowed row", func(t *testing.T) {
		h, _ := delegatedHarness(t)
		assertErrorV1(t, post(t, h.gw, merge("d16a-missing")), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		assertFacts(t, lastRecord(t, h), "denied", "delegation_missing", agent(StageDelegation, "delegation_missing"))
		assertErrorV1(t, post(t, h.gw, merge("d16a-depth", aliceP, "01999999-0000-7000-8000-0000000000e8", "01999999-0000-7000-8000-0000000000e9")), 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
		assertFacts(t, lastRecord(t, h), "denied", "delegation_depth_exceeded", agent(StageDelegation, "delegation_depth_exceeded"))
		if rec := post(t, h.gw, merge("d16a-granted", aliceP)); rec.Code != 200 {
			t.Fatalf("granted call = %d %s", rec.Code, rec.Body.String())
		}
		// allowAllPolicy returns a reason outside the evaluator's vocabulary: "sanitized".
		assertFacts(t, lastRecord(t, h), "allowed", "policy_allow", granted(StagePolicy, "sanitized"))
	})
	t.Run("delegation: an orphan sponsor is flagged at the delegation stage", func(t *testing.T) {
		h, store := delegatedHarness(t)
		store.sponsors[agentP4] = principalB
		if rec := post(t, h.gw, readCall("d16a-orphan")); rec.Code != 200 {
			t.Fatalf("orphan read = %d %s", rec.Code, rec.Body.String())
		}
		rows := recordsOf(h)
		if len(rows) != 2 {
			t.Fatalf("records = %d", len(rows))
		}
		assertFacts(t, rows[0], "flagged", "orphan_sponsor", granted(StageDelegation, "orphan_sponsor"))
		assertFacts(t, rows[1], "allowed", "policy_allow", granted(StagePolicy, "sanitized"))
	})
	t.Run("a grant id that is not a UUID is not recorded", func(t *testing.T) {
		h := newP4Harness(t, trustedAgent(tenantA, agentP4), true)
		if err := RegisterDelegationChecker(&countingDelegation{decision: DelegationDecision{Depth: 2, DelegationID: "grant-one"}}); err != nil {
			t.Fatal(err)
		}
		if rec := post(t, h.gw, readCall("d16a-odd-grant")); rec.Code != 200 {
			t.Fatalf("status = %d %s", rec.Code, rec.Body.String())
		}
		assertFacts(t, lastRecord(t, h), "allowed", "policy_allow", agent(StagePolicy, "sanitized"))
	})
	t.Run("identity verifier", func(t *testing.T) {
		h, _ := delegatedHarness(t)
		if err := RegisterIdentityVerifier(fixedGate{err: deny("workload_identity_missing")}); err != nil {
			t.Fatal(err)
		}
		assertErrorV1(t, post(t, h.gw, readCall("d16a-identity")), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		assertFacts(t, lastRecord(t, h), "denied", "workload_identity_missing", granted(StageIdentity, "workload_identity_missing"))
	})
	t.Run("risk: the score and the band", func(t *testing.T) {
		for _, tc := range []struct {
			name           string
			score          int
			panics         bool
			status         int
			outcome        string
			reason         string
			stage          string
			wantScore      *int
			wantDecision   string
			allowedReasons []string
		}{
			{name: "allow band", score: 12, status: 200, outcome: "allowed", reason: "policy_allow", stage: StagePolicy, wantScore: scoreOf(12), wantDecision: RiskAllow, allowedReasons: []string{"sanitized"}},
			{name: "step up", score: 55, status: 412, outcome: "denied", reason: "step_up_required", stage: StageRisk, wantScore: scoreOf(55), wantDecision: RiskStepUp},
			{name: "approve band", score: 79, status: 412, outcome: "denied", reason: "hitl_required", stage: StageRisk, wantScore: scoreOf(79), wantDecision: RiskApprove},
			{name: "deny band", score: 95, status: 403, outcome: "denied", reason: "risk_exceeded", stage: StageRisk, wantScore: scoreOf(95), wantDecision: RiskDeny},
			// A score the scorer did not produce, or one outside 0..100, is not a score.
			{name: "no score", panics: true, status: 403, outcome: "denied", reason: "risk_map_error", stage: StageRisk, wantDecision: RiskDeny},
			{name: "score out of range", score: 140, status: 403, outcome: "denied", reason: "risk_map_error", stage: StageRisk, wantDecision: RiskDeny},
		} {
			h, _ := delegatedHarness(t)
			hook := riskHook(tc.score)
			hook.Map = loadRiskMap(t)
			if tc.panics {
				hook.Scorer = func(RiskFactors) int { panic("no score") }
			}
			if err := InstallRiskGate(hook); err != nil {
				t.Fatal(err)
			}
			if rec := post(t, h.gw, readCall("d16a-risk-"+strings.ReplaceAll(tc.name, " ", "-"))); rec.Code != tc.status {
				t.Fatalf("%s: status = %d %s", tc.name, rec.Code, rec.Body.String())
			}
			want := granted(tc.stage, tc.reason)
			if tc.allowedReasons != nil {
				want.Reasons = tc.allowedReasons
			}
			want.RiskScore, want.RiskDecision = tc.wantScore, tc.wantDecision
			assertFacts(t, lastRecord(t, h), tc.outcome, tc.reason, want)
		}
	})
	t.Run("autonomy", func(t *testing.T) {
		h, _ := delegatedHarness(t)
		hook := riskHook(12)
		hook.Map = loadRiskMap(t)
		if err := InstallRiskGate(hook); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(resetAutonomyGate)
		if err := RegisterAutonomyGate(fixedGate{err: deny(reasonAutonomyDenied)}); err != nil {
			t.Fatal(err)
		}
		assertErrorV1(t, post(t, h.gw, readCall("d16a-autonomy")), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		want := granted(StageAutonomy, reasonAutonomyDenied)
		want.RiskScore, want.RiskDecision = scoreOf(12), RiskAllow
		assertFacts(t, lastRecord(t, h), "denied", reasonAutonomyDenied, want)
	})
	t.Run("peer call", func(t *testing.T) {
		// agp.a2a on with agp.identity off: an agent's call is refused by the peer-call stage,
		// and no gate ran, so there is no grant and no score.
		h := newP4Harness(t, trustedAgent(tenantA, agentP4), false)
		resetP6Hooks()
		t.Cleanup(resetP6Hooks)
		if err := RegisterA2APack(func(context.Context) bool { return true }); err != nil {
			t.Fatal(err)
		}
		assertErrorV1(t, post(t, h.gw, readCall("d16a-peer")), 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
		assertFacts(t, lastRecord(t, h), "denied", "a2a_requires_identity", agent(StagePeerCall, "a2a_requires_identity"))
	})
	t.Run("bundle", func(t *testing.T) {
		h, _ := delegatedHarness(t)
		resetHybridHooks()
		t.Cleanup(resetHybridHooks)
		if err := RegisterHybridPack(func(context.Context) bool { return true }); err != nil {
			t.Fatal(err)
		}
		if err := RegisterBundleGuard(&spyBundleGuard{err: deny(reasonBundleStale)}); err != nil {
			t.Fatal(err)
		}
		assertErrorV1(t, post(t, h.gw, merge("d16a-bundle", aliceP)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		assertFacts(t, lastRecord(t, h), "denied", reasonBundleStale, granted(StageBundle, reasonBundleStale))
	})
}

// namingRedeemer is a redeemer that names an approval the way cmd/tool-gw's adapter does: on
// success. alwaysNames names one whatever it answers (a misbehaving adapter).
type namingRedeemer struct {
	inner       *oneShot
	alwaysNames bool
}

func (n namingRedeemer) Redeem(ctx context.Context, token string, b TokenBinding) (string, error) {
	reason, err := n.inner.Redeem(ctx, token, b)
	if n.alwaysNames || (err == nil && reason == "") {
		RecordApproval(ctx, approvalUnit)
	}
	return reason, err
}

// TestDecisionFactsOfAnApproval: a call a capability token released is recorded at the
// approval stage with the approval's id; a refused token is recorded at the approval stage
// with no id, even if the redeemer named one; without a token the hold is the risk gate's.
func TestDecisionFactsOfAnApproval(t *testing.T) {
	invoke := func(handler http.Handler, key string, tokens ...string) *httptest.ResponseRecorder {
		raw, err := json.Marshal(invocation(delegatedEnvelope(agentP4, "github.pr.merge", "staging", key, aliceP), 1, mergeArgs, false))
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/invoke", strings.NewReader(string(raw)))
		for _, token := range tokens {
			req.Header.Add(ApprovalTokenHeader, token)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	rig := func(alwaysNames bool) (*harness, http.Handler, *oneShot) {
		h, _ := delegatedHarness(t)
		redeemer := &oneShot{bindings: map[string]TokenBinding{}, used: map[string]bool{}}
		hook := riskHook(79)
		hook.Map = loadRiskMap(t)
		if err := InstallApprovalGate(ApprovalGateHook{Risk: hook, Redeem: namingRedeemer{inner: redeemer, alwaysNames: alwaysNames}.Redeem}); err != nil {
			t.Fatal(err)
		}
		return h, WithApprovalToken(h.gw), redeemer
	}
	held := DecisionFacts{PrincipalType: "agent", DelegationID: grantUnit, RiskScore: scoreOf(79), RiskDecision: RiskApprove}
	with := func(stage, approval string, reasons ...string) DecisionFacts {
		f := held
		f.Stage, f.Reasons, f.ApprovalID, f.RiskScore = stage, reasons, approval, scoreOf(79)
		return f
	}

	h, handler, redeemer := rig(false)
	assertErrorV1(t, invoke(handler, "d16a-hold"), 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	assertFacts(t, lastRecord(t, h), "denied", "hitl_required", with(StageRisk, "", "hitl_required"))

	redeemer.bindings["approved-token"] = mergeBinding(t)
	if rec := invoke(handler, "d16a-resume", "approved-token"); rec.Code != 200 {
		t.Fatalf("resumed call = %d %s", rec.Code, rec.Body.String())
	}
	assertFacts(t, lastRecord(t, h), "allowed", "policy_allow", with(StageApproval, approvalUnit, "sanitized"))

	// The same token again, a forged one, and two headers: refused at the approval stage, and
	// the approval of the earlier call is not carried over.
	assertErrorV1(t, invoke(handler, "d16a-reuse", "approved-token"), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	assertFacts(t, lastRecord(t, h), "denied", "approval_reused", with(StageApproval, "", "approval_reused"))
	assertErrorV1(t, invoke(handler, "d16a-forged", "forged-token"), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	assertFacts(t, lastRecord(t, h), "denied", "approval_invalid", with(StageApproval, "", "approval_invalid"))
	assertErrorV1(t, invoke(handler, "d16a-two", "approved-token", "approved-token"), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	assertFacts(t, lastRecord(t, h), "denied", "approval_invalid", with(StageApproval, "", "approval_invalid"))

	// A redeemer that names an approval for a token it refuses: the gate did not accept the
	// token, so no approval is recorded.
	h, handler, _ = rig(true)
	assertErrorV1(t, invoke(handler, "d16a-named-refused", "unknown-token"), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	assertFacts(t, lastRecord(t, h), "denied", "approval_invalid", with(StageApproval, "", "approval_invalid"))

	// A later gate that refuses the released call still names the approval that was spent.
	h, handler, redeemer = rig(false)
	redeemer.bindings["approved-token"] = mergeBinding(t)
	if err := RegisterObserveGate(observeDeny{}); err != nil {
		t.Fatal(err)
	}
	assertErrorV1(t, invoke(handler, "d16a-observed-after", "approved-token"), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	assertFacts(t, lastRecord(t, h), "denied", "observe_gate", with(StageObserve, approvalUnit, "observe_gate"))

	// a killed caller is refused before the risk and approval gates. Its token is not spent
	// and the row names no approval, delegation or risk.
	h, handler, redeemer = rig(false)
	redeemer.bindings["approved-token"] = mergeBinding(t)
	if err := RegisterKillPoller(killAll{}); err != nil {
		t.Fatal(err)
	}
	assertErrorV1(t, invoke(handler, "d16a-killed-first", "approved-token"), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	assertFacts(t, lastRecord(t, h), "denied", "kill_switch", DecisionFacts{Stage: StageKill, Reasons: []string{"kill_switch"}, PrincipalType: "agent"})
	if redeemer.used["approved-token"] {
		t.Fatal("a killed call spent the approval token")
	}
	// the unspent token releases the call once the kill is lifted; the HITL resume revokes it once the gateway refuses.
	if err := RegisterKillPoller(notKilled{}); err != nil {
		t.Fatal(err)
	}
	if rec := invoke(handler, "d16a-after-kill", "approved-token"); rec.Code != 200 {
		t.Fatalf("call after the kill was lifted = %d %s", rec.Code, rec.Body.String())
	}
	assertFacts(t, lastRecord(t, h), "allowed", "policy_allow", with(StageApproval, approvalUnit, "sanitized"))
	if !redeemer.used["approved-token"] {
		t.Fatal("the released call did not spend the approval token")
	}

	// the kill re-check. A kill the gateway sees only after the approval gate still refuses
	// the call at stage kill, before observe and execute; the token is spent, as before.
	h, handler, redeemer = rig(false)
	redeemer.bindings["approved-token"] = mergeBinding(t)
	if err := RegisterKillPoller(&killOnRecheck{}); err != nil {
		t.Fatal(err)
	}
	assertErrorV1(t, invoke(handler, "d16a-killed-on-recheck", "approved-token"), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	assertFacts(t, lastRecord(t, h), "denied", "kill_switch", with(StageKill, approvalUnit, "kill_switch"))
	// the re-check row keeps the policy input and outcome the first gate recorded.
	if rec := lastRecord(t, h); len(rec.Decision.Input) == 0 || rec.Decision.PolicyOutcome == "" {
		t.Fatalf("the re-check row lost its policy input or outcome: %+v", rec.Decision)
	}
	// the re-check's deny is counted at stage kill and as a kill hit.
	denied := counterValue(t, h.registry, "toolgw_invocations_total", map[string]string{"result": "denied", "stage": "kill"})
	if hits := counterValue(t, h.registry, "toolgw_kill_hits_total", nil); denied != 1 || hits != 1 {
		t.Fatalf("re-check: denied at kill %v, kill hits %v, want 1 and 1", denied, hits)
	}
	if !redeemer.used["approved-token"] {
		t.Fatal("the call the re-check refused did not spend its token")
	}

	// Outside a gateway call the recorder is a no-op and never panics.
	RecordApproval(context.Background(), approvalUnit)
	if facts := decisionFacts(context.Background(), AuditRecord{Reason: "x", Decision: DecisionFacts{Stage: "kept"}}); facts.Stage != "kept" {
		t.Fatalf("facts without a call state = %+v", facts)
	}
}

// TestDecisionFactsNeverReachTheAuditRecordFields: the facts ride beside the audit fields.
// Nothing the audit row is built from changes when they are set (appendAudit reads none of
// them), which is what keeps the row's bytes and hash chain what they were.
func TestDecisionFactsNeverReachTheAuditRecordFields(t *testing.T) {
	h := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), platformPolicy(t))
	if rec := post(t, h.gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, true)); rec.Code != 200 {
		t.Fatalf("status = %d %s", rec.Code, rec.Body.String())
	}
	got := lastRecord(t, h)
	got.RequestID, got.EnvelopeSHA256 = "", ""
	if len(got.Decision.Input) == 0 || got.Decision.PolicyOutcome != "allow" {
		t.Fatalf("an allowed call keeps its policy input: %q %q", got.Decision.Input, got.Decision.PolicyOutcome)
	}
	got.Decision.Input, got.Decision.PolicyOutcome = nil, ""
	want := AuditRecord{ActionID: actionID, PrincipalID: principalA, TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef",
		IdempotencyKey: "toolgw-test-1", Capability: "dataset.read", ToolVersion: 1, Environment: "staging", DryRun: true, Outcome: "allowed", Reason: "policy_allow",
		PolicyBundle: h.gw.bundleName, TaintLabels: []string{}, Decision: DecisionFacts{Stage: StagePolicy, Reasons: []string{"capability_allowed"}, PrincipalType: "user",
			SegmentsSource: "none"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("record = %+v\nwant     %+v", got, want)
	}
	// The stage grammar of the decision table (shared migration 0018, policy_decisions_stage).
	stageGrammar := regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	for _, stage := range []string{StageIdentity, StageCapability, StageArguments, StagePolicy, StageDelegation, StageRisk, StageApproval, StageAutonomy,
		StagePeerCall, StageBundle, StageKill, StageObserve, StageExecutor, StageSanitize} {
		if !stageGrammar.MatchString(stage) {
			t.Fatalf("stage %q is not in the decision table's grammar", stage)
		}
	}
}

// TestDecisionRowsCarryThePolicyInput: every decision row of a call the policy evaluated
// carries the input it evaluated and what it answered, so the decision can be replayed; a call
// decided before the policy ran carries neither.
func TestDecisionRowsCarryThePolicyInput(t *testing.T) {
	h := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), platformPolicy(t))
	if rec := post(t, h.gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, true)); rec.Code != 200 {
		t.Fatalf("status = %d %s", rec.Code, rec.Body.String())
	}
	got := lastRecord(t, h).Decision
	if got.PolicyOutcome != "allow" {
		t.Fatalf("policy outcome = %q, want allow", got.PolicyOutcome)
	}
	var input policy.Input
	dec := json.NewDecoder(strings.NewReader(string(got.Input)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&input); err != nil {
		t.Fatalf("stored input is not a policy input: %v", err)
	}
	if input.Capability != "dataset.read" || input.Environment != "staging" || input.Purpose != "support.triage" ||
		input.Resource.Type != "dataset" || input.Principal.ID != principalA || input.Labels["team"] != "support" || input.Risk.Level != "RISK_LEVEL_V1_LOW" {
		t.Fatalf("stored input = %+v", input)
	}
	if !input.Storable() {
		t.Fatal("a stored input must be storable")
	}

	// Decided before the policy ran (no such capability): nothing to replay.
	assertErrorV1(t, post(t, h.gw, invocation(envelopeDoc("no.such.tool", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, true)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if got := lastRecord(t, h).Decision; got.Input != nil || got.PolicyOutcome != "" {
		t.Fatalf("a call decided before the policy keeps an input: %q %q", got.Input, got.PolicyOutcome)
	}
}

// TestDeniedReasonIsNamed (S3 model path): the reason of a deny row is its cause's own.
// The tenant mismatch is named (and stays the 404), a DeniedError keeps its reason, and a cause that
// carries none is deny_unclassified, never tenant_mismatch: the decision log reads tenant_mismatch as
// "decided before the registry lookup" (a tool-invalid history entry), so a deny added after the
// lookup must not fall into it.
func TestDeniedReasonIsNamed(t *testing.T) {
	h := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), platformPolicy(t))
	rec := AuditRecord{Capability: "dataset.read"}
	for name, tc := range map[string]struct {
		cause  error
		reason string
		status int
	}{
		"tenant mismatch": {tenantMismatchError{}, "tenant_mismatch", http.StatusNotFound},
		"denied error":    {deny("environment_not_allowed"), "environment_not_allowed", http.StatusForbidden},
		"no reason":       {ErrForbidden, reasonUnclassified, http.StatusForbidden},
		"another error":   {errors.New("boom"), reasonUnclassified, http.StatusServiceUnavailable},
	} {
		if err := h.gw.denied(context.Background(), rec, tc.cause); !errors.Is(err, tc.cause) {
			t.Fatalf("%s: denied returned %v", name, err)
		}
		if got := lastRecord(t, h); got.Outcome != outcomeDenied || got.Reason != tc.reason {
			t.Errorf("%s: row %q %q, want %q", name, got.Outcome, got.Reason, tc.reason)
		}
		if status, _, _ := statusFor(tc.cause); status != tc.status {
			t.Errorf("%s: status %d, want %d", name, status, tc.status)
		}
	}
	if !errors.Is(tenantMismatchError{}, ErrNotFound) || errors.Is(tenantMismatchError{}, ErrForbidden) {
		t.Fatal("the tenant mismatch is the 404")
	}
}
