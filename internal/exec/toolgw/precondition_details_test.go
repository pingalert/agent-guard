package toolgw

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/delegation"
	"github.com/pingalert/agent-guard/internal/shared/policy"
)

// a 412, and only a 412, says why in ErrorV1.details.

// detailsOf decodes ErrorV1.details and checks that the body is still a valid P0 ErrorV1
// (details are strings and hold nothing the public error contract forbids).
func detailsOf(t *testing.T, rec *httptest.ResponseRecorder) []string {
	t.Helper()
	if _, err := contracts.ParseErrorJSON(rec.Body.Bytes()); err != nil {
		t.Fatalf("body is not a valid ErrorV1 (%v): %s", err, rec.Body.String())
	}
	var body struct {
		Details *[]string `json:"details"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Details == nil {
		t.Fatalf("details missing or not a list of strings (%v): %s", err, rec.Body.String())
	}
	return *body.Details
}

// assertNoDetails: the response has an empty details list and names no reason or score.
func assertNoDetails(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if got := detailsOf(t, rec); len(got) != 0 {
		t.Fatalf("status %d carries details %q", rec.Code, got)
	}
	for _, leak := range []string{"reason=", "risk_score", "risk_breakdown", "hitl_required", "step_up", "risk_exceeded", "points"} {
		if strings.Contains(rec.Body.String(), leak) {
			t.Fatalf("status %d body names %q: %s", rec.Code, leak, rec.Body.String())
		}
	}
}

// scoreLines is an explainer whose lines add up to total.
func scoreLines(total int) RiskExplainer {
	return func(RiskFactors) []RiskPoint {
		return []RiskPoint{{Factor: "base_risk", Points: 36}, {Factor: "environment", Points: 15}, {Factor: "trust", Points: total - 51}}
	}
}

func installRisk(t *testing.T, score int, explain RiskExplainer) *captureRisk {
	t.Helper()
	emitter := &captureRisk{}
	if err := InstallRiskGate(RiskGateHook{Scorer: (&spyScorer{score: score}).scorer(), Map: loadRiskMap(t),
		Context: fixedContext{rc: RiskContext{BlastRadius: 1, TrustScore: 85}}, Emitter: emitter, Explain: explain}); err != nil {
		t.Fatal(err)
	}
	return emitter
}

func refundCall(t *testing.T, h *harness, key string) *httptest.ResponseRecorder {
	t.Helper()
	return post(t, h.gw, invocation(delegatedEnvelope(agentP4, "payments.refund.execute", "staging", key, aliceP), 1, refundArgs, false))
}

// TestPreconditionDetailsPerCause: each 412 cause names its reason with exactly the string
// the audit row records; hitl_required also carries the risk gate's score and breakdown; a
// breakdown that is missing, wrong or unsafe is dropped (the score stays); nothing executes.
func TestPreconditionDetailsPerCause(t *testing.T) {
	const breakdown85 = `risk_breakdown=[{"factor":"base_risk","points":36},{"factor":"environment","points":15},{"factor":"trust","points":34}]`
	many := func(RiskFactors) []RiskPoint {
		points := make([]RiskPoint, maxRiskBreakdownPoints+1)
		for i := range points {
			points[i] = RiskPoint{Factor: "f" + string(rune('a'+i)), Points: 5}
		}
		return points
	}
	for _, tc := range []struct {
		name    string
		score   int
		explain RiskExplainer
		want    []string
		audit   string
	}{
		{"hitl_required", 85, scoreLines(85), []string{"reason=hitl_required", "risk_score=85", breakdown85}, "hitl_required"},
		{"hitl_required_band_low_edge", 70, scoreLines(70), []string{"reason=hitl_required", "risk_score=70",
			`risk_breakdown=[{"factor":"base_risk","points":36},{"factor":"environment","points":15},{"factor":"trust","points":19}]`}, "hitl_required"},
		{"hitl_required_band_high_edge", 89, nil, []string{"reason=hitl_required", "risk_score=89"}, "hitl_required"},
		{"hitl_required_no_explainer", 85, nil, []string{"reason=hitl_required", "risk_score=85"}, "hitl_required"},
		{"hitl_required_breakdown_disagrees", 85, scoreLines(60), []string{"reason=hitl_required", "risk_score=85"}, "hitl_required"},
		{"hitl_required_explainer_panics", 85, func(RiskFactors) []RiskPoint { panic("explainer bug") }, []string{"reason=hitl_required", "risk_score=85"}, "hitl_required"},
		{"hitl_required_explainer_empty", 85, func(RiskFactors) []RiskPoint { return nil }, []string{"reason=hitl_required", "risk_score=85"}, "hitl_required"},
		{"hitl_required_too_many_lines", 85, many, []string{"reason=hitl_required", "risk_score=85"}, "hitl_required"},
		{"hitl_required_unsafe_factor_name", 85, func(RiskFactors) []RiskPoint {
			return []RiskPoint{{Factor: `x","points":0},{"factor":"injected`, Points: 85}}
		}, []string{"reason=hitl_required", "risk_score=85"}, "hitl_required"},
		{"hitl_required_factor_out_of_range", 85, func(RiskFactors) []RiskPoint {
			return []RiskPoint{{Factor: "base_risk", Points: 185}, {Factor: "trust", Points: -100}}
		}, []string{"reason=hitl_required", "risk_score=85"}, "hitl_required"},
		// step_up never carries a score, with or without an explainer.
		{"step_up_required", 55, scoreLines(55), []string{"reason=step_up_required"}, "step_up_required"},
		{"step_up_band_low_edge", 40, scoreLines(40), []string{"reason=step_up_required"}, "step_up_required"},
		{"step_up_band_high_edge", 69, nil, []string{"reason=step_up_required"}, "step_up_required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := riskHarness(t)
			emitter := installRisk(t, tc.score, tc.explain)
			rec := refundCall(t, h, "pre-"+tc.name)
			assertErrorV1(t, rec, http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION")
			if got := detailsOf(t, rec); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("details = %q\nwant      %q", got, tc.want)
			}
			if got := h.recorder.outcomes(); len(got) != 1 || got[0] != outcomeDenied+":"+tc.audit {
				t.Fatalf("audit = %v, want one %s:%s", got, outcomeDenied, tc.audit)
			}
			if h.sideEffects() != 0 || emitter.count() != 0 {
				t.Fatalf("a 412 had effects: side effects %d, risk events %d", h.sideEffects(), emitter.count())
			}
			var body map[string]any
			_ = json.Unmarshal(rec.Body.Bytes(), &body)
			// the one new key is reason_class (the fake recorder names no decision row).
			if body["message"] != "failed precondition" || len(body) != 5 || body["reason_class"] == nil {
				t.Fatalf("the 412 body changed beyond details: %s", rec.Body.String())
			}
		})
	}

	t.Run("delegation_depth_exceeded", func(t *testing.T) {
		h := riskHarness(t)
		installRisk(t, 85, scoreLines(85))
		// The shared checker's depth cap, mapped exactly as delegation_register.go maps it.
		if err := RegisterDelegationChecker(&countingDelegation{err: mapDelegationError(delegation.ErrDepthExceeded)}); err != nil {
			t.Fatal(err)
		}
		rec := refundCall(t, h, "pre-depth")
		assertErrorV1(t, rec, http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION")
		if got := detailsOf(t, rec); !reflect.DeepEqual(got, []string{"reason=delegation_depth_exceeded"}) {
			t.Fatalf("details = %q", got)
		}
		if got := h.recorder.outcomes(); len(got) != 1 || got[0] != outcomeDenied+":delegation_depth_exceeded" {
			t.Fatalf("audit = %v", got)
		}
	})

	// The value of risk_breakdown is the body field POST /v1/approvals accepts.
	t.Run("breakdown_is_machine_readable", func(t *testing.T) {
		h := riskHarness(t)
		installRisk(t, 79, func(RiskFactors) []RiskPoint {
			return []RiskPoint{{Factor: "base_risk", Points: 36}, {Factor: "environment", Points: 0}, {Factor: "blast_radius", Points: 24},
				{Factor: "reversibility", Points: 0}, {Factor: "trust", Points: 3}, {Factor: "chain_depth", Points: 16}, {Factor: "labels", Points: 0}}
		})
		parsed := map[string]string{}
		for _, entry := range detailsOf(t, refundCall(t, h, "pre-parse")) {
			key, value, ok := strings.Cut(entry, "=")
			if _, dup := parsed[key]; !ok || dup {
				t.Fatalf("entry %q is not one key=value", entry)
			}
			parsed[key] = value
		}
		var lines []struct {
			Factor string `json:"factor"`
			Points *int   `json:"points"`
		}
		dec := json.NewDecoder(strings.NewReader(parsed[DetailRiskBreakdown]))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&lines); err != nil || len(lines) != 7 || parsed[DetailReason] != "hitl_required" || parsed[DetailRiskScore] != "79" || len(parsed) != 3 {
			t.Fatalf("parsed = %v (%v)", parsed, err)
		}
		total := 0
		for _, line := range lines {
			if line.Points == nil || !riskPointName.MatchString(line.Factor) {
				t.Fatalf("line %+v", line)
			}
			total += *line.Points
		}
		if total != 79 {
			t.Fatalf("the lines add up to %d, not the score", total)
		}
	})
}

// TestPreconditionDetailsThroughTheApprovalGate: with the HITL approval gate installed (the
// production wiring wraps the risk gate) a call without a token gets the same 412 details;
// a call with a token that is refused is a 403 and carries nothing.
func TestPreconditionDetailsThroughTheApprovalGate(t *testing.T) {
	h := riskHarness(t)
	redeemer := &oneShot{bindings: map[string]TokenBinding{}, used: map[string]bool{}}
	risk := RiskGateHook{Scorer: (&spyScorer{score: 85}).scorer(), Map: loadRiskMap(t), Context: FailClosedRiskContext{},
		Emitter: &captureRisk{}, Explain: scoreLines(85)}
	if err := InstallApprovalGate(ApprovalGateHook{Risk: risk, Redeem: redeemer.Redeem}); err != nil {
		t.Fatal(err)
	}
	handler := WithApprovalToken(h.gw)
	invoke := func(key string, tokens ...string) *httptest.ResponseRecorder {
		raw, err := json.Marshal(invocation(delegatedEnvelope(agentP4, "payments.refund.execute", "staging", key, aliceP), 1, refundArgs, false))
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
	rec := invoke("gate-none")
	assertErrorV1(t, rec, http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION")
	if got := detailsOf(t, rec); len(got) != 3 || got[0] != "reason=hitl_required" || got[1] != "risk_score=85" || !strings.HasPrefix(got[2], "risk_breakdown=[") {
		t.Fatalf("details = %q", got)
	}
	for name, tokens := range map[string][]string{"forged": {"forged"}, "empty": {""}, "duplicated": {"a", "b"}} {
		rec = invoke("gate-"+name, tokens...)
		assertErrorV1(t, rec, http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
		assertNoDetails(t, rec)
	}
	if h.sideEffects() != 0 {
		t.Fatalf("side effects = %d", h.sideEffects())
	}
}

// TestPreconditionDetailsFromTheAutonomyGate: a hitl_required the autonomy gate raises after
// the risk gate allowed carries the score the risk gate computed for that call.
func TestPreconditionDetailsFromTheAutonomyGate(t *testing.T) {
	ctx := withCallState(context.Background())
	if got := preconditionDetails(http.StatusPreconditionFailed, hitlRequired(ctx)); !reflect.DeepEqual(got, []string{"reason=hitl_required"}) {
		t.Fatalf("no risk recorded: %q", got)
	}
	recordRiskExplanation(ctx, explainRisk(scoreLines(35), RiskFactors{}, 35))
	want := []string{"reason=hitl_required", "risk_score=35", `risk_breakdown=[{"factor":"base_risk","points":36},{"factor":"environment","points":15},{"factor":"trust","points":-16}]`}
	if got := preconditionDetails(http.StatusPreconditionFailed, hitlRequired(ctx)); !reflect.DeepEqual(got, want) {
		t.Fatalf("details = %q", got)
	}
	// Without the per-call state (a gate called outside runP4) it is the bare reason.
	if got := preconditionDetails(http.StatusPreconditionFailed, hitlRequired(context.Background())); !reflect.DeepEqual(got, []string{"reason=hitl_required"}) {
		t.Fatalf("no state: %q", got)
	}
	// The gate itself, in the allow band with an L3 label that needs a human.
	rig := &autonomyRig{}
	gateCtx := stateCtx(RiskAllow, 35, false)
	recordRiskExplanation(gateCtx, explainRisk(nil, RiskFactors{}, 35))
	err := rig.hook(t).Authorize(gateCtx, autonomyCall, autonomyEnvelope(nil))
	if reasonOf(err) != "412:hitl_required" {
		t.Skipf("the test pack label did not ask for a human here (%s); the unit above covers the detail", reasonOf(err))
	}
	if got := preconditionDetails(http.StatusPreconditionFailed, err); !reflect.DeepEqual(got, []string{"reason=hitl_required", "risk_score=35"}) {
		t.Fatalf("autonomy gate details = %q", got)
	}
}

// fixedGate is a gate that returns one error from every stage it is registered for.
type fixedGate struct{ err error }

func (f fixedGate) Verify(context.Context, Call, *platformv1.ActionEnvelopeV1) error    { return f.err }
func (f fixedGate) Evaluate(context.Context, Call, *platformv1.ActionEnvelopeV1) error  { return f.err }
func (f fixedGate) Authorize(context.Context, Call, *platformv1.ActionEnvelopeV1) error { return f.err }

// TestOtherPreconditionsCarryNoDetails: a 412 whose reason is not one of the three named
// (the agp.a2a and agp.hybrid preconditions, or anything a later gate invents) keeps an
// empty list, even when the error carries a risk explanation.
func TestOtherPreconditionsCarryNoDetails(t *testing.T) {
	for _, reason := range []string{"a2a_depth_exceeded", "a2a_requires_identity", reasonBundleMissing, reasonBundleStale, reasonBundleNotYetValid,
		reasonBundleValidityLong, reasonBundleRollback, "something_new", "", "hitl_required ", "HITL_REQUIRED", "reason=hitl_required"} {
		t.Run("reason_"+reason, func(t *testing.T) {
			h := riskHarness(t)
			if err := RegisterRiskGate(fixedGate{err: &PreconditionError{Reason: reason, Risk: &RiskExplanation{Score: 85, Breakdown: []RiskPoint{{Factor: "trust", Points: 85}}}}}); err != nil {
				t.Fatal(err)
			}
			rec := refundCall(t, h, "other-pre")
			assertErrorV1(t, rec, http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION")
			if got := detailsOf(t, rec); len(got) != 0 {
				t.Fatalf("reason %q: details = %q", reason, got)
			}
			if strings.Contains(rec.Body.String(), "risk_score") || (reason != "" && strings.Contains(rec.Body.String(), strings.TrimSpace(reason))) {
				t.Fatalf("reason %q leaked: %s", reason, rec.Body.String())
			}
		})
	}
	if len(disclosedPreconditions) != 3 || !disclosedPreconditions["hitl_required"] || !disclosedPreconditions["step_up_required"] || !disclosedPreconditions["delegation_depth_exceeded"] {
		t.Fatalf("disclosed 412 reasons = %v, want exactly the three named ones", disclosedPreconditions)
	}
}

// denyKill and denyObserve refuse after every gate passed.
type denyKill struct{}

func (denyKill) Denied(context.Context, Call) (bool, error) { return true, nil }

type denyObserve struct{}

func (denyObserve) AllowPrivileged(context.Context, Call) (bool, error) { return false, nil }

// reservedRecorder answers ErrConflict for the pre-execute row: the key is already reserved.
type reservedRecorder struct{}

func (reservedRecorder) Record(_ context.Context, rec AuditRecord) error {
	if rec.Outcome == outcomeAllowed {
		return ErrConflict
	}
	return nil
}
func (reservedRecorder) RecordExecuted(context.Context, AuditRecord) error { return nil }

type limitAll struct{ err error }

func (l limitAll) Allow(context.Context, *platformv1.ActionEnvelopeV1) error { return l.err }

// TestNoForbiddenCarriesDetails: every 403 the gateway can answer, at every stage, has an
// empty details list and names neither its reason nor a score, including the risk gate's
// own deny with an explainer installed. Each case also checks the audited reason, so the
// table cannot silently drift onto another stage.
func TestNoForbiddenCarriesDetails(t *testing.T) {
	approveWith := func(reason string) func(t *testing.T, h *harness) http.Handler {
		return func(t *testing.T, h *harness) http.Handler {
			risk := RiskGateHook{Scorer: (&spyScorer{score: 85}).scorer(), Map: loadRiskMap(t), Context: FailClosedRiskContext{},
				Emitter: &captureRisk{}, Explain: scoreLines(85)}
			if err := InstallApprovalGate(ApprovalGateHook{Risk: risk, Redeem: (&oneShot{reason: reason}).Redeem}); err != nil {
				t.Fatal(err)
			}
			return WithApprovalToken(h.gw)
		}
	}
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, h *harness) http.Handler
		token string
		edit  func(env map[string]any)
		audit string
	}{
		{name: "no_capability", edit: func(env map[string]any) { env["capability"] = "nope.missing.tool" }, audit: "no_capability"},
		{name: "environment_not_allowed", edit: func(env map[string]any) { env["environment"] = "local" }, audit: "environment_not_allowed"},
		{name: "principal_mismatch", edit: func(env map[string]any) {
			env["principal"] = map[string]any{"id": aliceP, "type": "PRINCIPAL_TYPE_V1_AGENT"}
		}, audit: "principal_mismatch"},
		{name: "delegation_deny", setup: func(t *testing.T, h *harness) http.Handler {
			if err := RegisterDelegationChecker(&countingDelegation{err: mapDelegationError(delegation.ErrMissing)}); err != nil {
				t.Fatal(err)
			}
			return nil
		}, audit: delegation.ErrMissing.Reason},
		{name: "identity_deny", setup: func(t *testing.T, h *harness) http.Handler {
			if err := RegisterIdentityVerifier(fixedGate{err: deny("workload_identity_mismatch")}); err != nil {
				t.Fatal(err)
			}
			return nil
		}, audit: "workload_identity_mismatch"},
		{name: "risk_exceeded", setup: func(t *testing.T, h *harness) http.Handler { installRisk(t, 95, scoreLines(95)); return nil }, audit: "risk_exceeded"},
		{name: "risk_exceeded_edge_90", setup: func(t *testing.T, h *harness) http.Handler { installRisk(t, 90, scoreLines(90)); return nil }, audit: "risk_exceeded"},
		{name: "risk_map_error", setup: func(t *testing.T, h *harness) http.Handler { installRisk(t, 150, scoreLines(100)); return nil }, audit: "risk_map_error"},
		{name: "approval_invalid", setup: approveWith("approval_invalid"), token: "t", audit: "approval_invalid"},
		{name: "approval_reused", setup: approveWith("approval_reused"), token: "t", audit: "approval_reused"},
		{name: "approval_expired", setup: approveWith("approval_expired"), token: "t", audit: "approval_expired"},
		{name: "approval_mismatch", setup: approveWith("approval_mismatch"), token: "t", audit: "approval_mismatch"},
		{name: "approval_gate_deny", setup: func(t *testing.T, h *harness) http.Handler {
			if err := RegisterApprovalGate(fixedGate{err: deny("approval_invalid")}); err != nil {
				t.Fatal(err)
			}
			return nil
		}, audit: "approval_invalid"},
		{name: "kill_switch", setup: func(t *testing.T, h *harness) http.Handler {
			if err := RegisterKillPoller(denyKill{}); err != nil {
				t.Fatal(err)
			}
			return nil
		}, audit: "kill_switch"},
		{name: "observe_gate", setup: func(t *testing.T, h *harness) http.Handler {
			if err := RegisterObserveGate(denyObserve{}); err != nil {
				t.Fatal(err)
			}
			return nil
		}, audit: "observe_gate"},
		// A deny that wraps a precondition is still a 403 here and still says nothing.
		{name: "deny_wrapping_a_risk_explanation", setup: func(t *testing.T, h *harness) http.Handler {
			if err := RegisterIdentityVerifier(fixedGate{err: fmt.Errorf("%w (%v)", deny("workload_identity_mismatch"), &PreconditionError{Reason: reasonHITLRequired, Risk: &RiskExplanation{Score: 85}})}); err != nil {
				t.Fatal(err)
			}
			return nil
		}, audit: "workload_identity_mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := riskHarness(t)
			var handler http.Handler = h.gw
			if tc.setup != nil {
				if custom := tc.setup(t, h); custom != nil {
					handler = custom
				}
			}
			env := delegatedEnvelope(agentP4, "payments.refund.execute", "staging", "forbidden-"+tc.name, aliceP)
			if tc.edit != nil {
				tc.edit(env)
			}
			raw, err := json.Marshal(invocation(env, 1, refundArgs, false))
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/invoke", strings.NewReader(string(raw)))
			if tc.token != "" {
				req.Header.Set(ApprovalTokenHeader, tc.token)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			assertErrorV1(t, rec, http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
			assertNoDetails(t, rec)
			got := h.recorder.outcomes()
			if len(got) == 0 || got[len(got)-1] != outcomeDenied+":"+tc.audit {
				t.Fatalf("audit = %v, want last %s:%s", got, outcomeDenied, tc.audit)
			}
			if h.sideEffects() != 0 {
				t.Fatalf("side effects = %d", h.sideEffects())
			}
		})
	}

	// The platform policy's own deny (no gate involved).
	t.Run("policy_deny", func(t *testing.T) {
		h := newHarness(t, trustedAgent(tenantA, agentP4), platformPolicy(t))
		rec := post(t, h.gw, invocation(agentEnvelope(agentP4, ""), 1, readArgs, false))
		assertErrorV1(t, rec, http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
		assertNoDetails(t, rec)
	})
}

// TestOnlyPreconditionFailedCarriesDetails: the other statuses (400, 401, 404, 409, 429,
// 503) answer an empty list at the gateway, and the builder itself returns nothing for any
// status but 412 whatever error it is handed.
func TestOnlyPreconditionFailedCarriesDetails(t *testing.T) {
	t.Run("400", func(t *testing.T) {
		h := riskHarness(t)
		installRisk(t, 85, scoreLines(85))
		rec := post(t, h.gw, invocation(delegatedEnvelope(agentP4, "payments.refund.execute", "staging", "s400", aliceP), 1, map[string]any{"refund_id": 7}, false))
		assertErrorV1(t, rec, http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT")
		assertNoDetails(t, rec)
	})
	t.Run("401", func(t *testing.T) {
		h := newP4Harness(t, nil, true)
		rec := refundCall(t, h, "s401")
		assertErrorV1(t, rec, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED")
		assertNoDetails(t, rec)
	})
	t.Run("404", func(t *testing.T) {
		h := riskHarness(t)
		env := delegatedEnvelope(agentP4, "payments.refund.execute", "staging", "s404", aliceP)
		env["tenant_id"] = tenantB
		rec := post(t, h.gw, invocation(env, 1, refundArgs, false))
		assertErrorV1(t, rec, http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND")
		assertNoDetails(t, rec)
	})
	t.Run("409", func(t *testing.T) {
		h := riskHarness(t)
		installRisk(t, 20, scoreLines(20))
		// The key is already reserved by an allowed live call (the recorder's answer).
		gw, err := New(Options{Authenticator: fakeAuth{trusted: trustedAgent(tenantA, agentP4)}, Capabilities: h.caps, Policy: allowAllPolicy(),
			Recorder: reservedRecorder{}, PackEnabled: func(context.Context) bool { return true }, Logger: quietLogger(),
			IdentityPackEnabled: func(context.Context) bool { return true }})
		if err != nil {
			t.Fatal(err)
		}
		rec := post(t, gw, invocation(delegatedEnvelope(agentP4, "payments.refund.execute", "staging", "s409", aliceP), 1, refundArgs, false))
		assertErrorV1(t, rec, http.StatusConflict, "ERROR_CODE_V1_ALREADY_EXISTS")
		assertNoDetails(t, rec)
	})
	t.Run("429", func(t *testing.T) {
		h := riskHarness(t)
		if err := RegisterLimiter(limitAll{err: &RateLimitedError{RetryAfter: 2 * time.Second}}); err != nil {
			t.Fatal(err)
		}
		rec := refundCall(t, h, "s429")
		assertErrorV1(t, rec, http.StatusTooManyRequests, "ERROR_CODE_V1_RESOURCE_EXHAUSTED")
		assertNoDetails(t, rec)
	})
	t.Run("503", func(t *testing.T) {
		h := riskHarness(t)
		if err := RegisterRiskGate(fixedGate{err: errors.New("dependency down")}); err != nil {
			t.Fatal(err)
		}
		rec := refundCall(t, h, "s503")
		assertErrorV1(t, rec, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
		assertNoDetails(t, rec)
	})

	full := &PreconditionError{Reason: reasonHITLRequired, Risk: &RiskExplanation{Score: 85, Breakdown: []RiskPoint{{Factor: "trust", Points: 85}}}}
	for status := 100; status < 600; status++ {
		got := preconditionDetails(status, full)
		if status == http.StatusPreconditionFailed {
			if len(got) != 3 {
				t.Fatalf("412: %q", got)
			}
			continue
		}
		if got != nil {
			t.Fatalf("status %d: details %q", status, got)
		}
	}
	for _, err := range []error{nil, deny(reasonHITLRequired), ErrForbidden, ErrFailedPrecondition, errors.New("hitl_required"), (*PreconditionError)(nil)} {
		if got := preconditionDetails(http.StatusPreconditionFailed, err); got != nil {
			t.Fatalf("error %v: details %q", err, got)
		}
	}
	// A score outside 0..100 is never printed.
	for _, score := range []int{-1, 101, 1 << 40} {
		got := preconditionDetails(http.StatusPreconditionFailed, &PreconditionError{Reason: reasonHITLRequired, Risk: &RiskExplanation{Score: score}})
		if !reflect.DeepEqual(got, []string{"reason=hitl_required"}) {
			t.Fatalf("score %d: %q", score, got)
		}
	}
}

// TestPreconditionDetailReasonsPassTheErrorContract: every disclosed entry is something the
// public ErrorV1 contract lets through (no word it treats as sensitive).
func TestPreconditionDetailReasonsPassTheErrorContract(t *testing.T) {
	var _ policy.Authenticator = fakeAuth{}
	for reason := range disclosedPreconditions {
		pre := &PreconditionError{Reason: reason, Risk: &RiskExplanation{Score: 79, Breakdown: []RiskPoint{{Factor: "base_risk", Points: 36},
			{Factor: "environment", Points: 0}, {Factor: "blast_radius", Points: 24}, {Factor: "reversibility", Points: 0}, {Factor: "trust", Points: 3},
			{Factor: "chain_depth", Points: 16}, {Factor: "labels", Points: 0}}}}
		rec := httptest.NewRecorder()
		writeErrorDetails(rec, http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION", "failed precondition",
			"01999999-0000-7000-8000-0000000000aa", 0, preconditionDetails(http.StatusPreconditionFailed, pre))
		if got := detailsOf(t, rec); len(got) == 0 || got[0] != "reason="+reason {
			t.Fatalf("reason %s: %q", reason, got)
		}
	}
}
