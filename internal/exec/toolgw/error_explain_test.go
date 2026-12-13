package toolgw

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/guardrail"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/prometheus/client_golang/prometheus"
)

// idRecorder is the fake recorder plus what PostgresRecorder does after a commit: it names the decision row.
type idRecorder struct {
	*fakeRecorder
	mu  sync.Mutex
	ids []string
}

func (r *idRecorder) Record(ctx context.Context, rec AuditRecord) error {
	if err := r.fakeRecorder.Record(ctx, rec); err != nil {
		return err
	}
	r.mu.Lock()
	id := fmt.Sprintf("01999999-0000-7000-8000-%012d", 5000+len(r.ids))
	r.ids = append(r.ids, id)
	r.mu.Unlock()
	recordDecisionID(ctx, id)
	return nil
}

func (r *idRecorder) last() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.ids) == 0 {
		return ""
	}
	return r.ids[len(r.ids)-1]
}

func explainedHarness(t *testing.T, h *harness) (*harness, *idRecorder) {
	t.Helper()
	rec := &idRecorder{fakeRecorder: h.recorder}
	h.gw.recorder = rec
	return h, rec
}

func argsFor(capability string) any {
	switch capability {
	case "github.pr.merge":
		return map[string]any{"owner": "acme", "repo": "platform", "pull_number": 42}
	case "dataset.write":
		return map[string]any{"dataset": "x"}
	}
	return readArgs
}

func bodyOf(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	return body
}

// TestGatewayErrorNamesTheDecisionAndTheClass: each refusal answers with the id of the decision row it
// wrote and the class of the refusal; ParseErrorJSON (through assertErrorV1) accepts the body.
func TestGatewayErrorNamesTheDecisionAndTheClass(t *testing.T) {
	low := platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW
	cases := []struct {
		name, capability, environment, risk string
		setup                               func()
		status                              int
		code, class                         string
		noRow                               bool
	}{
		{"no_capability", "slack.chat.post_message", "staging", "RISK_LEVEL_V1_LOW", nil, 403, "ERROR_CODE_V1_PERMISSION_DENIED", "policy_denied", false},
		{"environment_not_allowed", "dataset.read", "prod-saas", "RISK_LEVEL_V1_LOW", nil, 403, "ERROR_CODE_V1_PERMISSION_DENIED", "environment", false},
		{"policy_risk_high", "github.pr.merge", "staging", "RISK_LEVEL_V1_HIGH", nil, 403, "ERROR_CODE_V1_PERMISSION_DENIED", "policy_denied", false},
		{"approval_required", "dataset.write", "staging", "RISK_LEVEL_V1_MEDIUM", nil, 403, "ERROR_CODE_V1_PERMISSION_DENIED", "approval_required", false},
		{"kill_switch", "dataset.read", "staging", "RISK_LEVEL_V1_LOW", func() { _ = RegisterKillPoller(killAll{}) }, 403, "ERROR_CODE_V1_PERMISSION_DENIED", "kill_engaged", false},
		{"observe_veto", "dataset.read", "staging", "RISK_LEVEL_V1_LOW", func() { _ = RegisterObserveGate(observeDeny{}) }, 403, "ERROR_CODE_V1_PERMISSION_DENIED", "policy_denied", false},
		{"kill_poller_error", "dataset.read", "staging", "RISK_LEVEL_V1_LOW", func() { _ = RegisterKillPoller(killErr{}) }, 503, "ERROR_CODE_V1_UNAVAILABLE", "dependency", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, ids := explainedHarness(t, newHarness(t, trustedUser(tenantA, principalA, low), platformPolicy(t)))
			if tc.setup != nil {
				tc.setup()
			}
			rec := post(t, h.gw, invocation(envelopeDoc(tc.capability, tc.environment, tc.risk), 1, argsFor(tc.capability), false))
			assertErrorV1(t, rec, tc.status, tc.code)
			body := bodyOf(t, rec)
			if body["reason_class"] != tc.class {
				t.Fatalf("reason_class = %v, want %s: %s", body["reason_class"], tc.class, rec.Body.String())
			}
			if tc.noRow {
				if _, ok := body["decision_id"]; ok || ids.last() != "" {
					t.Fatalf("a call refused before any decision row names one: %s", rec.Body.String())
				}
				return
			}
			if ids.last() == "" || body["decision_id"] != ids.last() {
				t.Fatalf("decision_id = %v, want the last committed decision %q: %s", body["decision_id"], ids.last(), rec.Body.String())
			}
			if body["decision_id"] == body["request_id"] {
				t.Fatal("decision_id is the request id")
			}
		})
	}
}

// TestErrorExplanationNeverLeaks: the response says the id, the class and (at safe) the family and nothing
// else about why; no internal reason, no other tenant's id. At none it says the id alone. Neither level sends a
// reason_code.
func TestErrorExplanationNeverLeaks(t *testing.T) {
	low := platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW
	closedAt := map[ExplainLevel]map[string]bool{
		ExplainSafe: {"code": true, "message": true, "request_id": true, "details": true, "decision_id": true, "reason_class": true, "reason_family": true},
		ExplainNone: {"code": true, "message": true, "request_id": true, "details": true, "decision_id": true},
	}
	for _, level := range []ExplainLevel{ExplainSafe, ExplainNone} {
		closed := closedAt[level]
		for _, tc := range []struct {
			name, capability, environment, risk string
			reasons                             []string
			setup                               func()
		}{
			{"no_capability", "slack.chat.post_message", "staging", "RISK_LEVEL_V1_LOW", []string{"no_capability"}, nil},
			{"environment_not_allowed", "dataset.read", "prod-saas", "RISK_LEVEL_V1_LOW", []string{"environment_not_allowed"}, nil},
			{"policy_risk_high", "github.pr.merge", "staging", "RISK_LEVEL_V1_HIGH", []string{"policy_risk_high", "risk_high"}, nil},
			{"kill_switch", "dataset.read", "staging", "RISK_LEVEL_V1_LOW", []string{"kill_switch"}, func() { _ = RegisterKillPoller(killAll{}) }},
		} {
			t.Run(string(level)+"/"+tc.name, func(t *testing.T) {
				h, _ := explainedHarness(t, newHarness(t, trustedUser(tenantA, principalA, low), platformPolicy(t)))
				h.gw.explain = func(string) ExplainLevel { return level }
				if tc.setup != nil {
					tc.setup()
				}
				env := envelopeDoc(tc.capability, tc.environment, tc.risk)
				rec := post(t, h.gw, invocation(env, 1, argsFor(tc.capability), false))
				assertErrorV1(t, rec, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
				for key := range bodyOf(t, rec) {
					if !closed[key] {
						t.Fatalf("unexpected body key %q: %s", key, rec.Body.String())
					}
				}
				raw := rec.Body.String()
				for _, leak := range append(tc.reasons, tenantB, "policy_unmatched", "deny_unclassified", "bundle", "risk_score", "threshold") {
					if strings.Contains(raw, leak) {
						t.Fatalf("response contains %q: %s", leak, raw)
					}
				}
				if len(bodyOf(t, rec)["details"].([]any)) != 0 {
					t.Fatalf("a 403 carries details: %s", raw)
				}
			})
		}
	}
}

// TestNoDecisionFieldsWhereNothingMayBeLearned: a wrong-tenant 404 (which does write a deny row in the caller's own
// tenant), a 400 and a 401 carry no decision_id; the 404 and 400 carry no class either; the 401 carries identity.
func TestNoDecisionFieldsWhereNothingMayBeLearned(t *testing.T) {
	low := platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW
	h, ids := explainedHarness(t, newHarness(t, trustedUser(tenantA, principalA, low), platformPolicy(t)))
	env := envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW")
	env["tenant_id"] = tenantB
	notFound := post(t, h.gw, invocation(env, 1, readArgs, true))
	assertErrorV1(t, notFound, 404, "ERROR_CODE_V1_NOT_FOUND")
	if ids.last() == "" {
		t.Fatal("setup: the wrong-tenant call wrote no decision row, so this case proves nothing")
	}
	bad := post(t, h.gw, []byte(`{"envelope":`))
	assertErrorV1(t, bad, 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
	for name, rec := range map[string]*httptest.ResponseRecorder{"404": notFound, "400": bad} {
		body := bodyOf(t, rec)
		if _, ok := body["decision_id"]; ok {
			t.Fatalf("%s carries decision_id: %s", name, rec.Body.String())
		}
		if _, ok := body["reason_class"]; ok {
			t.Fatalf("%s carries reason_class: %s", name, rec.Body.String())
		}
	}
	denied := newHarness(t, nil, platformPolicy(t))
	unauth := post(t, denied.gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, true))
	assertErrorV1(t, unauth, 401, "ERROR_CODE_V1_UNAUTHENTICATED")
	body := bodyOf(t, unauth)
	if _, ok := body["decision_id"]; ok || body["reason_class"] != "identity" {
		t.Fatalf("401 body = %s, want reason_class identity and no decision_id", unauth.Body.String())
	}
}

// TestNoCommittedDecisionNoID: when the audit store is down the call is a 503 dependency and names no decision.
func TestNoCommittedDecisionNoID(t *testing.T) {
	low := platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW
	h, _ := explainedHarness(t, newHarness(t, trustedUser(tenantA, principalA, low), platformPolicy(t)))
	h.recorder.failAll = true
	rec := post(t, h.gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false))
	assertErrorV1(t, rec, 503, "ERROR_CODE_V1_UNAVAILABLE")
	body := bodyOf(t, rec)
	if _, ok := body["decision_id"]; ok || body["reason_class"] != "dependency" {
		t.Fatalf("503 body = %s, want reason_class dependency and no decision_id", rec.Body.String())
	}
}

// TestReasonClassOf: the table, including the errors that get no class.
func TestReasonClassOf(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		err    error
		want   string
	}{
		{"steer", 412, &SteeredError{Tool: "dataset.read"}, "steered"},
		{"hitl", 412, &PreconditionError{Reason: reasonHITLRequired}, "approval_required"},
		{"step_up", 412, &PreconditionError{Reason: reasonStepUp}, "identity"},
		{"a2a precondition has none", 412, &PreconditionError{Reason: "a2a_hop_invalid"}, ""},
		{"depth has none", 412, &PreconditionError{Reason: "delegation_depth_exceeded"}, ""},
		{"quota", 429, &RateLimitedError{}, "quota"},
		{"dependency", 503, ErrDependency, "dependency"},
		{"kill switch", 403, deny(kill.ReasonKillSwitch), "kill_engaged"},
		{"killed upstream", 403, deny(kill.ReasonKilledUpstream), "kill_engaged"},
		{"version unproven", 403, deny(kill.ReasonVersionUnproven), "kill_engaged"},
		{"suspended peer call", 403, deny("a2a_peer_call_suspended"), "kill_engaged"},
		{"tenant suspended", 403, deny(kill.ReasonTenantSuspended), "tenant_suspended"},
		{"environment", 403, deny("environment_not_allowed"), "environment"},
		{"principal mismatch", 403, deny("principal_mismatch"), "identity"},
		{"workload identity", 403, deny("workload_identity_missing"), "identity"},
		{"approval invalid", 403, deny(reasonApprovalInvalid), "approval_required"},
		{"policy", 403, deny("policy_unmatched"), "policy_denied"},
		{"unclassified", 403, deny(reasonUnclassified), "policy_denied"},
		{"a2a source", 403, deny("a2a_source_inactive"), "policy_denied"},
		{"a plain forbidden has none", 403, ErrForbidden, ""},
		{"not found", 404, ErrNotFound, ""},
		{"invalid", 400, ErrInvalidRequest, ""},
		{"conflict", 409, ErrConflict, ""},
	} {
		if got := reasonClassOf(tc.status, tc.err); got != tc.want {
			t.Errorf("%s: class %q, want %q", tc.name, got, tc.want)
		}
	}
	for _, status := range []int{400, 404, 409, 500} {
		if got := explainError(status, deny(kill.ReasonKillSwitch), "01999999-0000-7000-8000-000000005000", ExplainSafe); got != (errorExplanation{}) {
			t.Errorf("status %d explained as %+v, want nothing", status, got)
		}
	}
	if got := explainError(401, ErrUnauthenticated, "01999999-0000-7000-8000-000000005000", ExplainSafe); got != (errorExplanation{ReasonClass: "identity"}) {
		t.Errorf("401 explained as %+v", got)
	}
}

// TestSteerResponseNamesTheDecision: the 412 of a steer keeps its details and gains the id and the class steered.
func TestSteerResponseNamesTheDecision(t *testing.T) {
	steer := &SteeredError{Tool: "dataset.read", Reason: "use the read tool"}
	rec := httptest.NewRecorder()
	writeSteer(rec, "01999999-0000-7000-8000-0000000000aa", steer, explainError(http.StatusPreconditionFailed, steer, "01999999-0000-7000-8000-000000005001", ExplainSafe))
	if _, err := contracts.ParseErrorJSON(rec.Body.Bytes()); err != nil {
		t.Fatalf("%v: %s", err, rec.Body.String())
	}
	body := bodyOf(t, rec)
	if body["reason_class"] != "steered" || body["decision_id"] != "01999999-0000-7000-8000-000000005001" || len(body["details"].([]any)) == 0 {
		t.Fatalf("steer body = %s", rec.Body.String())
	}
}

// TestRecordDecisionID: the last committed id wins, an empty id is ignored, and no holder is not an error.
func TestRecordDecisionID(t *testing.T) {
	recordDecisionID(context.Background(), "01999999-0000-7000-8000-000000005002") // no holder: no panic
	ctx, holder := withDecisionIDHolder(context.Background())
	recordDecisionID(ctx, "01999999-0000-7000-8000-000000005003")
	recordDecisionID(ctx, "")
	if holder.get() != "01999999-0000-7000-8000-000000005003" {
		t.Fatalf("holder = %q", holder.get())
	}
	recordDecisionID(ctx, "01999999-0000-7000-8000-000000005004")
	if holder.get() != "01999999-0000-7000-8000-000000005004" {
		t.Fatalf("holder = %q, want the last id", holder.get())
	}
}

// TestReasonClassesAreInTheSpec: every class the gateway can answer is in the OpenAPI enum.
func TestReasonClassesAreInTheSpec(t *testing.T) {
	raw, err := os.ReadFile("../../../api/openapi/platform-v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var line string
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "reason_class:") {
			line = l
		}
	}
	for _, class := range []string{classPolicyDenied, classKillEngaged, classQuota, classIdentity, classEnvironment, classApprovalRequired, classSteered, classDependency, classTenantSuspended} {
		if !strings.Contains(line, class) {
			t.Errorf("class %s is not in the ErrorV1.reason_class enum: %s", class, line)
		}
	}
}

// ----: the explain_to_agent level ----------------------------------------------------------------------

// headerAuth authenticates tenant A's user (X-Test-Tenant: A) or tenant B's user (B); anything else is a 401.
type headerAuth struct{}

func (headerAuth) Authenticate(r *http.Request) (*policy.TrustedContext, error) {
	switch r.Header.Get("X-Test-Tenant") {
	case "A":
		return trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), nil
	case "B":
		return trustedUser(tenantB, principalB, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), nil
	}
	return nil, errors.New("no credentials")
}

// explainGateway is the standard harness behind headerAuth, built through New with Options.ExplainToAgent.
func explainGateway(t *testing.T, explain func(string) ExplainLevel) (*harness, *idRecorder) {
	t.Helper()
	h := newHarness(t, nil, platformPolicy(t))
	rec := &idRecorder{fakeRecorder: h.recorder}
	gw, err := New(Options{Authenticator: headerAuth{}, Capabilities: h.caps, Policy: platformPolicy(t), Recorder: rec,
		PackEnabled: func(context.Context) bool { return true }, Registerer: prometheus.NewRegistry(), Logger: quietLogger(), ExplainToAgent: explain})
	if err != nil {
		t.Fatal(err)
	}
	h.gw = gw
	return h, rec
}

// requestAs is a dataset.read call as tenant ("A", "B" or "" for no credentials). It never fails, so a goroutine
// may build one.
func requestAs(tenant, key string) *http.Request {
	env := envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW")
	env["idempotency_key"] = key
	if tenant == "B" {
		env["tenant_id"] = tenantB
		env["principal"] = map[string]any{"id": principalB, "type": "PRINCIPAL_TYPE_V1_USER"}
	}
	raw, _ := json.Marshal(invocation(env, 1, readArgs, false)) // strings, numbers and maps of them always encode
	req := httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/invoke", bytes.NewReader(raw))
	if tenant != "" {
		req.Header.Set("X-Test-Tenant", tenant)
	}
	return req
}

// callAs posts requestAs(tenant, key).
func callAs(t *testing.T, handler http.Handler, tenant, key string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, requestAs(tenant, key))
	return rec
}

// whyOf is the four optional fields of a body, absent ones as "-".
func whyOf(t *testing.T, rec *httptest.ResponseRecorder) map[string]string {
	t.Helper()
	body := bodyOf(t, rec)
	out := map[string]string{}
	for _, key := range []string{"decision_id", "reason_class", "reason_family", "reason_code"} {
		out[key] = "-"
		if v, ok := body[key]; ok {
			s, isString := v.(string)
			if !isString {
				t.Fatalf("%s is not a string: %s", key, rec.Body.String())
			}
			out[key] = s
		}
	}
	return out
}

// TestExplainSafeIsTheDefault (F1): with no ExplainToAgent the level is safe for every tenant: a kill deny names
// its decision, the class kill_engaged and the family killed, and no reason_code; a policy_risk_high deny has a
// class and no family.
func TestExplainSafeIsTheDefault(t *testing.T) {
	low := platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW
	h, ids := explainedHarness(t, newHarness(t, trustedUser(tenantA, principalA, low), platformPolicy(t)))
	for _, tenant := range []string{"", tenantA, tenantB} {
		if got := h.gw.ExplainLevel(tenant); got != ExplainSafe {
			t.Fatalf("ExplainLevel(%q) = %q, want safe", tenant, got)
		}
	}
	risky := post(t, h.gw, invocation(envelopeDoc("github.pr.merge", "staging", "RISK_LEVEL_V1_HIGH"), 1, argsFor("github.pr.merge"), false))
	assertErrorV1(t, risky, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if got := whyOf(t, risky); got["reason_class"] != "policy_denied" || got["reason_family"] != "-" || got["reason_code"] != "-" || got["decision_id"] != ids.last() {
		t.Fatalf("policy_risk_high body = %s", risky.Body.String())
	}
	if err := RegisterKillPoller(killAll{}); err != nil {
		t.Fatal(err)
	}
	killed := post(t, h.gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false))
	assertErrorV1(t, killed, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	want := map[string]string{"decision_id": ids.last(), "reason_class": "kill_engaged", "reason_family": "killed", "reason_code": "-"}
	if got := whyOf(t, killed); !reflect.DeepEqual(got, want) || ids.last() == "" {
		t.Fatalf("kill body = %s, want %v", killed.Body.String(), want)
	}
}

// TestReasonFamilyOf (F2): every member of the family table, and the refusals that have no family.
func TestReasonFamilyOf(t *testing.T) {
	cases := []struct {
		name   string
		status int
		err    error
		want   string
	}{
		{"prompt injection", 403, deny("policy_" + policy.ReasonPromptInjection), "injection_suspected"},
		{"instruction authority", 403, deny("policy_" + policy.ReasonInstructionAuthorityViolated), "injection_suspected"},
		{"task misaligned", 403, deny("policy_" + policy.ReasonTaskMisaligned), "off_task"},
		{"peer invalid", 403, deny("a2a_peer_invalid"), "peer_chain_invalid"},
		{"peer mismatch", 403, deny("a2a_peer_mismatch"), "peer_chain_invalid"},
		{"peer unknown", 403, deny("a2a_peer_unknown"), "peer_chain_invalid"},
		{"peer call missing", 403, deny("a2a_peer_call_missing"), "peer_chain_invalid"},
		{"peer call inactive", 403, deny("a2a_peer_call_inactive"), "peer_chain_invalid"},
		{"trust tier", 403, deny("a2a_trust_tier"), "peer_chain_invalid"},
		{"source inactive", 403, deny("a2a_source_inactive"), "peer_chain_invalid"},
		{"a2a depth", 412, &PreconditionError{Reason: "a2a_depth_exceeded"}, "peer_chain_invalid"},
		{"quota", 429, &RateLimitedError{RetryAfter: time.Second}, "budget"},
		{"bare 429", 429, ErrRateLimited, "budget"},
		{"kill switch", 403, deny(kill.ReasonKillSwitch), "killed"},
		{"killed upstream", 403, deny(kill.ReasonKilledUpstream), "killed"},
		{"version unproven", 403, deny(kill.ReasonVersionUnproven), "killed"},
		{"suspended peer call", 403, deny("a2a_peer_call_suspended"), "killed"},
		{"suspended source", 403, deny("a2a_source_suspended"), "killed"},
		// No family.
		{"policy risk high", 403, deny("policy_risk_high"), ""},
		{"no capability", 403, deny("no_capability"), ""},
		{"injection model unavailable", 403, deny("policy_" + policy.ReasonInjectionModelUnavailable), ""},
		{"injection hold", 403, deny("approval_required"), ""},
		{"hitl", 412, &PreconditionError{Reason: reasonHITLRequired}, ""},
		{"a2a requires identity", 412, &PreconditionError{Reason: "a2a_requires_identity"}, ""},
		{"environment", 403, deny("environment_not_allowed"), ""},
		{"steer", 412, &SteeredError{Tool: "dataset.read"}, ""},
		{"dependency", 503, ErrDependency, ""},
		{"unclassified", 403, ErrForbidden, ""},
		{"a 412 member as a 403", 403, deny("a2a_depth_exceeded"), ""},
		{"a 403 member as a 412", 412, &PreconditionError{Reason: "a2a_trust_tier"}, ""},
		{"not found", 404, ErrNotFound, ""},
		{"unauthenticated", 401, ErrUnauthenticated, ""},
	}
	for _, tc := range cases {
		if got := reasonFamilyOf(tc.status, tc.err); got != tc.want {
			t.Errorf("%s: family %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestExplainNoneSaysNothingWhy (F3): at none a 401, 403 (kill, policy), 412 hitl, steer, 429 and 503 carry no
// class, family or code; decision_id and details are what safe would send.
func TestExplainNoneSaysNothingWhy(t *testing.T) {
	const id = "01999999-0000-7000-8000-000000005010"
	steer := &SteeredError{Tool: "dataset.read", Reason: "use the read tool"}
	hitl := &PreconditionError{Reason: reasonHITLRequired, Risk: &RiskExplanation{Score: 85}}
	for _, tc := range []struct {
		name   string
		status int
		err    error
	}{
		{"401", 401, ErrUnauthenticated}, {"kill", 403, deny(kill.ReasonKillSwitch)}, {"policy", 403, deny("policy_" + policy.ReasonPromptInjection)},
		{"hitl", 412, hitl}, {"steer", 412, steer}, {"429", 429, &RateLimitedError{RetryAfter: time.Second}}, {"503", 503, ErrDependency},
	} {
		none, safe := explainError(tc.status, tc.err, id, ExplainNone), explainError(tc.status, tc.err, id, ExplainSafe)
		if none.ReasonClass != "" || none.ReasonFamily != "" || none.ReasonCode != "" || none.DecisionID != safe.DecisionID {
			t.Errorf("%s at none = %+v (safe %+v)", tc.name, none, safe)
		}
		// The written bodies: the same details, the same decision_id.
		bodies := map[ExplainLevel]map[string]any{}
		for level, why := range map[ExplainLevel]errorExplanation{ExplainNone: none, ExplainSafe: safe} {
			rec := httptest.NewRecorder()
			if errors.As(tc.err, new(*SteeredError)) {
				writeSteer(rec, "01999999-0000-7000-8000-0000000000aa", steer, why)
			} else {
				writeErrorExplained(rec, tc.status, "ERROR_CODE_V1_FAILED_PRECONDITION", "x", "01999999-0000-7000-8000-0000000000aa", 0, preconditionDetails(tc.status, tc.err), why)
			}
			bodies[level] = bodyOf(t, rec)
		}
		if !reflect.DeepEqual(bodies[ExplainNone]["details"], bodies[ExplainSafe]["details"]) || bodies[ExplainNone]["decision_id"] != bodies[ExplainSafe]["decision_id"] {
			t.Errorf("%s: none %v, safe %v", tc.name, bodies[ExplainNone], bodies[ExplainSafe])
		}
		for _, key := range []string{"reason_class", "reason_family", "reason_code"} {
			if _, ok := bodies[ExplainNone][key]; ok {
				t.Errorf("%s at none carries %s: %v", tc.name, key, bodies[ExplainNone])
			}
		}
	}
	// Through the gateway: a 401, a kill deny, a policy deny, a 503 and a 429 at none.
	none := func(string) ExplainLevel { return ExplainNone }
	h, ids := explainGateway(t, none)
	for name, rec := range map[string]*httptest.ResponseRecorder{"401": callAs(t, h.gw, "", "none-401")} {
		if got := whyOf(t, rec); rec.Code != 401 || got["reason_class"] != "-" || got["decision_id"] != "-" {
			t.Fatalf("%s at none = %d %s", name, rec.Code, rec.Body.String())
		}
	}
	if err := RegisterKillPoller(killAll{}); err != nil {
		t.Fatal(err)
	}
	killed := callAs(t, h.gw, "A", "none-kill")
	assertErrorV1(t, killed, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if got := whyOf(t, killed); got["decision_id"] != ids.last() || got["reason_class"] != "-" || got["reason_family"] != "-" || got["reason_code"] != "-" {
		t.Fatalf("kill at none = %s", killed.Body.String())
	}
	if err := RegisterKillPoller(killErr{}); err != nil {
		t.Fatal(err)
	}
	unavailable := callAs(t, h.gw, "A", "none-503")
	assertErrorV1(t, unavailable, 503, "ERROR_CODE_V1_UNAVAILABLE")
	if got := whyOf(t, unavailable); got["reason_class"] != "-" || got["decision_id"] != "-" {
		t.Fatalf("503 at none = %s", unavailable.Body.String())
	}
	if err := RegisterLimiter(limitAll{err: &RateLimitedError{RetryAfter: time.Second}}); err != nil {
		t.Fatal(err)
	}
	limited := callAs(t, h.gw, "A", "none-429")
	assertErrorV1(t, limited, 429, "ERROR_CODE_V1_RESOURCE_EXHAUSTED")
	if got := whyOf(t, limited); got["reason_class"] != "-" || got["reason_family"] != "-" || got["reason_code"] != "-" {
		t.Fatalf("429 at none = %s", limited.Body.String())
	}
}

// gatewayReasonCodesWant is the reason code set's gateway half, rebuilt from the code (R1 of the review round 2):
// every 403 or non-steer 412 reason a gateway gate records, without deny_unclassified, risk_map_error and
// verdict_key_expired. workload_identity_mismatch, delegation_capability_not_granted and taint_invalid are not in
// it: no gateway code records them.
var gatewayReasonCodesWant = []string{
	"policy_deny", "approval_required",
	"principal_mismatch", "tenant_mismatch",
	"workload_identity_not_configured", "workload_identity_missing", "workload_identity_tenant_mismatch", "workload_identity_principal_mismatch",
	"workload_identity_malformed", "workload_identity_static_key", "workload_identity_expired", "workload_identity_not_yet_valid",
	"workload_identity_wrong_trust_domain", "workload_identity_wrong_path", "workload_identity_bad_signature", "workload_identity_audience",
	"workload_identity_long_lived", "workload_identity_missing_issuer", "workload_identity_wrong_issuer", "workload_identity_cross_tenant",
	"workload_identity_invalid",
	"no_capability", "environment_not_allowed", "schema_unusable",
	"kill_switch", "killed_upstream", "version_unproven", "tenant_suspended",
	"run_taint_lost", "run_binding_required", "taint_flow_denied",
	"policy_version_invalid", "policy_version_rewound", "policy_template_unavailable",
	"delegation_missing", "delegation_revoked", "delegation_expired", "delegation_not_yet_valid", "delegation_capability",
	"delegation_environment", "delegation_chain_invalid", "delegation_depth_exceeded",
	"risk_exceeded", "hitl_required", "step_up_required",
	"approval_invalid", "approval_reused", "approval_expired", "approval_mismatch",
	"autonomy_denied", "autonomy_label_required", "autonomy_policy_error", "autonomy_input_invalid", "autonomy_disabled",
	"autonomy_pack_unknown", "maker_checker_required",
	"a2a_peer_invalid", "a2a_peer_mismatch", "a2a_peer_unknown", "a2a_peer_call_missing", "a2a_peer_call_inactive", "a2a_trust_tier",
	"a2a_source_inactive", "a2a_depth_exceeded", "a2a_peer_call_suspended", "a2a_source_suspended", "a2a_requires_identity",
	"bundle_unsigned", "bundle_signature_invalid", "bundle_malformed", "bundle_tenant_mismatch", "bundle_not_entitled", "bundle_stale",
	"bundle_not_yet_valid", "bundle_missing", "bundle_validity_too_long", "bundle_rollback",
	"bundle_digest_mismatch", "bundle_archive_invalid", "bundle_policy_missing", "bundle_policy_invalid", "bundle_policy_denied",
	"observe_gate",
	"guardrail_unavailable",
}

// policyReasonNames are the policy allowlist's reasons (internal/shared/policy allowedReasons), named here so the
// test sees each of them; PublicReason decides which are in the set.
var policyReasonNames = []string{"capability_allowed", "risk_high", "risk_medium", "unmatched", "unknown_outcome", "evaluator_error",
	"bundle_missing", "invalid_input", "input_not_authorization_subset", "secret_in_input", "sanitized", policy.ReasonSteer,
	policy.ReasonSteerTargetNotAllowed, policy.ReasonSteerInvalid, "egress_after_sensitive_read", "egress_without_history",
	policy.ReasonPromptInjection, policy.ReasonInstructionAuthorityViolated, policy.ReasonInstructionAuthorityNotCheckable,
	policy.ReasonTaskMisaligned, policy.ReasonInstructionSourceMissing, policy.ReasonInjectionModelUnavailable}

var reasonCodeGrammar = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
var hexRunRule = regexp.MustCompile(`[0-9a-f]{16,}`)

// TestExplainFullNamesTheAuditedReason (F5, R1): at full a 403 names the reason the decision row recorded and a
// non-steer 412 its precondition reason, each only from the closed reason code set; a 401, 429, 503 and a steer
// name none, nor does a reason outside the set; every member passes the grammar, SafeErrorDetail and the client's
// hex-run rule, and the client accepts it.
func TestExplainFullNamesTheAuditedReason(t *testing.T) {
	low := platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW
	full := func(string) ExplainLevel { return ExplainFull }
	for _, tc := range []struct {
		name, capability, environment, risk, reason string
		setup                                       func()
	}{
		{"no_capability", "slack.chat.post_message", "staging", "RISK_LEVEL_V1_LOW", "no_capability", nil},
		{"environment", "dataset.read", "prod-saas", "RISK_LEVEL_V1_LOW", "environment_not_allowed", nil},
		{"policy", "github.pr.merge", "staging", "RISK_LEVEL_V1_HIGH", "policy_risk_high", nil},
		{"kill", "dataset.read", "staging", "RISK_LEVEL_V1_LOW", "kill_switch", func() { _ = RegisterKillPoller(killAll{}) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := explainedHarness(t, newHarness(t, trustedUser(tenantA, principalA, low), platformPolicy(t)))
			h.gw.explain = full
			if tc.setup != nil {
				tc.setup()
			}
			rec := post(t, h.gw, invocation(envelopeDoc(tc.capability, tc.environment, tc.risk), 1, argsFor(tc.capability), false))
			assertErrorV1(t, rec, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
			recorded := h.recorder.records[len(h.recorder.records)-1].Reason
			if got := whyOf(t, rec)["reason_code"]; got != recorded || got != tc.reason {
				t.Fatalf("reason_code = %q, recorded %q, want %q: %s", got, recorded, tc.reason, rec.Body.String())
			}
		})
	}
	t.Run("a2a", func(t *testing.T) {
		h := newP6Harness(t, trustedAgent(tenantA, agentBP6), true)
		h.gw.explain = full
		if err := RegisterPeerCallGuard(&spyGuard{err: deny("a2a_trust_tier")}); err != nil {
			t.Fatal(err)
		}
		rec := post(t, h.gw, invocation(peerEnvelope(agentBP6, "github.pr.merge", "prod-saas", "full-a2a", peerIDP6, aliceP, agentAP6), 1, mergeArgs, false))
		assertErrorV1(t, rec, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		recorded := h.recorder.records[len(h.recorder.records)-1].Reason
		if got := whyOf(t, rec)["reason_code"]; got != recorded || got != "a2a_trust_tier" {
			t.Fatalf("reason_code = %q, recorded %q: %s", got, recorded, rec.Body.String())
		}
	})
	// the guardrail's fail-closed deny is named at full.
	t.Run("guardrail", func(t *testing.T) {
		h, _ := explainedHarness(t, newHarness(t, trustedUser(tenantA, principalA, low), platformPolicy(t)))
		h.gw.explain = full
		h.gw.guardrail = newKindGuardrail(func(context.Context, guardrail.Kind, []string) (guardrail.Result, error) {
			return guardrail.Result{}, errors.New("provider down")
		})
		body := invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false)
		body["segments"] = []any{map[string]any{"origin": "web", "text": "The quarterly report is attached."}}
		rec := post(t, h.gw, body)
		assertErrorV1(t, rec, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		recorded := h.recorder.records[len(h.recorder.records)-1].Reason
		if got := whyOf(t, rec)["reason_code"]; got != recorded || got != "guardrail_unavailable" {
			t.Fatalf("reason_code = %q, recorded %q: %s", got, recorded, rec.Body.String())
		}
	})
	// The unit table at full.
	const id = "01999999-0000-7000-8000-000000005020"
	for _, tc := range []struct {
		name   string
		status int
		err    error
		want   string
	}{
		{"hitl", 412, &PreconditionError{Reason: reasonHITLRequired, Risk: &RiskExplanation{Score: 85}}, "hitl_required"},
		{"step up", 412, &PreconditionError{Reason: reasonStepUp}, "step_up_required"},
		{"a2a depth", 412, &PreconditionError{Reason: "a2a_depth_exceeded"}, "a2a_depth_exceeded"},
		{"approval expired", 403, deny("approval_expired"), "approval_expired"},
		{"approval mismatch", 403, deny("approval_mismatch"), "approval_mismatch"},
		{"workload identity", 403, deny("workload_identity_expired"), "workload_identity_expired"},
		{"injection", 403, deny("policy_" + policy.ReasonPromptInjection), "policy_prompt_injection"},
		{"steer invalid", 403, deny("policy_steer_invalid"), "policy_steer_invalid"},
		{"401", 401, ErrUnauthenticated, ""},
		{"429", 429, &RateLimitedError{RetryAfter: time.Second}, ""},
		{"503", 503, ErrDependency, ""},
		{"steer", 412, &SteeredError{Tool: "dataset.read"}, ""},
		{"sanitized", 403, deny("policy_sanitized"), ""},
		{"not an authorization subset", 403, deny("policy_input_not_authorization_subset"), ""},
		{"secret in input", 403, deny("policy_secret_in_input"), ""},
		{"unclassified", 403, deny(reasonUnclassified), ""},
		{"a plain forbidden", 403, ErrForbidden, ""},
		{"risk map error", 403, deny("risk_map_error"), ""},
		{"verdict key expired", 403, deny("verdict_key_expired"), ""},
		{"a 32-hex reason", 403, deny("a" + strings.Repeat("0123456789abcdef", 2)), ""},
		{"a made-up policy reason", 403, deny("policy_threshold_91"), ""},
		{"no longer in the set", 403, deny("workload_identity_mismatch"), ""},
		{"never in the set", 403, deny("delegation_capability_not_granted"), ""},
		{"taint invalid", 403, deny("taint_invalid"), ""},
		{"a 412 outside the set", 412, &PreconditionError{Reason: "policy_threshold_91"}, ""},
		{"404", 404, tenantMismatchError{}, ""},
	} {
		got := explainError(tc.status, tc.err, id, ExplainFull)
		if got.ReasonCode != tc.want {
			t.Errorf("%s: reason_code %q, want %q", tc.name, got.ReasonCode, tc.want)
		}
		if safe := explainError(tc.status, tc.err, id, ExplainSafe); safe.ReasonCode != "" {
			t.Errorf("%s: a code at safe: %+v", tc.name, safe)
		}
	}
	// The gateway half of the set is exactly the rebuilt list.
	var members []string
	for code := range gatewayReasonCodes {
		members = append(members, code)
	}
	slices.Sort(members)
	want := slices.Clone(gatewayReasonCodesWant)
	slices.Sort(want)
	if !slices.Equal(members, want) {
		t.Fatalf("gateway reason codes = %v\nwant %v", members, want)
	}
	// Every member: named at full as a 403 (and as a 412), and safe on the wire.
	set := slices.Clone(gatewayReasonCodesWant)
	for _, reason := range policyReasonNames {
		code := "policy_" + reason
		got := reasonCodeOf(403, deny(code))
		if policy.PublicReason(reason) != (got == code) || (got != "" && got != code) {
			t.Errorf("policy reason %s: code %q (public %v)", reason, got, policy.PublicReason(reason))
		}
		if got != "" {
			set = append(set, got)
		}
	}
	for _, code := range set {
		if got := reasonCodeOf(403, deny(code)); got != code {
			t.Errorf("member %s as a 403: %q", code, got)
		}
		if got := reasonCodeOf(412, &PreconditionError{Reason: code}); got != code {
			t.Errorf("member %s as a 412: %q", code, got)
		}
		if !reasonCodeGrammar.MatchString(code) || !contracts.SafeErrorDetail(code) || hexRunRule.MatchString(code) {
			t.Errorf("member %s fails the grammar, SafeErrorDetail or the hex-run rule", code)
		}
		rec := httptest.NewRecorder()
		writeErrorExplained(rec, 403, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied", "01999999-0000-7000-8000-0000000000aa", 0, nil,
			errorExplanation{DecisionID: id, ReasonClass: classPolicyDenied, ReasonCode: code})
		if _, err := contracts.ParseErrorJSON(rec.Body.Bytes()); err != nil {
			t.Errorf("member %s refused by the client: %v", code, err)
		}
	}
}

// TestExplainLevelIsTheCallersTenant (F6): the level is the authenticated caller's tenant's: tenant A set to none
// says nothing why, tenant B (the default) gets the class and family; a 401 has no tenant and gets
// ExplainToAgent(""); a function that answers something other than the three levels is applied as none.
func TestExplainLevelIsTheCallersTenant(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	h, _ := explainGateway(t, func(tenant string) ExplainLevel {
		mu.Lock()
		asked = append(asked, tenant)
		mu.Unlock()
		switch tenant {
		case tenantA, "":
			return ExplainNone
		}
		return ExplainSafe
	})
	if err := RegisterKillPoller(killAll{}); err != nil {
		t.Fatal(err)
	}
	a, b := callAs(t, h.gw, "A", "tenant-a"), callAs(t, h.gw, "B", "tenant-b")
	assertErrorV1(t, a, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	assertErrorV1(t, b, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if got := whyOf(t, a); got["reason_class"] != "-" || got["reason_family"] != "-" || got["decision_id"] == "-" {
		t.Fatalf("tenant A (none) = %s", a.Body.String())
	}
	if got := whyOf(t, b); got["reason_class"] != "kill_engaged" || got["reason_family"] != "killed" || got["reason_code"] != "-" {
		t.Fatalf("tenant B (safe) = %s", b.Body.String())
	}
	unauth := callAs(t, h.gw, "", "no-tenant")
	assertErrorV1(t, unauth, 401, "ERROR_CODE_V1_UNAUTHENTICATED")
	if got := whyOf(t, unauth); got["reason_class"] != "-" {
		t.Fatalf("401 = %s, want ExplainToAgent(\"\") (none) applied", unauth.Body.String())
	}
	mu.Lock()
	if !slices.Equal(asked, []string{tenantA, tenantB, ""}) {
		t.Fatalf("ExplainToAgent asked for %q, want tenant A, tenant B, then the deployment default", asked)
	}
	mu.Unlock()

	verbose, _ := explainGateway(t, func(string) ExplainLevel { return "verbose" })
	if err := RegisterKillPoller(killAll{}); err != nil {
		t.Fatal(err)
	}
	if got := verbose.gw.ExplainLevel(tenantA); got != ExplainNone {
		t.Fatalf("an unknown level is applied as %q, want none", got)
	}
	rec := callAs(t, verbose.gw, "A", "verbose")
	assertErrorV1(t, rec, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if got := whyOf(t, rec); got["reason_class"] != "-" || got["reason_family"] != "-" || got["reason_code"] != "-" {
		t.Fatalf("unknown level body = %s", rec.Body.String())
	}
	for _, raw := range []string{"none", "safe", "full"} {
		if level, ok := ParseExplainLevel(raw); !ok || string(level) != raw {
			t.Fatalf("ParseExplainLevel(%q) = %q %v", raw, level, ok)
		}
	}
	for _, raw := range []string{"", "Safe", "FULL", " none", "verbose"} {
		if _, ok := ParseExplainLevel(raw); ok {
			t.Fatalf("ParseExplainLevel(%q) accepted", raw)
		}
	}
}

// blockingKill holds tenant A's call in the kill stage (after invoke has stored A's tenant) until released, then
// refuses every call: the per-call test's deterministic interleaving.
type blockingKill struct {
	entered, release chan struct{}
	once             sync.Once
}

func (b *blockingKill) Denied(_ context.Context, call Call) (bool, error) {
	if call.TenantID == tenantA {
		b.once.Do(func() { close(b.entered) })
		<-b.release
	}
	return true, nil
}

// TestExplainLevelIsPerCall (F6b, R2): the tenant holder is one per request. Tenant A (none) is held in the kill
// stage after its tenant was stored; tenant B (full) runs to completion meanwhile; A, released, still answers at
// its own level. Two sequential peer-call denies write two rows, each with its own list.
func TestExplainLevelIsPerCall(t *testing.T) {
	h, _ := explainGateway(t, func(tenant string) ExplainLevel {
		if tenant == tenantA {
			return ExplainNone
		}
		return ExplainFull
	})
	gate := &blockingKill{entered: make(chan struct{}), release: make(chan struct{})}
	if err := RegisterKillPoller(gate); err != nil {
		t.Fatal(err)
	}
	a := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.gw.ServeHTTP(a, requestAs("A", "per-call-a"))
	}()
	select {
	case <-gate.entered:
	case <-time.After(30 * time.Second):
		close(gate.release)
		t.Fatal("tenant A's call never reached the kill stage")
	}
	b := callAs(t, h.gw, "B", "per-call-b")
	close(gate.release)
	<-done
	assertErrorV1(t, b, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if got := whyOf(t, b); got["reason_class"] != "kill_engaged" || got["reason_family"] != "killed" || got["reason_code"] != "kill_switch" {
		t.Fatalf("tenant B (full) = %s", b.Body.String())
	}
	assertErrorV1(t, a, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if got := whyOf(t, a); got["reason_class"] != "-" || got["reason_family"] != "-" || got["reason_code"] != "-" || got["decision_id"] == "-" {
		t.Fatalf("tenant A (none), answered after B = %s", a.Body.String())
	}

	// Two sequential peer-call denies: each row has its own list.
	p6 := newP6Harness(t, trustedAgent(tenantA, agentBP6), true)
	resolver := newMemPeerCalls()
	if err := RegisterPeerCallGuard(SharedPeerCallGuard{Resolver: resolver, Now: fixedNow}); err != nil {
		t.Fatal(err)
	}
	const unknownPeer = "01999999-0000-7000-8000-00000000c6ff"
	first := post(t, p6.gw, invocation(peerEnvelope(agentBP6, "github.pr.merge", "prod-saas", "per-call-1", unknownPeer, aliceP, agentAP6), 1, mergeArgs, false))
	assertErrorV1(t, first, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	resolver.grant(tenantA, grantP6, DelegationRecord{State: "active", NotBefore: p6Clock.Add(-time.Hour), ExpiresAt: p6Clock})
	second := post(t, p6.gw, invocation(peerEnvelope(agentBP6, "github.pr.merge", "prod-saas", "per-call-2", peerIDP6, aliceP, agentAP6), 1, mergeArgs, false))
	assertErrorV1(t, second, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	records := p6.recorder.records
	if len(records) != 2 {
		t.Fatalf("rows = %d, want 2", len(records))
	}
	wantFirst := []decisionlog.ChainLink{{Position: 0, Kind: "root", ID: aliceP, Result: "ok"}, {Position: 1, Kind: "agent", ID: agentAP6, Result: "ok"},
		{Position: 2, Kind: "peer_call", ID: unknownPeer, Result: "unknown"}}
	wantSecond := []decisionlog.ChainLink{{Position: 0, Kind: "root", ID: aliceP, Result: "ok"}, {Position: 1, Kind: "agent", ID: agentAP6, Result: "ok"},
		{Position: 2, Kind: "peer_call", ID: peerIDP6, Result: "ok"}, {Position: 3, Kind: "delegation", ID: grantP6, Result: "expired"}}
	if !reflect.DeepEqual(records[0].Decision.ChainDiagnostics, wantFirst) || !reflect.DeepEqual(records[1].Decision.ChainDiagnostics, wantSecond) {
		t.Fatalf("rows' lists:\n%+v\n%+v", records[0].Decision.ChainDiagnostics, records[1].Decision.ChainDiagnostics)
	}
}

// TestExplainNothingWhereNothingMayBeLearned (F7): at every level a wrong-tenant 404 (which writes a deny row) and
// a 400 carry none of the four fields.
func TestExplainNothingWhereNothingMayBeLearned(t *testing.T) {
	for _, level := range []ExplainLevel{ExplainNone, ExplainSafe, ExplainFull} {
		h, ids := explainGateway(t, func(string) ExplainLevel { return level })
		env := envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW")
		env["tenant_id"] = tenantB
		raw, err := json.Marshal(invocation(env, 1, readArgs, true))
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/invoke", bytes.NewReader(raw))
		req.Header.Set("X-Test-Tenant", "A")
		notFound := httptest.NewRecorder()
		h.gw.ServeHTTP(notFound, req)
		assertErrorV1(t, notFound, 404, "ERROR_CODE_V1_NOT_FOUND")
		if ids.last() == "" {
			t.Fatal("setup: the wrong-tenant call wrote no decision row, so this case proves nothing")
		}
		bad := httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/invoke", strings.NewReader(`{"envelope":`))
		bad.Header.Set("X-Test-Tenant", "A")
		invalid := httptest.NewRecorder()
		h.gw.ServeHTTP(invalid, bad)
		assertErrorV1(t, invalid, 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
		for name, rec := range map[string]*httptest.ResponseRecorder{"404": notFound, "400": invalid} {
			for key, value := range whyOf(t, rec) {
				if value != "-" {
					t.Fatalf("%s at %s carries %s: %s", name, level, key, rec.Body.String())
				}
			}
		}
	}
}

// TestReasonFamiliesAreInTheSpec (F11): the gateway's families are exactly the ErrorV1.reason_family enum, and the
// client accepts each.
func TestReasonFamiliesAreInTheSpec(t *testing.T) {
	raw, err := os.ReadFile("../../../api/openapi/platform-v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var enum []string
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "reason_family:") {
			start, end := strings.Index(l, "enum: ["), strings.Index(l, "]")
			if start < 0 || end < start {
				t.Fatalf("reason_family has no enum: %s", l)
			}
			for _, v := range strings.Split(l[start+len("enum: ["):end], ",") {
				enum = append(enum, strings.TrimSpace(v))
			}
		}
	}
	got := reasonFamilies()
	slices.Sort(enum)
	if !slices.Equal(got, enum) || len(got) != 5 {
		t.Fatalf("gateway families %v, ErrorV1.reason_family enum %v", got, enum)
	}
	for _, family := range got {
		rec := httptest.NewRecorder()
		writeErrorExplained(rec, 403, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied", "01999999-0000-7000-8000-0000000000aa", 0, nil,
			errorExplanation{DecisionID: "01999999-0000-7000-8000-000000005030", ReasonClass: classPolicyDenied, ReasonFamily: family})
		if _, err := contracts.ParseErrorJSON(rec.Body.Bytes()); err != nil {
			t.Errorf("family %s refused by the client: %v", family, err)
		}
	}
}
