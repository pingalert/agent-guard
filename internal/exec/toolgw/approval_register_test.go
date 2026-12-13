package toolgw

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
)

// unit tests for the HITL ApprovalGate registered through the P4 hooks.

// bandRisk is the inner RiskGate: github.pr.merge lands in the approve band (412
// hitl_required), dataset.write is denied, everything else is allowed.
type bandRisk struct{ calls atomic.Int64 }

func (b *bandRisk) Evaluate(_ context.Context, call Call, _ *platformv1.ActionEnvelopeV1) error {
	b.calls.Add(1)
	switch call.Capability {
	case "github.pr.merge":
		return &PreconditionError{Reason: reasonHITLRequired}
	case "dataset.write":
		return deny(reasonRiskExceeded)
	}
	return nil
}

// oneShot is a fake redeemer: each known token is valid for exactly its binding, once.
type oneShot struct {
	mu       sync.Mutex
	bindings map[string]TokenBinding
	used     map[string]bool
	seen     []TokenBinding
	calls    atomic.Int64
	err      error
	reason   string
}

func (o *oneShot) Redeem(_ context.Context, token string, b TokenBinding) (string, error) {
	o.calls.Add(1)
	o.mu.Lock()
	defer o.mu.Unlock()
	o.seen = append(o.seen, b)
	if o.err != nil {
		return "", o.err
	}
	if o.reason != "" {
		return o.reason, nil
	}
	want, ok := o.bindings[token]
	switch {
	case !ok:
		return "approval_invalid", nil
	case !reflect.DeepEqual(want, b):
		return "approval_mismatch", nil
	case o.used[token]:
		return "approval_reused", nil
	}
	o.used[token] = true
	return "", nil
}

func mergeBinding(t *testing.T) TokenBinding {
	t.Helper()
	args, err := json.Marshal(mergeArgs)
	if err != nil {
		t.Fatal(err)
	}
	return TokenBinding{TenantID: tenantA, PrincipalID: agentP4, ActionID: actionID, Capability: "github.pr.merge", ToolVersion: 1,
		ResourceType: "dataset", ResourceID: resourceID, Environment: "staging", Arguments: args}
}

type approvalRig struct {
	*harness
	risk     *bandRisk
	redeemer *oneShot
	handler  http.Handler
}

func newApprovalRig(t *testing.T) *approvalRig {
	t.Helper()
	h := newP4Harness(t, trustedAgent(tenantA, agentP4), true)
	if err := RegisterDelegationChecker(&countingDelegation{decision: DelegationDecision{Depth: 2}}); err != nil {
		t.Fatal(err)
	}
	rig := &approvalRig{harness: h, risk: &bandRisk{}, redeemer: &oneShot{bindings: map[string]TokenBinding{}, used: map[string]bool{}}}
	if err := InstallApprovalGate(ApprovalGateHook{Risk: rig.risk, Redeem: rig.redeemer.Redeem}); err != nil {
		t.Fatal(err)
	}
	rig.handler = WithApprovalToken(h.gw)
	return rig
}

func (r *approvalRig) invoke(t *testing.T, handler http.Handler, capability, key string, args any, tokens ...string) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(invocation(delegatedEnvelope(agentP4, capability, "staging", key, aliceP), 1, args, false))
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

func lastOutcome(h *harness) string {
	out := h.recorder.outcomes()
	if len(out) == 0 {
		return ""
	}
	return out[len(out)-1]
}

// TestApprovalRegisterUsesP4Hooks (plan command 3): InstallApprovalGate changes gateway
// behavior only through the P4 registrars (RegisterRiskGate wraps the risk gate,
// RegisterApprovalGate installs the approval gate; gateway.go is untouched). In the
// approve band a call without a token is 412 hitl_required with no side effect; a valid
// unused token for exactly this call executes once through the gateway; reuse is 403
// approval_reused and never executes; forged, malformed, duplicated or header-less
// tokens never execute; a risk deny is never overridden by a token; a redeemer failure is
// 503; the token header never reaches anything behind WithApprovalToken.
func TestApprovalRegisterUsesP4Hooks(t *testing.T) {
	for name, hook := range map[string]ApprovalGateHook{
		"nil risk":   {Redeem: (&oneShot{}).Redeem},
		"nil redeem": {Risk: &bandRisk{}},
	} {
		if err := InstallApprovalGate(hook); !errors.Is(err, errNilHook) {
			t.Fatalf("%s: InstallApprovalGate = %v", name, err)
		}
	}
	rig := newApprovalRig(t)
	hooks := currentP4()
	if _, ok := hooks.risk.(hitlRiskGate); !ok {
		t.Fatalf("risk hook is %T, want the HITL wrapper registered via RegisterRiskGate", hooks.risk)
	}
	if _, ok := hooks.approval.(ApprovalGateHook); !ok {
		t.Fatalf("approval hook is %T, want ApprovalGateHook registered via RegisterApprovalGate", hooks.approval)
	}

	// Approve band, no token: 412 hitl_required, audited, nothing executes, no redeem.
	rec := rig.invoke(t, rig.handler, "github.pr.merge", "hitl-unit-1", mergeArgs)
	assertErrorV1(t, rec, 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	// a 412 names its reason in details (precondition_details_test.go covers every
	// cause). The fixed message is unchanged and nothing about the approval itself is said.
	if got := detailsOf(t, rec); !reflect.DeepEqual(got, []string{"reason=hitl_required"}) || strings.Contains(strings.Replace(rec.Body.String(), `"reason_class":"approval_required",`, "", 1), "approval") ||
		!strings.Contains(rec.Body.String(), `"message":"failed precondition"`) {
		t.Fatalf("412 body = %s, want the reason in details and nothing about the approval", rec.Body.String())
	}
	if rig.sideEffects() != 0 || rig.redeemer.calls.Load() != 0 || lastOutcome(rig.harness) != "denied:hitl_required" {
		t.Fatalf("no token: effects=%d redeems=%d audit=%v", rig.sideEffects(), rig.redeemer.calls.Load(), rig.recorder.outcomes())
	}

	// A valid unused token bound to exactly this call executes once, via the gateway.
	rig.redeemer.bindings["hitl1.valid.token"] = mergeBinding(t)
	if rec = rig.invoke(t, rig.handler, "github.pr.merge", "hitl-unit-2", mergeArgs, "hitl1.valid.token"); rec.Code != 200 {
		t.Fatalf("valid token: %d %s", rec.Code, rec.Body.String())
	}
	if rig.sideEffects() != 2 || rig.redeemer.calls.Load() != 1 || !reflect.DeepEqual(rig.redeemer.seen[0], mergeBinding(t)) {
		t.Fatalf("valid token: effects=%d redeems=%d binding=%+v", rig.sideEffects(), rig.redeemer.calls.Load(), rig.redeemer.seen)
	}

	// Reuse of the consumed token: 403 approval_reused, audited, no second execution.
	rec = rig.invoke(t, rig.handler, "github.pr.merge", "hitl-unit-3", mergeArgs, "hitl1.valid.token")
	assertErrorV1(t, rec, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if rig.sideEffects() != 2 || lastOutcome(rig.harness) != "denied:approval_reused" {
		t.Fatalf("reuse executed: effects=%d audit=%v", rig.sideEffects(), rig.recorder.outcomes())
	}

	for name, tc := range map[string]struct {
		tokens []string
		reason string
	}{
		"forged":     {[]string{"hitl1.forged.token"}, "approval_invalid"},
		"duplicated": {[]string{"hitl1.valid.token", "hitl1.valid.token"}, "approval_invalid"},
		"oversized":  {[]string{strings.Repeat("a", maxApprovalTokenBytes+1)}, "approval_invalid"},
		"empty":      {[]string{""}, "approval_invalid"},
	} {
		t.Run(name, func(t *testing.T) {
			before, redeems := rig.sideEffects(), rig.redeemer.calls.Load()
			assertErrorV1(t, rig.invoke(t, rig.handler, "github.pr.merge", "hitl-unit-"+name, mergeArgs, tc.tokens...), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
			if rig.sideEffects() != before || lastOutcome(rig.harness) != "denied:"+tc.reason {
				t.Fatalf("effects %d->%d audit=%v", before, rig.sideEffects(), rig.recorder.outcomes())
			}
			if name != "forged" && rig.redeemer.calls.Load() != redeems {
				t.Fatalf("malformed header reached the redeemer")
			}
		})
	}

	// A token bound to another call (different arguments) is a mismatch.
	rig.redeemer.bindings["hitl1.other.args"] = mergeBinding(t)
	assertErrorV1(t, rig.invoke(t, rig.handler, "github.pr.merge", "hitl-unit-4", map[string]any{"owner": "acme", "repo": "platform", "pull_number": 8}, "hitl1.other.args"), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if lastOutcome(rig.harness) != "denied:approval_mismatch" || rig.sideEffects() != 2 {
		t.Fatalf("mismatch: audit=%v effects=%d", rig.recorder.outcomes(), rig.sideEffects())
	}

	// A token never overrides a risk deny, and is not even redeemed there.
	redeems := rig.redeemer.calls.Load()
	rig.redeemer.bindings["hitl1.for.write"] = mergeBinding(t)
	assertErrorV1(t, rig.invoke(t, rig.handler, "dataset.write", "hitl-unit-5", map[string]any{"dataset": "d"}, "hitl1.for.write"), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if lastOutcome(rig.harness) != "denied:risk_exceeded" || rig.redeemer.calls.Load() != redeems {
		t.Fatalf("risk deny overridden: audit=%v redeems=%d", rig.recorder.outcomes(), rig.redeemer.calls.Load())
	}

	// Without WithApprovalToken in front of the gateway the header is never read: the
	// approve band stays 412 (fail closed).
	rig.redeemer.bindings["hitl1.bare.gateway"] = mergeBinding(t)
	assertErrorV1(t, rig.invoke(t, rig.gw, "github.pr.merge", "hitl-unit-6", mergeArgs, "hitl1.bare.gateway"), 412, "ERROR_CODE_V1_FAILED_PRECONDITION")

	// Allow band: no token needed; a presented token is still verified (403 when invalid).
	if rec = rig.invoke(t, rig.handler, "dataset.read", "hitl-unit-7", readArgs); rec.Code != 200 {
		t.Fatalf("allow band: %d %s", rec.Code, rec.Body.String())
	}
	assertErrorV1(t, rig.invoke(t, rig.handler, "dataset.read", "hitl-unit-8", readArgs, "hitl1.forged.token"), 403, "ERROR_CODE_V1_PERMISSION_DENIED")

	// An unknown redeemer reason is normalized; a redeemer failure is 503.
	effects := rig.sideEffects()
	rig.redeemer.reason = "totally: new reason"
	assertErrorV1(t, rig.invoke(t, rig.handler, "github.pr.merge", "hitl-unit-9", mergeArgs, "hitl1.valid.token"), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if lastOutcome(rig.harness) != "denied:approval_invalid" {
		t.Fatalf("unknown reason audited as %v", rig.recorder.outcomes())
	}
	rig.redeemer.reason, rig.redeemer.err = "", errors.New("valkey down")
	assertErrorV1(t, rig.invoke(t, rig.handler, "github.pr.merge", "hitl-unit-10", mergeArgs, "hitl1.valid.token"), 503, "ERROR_CODE_V1_UNAVAILABLE")
	if rig.sideEffects() != effects {
		t.Fatal("a failed redeem reached execute")
	}
}

// TestApprovalTokenHeaderStripped: WithApprovalToken removes the header before anything
// behind it runs, and a request without the middleware state never authorizes.
func TestApprovalTokenHeaderStripped(t *testing.T) {
	var seen http.Header
	var state *approvalState
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
		state = approvalStateFrom(r.Context())
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/invoke", nil)
	req.Header.Set(ApprovalTokenHeader, "hitl1.secret.value")
	WithApprovalToken(inner).ServeHTTP(httptest.NewRecorder(), req)
	if seen.Get(ApprovalTokenHeader) != "" || state == nil || state.token != "hitl1.secret.value" || !state.present {
		t.Fatalf("header=%q state=%+v", seen.Get(ApprovalTokenHeader), state)
	}
	if approvalStateFrom(context.Background()) != nil {
		t.Fatal("state without the middleware")
	}
	if ApprovalTokenHeader != "X-Ent-Hitl-Capability-Token" {
		t.Fatalf("header name drifted from internal/modules/governance/hitl: %q", ApprovalTokenHeader)
	}
}

// TestApprovalReasonsPassAuditScan: every fixed deny reason the approval gate audits
// passes the P0 secret scanner unchanged (a reason naming a token would be refused).
func TestApprovalReasonsPassAuditScan(t *testing.T) {
	values := map[string]any{}
	for reason := range approvalReasons {
		values[reason] = reason
	}
	if err := audit.ScanSecrets(values); err != nil {
		t.Fatalf("approval reasons trip the audit secret scanner: %v", err)
	}
	for _, want := range []string{"approval_reused", "approval_invalid", "approval_expired", "approval_mismatch"} {
		if !approvalReasons[want] {
			t.Fatalf("reason %s is not recognized", want)
		}
	}
}

// TestApprovalGateAuthorizeFailsClosed: Authorize on its own (whatever registered it)
// refuses an approve-band call without a token with 412 hitl_required, and a malformed
// token with 403, before any redeem.
func TestApprovalGateAuthorizeFailsClosed(t *testing.T) {
	redeemer := &oneShot{bindings: map[string]TokenBinding{}, used: map[string]bool{}}
	hook := ApprovalGateHook{Risk: &bandRisk{}, Redeem: redeemer.Redeem}
	call := Call{TenantID: tenantA, ActionID: actionID, Capability: "github.pr.merge", ToolVersion: 1, Environment: "staging"}
	ctx := context.WithValue(context.Background(), approvalStateKey{}, &approvalState{approveBand: true})
	var precondition *PreconditionError
	if err := hook.Authorize(ctx, call, nil); !errors.As(err, &precondition) || precondition.Reason != reasonHITLRequired {
		t.Fatalf("approve band without token: %v", err)
	}
	ctx = context.WithValue(context.Background(), approvalStateKey{}, &approvalState{present: true, malformed: true, approveBand: true})
	var denied *DeniedError
	if err := hook.Authorize(ctx, call, nil); !errors.As(err, &denied) || denied.Reason != reasonApprovalInvalid || redeemer.calls.Load() != 0 {
		t.Fatalf("malformed token: %v redeems=%d", err, redeemer.calls.Load())
	}
	if err := hook.Authorize(context.Background(), call, nil); err != nil {
		t.Fatalf("no approval slot (allow band, no middleware): %v", err)
	}
}
