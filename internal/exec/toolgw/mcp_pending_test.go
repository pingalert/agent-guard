package toolgw

// a version that pins an upstream MCP definition and is held for classification without an
// approval (Capability.Pending) is refused 409 tool_definition_pending_approval at the capability stage, before any
// later stage and before the executor; a pending version that pins nothing keeps rule (called at the class
// the registry reads, the worst one), and an approved pinned version is called.

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/prometheus/client_golang/prometheus"
)

// pendingHarness is a gateway whose dataset.read version 1 in tenant A pins upstream (none when zero) and is pending
// or not, and whose executor is exec.
func pendingHarness(t *testing.T, exec Executor, upstream UpstreamTool, pending bool) *harness {
	t.Helper()
	trusted := trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW)
	h := newHarness(t, trusted, platformPolicy(t))
	h.caps.add(tenantA, Capability{Name: "dataset.read", ToolVersion: 1, JSONSchema: readSchema, BaseRisk: "low", Reversibility: "reversible",
		Environments: []string{"local", "ci", "staging"}, Upstream: upstream, Pending: pending})
	if err := RegisterExecutor(exec); err != nil {
		t.Fatal(err)
	}
	h.registry = prometheus.NewRegistry() // newHarness's gateway registered on the first one
	gw, err := New(Options{Authenticator: fakeAuth{trusted: trusted}, Capabilities: h.caps, Policy: platformPolicy(t), Recorder: h.recorder,
		PackEnabled: func(context.Context) bool { return true }, Registerer: h.registry, Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	h.gw = gw
	return h
}

// TestPendingPinnedVersionRefused: a pending pinned version is 409 FAILED_PRECONDITION "tool definition pending
// approval" with no decision_id, one denied row tool_definition_pending_approval at the capability stage, the
// definition_pending counter, and nothing sent to the executor; a pending version that pins nothing and an approved
// pinned version are called; the refusal value maps to 409, its reason and its label, and explains nothing.
func TestPendingPinnedVersionRefused(t *testing.T) {
	exec := &upstreamExecutor{}
	h := pendingHarness(t, exec, upstreamRead, true)
	rec := post(t, h.gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false))
	assertErrorV1(t, rec, http.StatusConflict, "ERROR_CODE_V1_FAILED_PRECONDITION")
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["message"] != "tool definition pending approval" {
		t.Fatalf("body = %s, want the message tool definition pending approval", rec.Body.String())
	}
	if _, ok := body["decision_id"]; ok {
		t.Fatalf("a 409 carries a decision_id: %s", rec.Body.String())
	}
	if exec.calls.Load() != 0 {
		t.Fatalf("a pending pinned version reached the executor %d times", exec.calls.Load())
	}
	rows := recordsOf(h)
	if len(rows) != 1 || rows[0].Outcome != outcomeDenied || rows[0].Reason != ReasonDefinitionPending || rows[0].Decision.Stage != StageCapability {
		t.Fatalf("records = %+v, want one denied/%s at %s", rows, ReasonDefinitionPending, StageCapability)
	}
	if got := counterValue(t, h.registry, "toolgw_invocations_total", map[string]string{"result": "definition_pending", "stage": "capability"}); got != 1 {
		t.Fatalf("toolgw_invocations_total{definition_pending, capability} = %v, want 1", got)
	}
	if dry := post(t, h.gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, true)); dry.Code != http.StatusConflict || exec.calls.Load() != 0 {
		t.Fatalf("a dry run of a pending pinned version = %d %s, want 409 (dry runs are refused too)", dry.Code, dry.Body.String())
	}

	unpinned := pendingHarness(t, exec, UpstreamTool{}, true)
	if rec := post(t, unpinned.gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false)); rec.Code != http.StatusOK {
		t.Fatalf("a pending version that pins nothing = %d %s, want 200 (called at the registry's class)", rec.Code, rec.Body.String())
	}
	approved := pendingHarness(t, exec, upstreamRead, false)
	if rec := post(t, approved.gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false)); rec.Code != http.StatusOK {
		t.Fatalf("an approved pinned version = %d %s, want 200", rec.Code, rec.Body.String())
	}
	if got := exec.calls.Load(); got != 2 {
		t.Fatalf("the executor ran %d times, want 2 (the unpinned and the approved version)", got)
	}
	if seen, _ := exec.seen.Load().(Call); seen.Upstream != upstreamRead {
		t.Fatalf("the approved version's call carried upstream %+v, want %+v", seen.Upstream, upstreamRead)
	}

	if status, code, message := statusFor(definitionPending()); status != http.StatusConflict || code != "ERROR_CODE_V1_FAILED_PRECONDITION" ||
		message != "tool definition pending approval" {
		t.Fatalf("statusFor(definitionPending) = %d %s %q", status, code, message)
	}
	if reason := auditedReason(definitionPending()); reason != ReasonDefinitionPending {
		t.Fatalf("auditedReason(definitionPending) = %s", reason)
	}
	if label := resultLabel(definitionPending()); label != "definition_pending" {
		t.Fatalf("resultLabel(definitionPending) = %s", label)
	}
	if why := explainError(http.StatusConflict, definitionPending(), "01999999-0000-7000-8000-0000000000d9", ExplainFull); why != (errorExplanation{}) {
		t.Fatalf("a 409 explains %+v", why)
	}
}
