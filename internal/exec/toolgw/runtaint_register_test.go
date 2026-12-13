package toolgw

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/taint"

	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/protobuf/proto"
)

// unit tests: the run-taint stage on the in-memory harness. The real Lua script and the
// gateway end to end on Valkey are runtaint_integration_test.go.

// fakeRunReader answers a fixed run taint (or error) and records every read as tenant/run.
type fakeRunReader struct {
	mu    sync.Mutex
	taint taint.Taint
	err   error
	reads []string
}

func (f *fakeRunReader) Get(_ context.Context, tenantID, runID string) (taint.Taint, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads = append(f.reads, tenantID+"/"+runID)
	return f.taint, f.err
}

func (f *fakeRunReader) calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.reads)
}

// installRunTaintForTest installs hook for this test only.
func installRunTaintForTest(t *testing.T, hook RunTaintHook) {
	t.Helper()
	if err := InstallRunTaint(hook); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		runTaintRegistry.Lock()
		runTaintRegistry.hook = nil
		runTaintRegistry.Unlock()
	})
}

func trustedService(tenant, principal string) *policy.TrustedContext {
	return &policy.TrustedContext{TenantID: tenant, PrincipalID: principal, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE, RiskLevel: platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW}
}

// runTaintCall is a dataset.read of historyAgent with the team label, the given labels (no run
// unless they name one) and its own idempotency key.
func runTaintCall(key string, labels map[string]any, dryRun bool) map[string]any {
	env := agentEnvelope(historyAgent, "")
	all := map[string]any{"team": "support"}
	for k, v := range labels {
		all[k] = v
	}
	env["labels"] = all
	env["idempotency_key"] = key
	return invocation(env, 1, readArgs, dryRun)
}

// withRun names historyRun beside labels.
func withRun(labels map[string]any) map[string]any {
	out := map[string]any{AgentRunLabel: historyRun}
	for k, v := range labels {
		out[k] = v
	}
	return out
}

// runTaintCounts registers toolgw_run_taint_total on a fresh registry: the counter is a package
// global, so tests read deltas.
func runTaintCounts(t *testing.T) func(result string) float64 {
	t.Helper()
	reg := prometheus.NewRegistry()
	if err := RegisterRunTaintMetrics(reg); err != nil {
		t.Fatal(err)
	}
	return func(result string) float64 {
		return counterValue(t, reg, "toolgw_run_taint_total", map[string]string{"result": result})
	}
}

// storedInput is the policy input the call's row kept (policy.Input as JSON).
func storedInput(t *testing.T, rec AuditRecord) policy.Input {
	t.Helper()
	if len(rec.Decision.Input) == 0 {
		t.Fatalf("no stored policy input on %s/%s", rec.Outcome, rec.Reason)
	}
	var in policy.Input
	if err := json.Unmarshal(rec.Decision.Input, &in); err != nil {
		t.Fatal(err)
	}
	return in
}

func runTaint(classes []taint.Classification, labels ...taint.Label) taint.Taint {
	return taint.Taint{Classes: classes, Labels: labels}
}

// errorBody is the ErrorV1 body without its request id; details must be empty.
func errorBody(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if details, ok := body["details"]; ok && details != nil {
		if list, isList := details.([]any); !isList || len(list) != 0 {
			t.Fatalf("details %v, want none", details)
		}
	}
	delete(body, "request_id")
	return body
}

// TestRunTaintMergedIntoPolicyInputAndRows (F1): an agent call that names a run is decided on the
// run's taint joined with its own: the first gate's input and the call's rows carry it, whatever
// the caller left out, and a deny by the policy records it too.
func TestRunTaintMergedIntoPolicyInputAndRows(t *testing.T) {
	run := runTaint([]taint.Classification{taint.Internal, taint.Confidential}, taint.PII, taint.Retrieved)
	for i, tc := range []struct {
		name      string
		taint     any
		wantLabel string
		wantRow   []string
	}{
		{"no taint label", nil, "pii,retrieved", []string{"pii", "retrieved"}},
		{"a label the run has", "retrieved", "pii,retrieved", []string{"pii", "retrieved"}},
		{"a label beyond the run", "extra", "extra,pii,retrieved", []string{"extra", "pii", "retrieved"}},
		{"unparseable", "PII,,x", "pii,retrieved,taint-invalid", []string{"pii", "retrieved", "taint-invalid"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := &fakeRunReader{taint: run}
			installRunTaintForTest(t, RunTaintHook{Reader: reader})
			h := historyHarness(t, trustedAgent(tenantA, historyAgent), policyOf("allow", "capability_allowed"), &fakeHistory{}, 0)
			labels := map[string]any{}
			if tc.taint != nil {
				labels["taint"] = tc.taint
			}
			if rec := post(t, h.gw, runTaintCall(fmt.Sprintf("rt-merged-%d", i), withRun(labels), true)); rec.Code != 200 {
				t.Fatalf("status %d %s", rec.Code, rec.Body.String())
			}
			got := lastRecord(t, h)
			in := storedInput(t, got)
			if in.Labels["taint"] != tc.wantLabel || !slices.Equal(in.Classification, []string{"internal", "confidential"}) {
				t.Fatalf("policy input taint %q classification %v", in.Labels["taint"], in.Classification)
			}
			if !slices.Equal(got.TaintLabels, tc.wantRow) {
				t.Fatalf("row taint %v, want %v", got.TaintLabels, tc.wantRow)
			}
			if reads := reader.calls(); !slices.Equal(reads, []string{tenantA + "/" + historyRun}) {
				t.Fatalf("reads %v", reads)
			}
		})
	}
	t.Run("a policy deny records the effective taint", func(t *testing.T) {
		installRunTaintForTest(t, RunTaintHook{Reader: &fakeRunReader{taint: run}})
		h := historyHarness(t, trustedAgent(tenantA, historyAgent), policyOf("deny", "unmatched"), &fakeHistory{}, 0)
		assertErrorV1(t, post(t, h.gw, runTaintCall("rt-merged-deny", withRun(nil), true)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		got := lastRecord(t, h)
		if got.Outcome+":"+got.Reason != "denied:policy_unmatched" || !slices.Equal(got.TaintLabels, []string{"pii", "retrieved"}) {
			t.Fatalf("row %s:%s taint %v", got.Outcome, got.Reason, got.TaintLabels)
		}
	})
	t.Run("more labels than a row holds", func(t *testing.T) {
		many := make([]taint.Label, 33)
		parts := make([]string, 33)
		for i := range many {
			parts[i] = fmt.Sprintf("l%02d", i+1)
			many[i] = taint.Label(parts[i])
		}
		installRunTaintForTest(t, RunTaintHook{Reader: &fakeRunReader{taint: runTaint(nil, many...)}})
		h := historyHarness(t, trustedAgent(tenantA, historyAgent), policyOf("allow", "capability_allowed"), &fakeHistory{}, 0)
		if rec := post(t, h.gw, runTaintCall("rt-merged-33", withRun(nil), true)); rec.Code != 200 {
			t.Fatalf("status %d %s", rec.Code, rec.Body.String())
		}
		got := lastRecord(t, h)
		if in := storedInput(t, got); in.Labels["taint"] != strings.Join(parts, ",") {
			t.Fatalf("policy input taint %q, want all 33 labels", in.Labels["taint"])
		}
		if !slices.Equal(got.TaintLabels, []string{taintInvalid}) {
			t.Fatalf("row taint %v, want [taint-invalid] (above decisionlog.MaxTaintLabels)", got.TaintLabels)
		}
	})
}

// TestApplyRunTaint (F2, F3): the join itself. Envelope labels and levels are kept, run labels and
// levels are added, unparseable envelope taint becomes taint-invalid, a level is named
// case-insensitively, and an empty run leaves the envelope as it was.
func TestApplyRunTaint(t *testing.T) {
	envelope := func(classification []string, taintLabel string) *platformv1.ActionEnvelopeV1 {
		env := &platformv1.ActionEnvelopeV1{Classification: classification, Labels: map[string]string{"team": "support"}}
		if taintLabel != "" {
			env.Labels[taint.LabelKey] = taintLabel
		}
		return env
	}
	encode := func(env *platformv1.ActionEnvelopeV1) []byte {
		raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	t.Run("empty run", func(t *testing.T) {
		env := envelope([]string{"internal"}, "")
		before := encode(env)
		applyRunTaint(env, taint.Taint{})
		if !bytes.Equal(encode(env), before) {
			t.Fatalf("an empty run changed the envelope: %v %v", env.Classification, env.Labels)
		}
		if _, ok := env.Labels[taint.LabelKey]; ok {
			t.Fatal("an empty run added a taint label")
		}
	})
	for _, tc := range []struct {
		name           string
		classification []string
		taintLabel     string
		run            taint.Taint
		wantClass      []string
		wantTaint      string
	}{
		{"run labels only", []string{"internal"}, "", runTaint(nil, taint.PII, taint.Retrieved), []string{"internal"}, "pii,retrieved"},
		{"envelope labels beyond the run", []string{"internal"}, "extra,pii", runTaint(nil, taint.PII, taint.Retrieved), []string{"internal"}, "extra,pii,retrieved"},
		{"unparseable envelope taint", []string{"internal"}, "PII,,x", runTaint(nil, taint.PII, taint.Retrieved), []string{"internal"}, "pii,retrieved,taint-invalid"},
		{"unparseable envelope taint, empty run", nil, "retrieved,pii", taint.Taint{}, nil, "taint-invalid"},
		{"a level named in another case", []string{"INTERNAL"}, "", runTaint([]taint.Classification{taint.Internal, taint.Secret}), []string{"INTERNAL", "secret"}, ""},
		{"a level the envelope lacks", []string{"internal"}, "", runTaint([]taint.Classification{taint.Confidential}), []string{"internal", "confidential"}, ""},
		{"levels in rank order", []string{"public"}, "", runTaint([]taint.Classification{taint.Internal, taint.Confidential, taint.Secret}),
			[]string{"public", "internal", "confidential", "secret"}, ""},
		{"nothing the caller sent is removed", []string{"confidential", "bogus"}, "zeta", runTaint([]taint.Classification{taint.Internal}, taint.PII),
			[]string{"confidential", "bogus", "internal"}, "pii,zeta"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := envelope(tc.classification, tc.taintLabel)
			applyRunTaint(env, tc.run)
			if !slices.Equal(env.Classification, tc.wantClass) {
				t.Fatalf("classification %v, want %v", env.Classification, tc.wantClass)
			}
			got, ok := env.Labels[taint.LabelKey]
			if tc.wantTaint == "" {
				if ok {
					t.Fatalf("taint label %q added", got)
				}
			} else if got != tc.wantTaint {
				t.Fatalf("taint %q, want %q", got, tc.wantTaint)
			}
			if env.Labels["team"] != "support" {
				t.Fatalf("other labels changed: %v", env.Labels)
			}
		})
	}
}

// TestRunTaintFailsClosed (F4, F5, F6, F15): a missing, unstarted or foreign run is 403
// run_taint_lost at stage run_taint before the first gate, with no side effect; the store's
// failures are 503 with no row; the three denies are indistinguishable to the caller.
// The facts name the stage by its literal decision-table value, not StageRunTaint, so a wrong
// constant is caught.
func TestRunTaintFailsClosed(t *testing.T) {
	for _, dryRun := range []bool{false, true} {
		t.Run(fmt.Sprintf("dry_run=%t", dryRun), func(t *testing.T) {
			count := runTaintCounts(t)
			key := 0
			call := func(labels map[string]any) map[string]any {
				key++
				return runTaintCall(fmt.Sprintf("rt-closed-%t-%d", dryRun, key), labels, dryRun)
			}
			harness := func(t *testing.T, hook RunTaintHook) *harness {
				installRunTaintForTest(t, hook)
				return historyHarness(t, trustedAgent(tenantA, historyAgent), allowAllPolicy(), &fakeHistory{}, 0)
			}
			agent := DecisionFacts{Stage: "run_taint", Reasons: []string{ReasonRunTaintLost}, PrincipalType: "agent"}
			var bodies []map[string]any

			for name, c := range map[string]struct {
				err      error
				lost     float64
				mismatch float64
			}{
				"lost":    {taint.ErrRunTaintLost, 1, 0},
				"foreign": {taint.ErrRunTenantMismatch, 0, 1},
			} {
				h := harness(t, RunTaintHook{Reader: &fakeRunReader{err: c.err}})
				lost, mismatch := count(runTaintLost), count(runTaintTenantMismatch)
				denied := counterValue(t, h.registry, "toolgw_invocations_total", map[string]string{"result": "denied", "stage": "run_taint"})
				rec := post(t, h.gw, call(withRun(nil)))
				assertErrorV1(t, rec, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
				bodies = append(bodies, errorBody(t, rec))
				got := lastRecord(t, h)
				assertFacts(t, got, "denied", ReasonRunTaintLost, agent)
				if got.AgentRunID != historyRun || len(got.Decision.Input) != 0 || got.Decision.PolicyOutcome != "" {
					t.Fatalf("%s: row run %q input %q outcome %q", name, got.AgentRunID, got.Decision.Input, got.Decision.PolicyOutcome)
				}
				if h.sideEffects() != 0 {
					t.Fatalf("%s: side effect on a denied call", name)
				}
				if dl, dm := count(runTaintLost)-lost, count(runTaintTenantMismatch)-mismatch; dl != c.lost || dm != c.mismatch {
					t.Fatalf("%s: lost +%v tenant_mismatch +%v, want +%v +%v", name, dl, dm, c.lost, c.mismatch)
				}
				if d := counterValue(t, h.registry, "toolgw_invocations_total", map[string]string{"result": "denied", "stage": "run_taint"}) - denied; d != 1 {
					t.Fatalf("%s: toolgw_invocations_total{denied,run_taint} +%v", name, d)
				}
			}

			for name, reader := range map[string]taint.RunReader{
				"unavailable":   &fakeRunReader{err: taint.ErrRunStoreUnavailable},
				"invalid":       &fakeRunReader{err: taint.ErrInvalidTaint},
				"other error":   &fakeRunReader{err: errors.New("boom")},
				"no run reader": nil,
			} {
				h := harness(t, RunTaintHook{Reader: reader})
				unavailable := counterValue(t, h.registry, "toolgw_invocations_total", map[string]string{"result": "unavailable", "stage": "run_taint"})
				rec := post(t, h.gw, call(withRun(nil)))
				assertErrorV1(t, rec, 503, "ERROR_CODE_V1_UNAVAILABLE")
				errorBody(t, rec)
				if records := recordsOf(h); len(records) != 0 {
					t.Fatalf("%s: a 503 wrote %d rows", name, len(records))
				}
				if h.sideEffects() != 0 {
					t.Fatalf("%s: side effect on a 503", name)
				}
				if d := counterValue(t, h.registry, "toolgw_invocations_total", map[string]string{"result": "unavailable", "stage": "run_taint"}) - unavailable; d != 1 {
					t.Fatalf("%s: toolgw_invocations_total{unavailable,run_taint} +%v", name, d)
				}
			}

			h := harness(t, RunTaintHook{Reader: &fakeRunReader{}, Required: func(string) bool { return true }})
			rec := post(t, h.gw, call(nil))
			assertErrorV1(t, rec, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
			bodies = append(bodies, errorBody(t, rec))
			assertFacts(t, lastRecord(t, h), "denied", ReasonRunBindingRequired,
				DecisionFacts{Stage: "run_taint", Reasons: []string{ReasonRunBindingRequired}, PrincipalType: "agent"})
			for _, body := range bodies[1:] {
				if !reflect.DeepEqual(body, bodies[0]) {
					t.Fatalf("deny bodies differ: %v and %v", bodies[0], body)
				}
			}
		})
	}
}

// TestRunBindingRequired (F10, F11): require_run_binding denies an agent call of a requiring
// tenant that names no run (or a run id that is not a UUIDv7); other tenants, users and services
// are never affected and their calls never read the store; an agent principal without a readable
// agent id is a 503, never a skip.
func TestRunBindingRequired(t *testing.T) {
	reader := &fakeRunReader{}
	installRunTaintForTest(t, RunTaintHook{Reader: reader, Required: func(tenant string) bool { return tenant == tenantA }})
	agentA := historyHarness(t, trustedAgent(tenantA, historyAgent), allowAllPolicy(), &fakeHistory{}, 0)

	for i, labels := range []map[string]any{nil, {AgentRunLabel: "not-a-uuid"}} {
		assertErrorV1(t, post(t, agentA.gw, runTaintCall(fmt.Sprintf("rt-bind-%d", i), labels, true)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		got := lastRecord(t, agentA)
		assertFacts(t, got, "denied", ReasonRunBindingRequired, DecisionFacts{Stage: "run_taint", Reasons: []string{ReasonRunBindingRequired}, PrincipalType: "agent"})
		if got.AgentRunID != "" {
			t.Fatalf("binding deny row names run %q", got.AgentRunID)
		}
	}
	if reads := reader.calls(); len(reads) != 0 {
		t.Fatalf("the store was read without a run: %v", reads)
	}

	agentB := historyHarness(t, trustedAgent(tenantB, historyAgent), allowAllPolicy(), &fakeHistory{}, 0)
	body := runTaintCall("rt-bind-b", map[string]any{"taint": "extra"}, true)
	body["envelope"].(map[string]any)["tenant_id"] = tenantB
	if rec := post(t, agentB.gw, body); rec.Code != 200 {
		t.Fatalf("tenant B (not required) = %d %s", rec.Code, rec.Body.String())
	}
	if got := lastRecord(t, agentB).TaintLabels; !slices.Equal(got, []string{"extra"}) {
		t.Fatalf("tenant B row taint %v, want the envelope's", got)
	}

	for name, trusted := range map[string]*policy.TrustedContext{
		"PRINCIPAL_TYPE_V1_USER":    trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW),
		"PRINCIPAL_TYPE_V1_SERVICE": trustedService(tenantA, principalA),
	} {
		h := newHarness(t, trusted, allowAllPolicy())
		for i, labels := range []map[string]any{{"taint": "extra"}, {"taint": "extra", AgentRunLabel: historyRun}} {
			env := envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW")
			env["principal"] = map[string]any{"id": principalA, "type": name}
			all := map[string]any{"team": "support"}
			for k, v := range labels {
				all[k] = v
			}
			env["labels"] = all
			env["idempotency_key"] = fmt.Sprintf("rt-bind-%s-%d", strings.ToLower(name[len("PRINCIPAL_TYPE_V1_"):]), i)
			if rec := post(t, h.gw, invocation(env, 1, readArgs, true)); rec.Code != 200 {
				t.Fatalf("%s %v = %d %s", name, labels, rec.Code, rec.Body.String())
			}
			if got := lastRecord(t, h).TaintLabels; !slices.Equal(got, []string{"extra"}) {
				t.Fatalf("%s row taint %v, want the envelope's", name, got)
			}
		}
	}
	if reads := reader.calls(); len(reads) != 0 {
		t.Fatalf("the store was read for a call the stage does not apply to: %v", reads)
	}

	if rec := post(t, agentA.gw, runTaintCall("rt-bind-run", withRun(nil), true)); rec.Code != 200 {
		t.Fatalf("tenant A with a run = %d %s", rec.Code, rec.Body.String())
	}
	if reads := reader.calls(); !slices.Equal(reads, []string{tenantA + "/" + historyRun}) {
		t.Fatalf("reads %v, want one", reads)
	}

	// An agent principal whose id auditLink cannot read (not a UUIDv7): the envelope parser
	// refuses such an id before the stage, so only a direct call reaches this branch.
	count := runTaintCounts(t)
	before := count(runTaintUnavailable)
	env := &platformv1.ActionEnvelopeV1{Labels: map[string]string{AgentRunLabel: historyRun}}
	if err := runTaintStage(context.Background(), tenantA, true, env, &AuditRecord{AgentRunID: historyRun}); !errors.Is(err, ErrDependency) {
		t.Fatalf("agent without a readable id = %v, want ErrDependency", err)
	}
	if count(runTaintUnavailable)-before != 1 || len(reader.calls()) != 1 {
		t.Fatalf("unavailable +%v, reads %v", count(runTaintUnavailable)-before, reader.calls())
	}
}

// TestRunTaintStageOrder: the stage runs after the registry lookup (an unregistered capability
// is no_capability, the store unread) and before the first gate (a lost run is recorded as such
// although the policy would deny everything).
func TestRunTaintStageOrder(t *testing.T) {
	reader := &fakeRunReader{err: taint.ErrRunTaintLost}
	installRunTaintForTest(t, RunTaintHook{Reader: reader})
	h := historyHarness(t, trustedAgent(tenantA, historyAgent), policyOf("deny", "unmatched"), &fakeHistory{}, 0)
	body := runTaintCall("rt-order-1", withRun(nil), true)
	body["envelope"].(map[string]any)["capability"] = "nope.tool"
	assertErrorV1(t, post(t, h.gw, body), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	assertFacts(t, lastRecord(t, h), "denied", "no_capability", DecisionFacts{Stage: StageCapability, Reasons: []string{"no_capability"}, PrincipalType: "agent"})
	if reads := reader.calls(); len(reads) != 0 {
		t.Fatalf("the store was read before the registry lookup: %v", reads)
	}
	assertErrorV1(t, post(t, h.gw, runTaintCall("rt-order-2", withRun(nil), true)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	got := lastRecord(t, h)
	assertFacts(t, got, "denied", ReasonRunTaintLost, DecisionFacts{Stage: "run_taint", Reasons: []string{ReasonRunTaintLost}, PrincipalType: "agent"})
	if len(got.Decision.Input) != 0 || got.Decision.PolicyOutcome != "" {
		t.Fatalf("the first gate ran before the stage: input %q outcome %q", got.Decision.Input, got.Decision.PolicyOutcome)
	}
}

// TestRunTaintSecretLevelIsSecretInInput: a run whose taint reaches secret trips the
// policy input's credential check, so every later call of the run is denied at the first gate.
func TestRunTaintSecretLevelIsSecretInInput(t *testing.T) {
	installRunTaintForTest(t, RunTaintHook{Reader: &fakeRunReader{taint: runTaint([]taint.Classification{taint.Secret})}})
	h := historyHarness(t, trustedAgent(tenantA, historyAgent), allowAllPolicy(), &fakeHistory{}, 0)
	assertErrorV1(t, post(t, h.gw, runTaintCall("rt-top-level", withRun(nil), true)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	got := lastRecord(t, h)
	if got.Outcome+":"+got.Reason != "denied:policy_secret_in_input" || got.Decision.Stage != StagePolicy {
		t.Fatalf("row %s:%s at %s, want denied:policy_secret_in_input at policy", got.Outcome, got.Reason, got.Decision.Stage)
	}
}

// TestRunTaintMetrics (F16): toolgw_run_taint_total exports every result from zero and counts
// each kind of call once.
func TestRunTaintMetrics(t *testing.T) {
	if err := RegisterRunTaintMetrics(nil); err == nil {
		t.Fatal("nil registry accepted")
	}
	reg := prometheus.NewRegistry()
	if err := RegisterRunTaintMetrics(reg); err != nil {
		t.Fatal(err)
	}
	if err := RegisterRunTaintMetrics(reg); err == nil {
		t.Fatal("a second registration on the same registry accepted")
	}
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var exported []string
	for _, family := range families {
		if family.GetName() != "toolgw_run_taint_total" {
			continue
		}
		for _, m := range family.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "result" {
					exported = append(exported, l.GetValue())
				}
			}
		}
	}
	slices.Sort(exported)
	want := slices.Clone(runTaintResults)
	slices.Sort(want)
	if !slices.Equal(exported, want) || len(want) != 6 {
		t.Fatalf("exported results %v, want %v", exported, want)
	}

	count := func(result string) float64 {
		return counterValue(t, reg, "toolgw_run_taint_total", map[string]string{"result": result})
	}
	before := map[string]float64{}
	for _, result := range runTaintResults {
		before[result] = count(result)
	}
	ctx := context.Background()
	stage := func(hook RunTaintHook, run string) {
		installRunTaintForTest(t, hook)
		env := &platformv1.ActionEnvelopeV1{Labels: map[string]string{}}
		_ = runTaintStage(ctx, tenantA, true, env, &AuditRecord{AgentID: historyAgent, AgentRunID: run})
	}
	stage(RunTaintHook{Reader: &fakeRunReader{}}, historyRun)
	stage(RunTaintHook{Reader: &fakeRunReader{}}, "")
	stage(RunTaintHook{Reader: &fakeRunReader{}, Required: func(string) bool { return true }}, "")
	stage(RunTaintHook{Reader: &fakeRunReader{err: taint.ErrRunTaintLost}}, historyRun)
	stage(RunTaintHook{Reader: &fakeRunReader{err: taint.ErrRunTenantMismatch}}, historyRun)
	stage(RunTaintHook{}, historyRun)
	for _, result := range runTaintResults {
		if d := count(result) - before[result]; d != 1 {
			t.Fatalf("%s +%v, want +1", result, d)
		}
	}
}
