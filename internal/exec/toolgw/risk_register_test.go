package toolgw

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"google.golang.org/protobuf/encoding/protojson"
)

// unit tests for the gateway RiskGate. internal/exec may not import
// internal/modules, so the Go scorer (internal/modules/governance/risk.Score) is injected
// as a RiskScorer; here spies stand in for it and the recorded fixture scores are bound to
// the real Score by that package's TestGatewayRefundFixtureMatchesScore.

func repoRoot(t testing.TB) string {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "..")
}

func loadRiskMap(t testing.TB) *RiskMap {
	t.Helper()
	source, err := os.ReadFile(filepath.Join(repoRoot(t), "policies", "governance", "risk_map.rego"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewRiskMap(string(source))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

type spyScorer struct {
	mu      sync.Mutex
	score   int
	panics  bool
	factors []RiskFactors
}

func (s *spyScorer) scorer() RiskScorer {
	return func(f RiskFactors) int {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.factors = append(s.factors, f)
		if s.panics {
			panic("scorer bug")
		}
		return s.score
	}
}

type fixedContext struct {
	rc  RiskContext
	err error
}

func (f fixedContext) RiskContext(context.Context, Call, *platformv1.ActionEnvelopeV1) (RiskContext, error) {
	return f.rc, f.err
}

type captureRisk struct {
	mu     sync.Mutex
	events []RiskEvent
	err    error
}

func (c *captureRisk) EmitRisk(_ context.Context, ev RiskEvent) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, ev)
	return c.err
}

func (c *captureRisk) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.events)
}

var refundArgs = map[string]any{"refund_id": "rf_1", "amount_minor": 4200}

func refundCapability() Capability {
	return Capability{Name: "payments.refund.execute", ToolVersion: 1,
		JSONSchema: []byte(`{"type":"object","required":["refund_id","amount_minor"],"properties":{"refund_id":{"type":"string","minLength":1},"amount_minor":{"type":"integer","minimum":1}},"additionalProperties":false}`),
		BaseRisk:   "low", Reversibility: "irreversible", Environments: []string{"staging", "prod-saas"}}
}

// riskHarness is a P4 harness with agp.identity on, an allowing delegation checker and
// the refund capability registered.
func riskHarness(t *testing.T) *harness {
	t.Helper()
	h := newP4Harness(t, trustedAgent(tenantA, agentP4), true)
	h.caps.add(tenantA, refundCapability())
	if err := RegisterDelegationChecker(&countingDelegation{decision: DelegationDecision{Depth: 2}}); err != nil {
		t.Fatal(err)
	}
	return h
}

// TestRiskRegisterUsesP4Hooks: InstallRiskGate registers through the P4 RegisterRiskGate
// hook (no gateway.go edit) and refuses an incomplete configuration; with agp.identity
// on, allow executes, step_up is 412 step_up_required, approve is 412 hitl_required
// (no event), deny is 403 risk_exceeded with a risk.threshold_exceeded event;
// every non-allow outcome is audited and happens before any side effect. The gate fails
// closed on a scorer panic, an out-of-range score, a broken risk map (deny) and an event
// that cannot be recorded (503); a context-source error scores the worst case. With
// agp.identity off the gate is never consulted.
func TestRiskRegisterUsesP4Hooks(t *testing.T) {
	riskMap := loadRiskMap(t)
	for _, bad := range []RiskGateHook{
		{}, {Map: riskMap, Context: FailClosedRiskContext{}, Emitter: &captureRisk{}},
		{Scorer: (&spyScorer{}).scorer(), Context: FailClosedRiskContext{}, Emitter: &captureRisk{}},
		{Scorer: (&spyScorer{}).scorer(), Map: riskMap, Emitter: &captureRisk{}},
		{Scorer: (&spyScorer{}).scorer(), Map: riskMap, Context: FailClosedRiskContext{}},
	} {
		if err := InstallRiskGate(bad); err == nil {
			t.Fatalf("incomplete RiskGateHook accepted: %+v", bad)
		}
	}
	if _, err := NewRiskMap("package broken\n\ndecision := "); err == nil {
		t.Fatal("unparseable risk map accepted")
	}

	cases := []struct {
		name    string
		score   int
		status  int
		code    string
		audit   string
		events  int
		effects int64
	}{
		{"allow", 35, 200, "", outcomeAllowed + ":policy_allow", 0, 2},
		{"step_up", 55, 412, "ERROR_CODE_V1_FAILED_PRECONDITION", outcomeDenied + ":step_up_required", 0, 0},
		{"approve", 85, 412, "ERROR_CODE_V1_FAILED_PRECONDITION", outcomeDenied + ":hitl_required", 0, 0},
		{"deny", 95, 403, "ERROR_CODE_V1_PERMISSION_DENIED", outcomeDenied + ":risk_exceeded", 1, 0},
		{"deny-edge-90", 90, 403, "ERROR_CODE_V1_PERMISSION_DENIED", outcomeDenied + ":risk_exceeded", 1, 0},
		{"out-of-range", 150, 403, "ERROR_CODE_V1_PERMISSION_DENIED", outcomeDenied + ":risk_map_error", 1, 0},
		{"negative", -3, 403, "ERROR_CODE_V1_PERMISSION_DENIED", outcomeDenied + ":risk_map_error", 0, 0},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := riskHarness(t)
			spy := &spyScorer{score: tc.score}
			emitter := &captureRisk{}
			if err := InstallRiskGate(RiskGateHook{Scorer: spy.scorer(), Map: riskMap, Context: fixedContext{rc: RiskContext{BlastRadius: 0, TrustScore: 90}}, Emitter: emitter}); err != nil {
				t.Fatal(err)
			}
			if _, ok := currentP4().risk.(RiskGateHook); !ok {
				t.Fatalf("risk hook = %T, want RiskGateHook", currentP4().risk)
			}
			env := delegatedEnvelope(agentP4, "payments.refund.execute", "staging", "risk-"+tc.name, aliceP)
			rec := post(t, h.gw, invocation(env, 1, refundArgs, false))
			if tc.status == 200 {
				if rec.Code != 200 {
					t.Fatalf("status = %d %s", rec.Code, rec.Body.String())
				}
			} else {
				assertErrorV1(t, rec, tc.status, tc.code)
			}
			if h.sideEffects() != tc.effects {
				t.Fatalf("side effects = %d, want %d", h.sideEffects(), tc.effects)
			}
			if got := h.recorder.outcomes(); len(got) == 0 || got[0] != tc.audit {
				t.Fatalf("audit = %v, want first %s", got, tc.audit)
			}
			if emitter.count() != tc.events {
				t.Fatalf("risk events = %d, want %d", emitter.count(), tc.events)
			}
			if tc.events == 1 {
				ev := emitter.events[0]
				if ev.Score != tc.score || ev.Decision != RiskDeny || ev.Call.Capability != "payments.refund.execute" || ev.Record.ActionID != actionID || ev.Record.Reason != tc.audit[len(outcomeDenied)+1:] {
					t.Fatalf("event = %+v", ev)
				}
			}
			if len(spy.factors) != 1 {
				t.Fatalf("scorer calls = %d (case %d)", len(spy.factors), i)
			}
		})
	}

	t.Run("fail-closed", func(t *testing.T) {
		h := riskHarness(t)
		emitter := &captureRisk{}
		panicky := &spyScorer{panics: true}
		if err := InstallRiskGate(RiskGateHook{Scorer: panicky.scorer(), Map: riskMap, Context: FailClosedRiskContext{}, Emitter: emitter}); err != nil {
			t.Fatal(err)
		}
		assertErrorV1(t, post(t, h.gw, invocation(delegatedEnvelope(agentP4, "payments.refund.execute", "staging", "risk-panic", aliceP), 1, refundArgs, false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		// A risk map whose query is undefined (wrong package) is an evaluation miss: deny.
		undefinedMap, err := NewRiskMap("package governance.other\n\nimport rego.v1\n\ndecision := \"allow\"\n")
		if err != nil {
			t.Fatal(err)
		}
		if err = InstallRiskGate(RiskGateHook{Scorer: (&spyScorer{score: 5}).scorer(), Map: undefinedMap, Context: FailClosedRiskContext{}, Emitter: emitter}); err != nil {
			t.Fatal(err)
		}
		assertErrorV1(t, post(t, h.gw, invocation(delegatedEnvelope(agentP4, "payments.refund.execute", "staging", "risk-undef", aliceP), 1, refundArgs, false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		// An unknown outcome from the map is deny.
		oddMap, err := NewRiskMap("package governance.risk_map\n\nimport rego.v1\n\ndecision := \"maybe\"\n")
		if err != nil {
			t.Fatal(err)
		}
		if err = InstallRiskGate(RiskGateHook{Scorer: (&spyScorer{score: 5}).scorer(), Map: oddMap, Context: FailClosedRiskContext{}, Emitter: emitter}); err != nil {
			t.Fatal(err)
		}
		assertErrorV1(t, post(t, h.gw, invocation(delegatedEnvelope(agentP4, "payments.refund.execute", "staging", "risk-odd", aliceP), 1, refundArgs, false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		if got := h.recorder.outcomes(); len(got) != 3 || got[0] != outcomeDenied+":risk_map_error" || got[1] != outcomeDenied+":risk_map_error" || got[2] != outcomeDenied+":risk_map_error" {
			t.Fatalf("fail-closed audit = %v", got)
		}
		// An unrecordable risk.threshold_exceeded event: nothing executes (503).
		if err = InstallRiskGate(RiskGateHook{Scorer: (&spyScorer{score: 99}).scorer(), Map: riskMap, Context: FailClosedRiskContext{}, Emitter: &captureRisk{err: errors.New("outbox down")}}); err != nil {
			t.Fatal(err)
		}
		assertErrorV1(t, post(t, h.gw, invocation(delegatedEnvelope(agentP4, "payments.refund.execute", "staging", "risk-emit", aliceP), 1, refundArgs, false)), 503, "ERROR_CODE_V1_UNAVAILABLE")
		// A context source error scores with the worst-case blast radius and trust.
		spy := &spyScorer{score: 10}
		if err = InstallRiskGate(RiskGateHook{Scorer: spy.scorer(), Map: riskMap, Context: fixedContext{err: errors.New("registry down")}, Emitter: emitter}); err != nil {
			t.Fatal(err)
		}
		if rec := post(t, h.gw, invocation(delegatedEnvelope(agentP4, "payments.refund.execute", "staging", "risk-ctx", aliceP), 1, refundArgs, false)); rec.Code != 200 {
			t.Fatalf("scored call = %d", rec.Code)
		}
		if f := spy.factors[0]; f.BlastRadius != MaxRiskBlastRadius || f.TrustScore != 0 {
			t.Fatalf("context error factors = %+v", f)
		}
		if h.sideEffects() != 2 {
			t.Fatalf("fail-closed side effects = %d", h.sideEffects())
		}
	})

	t.Run("identity-off", func(t *testing.T) {
		h := newP4Harness(t, trustedAgent(tenantA, agentP4), false)
		h.caps.add(tenantA, refundCapability())
		spy := &spyScorer{score: 99}
		if err := InstallRiskGate(RiskGateHook{Scorer: spy.scorer(), Map: riskMap, Context: FailClosedRiskContext{}, Emitter: &captureRisk{}}); err != nil {
			t.Fatal(err)
		}
		if rec := post(t, h.gw, invocation(delegatedEnvelope(agentP4, "dataset.read", "staging", "risk-off"), 1, readArgs, false)); rec.Code != 200 || len(spy.factors) != 0 {
			t.Fatalf("pack off = %d scorer calls=%d", rec.Code, len(spy.factors))
		}
	})
}

// TestRiskLabelsSplitTheTaintSet: the taint label is a comma-joined set (the run's
// taint joined with the envelope's), so riskLabels also adds each part. exfil joined with pii still
// matches risk.SensitiveLabels (exact match) and scores the label points. The split only adds:
// the joined value stays, and another label's comma-separated value is not split.
func TestRiskLabelsSplitTheTaintSet(t *testing.T) {
	env := &platformv1.ActionEnvelopeV1{Labels: map[string]string{"taint": "exfil,pii", "team": "payments,support"}}
	got := RiskFactorsFor(Call{Capability: "dataset.read"}, env, RiskContext{}).Labels
	want := []string{"dataset", "exfil", "exfil,pii", "payments,support", "pii", "read", "taint", "team"}
	if !slices.Equal(got, want) {
		t.Fatalf("labels %v, want %v", got, want)
	}
}

// TestRiskFactorsFromCall: the gate scores the pinned registry metadata, never the
// caller-asserted envelope risk. Registry base_risk low/medium/high is 1/3/5 and anything
// else is 5; only "reversible" is reversible (compensable and unknown pay the penalty);
// labels are the capability segments, envelope label keys and values and classification
// (normalized, deduplicated, sorted: they can only add risk); chain_depth is the
// delegation hop count len(delegation_chain)+1.
func TestRiskFactorsFromCall(t *testing.T) {
	env := &platformv1.ActionEnvelopeV1{}
	doc := delegatedEnvelope(agentP4, "payments.refund.execute", "staging", "k", aliceP, agentP4)
	doc["labels"] = map[string]any{"Team": " Support ", "category": "EXFIL"}
	doc["risk"] = map[string]any{"level": "RISK_LEVEL_V1_LOW", "score": 0}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err = protojson.Unmarshal(raw, env); err != nil {
		t.Fatal(err)
	}
	call := Call{Capability: "payments.refund.execute", BaseRisk: "medium", Reversibility: "compensable", Environment: "staging"}
	f := RiskFactorsFor(call, env, RiskContext{BlastRadius: 2, TrustScore: 70})
	want := RiskFactors{ToolName: "payments.refund.execute", BaseRisk: 3, Environment: "staging", BlastRadius: 2, Reversible: false, TrustScore: 70, ChainDepth: 3,
		Labels: []string{"category", "execute", "exfil", "internal", "payments", "refund", "support", "team"}}
	if !slices.Equal(f.Labels, want.Labels) || f.ToolName != want.ToolName || f.BaseRisk != want.BaseRisk || f.Environment != want.Environment ||
		f.BlastRadius != want.BlastRadius || f.Reversible != want.Reversible || f.TrustScore != want.TrustScore || f.ChainDepth != want.ChainDepth {
		t.Fatalf("factors = %+v, want %+v", f, want)
	}
	for risk, base := range map[string]int{"low": 1, "medium": 3, "high": 5, "": 5, "critical": 5, "LOW": 5} {
		if got := RiskFactorsFor(Call{BaseRisk: risk, Reversibility: "reversible"}, nil, RiskContext{}); got.BaseRisk != base || !got.Reversible {
			t.Fatalf("base_risk %q -> %+v", risk, got)
		}
	}
	for rev, want := range map[string]bool{"reversible": true, "compensable": false, "irreversible": false, "": false, "Reversible": false} {
		if got := RiskFactorsFor(Call{Reversibility: rev}, nil, RiskContext{}); got.Reversible != want {
			t.Fatalf("reversibility %q -> %t", rev, got.Reversible)
		}
	}
	if got := RiskFactorsFor(Call{}, nil, RiskContext{}); got.ChainDepth != 1 {
		t.Fatalf("nil envelope depth = %d", got.ChainDepth)
	}
	if rc, err := (FailClosedRiskContext{}).RiskContext(context.Background(), Call{}, nil); err != nil || rc.BlastRadius != MaxRiskBlastRadius || rc.TrustScore != 0 {
		t.Fatalf("fail-closed context = %+v %v", rc, err)
	}
}

// TestRiskMapRegoParity: the gateway's embedded evaluation of policies/governance/risk_map.rego
// agrees with every recorded decision in the governance golden fixture and the gateway
// refund fixture, at every band edge, and denies a missing score.
func TestRiskMapRegoParity(t *testing.T) {
	m := loadRiskMap(t)
	ctx := context.Background()
	var golden struct {
		Cases []struct {
			Name     string `json:"name"`
			Score    int    `json:"expected_score"`
			Decision string `json:"expected_decision"`
		} `json:"cases"`
	}
	readJSON(t, filepath.Join(repoRoot(t), "internal", "modules", "governance", "risk", "testdata", "golden-risk.json"), &golden)
	refund := loadRefundFixture(t)
	type pair struct {
		name     string
		score    int
		decision string
	}
	var pairs []pair
	for _, c := range golden.Cases {
		pairs = append(pairs, pair{c.Name, c.Score, c.Decision})
	}
	for _, c := range refund.Cases {
		pairs = append(pairs, pair{c.Name, c.Score, c.Decision})
	}
	for _, edge := range []pair{{"0", 0, "allow"}, {"39", 39, "allow"}, {"40", 40, "step_up"}, {"69", 69, "step_up"}, {"70", 70, "approve"}, {"89", 89, "approve"}, {"90", 90, "deny"}, {"100", 100, "deny"}, {"101", 101, "deny"}, {"-1", -1, "deny"}} {
		pairs = append(pairs, edge)
	}
	if len(pairs) < 20 {
		t.Fatalf("only %d parity pairs", len(pairs))
	}
	for _, p := range pairs {
		if got := m.Decide(ctx, p.score, true); got != p.decision {
			t.Fatalf("%s: risk_map(%d) = %s, want %s", p.name, p.score, got, p.decision)
		}
	}
	if got := m.Decide(ctx, 10, false); got != RiskDeny {
		t.Fatalf("missing score = %s", got)
	}
	var nilMap *RiskMap
	if got := nilMap.Decide(ctx, 10, true); got != RiskDeny {
		t.Fatalf("nil map = %s", got)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if got := m.Decide(cancelled, 10, true); got != RiskDeny {
		t.Fatalf("cancelled evaluation = %s", got)
	}
}

// TestRiskCloudEventIsValid: risk.threshold_exceeded is a valid P0 PlatformCloudEventV1
// whose data carries only strings (score, decision, threshold, capability) and never
// arguments, UUIDs or the raw idempotency key.
func TestRiskCloudEventIsValid(t *testing.T) {
	ev := RiskEvent{Score: 97, Decision: RiskDeny,
		Call:   Call{TenantID: tenantA, Capability: "payments.refund.execute", ToolVersion: 1, Environment: "prod-saas", Arguments: []byte(`{"refund_id":"rf_secret"}`)},
		Record: AuditRecord{ActionID: actionID, TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", IdempotencyKey: "raw-key-123", Reason: "risk_exceeded"}}
	event, err := RiskCloudEvent(tenantA, ev, "01999999-0000-7000-8000-00000000e001", time.Date(2026, 9, 30, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = contracts.ParseCloudEventJSON(raw); err != nil {
		t.Fatalf("invalid CloudEvent: %v\n%s", err, raw)
	}
	for _, leak := range []string{"rf_secret", "raw-key-123"} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("event leaked %q: %s", leak, raw)
		}
	}
	data := event.GetData().AsMap()
	if data["score"] != "97" || data["decision"] != "deny" || data["threshold"] != "70" || event.GetType() != EventRiskThresholdExceeded {
		t.Fatalf("event data = %v type=%s", data, event.GetType())
	}
	for key, value := range data {
		if _, ok := value.(string); !ok {
			t.Fatalf("data %s is not a string", key)
		}
	}
}

// TestRiskDecisionOnlyActsInGateway (side-effect ownership): the risk_map decision query is
// evaluated only by the Tool Gateway, and the scorer package can perform no side effect
// (its import allowlist is TestScoreIsNotAnLLMCall), so no control-api path can map a score
// and execute outside the gateway.
func TestRiskDecisionOnlyActsInGateway(t *testing.T) {
	root := repoRoot(t)
	var offenders []string
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if strings.Contains(string(raw), "governance.risk_map") {
				rel, _ := filepath.Rel(root, path)
				if filepath.ToSlash(filepath.Dir(rel)) != "internal/exec/toolgw" {
					offenders = append(offenders, rel)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(offenders) > 0 {
		t.Fatalf("risk_map evaluated outside the Tool Gateway: %v", offenders)
	}
}

func readJSON(t testing.TB, path string, into any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, into); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

// refundFixture is testdata/refund-execute-approve.json (see its description).
type refundFixture struct {
	Alice      string          `json:"alice_principal_id"`
	Sponsor    string          `json:"sponsor_principal_id"`
	AgentID    string          `json:"agent_id"`
	GrantID    string          `json:"grant_id"`
	Tools      json.RawMessage `json:"tools"`
	Delegation struct {
		Capabilities []string `json:"capabilities"`
		Environments []string `json:"environments"`
	} `json:"delegation"`
	Cases []struct {
		Name        string          `json:"name"`
		Principal   string          `json:"principal"`
		Capability  string          `json:"capability"`
		Environment string          `json:"environment"`
		Arguments   json.RawMessage `json:"arguments"`
		RiskContext RiskContext     `json:"risk_context"`
		Factors     RiskFactors     `json:"factors"`
		Score       int             `json:"score"`
		Decision    string          `json:"decision"`
		Expect      struct {
			Status      int      `json:"status"`
			Code        string   `json:"code"`
			Audit       []string `json:"audit"`
			RiskEvents  int      `json:"risk_events"`
			SideEffects int64    `json:"side_effects"`
		} `json:"expect"`
	} `json:"cases"`
}

func loadRefundFixture(t testing.TB) refundFixture {
	t.Helper()
	var fx refundFixture
	readJSON(t, filepath.Join("testdata", "refund-execute-approve.json"), &fx)
	if len(fx.Cases) == 0 {
		t.Fatal("empty refund fixture")
	}
	return fx
}

// TestRiskIdentifiersPassAuditScan: every fixed string the risk gate writes to audit or
// the outbox passes the P0 secret scanner unchanged (a "risk_<12+ chars>" name reads as an
// sk_ credential and would make the deny path 503).
func TestRiskIdentifiersPassAuditScan(t *testing.T) {
	values := map[string]any{"action": actionRiskThreshold, "schema": riskEventSchema, "type": EventRiskThresholdExceeded,
		"hitl": reasonHITLRequired, "step_up": reasonStepUp, "exceeded": reasonRiskExceeded, "map_error": reasonRiskPolicyErr}
	if err := audit.ScanSecrets(values); err != nil {
		t.Fatalf("risk identifiers trip the audit secret scanner: %v", err)
	}
	clean, err := audit.Redact(values)
	if err != nil {
		t.Fatal(err)
	}
	for key, value := range clean.(map[string]any) {
		if value != values[key] {
			t.Fatalf("%s redacted to %v", key, value)
		}
	}
}

// TestRiskGateSpanAndTenantGuard: the gate records the score and decision on the request
// span (no payload or tenant labels), and the Postgres emitter refuses a call whose tenant
// is not the authenticated tenant bound to ctx, before touching the database.
func TestRiskGateSpanAndTenantGuard(t *testing.T) {
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	ctx, span := provider.Tracer("risk-test").Start(context.Background(), "invoke")
	hook := RiskGateHook{Scorer: (&spyScorer{score: 85}).scorer(), Map: loadRiskMap(t), Context: FailClosedRiskContext{}, Emitter: &captureRisk{}}
	err := hook.Evaluate(ctx, Call{TenantID: tenantA, Capability: "payments.refund.execute", Environment: "staging"}, &platformv1.ActionEnvelopeV1{})
	var precondition *PreconditionError
	if !errors.As(err, &precondition) || precondition.Reason != "hitl_required" {
		t.Fatalf("approve = %v", err)
	}
	span.End()
	attrs := map[string]string{}
	for _, kv := range recorder.Ended()[0].Attributes() {
		attrs[string(kv.Key)] = kv.Value.Emit()
	}
	if attrs["toolgw.risk_score"] != "85" || attrs["toolgw.risk_decision"] != "approve" || len(attrs) != 2 {
		t.Fatalf("span attributes = %v", attrs)
	}
	if err = hook.Evaluate(context.Background(), Call{}, nil); !errors.Is(err, ErrDependency) {
		t.Fatalf("nil envelope = %v", err)
	}
	if err = (PostgresRiskEmitter{}).EmitRisk(context.Background(), RiskEvent{Call: Call{TenantID: tenantA}}); err == nil {
		t.Fatal("emitter accepted a call without an authenticated tenant")
	}
	other, err := tenancyContext(tenantB)
	if err != nil {
		t.Fatal(err)
	}
	if err = (PostgresRiskEmitter{}).EmitRisk(other, RiskEvent{Call: Call{TenantID: tenantA}}); err == nil {
		t.Fatal("emitter accepted a cross-tenant call")
	}
}

func tenancyContext(tenant string) (context.Context, error) {
	return tenancy.WithTenant(context.Background(), tenant)
}

// TestRiskGateThresholdEdges pins both deny thresholds at their exact edges. A valid score of
// exactly 90 is risk_exceeded (not risk_map_error). With a broken risk map every score is
// deny, and the event is recorded from exactly RiskEventThreshold (70) upward, never at 69.
func TestRiskGateThresholdEdges(t *testing.T) {
	ctx := context.Background()
	call := Call{TenantID: tenantA, Capability: "payments.refund.execute", Environment: "staging"}
	env := &platformv1.ActionEnvelopeV1{}
	broken, err := NewRiskMap("package governance.other\n\nimport rego.v1\n\ndecision := \"allow\"\n")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		m      *RiskMap
		score  int
		reason string
		events int
	}{
		{"valid-90", loadRiskMap(t), 90, "risk_exceeded", 1},
		{"broken-70", broken, 70, "risk_map_error", 1},
		{"broken-69", broken, 69, "risk_map_error", 0},
	}
	for _, tc := range cases {
		emitter := &captureRisk{}
		hook := RiskGateHook{Scorer: (&spyScorer{score: tc.score}).scorer(), Map: tc.m, Context: FailClosedRiskContext{}, Emitter: emitter}
		var denied *DeniedError
		if err := hook.Evaluate(ctx, call, env); !errors.As(err, &denied) || denied.Reason != tc.reason {
			t.Fatalf("%s: err = %v, want deny %s", tc.name, err, tc.reason)
		}
		if emitter.count() != tc.events {
			t.Fatalf("%s: events = %d, want %d", tc.name, emitter.count(), tc.events)
		}
		if tc.events == 1 && (emitter.events[0].Score != tc.score || emitter.events[0].Record.Reason != tc.reason) {
			t.Fatalf("%s: event = %+v", tc.name, emitter.events[0])
		}
	}
}
