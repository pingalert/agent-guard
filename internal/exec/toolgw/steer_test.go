package toolgw

import (
	"context"
	"encoding/hex"
	"slices"
	"testing"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// entitledCaps is fakeCaps with the steer entitlement: a tool of the tenant bound to ctx whose
// version is allowed in the environment, as PostgresCapabilities.Entitled answers it.
type entitledCaps struct {
	*fakeCaps
	asked *[]string
}

func (e entitledCaps) Entitled(ctx context.Context, name, environment string) (bool, error) {
	*e.asked = append(*e.asked, name+"@"+environment)
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return false, tenancy.ErrTenantContextRequired
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	c, ok := e.byKey[scope.TenantID+"/"+name]
	return ok && slices.Contains(c.Environments, environment), nil
}

// steeringPolicy steers dataset.write to the given steer object and allows everything else the
// platform policy would (here: nothing else is called).
func steeringPolicy(steer string) *policy.Evaluator {
	return policy.New("steer-authz-v1", map[string]string{"authz.rego": `package platform.authz
import rego.v1
decision := {"outcome": "steer", "reasons": [], "obligations": [], "steer": ` + steer + `} if {
	input.capability == "dataset.write"
} else := {"outcome": "deny", "reasons": ["unmatched"], "obligations": []}
`})
}

func steerHarness(t *testing.T, tenant string, steer string, entitlements bool) (*harness, *[]string) {
	t.Helper()
	h := newHarness(t, trustedUser(tenant, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), steeringPolicy(steer))
	asked := &[]string{}
	if entitlements {
		h.gw.caps = entitledCaps{fakeCaps: h.caps, asked: asked}
	}
	return h, asked
}

func writeCall(tenant string) map[string]any {
	env := envelopeDoc("dataset.write", "staging", "RISK_LEVEL_V1_LOW")
	env["tenant_id"] = tenant
	return invocation(env, 1, map[string]any{"dataset": "support-tickets", "rows": []any{}}, false)
}

// TestSteerToAnEntitledTool412: the policy steers to a tool the caller is entitled to in this
// environment. The answer is a P0 ErrorV1 412 FAILED_PRECONDITION whose details name the
// alternative ("reason=steer", "tool=", "steer_reason=", "args_json="), the original tool never
// runs, and the decision is recorded once: outcome steered, reason policy_steer, stage policy,
// the alternative tool on the row.
func TestSteerToAnEntitledTool412(t *testing.T) {
	h, asked := steerHarness(t, tenantA, `{"tool": "dataset.read", "reason": "Read the dataset; writes need a change ticket.", "args": {"dataset": "support-tickets", "limit": 5}}`, true)
	rec := post(t, h.gw, writeCall(tenantA))
	assertErrorV1(t, rec, 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	parsed, err := contracts.ParseErrorJSON(rec.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"reason=steer", "tool=dataset.read", "steer_reason=Read the dataset; writes need a change ticket.", `args_json={"dataset":"support-tickets","limit":5}`}
	if parsed.Message != "steered" || parsed.RequestId == "" || !slices.Equal(parsed.Details, want) {
		t.Fatalf("body %s, want details %q", rec.Body.String(), want)
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("headers %v", rec.Header())
	}
	if h.sideEffects() != 0 || len(h.recorder.executed) != 0 {
		t.Fatalf("the original tool ran: %d side effects", h.sideEffects())
	}
	if got := h.recorder.outcomes(); !slices.Equal(got, []string{"steered:policy_steer"}) {
		t.Fatalf("audit %v", got)
	}
	row := h.recorder.records[0]
	if row.AlternativeTool != "dataset.read" || row.Capability != "dataset.write" || row.Decision.Stage != StagePolicy ||
		!slices.Equal(row.Decision.Reasons, []string{policy.ReasonSteer}) || row.RequestID != parsed.RequestId || row.PolicyBundle == "" {
		t.Fatalf("decision row %+v", row)
	}
	if h.recorder.tenants[0] != tenantA {
		t.Fatalf("recorded in tenant %s", h.recorder.tenants[0])
	}
	if !slices.Equal(*asked, []string{"dataset.read@staging"}) {
		t.Fatalf("entitlement asked %v", *asked)
	}
	if got := counterValue(t, h.registry, "toolgw_invocations_total", map[string]string{"result": "steered", "stage": "policy"}); got != 1 {
		t.Fatalf("steered counter %v", got)
	}
}

// TestSteerWithoutArgsOrReason: a steer without replacement arguments or reason text omits
// args_json and steer_reason.
func TestSteerWithoutArgsOrReason(t *testing.T) {
	h, _ := steerHarness(t, tenantA, `{"tool": "dataset.read"}`, true)
	rec := post(t, h.gw, writeCall(tenantA))
	assertErrorV1(t, rec, 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	parsed, _ := contracts.ParseErrorJSON(rec.Body.Bytes())
	if !slices.Equal(parsed.Details, []string{"reason=steer", "tool=dataset.read"}) {
		t.Fatalf("body %s", rec.Body.String())
	}
}

// TestSteerToARegisteredSensitiveName: a registry member whose name contains a word
// ParseErrorJSON rejects (auth.token_refresh), with an allow-listed argument name (max_tokens),
// is a steer. The 412 stays a valid ErrorV1: the tool and the args JSON go out hex-encoded
// under tool_hex and args_json_hex, decoding to exactly what the policy named, and the decision
// row names the tool as the registry does.
func TestSteerToARegisteredSensitiveName(t *testing.T) {
	h, asked := steerHarness(t, tenantA, `{"tool": "auth.token_refresh", "reason": "Refresh first.", "args": {"max_tokens": 100, "scope": "read"}}`, true)
	h.caps.add(tenantA, Capability{Name: "auth.token_refresh", ToolVersion: 1, JSONSchema: readSchema, BaseRisk: "low", Reversibility: "reversible", Environments: []string{"staging"}})
	rec := post(t, h.gw, writeCall(tenantA))
	assertErrorV1(t, rec, 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	parsed, err := contracts.ParseErrorJSON(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("ParseErrorJSON: %v (%s)", err, rec.Body.String())
	}
	want := []string{"reason=steer", "tool_hex=" + hex.EncodeToString([]byte("auth.token_refresh")), "steer_reason=Refresh first.",
		"args_json_hex=" + hex.EncodeToString([]byte(`{"max_tokens":100,"scope":"read"}`))}
	if !slices.Equal(parsed.Details, want) {
		t.Fatalf("details %q, want %q", parsed.Details, want)
	}
	if h.sideEffects() != 0 || h.recorder.records[0].AlternativeTool != "auth.token_refresh" ||
		string(h.recorder.records[0].AlternativeArgs) != `{"max_tokens":100,"scope":"read"}` {
		t.Fatalf("decision row %+v", h.recorder.records[0])
	}
	if !slices.Equal(*asked, []string{"auth.token_refresh@staging"}) {
		t.Fatalf("entitlement asked %v", *asked)
	}
	// A plain tool with allow-listed args keeps tool= and hex-encodes only the args.
	h2, _ := steerHarness(t, tenantA, `{"tool": "dataset.read", "args": {"max_tokens": 5}}`, true)
	parsed, err = contracts.ParseErrorJSON(post(t, h2.gw, writeCall(tenantA)).Body.Bytes())
	if err != nil || !slices.Equal(parsed.Details, []string{"reason=steer", "tool=dataset.read", "args_json_hex=" + hex.EncodeToString([]byte(`{"max_tokens":5}`))}) {
		t.Fatalf("details %v %v", parsed, err)
	}
}

// TestSteerFailsClosed403: a steer the gateway cannot stand behind is a policy deny: 403, no
// side effect, one denied row with the policy_ reason, nothing about the alternative disclosed.
func TestSteerFailsClosed403(t *testing.T) {
	cases := []struct {
		name         string
		tenant       string
		steer        string
		entitlements bool
		reason       string
	}{
		{"a tool not in the registry", tenantA, `{"tool": "slack.chat.post_message"}`, true, "policy_steer_target_not_allowed"},
		{"a tool not allowed in this environment", tenantA, `{"tool": "dataset.export"}`, true, "policy_steer_target_not_allowed"},
		{"a tool of another tenant only", tenantB, `{"tool": "acme.widget.list"}`, true, "policy_steer_target_not_allowed"},
		{"a registry that cannot answer", tenantA, `{"tool": "dataset.read"}`, false, "policy_steer_target_not_allowed"},
		{"no tool", tenantA, `{"reason": "do something else"}`, true, "policy_steer_invalid"},
		{"args that are not an object", tenantA, `{"tool": "dataset.read", "args": "dataset=x"}`, true, "policy_steer_invalid"},
		{"a secret in args", tenantA, `{"tool": "dataset.read", "args": {"api_key": "sk_live_0123456789abcdef"}}`, true, "policy_steer_invalid"},
		{"an arg named with a sensitive word that is not allow-listed", tenantA, `{"tool": "dataset.read", "args": {"password": "hunter2"}}`, true, "policy_steer_invalid"},
		{"a secret nested in args", tenantA, `{"tool": "dataset.read", "args": {"filter": {"note": "Bearer abc.def"}}}`, true, "policy_steer_invalid"},
		{"a sensitive-looking tool not in the registry", tenantA, `{"tool": "auth.secret_dump"}`, true, "policy_steer_target_not_allowed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := steerHarness(t, tc.tenant, tc.steer, tc.entitlements)
			// dataset.export is registered in prod-saas only; the call is in staging.
			h.caps.add(tc.tenant, Capability{Name: "dataset.export", ToolVersion: 1, JSONSchema: readSchema, BaseRisk: "low", Reversibility: "reversible", Environments: []string{"prod-saas"}})
			rec := post(t, h.gw, writeCall(tc.tenant))
			assertErrorV1(t, rec, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
			if h.sideEffects() != 0 {
				t.Fatalf("side effects on a refused steer: %d", h.sideEffects())
			}
			if got := h.recorder.outcomes(); !slices.Equal(got, []string{"denied:" + tc.reason}) {
				t.Fatalf("audit %v, want denied:%s", got, tc.reason)
			}
			if h.recorder.records[0].AlternativeTool != "" {
				t.Fatalf("a refused steer recorded an alternative: %+v", h.recorder.records[0])
			}
		})
	}
}

// TestSteerThatCannotBeRecorded503: a steer is answered only once it is recorded.
func TestSteerThatCannotBeRecorded503(t *testing.T) {
	h, _ := steerHarness(t, tenantA, `{"tool": "dataset.read"}`, true)
	h.recorder.failAll = true
	assertErrorV1(t, post(t, h.gw, writeCall(tenantA)), 503, "ERROR_CODE_V1_UNAVAILABLE")
	if h.sideEffects() != 0 {
		t.Fatal("the original tool ran")
	}
}

// TestPlatformPolicyNeverSteers: the shipped platform policy has no steer, and with it the
// entitlement is never consulted.
func TestPlatformPolicyNeverSteers(t *testing.T) {
	h := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), platformPolicy(t))
	asked := &[]string{}
	h.gw.caps = entitledCaps{fakeCaps: h.caps, asked: asked}
	rec := post(t, h.gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, true))
	if rec.Code != 200 || len(*asked) != 0 {
		t.Fatalf("status %d, entitlement asked %v", rec.Code, *asked)
	}
}

// gateStub is a DelegationChecker that covers only the tools in allow, and records what it was asked.
type gateStub struct {
	allow map[string]bool
	err   error
	asked []Call
}

func (g *gateStub) Check(_ context.Context, call Call, _ *platformv1.ActionEnvelopeV1) (DelegationDecision, error) {
	g.asked = append(g.asked, call)
	if g.err != nil {
		return DelegationDecision{}, g.err
	}
	if !g.allow[call.Capability] {
		return DelegationDecision{}, deny("delegation_capability_not_granted")
	}
	return DelegationDecision{}, nil
}

// A steer target must pass the delegation gate as well as the registry: an entitled tool the
// agent is not delegated is not a target, and a gate that cannot decide is an error.
func TestSteerTargetMustPassTheDelegationGate(t *testing.T) {
	asked := []string{}
	fake := &fakeCaps{}
	for _, name := range []string{"dataset.read", "dataset.export"} {
		fake.add(tenantA, Capability{Name: name, ToolVersion: 1, BaseRisk: "low", Reversibility: "reversible", Environments: []string{"staging"}})
	}
	caps := entitledCaps{fakeCaps: fake, asked: &asked}
	ctx, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	trusted := trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW)
	gate := &gateStub{allow: map[string]bool{"dataset.read": true}}
	target := steerTarget(caps, "staging", trusted, &platformv1.ActionEnvelopeV1{}, gate)
	for tool, want := range map[string]bool{"dataset.read": true, "dataset.export": false, "dataset.absent": false} {
		if got, err := target(ctx, tool); err != nil || got != want {
			t.Errorf("%s: entitled = %v, %v; want %v", tool, got, err, want)
		}
	}
	if len(gate.asked) != 2 || gate.asked[0].TenantID != tenantA || gate.asked[0].Environment != "staging" {
		t.Errorf("gate asked %+v; want the two registry-entitled tools only", gate.asked)
	}
	// No gate (agp.identity off): the registry alone decides.
	if got, err := steerTarget(caps, "staging", trusted, nil, nil)(ctx, "dataset.export"); err != nil || !got {
		t.Errorf("no gate: entitled = %v, %v; want true", got, err)
	}
	// A gate that cannot decide is an error, not a yes.
	gate.err = ErrDependency
	if got, err := target(ctx, "dataset.read"); err == nil || got {
		t.Errorf("gate unavailable: %v, %v; want an error", got, err)
	}
}

// With the delegation gate on, an accepted steer and both steer denies keep the policy stage
// and their own reasons on the decision row: the target check must not relabel them delegation.
func TestSteerKeepsThePolicyStageWithIdentityOn(t *testing.T) {
	cases := []struct {
		name, steer string
		allow       bool
		code        int
		outcome     string
		reasons     []string
	}{
		{"accepted", `{"tool": "dataset.read"}`, true, 412, "steered:policy_steer", []string{policy.ReasonSteer}},
		{"not delegated", `{"tool": "dataset.read"}`, false, 403, "denied:policy_steer_target_not_allowed", []string{policy.ReasonSteerTargetNotAllowed}},
		{"invalid", `{"tool": "dataset.read", "reason": "use the password"}`, true, 403, "denied:policy_steer_invalid", []string{policy.ReasonSteerInvalid}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resetHooks()
			t.Cleanup(resetHooks)
			h, _ := steerHarness(t, tenantA, tc.steer, true)
			h.gw.identity = func(context.Context) bool { return true }
			gate := &gateStub{allow: map[string]bool{}}
			if tc.allow {
				gate.allow["dataset.read"] = true
			}
			if err := RegisterDelegationChecker(gate); err != nil {
				t.Fatal(err)
			}
			rec := post(t, h.gw, writeCall(tenantA))
			if rec.Code != tc.code {
				t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
			}
			if got := h.recorder.outcomes(); !slices.Equal(got, []string{tc.outcome}) {
				t.Fatalf("audit %v", got)
			}
			row := h.recorder.records[0]
			if row.Decision.Stage != StagePolicy || !slices.Equal(row.Decision.Reasons, tc.reasons) {
				t.Fatalf("decision stage %q reasons %v; want policy %v", row.Decision.Stage, row.Decision.Reasons, tc.reasons)
			}
		})
	}
}
