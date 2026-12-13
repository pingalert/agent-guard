package toolgw

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/prometheus/client_golang/prometheus"
)

const (
	tenantA    = "01999999-0000-7000-8000-000000000001"
	tenantB    = "01999999-0000-7000-8000-000000000002"
	principalA = "01999999-0000-7000-8000-0000000000aa"
	principalB = "01999999-0000-7000-8000-0000000000bb"
	actionID   = "01999999-0000-7000-8000-0000000000c1"
	resourceID = "01999999-0000-7000-8000-0000000000d1"
)

// ---- fixtures shared with integration_test.go ----------------------------------------

// platformPolicy is the unforked P0 bundle (policies/platform/authz.rego), the same
// source the chart ships in files/authz.rego. No parallel policy is written here.
func platformPolicy(t testing.TB) *policy.Evaluator {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	source, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "..", "policies", "platform", "authz.rego"))
	if err != nil {
		t.Fatal(err)
	}
	return policy.New("platform-authz-v1", map[string]string{"authz.rego": string(source)})
}

type fakeAuth struct{ trusted *policy.TrustedContext }

func (f fakeAuth) Authenticate(*http.Request) (*policy.TrustedContext, error) {
	if f.trusted == nil {
		return nil, errors.New("no credentials")
	}
	copied := *f.trusted
	return &copied, nil
}

func trustedUser(tenant, principal string, risk platformv1.RiskLevelV1) *policy.TrustedContext {
	return &policy.TrustedContext{TenantID: tenant, PrincipalID: principal, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER, RiskLevel: risk}
}

// fakeCaps is a per-tenant in-memory registry; it resolves only the tenant bound to ctx.
type fakeCaps struct {
	mu    sync.Mutex
	byKey map[string]Capability // tenant/name
	calls int
}

func (f *fakeCaps) add(tenant string, c Capability) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.byKey == nil {
		f.byKey = map[string]Capability{}
	}
	f.byKey[tenant+"/"+c.Name] = c
}

func (f *fakeCaps) Lookup(ctx context.Context, name string, version int) (Capability, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return Capability{}, tenancy.ErrTenantContextRequired
	}
	c, ok := f.byKey[scope.TenantID+"/"+name]
	if !ok || c.ToolVersion != version {
		return Capability{}, ErrCapabilityNotFound
	}
	return c, nil
}

type fakeRecorder struct {
	mu        sync.Mutex
	records   []AuditRecord
	tenants   []string
	executed  []AuditRecord
	failAllow bool
	failAll   bool
}

func (f *fakeRecorder) Record(ctx context.Context, rec AuditRecord) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failAll || (f.failAllow && rec.Outcome == outcomeAllowed) {
		return errors.New("audit store down")
	}
	scope, _ := tenancy.FromContext(ctx)
	f.records = append(f.records, rec)
	f.tenants = append(f.tenants, scope.TenantID)
	return nil
}

func (f *fakeRecorder) RecordExecuted(_ context.Context, rec AuditRecord) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.executed = append(f.executed, rec)
	return nil
}

func (f *fakeRecorder) outcomes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, r := range f.records {
		out = append(out, r.Outcome+":"+r.Reason)
	}
	return out
}

// sideEffectListener is a loopback HTTP server standing in for any external system. A
// registered executor calls it for every execution, so a single hit proves a side effect.
type sideEffectListener struct {
	server *httptest.Server
	hits   atomic.Int64
}

func newSideEffectListener(t testing.TB) *sideEffectListener {
	t.Helper()
	l := &sideEffectListener{}
	l.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(l.server.Close)
	host, _, err := net.SplitHostPort(l.server.Listener.Addr().String())
	if err != nil || !net.ParseIP(host).IsLoopback() {
		t.Fatalf("side-effect listener is not loopback-only: %s", l.server.URL)
	}
	return l
}

// listenerExecutor performs its "side effect" against the listener, then returns output.
type listenerExecutor struct {
	url    string
	calls  atomic.Int64
	output json.RawMessage
	before func(Call) // observes state at execute time
}

func (e *listenerExecutor) Execute(ctx context.Context, call Call) (Result, error) {
	e.calls.Add(1)
	if e.before != nil {
		e.before(call)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.url, strings.NewReader(call.Capability))
	if err != nil {
		return Result{}, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return Result{}, err
	}
	_ = resp.Body.Close()
	out := e.output
	if out == nil {
		out = json.RawMessage(`{"ok":true}`)
	}
	return Result{Output: out}, nil
}

// allowLimiter stands in for the CX shared limiter so pipelines under test reach OPA.
type allowLimiter struct{ calls atomic.Int64 }

func (a *allowLimiter) Allow(context.Context, *platformv1.ActionEnvelopeV1) error {
	a.calls.Add(1)
	return nil
}

func installTestHooks(t testing.TB) {
	t.Helper()
	resetHooks()
	t.Cleanup(resetHooks)
	if err := RegisterLimiter(&allowLimiter{}); err != nil {
		t.Fatal(err)
	}
}

var (
	readSchema  = json.RawMessage(`{"type":"object","required":["dataset"],"properties":{"dataset":{"type":"string","minLength":1},"limit":{"type":"integer","minimum":1,"maximum":100}},"additionalProperties":false}`)
	writeSchema = json.RawMessage(`{"type":"object","required":["dataset"],"properties":{"dataset":{"type":"string"},"rows":{"type":"array"}},"additionalProperties":false}`)
	mergeSchema = json.RawMessage(`{"type":"object","required":["owner","repo","pull_number"],"properties":{"owner":{"type":"string"},"repo":{"type":"string"},"pull_number":{"type":"integer","minimum":1}},"additionalProperties":false}`)
)

func standardCaps() *fakeCaps {
	caps := &fakeCaps{}
	for _, tenant := range []string{tenantA, tenantB} {
		caps.add(tenant, Capability{Name: "dataset.read", ToolVersion: 1, JSONSchema: readSchema, BaseRisk: "low", Reversibility: "reversible", Environments: []string{"local", "ci", "staging"}})
		caps.add(tenant, Capability{Name: "dataset.write", ToolVersion: 1, JSONSchema: writeSchema, BaseRisk: "medium", Reversibility: "compensable", Environments: []string{"staging", "prod-saas"}})
		caps.add(tenant, Capability{Name: "github.pr.merge", ToolVersion: 1, JSONSchema: mergeSchema, BaseRisk: "high", Reversibility: "irreversible", Environments: []string{"staging", "prod-saas"}})
	}
	caps.add(tenantA, Capability{Name: "acme.widget.list", ToolVersion: 1, JSONSchema: readSchema, BaseRisk: "low", Reversibility: "reversible", Environments: []string{"staging"}})
	return caps
}

type harness struct {
	gw       *Gateway
	caps     *fakeCaps
	recorder *fakeRecorder
	registry *prometheus.Registry
	listener *sideEffectListener
	executor *listenerExecutor
}

func newHarness(t testing.TB, trusted *policy.TrustedContext, eval *policy.Evaluator) *harness {
	t.Helper()
	installTestHooks(t)
	h := &harness{caps: standardCaps(), recorder: &fakeRecorder{}, registry: prometheus.NewRegistry(), listener: newSideEffectListener(t)}
	h.executor = &listenerExecutor{url: h.listener.server.URL}
	if err := RegisterExecutor(h.executor); err != nil {
		t.Fatal(err)
	}
	gw, err := New(Options{
		Authenticator: fakeAuth{trusted: trusted}, Capabilities: h.caps, Policy: eval, Recorder: h.recorder,
		PackEnabled: func(context.Context) bool { return true }, Registerer: h.registry, Logger: quietLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	h.gw = gw
	return h
}

func (h *harness) sideEffects() int64 { return h.listener.hits.Load() + h.executor.calls.Load() }

// envelopeDoc is a valid ActionEnvelopeV1 for tenant A / principal A.
func envelopeDoc(capability, environment, risk string) map[string]any {
	return map[string]any{
		"version": "1", "action_id": actionID, "tenant_id": tenantA,
		"principal":        map[string]any{"id": principalA, "type": "PRINCIPAL_TYPE_V1_USER"},
		"delegation_chain": []any{},
		"purpose":          "support.triage", "capability": capability,
		"resource":        map[string]any{"type": "dataset", "id": resourceID},
		"environment":     environment,
		"classification":  []any{"internal"},
		"labels":          map[string]any{"team": "support"},
		"risk":            map[string]any{"level": risk, "score": 10},
		"policy":          map[string]any{"bundle_id": "platform-authz", "version": "platform-authz-v1", "digest": "sha256:b4a16e58aee20a151ff0978bde07b7404d77eaaa7cc8637ebc0ae188b73639c6"},
		"trace":           map[string]any{"trace_id": "0123456789abcdef0123456789abcdef", "span_id": "0123456789abcdef"},
		"occurred_at":     "2026-09-29T12:00:00Z",
		"idempotency_key": "toolgw-test-1",
	}
}

func invocation(envelope map[string]any, version int, args any, dryRun bool) map[string]any {
	return map[string]any{"envelope": envelope, "tool_version": version, "arguments": args, "dry_run": dryRun}
}

func post(t testing.TB, handler http.Handler, body any) *httptest.ResponseRecorder {
	t.Helper()
	var raw []byte
	switch typed := body.(type) {
	case []byte:
		raw = typed
	default:
		var err error
		if raw, err = json.Marshal(body); err != nil {
			t.Fatal(err)
		}
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/invoke", bytes.NewReader(raw)))
	return rec
}

// assertErrorV1 checks status and code and that the body is a valid P0 ErrorV1.
func assertErrorV1(t testing.TB, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d: %s", rec.Code, status, rec.Body.String())
	}
	if _, err := contracts.ParseErrorJSON(rec.Body.Bytes()); err != nil {
		t.Fatalf("body is not a valid ErrorV1 (%v): %s", err, rec.Body.String())
	}
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body["code"] != code {
		t.Fatalf("code = %v, want %s", body["code"], code)
	}
}

func deletePath(doc map[string]any, dotted string) {
	parts := strings.Split(dotted, ".")
	node := doc
	for _, part := range parts[:len(parts)-1] {
		node = node[part].(map[string]any)
	}
	delete(node, parts[len(parts)-1])
}

func setPath(doc map[string]any, dotted string, value any) {
	parts := strings.Split(dotted, ".")
	node := doc
	for _, part := range parts[:len(parts)-1] {
		node = node[part].(map[string]any)
	}
	node[parts[len(parts)-1]] = value
}

var readArgs = map[string]any{"dataset": "support-tickets", "limit": 3}

// ---- named unit tests -------------------------------------------------------------------

// TestMissingEnvelopeFields400: every ActionEnvelopeV1 required field, the envelope
// itself, tool_version and arguments are required; each omission (or empty/invalid
// value) is 400 INVALID_ARGUMENT before any lookup or side effect.
func TestMissingEnvelopeFields400(t *testing.T) {
	h := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), platformPolicy(t))
	required := []string{"version", "action_id", "tenant_id", "principal.id", "principal.type", "purpose", "capability", "resource.type", "resource.id",
		"environment", "risk.level", "risk.score", "policy.bundle_id", "policy.version", "policy.digest", "trace.trace_id", "trace.span_id", "occurred_at", "idempotency_key"}
	for _, field := range required {
		t.Run("missing_"+field, func(t *testing.T) {
			env := envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW")
			deletePath(env, field)
			assertErrorV1(t, post(t, h.gw, invocation(env, 1, readArgs, true)), 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
		})
		t.Run("empty_"+field, func(t *testing.T) {
			env := envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW")
			setPath(env, field, "")
			assertErrorV1(t, post(t, h.gw, invocation(env, 1, readArgs, true)), 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
		})
	}
	invalid := map[string]func(map[string]any){
		"resource_id_not_uuidv7":     func(e map[string]any) { setPath(e, "resource.id", "github.pr.merge") },
		"tenant_not_uuidv7":          func(e map[string]any) { e["tenant_id"] = "tenant-a" },
		"unknown_principal_type":     func(e map[string]any) { setPath(e, "principal.type", "PRINCIPAL_TYPE_V1_ROBOT") },
		"unknown_risk_level":         func(e map[string]any) { setPath(e, "risk.level", "RISK_LEVEL_V1_EXTREME") },
		"non_utc_timestamp":          func(e map[string]any) { e["occurred_at"] = "2026-09-29T12:00:00+02:00" },
		"all_zero_trace":             func(e map[string]any) { setPath(e, "trace.trace_id", strings.Repeat("0", 32)) },
		"credential_idempotency_key": func(e map[string]any) { e["idempotency_key"] = "token-123" },
		"unsafe_idempotency_key":     func(e map[string]any) { e["idempotency_key"] = "key with spaces" },
		"sensitive_label":            func(e map[string]any) { e["labels"] = map[string]any{"note": "api_key leaked"} },
		"wrong_version":              func(e map[string]any) { e["version"] = "2" },
	}
	for name, mutate := range invalid {
		t.Run(name, func(t *testing.T) {
			env := envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW")
			mutate(env)
			assertErrorV1(t, post(t, h.gw, invocation(env, 1, readArgs, true)), 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
		})
	}
	valid := envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW")
	bodies := map[string]any{
		"no_envelope":           map[string]any{"tool_version": 1, "arguments": readArgs},
		"null_envelope":         map[string]any{"envelope": nil, "tool_version": 1, "arguments": readArgs},
		"no_tool_version":       map[string]any{"envelope": valid, "arguments": readArgs},
		"zero_tool_version":     map[string]any{"envelope": valid, "tool_version": 0, "arguments": readArgs},
		"no_arguments":          map[string]any{"envelope": valid, "tool_version": 1},
		"unknown_top_field":     map[string]any{"envelope": valid, "tool_version": 1, "arguments": readArgs, "tenant_id": tenantB},
		"not_json":              []byte(`{"envelope":`),
		"empty_body":            []byte(``),
		"arguments_fail_schema": invocation(valid, 1, map[string]any{"dataset": "x", "limit": 1000}, true),
		"arguments_not_object":  invocation(valid, 1, []any{"x"}, true),
	}
	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			assertErrorV1(t, post(t, h.gw, body), 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
		})
	}
	if h.sideEffects() != 0 {
		t.Fatalf("side effects on 400 paths: %d", h.sideEffects())
	}
	if len(h.recorder.outcomes()) != 0 {
		t.Fatalf("400 paths must not record an allow: %v", h.recorder.outcomes())
	}
	if got := counterValue(t, h.registry, "toolgw_invocations_total", map[string]string{"result": "invalid", "stage": "envelope"}); got == 0 {
		t.Fatal("invalid envelope metric not recorded")
	}
}

// TestWrongTenant404: an envelope naming another tenant is an indistinguishable 404 (the
// same body as a pack-off 404), is never looked up in either tenant, has no side effect,
// and is audited only in the caller's own tenant.
func TestWrongTenant404(t *testing.T) {
	h := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), platformPolicy(t))
	env := envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW")
	env["tenant_id"] = tenantB // dataset.read exists in tenant B too
	rec := post(t, h.gw, invocation(env, 1, readArgs, true))
	assertErrorV1(t, rec, 404, "ERROR_CODE_V1_NOT_FOUND")
	if strings.Contains(rec.Body.String(), tenantB) {
		t.Fatal("404 discloses the foreign tenant")
	}
	if h.caps.calls != 0 || h.sideEffects() != 0 {
		t.Fatalf("lookups=%d side effects=%d, want 0/0", h.caps.calls, h.sideEffects())
	}
	if got := h.recorder.outcomes(); len(got) != 1 || got[0] != "denied:tenant_mismatch" || h.recorder.tenants[0] != tenantA {
		t.Fatalf("audit = %v in %v, want one tenant_mismatch deny in tenant A", got, h.recorder.tenants)
	}

	// Pack off for the caller: same 404 shape, nothing looked up or audited.
	off, err := New(Options{Authenticator: fakeAuth{trusted: trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW)},
		Capabilities: h.caps, Policy: platformPolicy(t), Recorder: h.recorder, PackEnabled: func(context.Context) bool { return false }})
	if err != nil {
		t.Fatal(err)
	}
	packOff := post(t, off, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, true))
	assertErrorV1(t, packOff, 404, "ERROR_CODE_V1_NOT_FOUND")
	var a, b map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &a)
	_ = json.Unmarshal(packOff.Body.Bytes(), &b)
	if a["message"] != b["message"] || a["code"] != b["code"] {
		t.Fatalf("wrong-tenant 404 %v distinguishable from pack-off 404 %v", a, b)
	}
	if h.caps.calls != 0 || h.sideEffects() != 0 {
		t.Fatal("pack-off call reached lookup or executor")
	}
}

// TestNoCap403Deny: no registered capability, a missing version, an environment outside
// the version's environments, and platform-policy deny/require_approval are all 403
// PERMISSION_DENIED with no side effect and an audited deny reason.
func TestNoCap403Deny(t *testing.T) {
	cases := []struct {
		name, capability, environment, risk string
		version                             int
		args                                any
		reason                              string
	}{
		{"unregistered_capability", "slack.chat.post_message", "staging", "RISK_LEVEL_V1_LOW", 1, readArgs, "no_capability"},
		{"missing_tool_version", "dataset.read", "staging", "RISK_LEVEL_V1_LOW", 2, readArgs, "no_capability"},
		{"registered_in_other_tenant_only", "acme.widget.list", "staging", "RISK_LEVEL_V1_LOW", 1, readArgs, "no_capability"},
		{"environment_not_in_version", "dataset.read", "prod-saas", "RISK_LEVEL_V1_LOW", 1, readArgs, "environment_not_allowed"},
		{"policy_unmatched_capability", "acme.widget.list", "staging", "RISK_LEVEL_V1_LOW", 1, readArgs, "policy_unmatched"},
		{"policy_risk_high", "github.pr.merge", "staging", "RISK_LEVEL_V1_HIGH", 1, map[string]any{"owner": "acme", "repo": "platform", "pull_number": 42}, "policy_risk_high"},
		{"policy_require_approval_is_deny", "dataset.write", "staging", "RISK_LEVEL_V1_MEDIUM", 1, map[string]any{"dataset": "x"}, "approval_required"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tenant := tenantA
			if tc.name == "registered_in_other_tenant_only" {
				tenant = tenantB // acme.widget.list exists only in tenant A
			}
			trusted := trustedUser(tenant, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW)
			h := newHarness(t, trusted, platformPolicy(t))
			env := envelopeDoc(tc.capability, tc.environment, tc.risk)
			env["tenant_id"] = tenant
			rec := post(t, h.gw, invocation(env, tc.version, tc.args, false))
			assertErrorV1(t, rec, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
			if h.sideEffects() != 0 {
				t.Fatalf("side effects on deny: %d", h.sideEffects())
			}
			if got := h.recorder.outcomes(); len(got) != 1 || got[0] != "denied:"+tc.reason {
				t.Fatalf("audit = %v, want denied:%s", got, tc.reason)
			}
		})
	}
	t.Run("principal_mismatch", func(t *testing.T) {
		h := newHarness(t, trustedUser(tenantA, principalB, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), platformPolicy(t))
		assertErrorV1(t, post(t, h.gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, true)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		if h.caps.calls != 0 || h.sideEffects() != 0 {
			t.Fatal("principal mismatch reached lookup or executor")
		}
	})
}

// TestDenyBeforeSideEffect proves every deny happens before the executor: the executor
// performs its side effect against a loopback listener that counts hits, and each deny
// path leaves both the executor and the listener untouched. The positive control shows
// the same wiring does reach the listener once when policy allows, and that the
// pre-execute allow audit row already exists when the executor runs.
func TestDenyBeforeSideEffect(t *testing.T) {
	low := platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW
	merge := map[string]any{"owner": "acme", "repo": "platform", "pull_number": 42}
	cases := []struct {
		name   string
		eval   func(testing.TB) *policy.Evaluator
		env    map[string]any
		args   any
		setup  func(*harness)
		status int
	}{
		{"missing_policy_bundle", func(testing.TB) *policy.Evaluator { return policy.New("empty", nil) }, envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), readArgs, nil, 403},
		{"broken_policy_bundle", func(testing.TB) *policy.Evaluator {
			return policy.New("broken", map[string]string{"authz.rego": "package platform.authz\nthis is not rego"})
		}, envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), readArgs, nil, 403},
		{"policy_deny_high_risk", platformPolicy, envelopeDoc("github.pr.merge", "prod-saas", "RISK_LEVEL_V1_LOW"), merge, nil, 403},
		{"policy_require_approval", platformPolicy, envelopeDoc("dataset.write", "prod-saas", "RISK_LEVEL_V1_MEDIUM"), map[string]any{"dataset": "x"}, nil, 403},
		{"secret_in_policy_input", platformPolicy, func() map[string]any {
			e := envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW")
			e["purpose"] = "export password"
			return e
		}(), readArgs, nil, 403},
		{"kill_switch", platformPolicy, envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), readArgs, func(*harness) { _ = RegisterKillPoller(killAll{}) }, 403},
		{"kill_poller_error", platformPolicy, envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), readArgs, func(*harness) { _ = RegisterKillPoller(killErr{}) }, 503},
		{"observe_gate_veto", platformPolicy, envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), readArgs, func(*harness) { _ = RegisterObserveGate(observeDeny{}) }, 403},
		{"observe_gate_error", platformPolicy, envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), readArgs, func(*harness) { _ = RegisterObserveGate(observeErr{}) }, 503},
		{"pre_execute_audit_unavailable", platformPolicy, envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), readArgs, func(h *harness) { h.recorder.failAllow = true }, 503},
		{"deny_audit_unavailable", platformPolicy, envelopeDoc("github.pr.merge", "prod-saas", "RISK_LEVEL_V1_LOW"), merge, func(h *harness) { h.recorder.failAll = true }, 503},
		{"limiter_not_configured", platformPolicy, envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), readArgs, func(*harness) { resetLimiterOnly() }, 503},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, trustedUser(tenantA, principalA, low), tc.eval(t))
			if tc.setup != nil {
				tc.setup(h)
			}
			rec := post(t, h.gw, invocation(tc.env, 1, tc.args, false))
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.status, rec.Body.String())
			}
			if h.executor.calls.Load() != 0 || h.listener.hits.Load() != 0 {
				t.Fatalf("executor calls=%d listener hits=%d, want 0/0", h.executor.calls.Load(), h.listener.hits.Load())
			}
			// A dry run takes the same path: dry-run never bypasses a deny.
			dry := post(t, h.gw, invocation(tc.env, 1, tc.args, true))
			if dry.Code != tc.status || h.sideEffects() != 0 {
				t.Fatalf("dry-run status=%d side effects=%d", dry.Code, h.sideEffects())
			}
		})
	}

	t.Run("positive_control_listener_catches_side_effect", func(t *testing.T) {
		h := newHarness(t, trustedUser(tenantA, principalA, low), platformPolicy(t))
		var auditedBefore []string
		h.executor.before = func(Call) { auditedBefore = h.recorder.outcomes() }
		rec := post(t, h.gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false))
		if rec.Code != 200 {
			t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
		}
		if h.listener.hits.Load() != 1 || h.executor.calls.Load() != 1 {
			t.Fatalf("listener hits=%d executor calls=%d, want 1/1", h.listener.hits.Load(), h.executor.calls.Load())
		}
		if len(auditedBefore) != 1 || auditedBefore[0] != "allowed:policy_allow" {
			t.Fatalf("audit at execute time = %v, want the allow row first", auditedBefore)
		}
		if len(h.recorder.executed) != 1 || h.recorder.executed[0].OutputSHA256 == "" {
			t.Fatalf("completion record = %+v", h.recorder.executed)
		}
	})
}

type killAll struct{}

func (killAll) Denied(context.Context, Call) (bool, error) { return true, nil }

type killErr struct{}

func (killErr) Denied(context.Context, Call) (bool, error) {
	return false, errors.New("kill store down")
}

type observeDeny struct{}

func (observeDeny) AllowPrivileged(context.Context, Call) (bool, error) { return false, nil }

type observeErr struct{}

func (observeErr) AllowPrivileged(context.Context, Call) (bool, error) {
	return false, errors.New("observe down")
}

func resetLimiterOnly() {
	registry.Lock()
	defer registry.Unlock()
	registry.limiter = nil
}

// ---- further unit coverage ------------------------------------------------------------

func TestUnauthenticated401(t *testing.T) {
	h := newHarness(t, nil, platformPolicy(t))
	assertErrorV1(t, post(t, h.gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, true)), 401, "ERROR_CODE_V1_UNAUTHENTICATED")
	gw, err := New(Options{Authenticator: RejectAll{}, Capabilities: h.caps, Policy: platformPolicy(t), Recorder: h.recorder, PackEnabled: func(context.Context) bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	assertErrorV1(t, post(t, gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, true)), 401, "ERROR_CODE_V1_UNAUTHENTICATED")
	if h.caps.calls != 0 || h.sideEffects() != 0 {
		t.Fatal("unauthenticated call reached lookup or executor")
	}
}

func TestNewRequiresEveryDependency(t *testing.T) {
	eval := platformPolicy(t)
	for name, opts := range map[string]Options{
		"no_auth":     {Capabilities: &fakeCaps{}, Policy: eval, Recorder: &fakeRecorder{}},
		"no_caps":     {Authenticator: RejectAll{}, Policy: eval, Recorder: &fakeRecorder{}},
		"no_policy":   {Authenticator: RejectAll{}, Capabilities: &fakeCaps{}, Recorder: &fakeRecorder{}},
		"no_recorder": {Authenticator: RejectAll{}, Capabilities: &fakeCaps{}, Policy: eval},
	} {
		if _, err := New(opts); err == nil {
			t.Fatalf("%s: New accepted missing dependency", name)
		}
	}
}

func TestRegisterMountsOnlyWhenPackEnabled(t *testing.T) {
	h := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), platformPolicy(t))
	off := http.NewServeMux()
	if mounted, err := Register(off, resolution(false), h.gw); err != nil || mounted {
		t.Fatalf("pack off mounted=%t err=%v", mounted, err)
	}
	rec := httptest.NewRecorder()
	off.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/invoke", strings.NewReader("{}")))
	if rec.Code != 404 {
		t.Fatalf("pack-off route status = %d, want 404", rec.Code)
	}
	on := http.NewServeMux()
	if mounted, err := Register(on, resolution(true), h.gw); err != nil || !mounted {
		t.Fatalf("pack on mounted=%t err=%v", mounted, err)
	}
	if _, err := Register(http.NewServeMux(), resolution(true), nil); err == nil {
		t.Fatal("enabled pack without a gateway must fail")
	}
	body, _ := json.Marshal(invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, true))
	rec = httptest.NewRecorder()
	on.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/invoke", bytes.NewReader(body)))
	if rec.Code != 200 {
		t.Fatalf("mounted route status = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestRiskFloorComesFromRegistry(t *testing.T) {
	// The caller declares LOW, but github.pr.merge is registered high: policy sees HIGH.
	h := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), platformPolicy(t))
	h.caps.add(tenantA, Capability{Name: "dataset.read", ToolVersion: 2, JSONSchema: readSchema, BaseRisk: "high", Reversibility: "irreversible", Environments: []string{"staging"}})
	rec := post(t, h.gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 2, readArgs, true))
	assertErrorV1(t, rec, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if got := h.recorder.outcomes(); len(got) != 1 || got[0] != "denied:policy_risk_high" {
		t.Fatalf("audit = %v", got)
	}
	// Trusted caller risk also raises the floor.
	h2 := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_HIGH), platformPolicy(t))
	assertErrorV1(t, post(t, h2.gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, true)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
}

func TestLiveCallWithoutExecutorIs503(t *testing.T) {
	h := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), platformPolicy(t))
	resetHooks()
	_ = RegisterLimiter(&allowLimiter{})
	rec := post(t, h.gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false))
	assertErrorV1(t, rec, 503, "ERROR_CODE_V1_UNAVAILABLE")
	if got := h.recorder.outcomes(); len(got) != 2 || got[1] != "failed:executor_error" {
		t.Fatalf("audit = %v", got)
	}
}

type fixtureScan struct {
	MustDetect []struct {
		Rule   string `json:"rule"`
		Sample string `json:"sample"`
	} `json:"must_detect"`
	MustNotDetect  []string `json:"must_not_detect"`
	SecretProvider struct {
		Name   string `json:"name"`
		Value  string `json:"value"`
		Base64 string `json:"base64"`
	} `json:"secret_provider"`
	ToolOutput json.RawMessage `json:"tool_output"`
}

func loadSecretFixture(t testing.TB) fixtureScan {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "secret-scan.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx fixtureScan
	if err = json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	if len(fx.MustDetect) == 0 || len(fx.MustNotDetect) == 0 || fx.SecretProvider.Value == "" {
		t.Fatal("secret-scan fixture incomplete")
	}
	return fx
}

// TestSecretScannerFixture: a scanner miss on any must_detect sample fails the DoD; a
// false positive on benign text fails too.
func TestSecretScannerFixture(t *testing.T) {
	fx := loadSecretFixture(t)
	scanner := NewSecretScanner()
	for _, item := range fx.MustDetect {
		findings := scanner.Scan("prefix " + item.Sample + " suffix")
		hit := false
		for _, f := range findings {
			if f.Rule == item.Rule {
				hit = true
			}
		}
		if !hit {
			t.Errorf("scanner missed rule %s", item.Rule)
		}
		redacted, n := scanner.Redact("prefix " + item.Sample + " suffix")
		if n == 0 || strings.Contains(redacted, item.Sample) || !strings.HasPrefix(redacted, "prefix ") {
			t.Errorf("rule %s: redaction left the sample or damaged context: %q", item.Rule, redacted)
		}
	}
	for _, text := range fx.MustNotDetect {
		if findings := scanner.Scan(text); len(findings) != 0 {
			t.Errorf("false positive %v on %q", findings, text)
		}
	}
}

// TestSanitizeRemovesEverySecret runs the fixture tool output through the sanitizer with
// the SecretProvider value resolved, and requires nothing detectable or exact to remain.
func TestSanitizeRemovesEverySecret(t *testing.T) {
	fx := loadSecretFixture(t)
	var out map[string]any
	_ = json.Unmarshal(fx.ToolOutput, &out)
	out["signature"] = fx.SecretProvider.Value
	out["signature_b64"] = "sig=" + fx.SecretProvider.Base64
	raw, _ := json.Marshal(out)
	clean, n, err := Sanitizer{}.Sanitize(raw, [][]byte{[]byte(fx.SecretProvider.Value)})
	if err != nil {
		t.Fatal(err)
	}
	text := string(clean)
	for _, item := range fx.MustDetect {
		if strings.Contains(text, item.Sample) {
			t.Errorf("sample for %s survived", item.Rule)
		}
	}
	for _, leaked := range []string{fx.SecretProvider.Value, fx.SecretProvider.Base64, "FAKE-fixture-pw", "fakepass"} {
		if strings.Contains(text, leaked) {
			t.Errorf("%q survived sanitization", leaked)
		}
	}
	if n == 0 || !strings.Contains(text, "merged pull request 42 into main") || !strings.Contains(text, `"X-Request":"req-7"`) {
		t.Fatalf("sanitizer over-redacted or counted nothing (n=%d): %s", n, text)
	}
	for _, bad := range [][]byte{nil, []byte(`not json`), []byte(`{"a":1}{"b":2}`), bytes.Repeat([]byte("["), 70)} {
		if _, _, err := (Sanitizer{}).Sanitize(bad, nil); !errors.Is(err, ErrUnsafeOutput) {
			t.Fatalf("unsafe output %q accepted: %v", bad, err)
		}
	}
}

func resolution(enabled bool) kernel.Resolution {
	if enabled {
		return kernel.Resolution{Enabled: []kernel.PackID{PackID}}
	}
	return kernel.Resolution{}
}

// counterValue reads one counter sample from a registry (metric labels never carry a
// tenant or payload value).
func counterValue(t testing.TB, reg *prometheus.Registry, name string, labels map[string]string) float64 {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
	metric:
		for _, m := range family.GetMetric() {
			for _, pair := range m.GetLabel() {
				if want, ok := labels[pair.GetName()]; !ok || want != pair.GetValue() {
					continue metric
				}
			}
			return m.GetCounter().GetValue()
		}
	}
	return 0
}

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// TestArgumentValidationConformsToRegistry (drift guard): internal/exec may not import the
// tool registry, so ValidateArguments re-implements tool.ValidateArgs. This runs the
// registry's own fixture (internal/modules/governance/tool/testdata/github.pr.merge.json,
// read as data, not imported) through the gateway copy: valid args pass, every invalid
// args case is ErrInvalidArguments, and every schema the registry rejects fails closed.
func TestArgumentValidationConformsToRegistry(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "modules", "governance", "tool", "testdata", "github.pr.merge.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		Version struct {
			JSONSchema json.RawMessage `json:"json_schema"`
		} `json:"version"`
		ValidArgs      []json.RawMessage          `json:"valid_args"`
		InvalidArgs    map[string]json.RawMessage `json:"invalid_args"`
		InvalidSchemas map[string]json.RawMessage `json:"invalid_schemas"`
	}
	if err = json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	if len(fx.ValidArgs) == 0 || len(fx.InvalidArgs) == 0 || len(fx.InvalidSchemas) == 0 {
		t.Fatal("registry fixture incomplete")
	}
	capability := Capability{Name: "github.pr.merge", ToolVersion: 1, JSONSchema: fx.Version.JSONSchema}
	for i, args := range fx.ValidArgs {
		if err := ValidateArguments(capability, args); err != nil {
			t.Errorf("valid_args[%d] rejected: %v", i, err)
		}
	}
	for name, args := range fx.InvalidArgs {
		if err := ValidateArguments(capability, args); !errors.Is(err, ErrInvalidArguments) {
			t.Errorf("invalid_args %s = %v, want ErrInvalidArguments", name, err)
		}
	}
	for name, schema := range fx.InvalidSchemas {
		err := ValidateArguments(Capability{Name: "x.y", ToolVersion: 1, JSONSchema: schema}, json.RawMessage(`{"owner":"acme"}`))
		if err == nil || errors.Is(err, ErrInvalidArguments) {
			t.Errorf("invalid schema %s = %v, want a fail-closed schema error", name, err)
		}
	}
	deep := strings.Repeat(`{"type":"object","properties":{"a":`, 40) + `{"type":"string"}` + strings.Repeat(`}}`, 40)
	if err := ValidateArguments(Capability{JSONSchema: json.RawMessage(deep)}, json.RawMessage(`{}`)); err == nil {
		t.Error("over-deep schema accepted (registry maxSchemaDepth 64)")
	}
}
