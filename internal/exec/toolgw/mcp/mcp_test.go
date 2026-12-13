package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/shared/delegation"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"go.opentelemetry.io/otel/trace"
)

// Placeholder identifiers only (L-0002): UUIDv7-shaped test values, no real tenant or agent.
const (
	testTenant = "01999999-0000-7000-8000-00000000e001"
	testAgent  = "01999999-0000-7000-8000-00000000e002"
	testUser   = "01999999-0000-7000-8000-00000000e003"
	testEnv    = "staging"
)

// testPolicy allows kb.search and kb.mcp_blocked, except kb.mcp_blocked when the call came through MCP
// (input.labels.mcp_method), so a test can see the policy read the key.
const testPolicy = `package platform.authz

import rego.v1

decision := {"outcome": "deny", "reasons": ["risk_high"], "obligations": []} if {
	input.capability == "kb.mcp_blocked"
	input.labels.mcp_method == "tools/call"
} else := {"outcome": "allow", "reasons": ["capability_allowed"], "obligations": []} if {
	input.capability in {"kb.search", "kb.mcp_blocked"}
} else := {"outcome": "deny", "reasons": ["unmatched"], "obligations": []}
`

type stubAuth struct {
	mu      sync.Mutex
	trusted *policy.TrustedContext
	calls   int
}

func (a *stubAuth) Authenticate(*http.Request) (*policy.TrustedContext, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls++
	if a.trusted == nil {
		return nil, errors.New("no credential")
	}
	copied := *a.trusted
	return &copied, nil
}

func (a *stubAuth) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.calls
}

func agentAuth() *stubAuth {
	return &stubAuth{trusted: &policy.TrustedContext{TenantID: testTenant, PrincipalID: testAgent,
		PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, RiskLevel: platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW}}
}

type stubCaps struct{}

func (stubCaps) Lookup(ctx context.Context, name string, version int) (toolgw.Capability, error) {
	if scope, ok := tenancy.FromContext(ctx); !ok || scope.TenantID != testTenant {
		return toolgw.Capability{}, toolgw.ErrCapabilityNotFound
	}
	if (name != "kb.search" && name != "kb.mcp_blocked") || version < 1 || version > 2 {
		return toolgw.Capability{}, toolgw.ErrCapabilityNotFound
	}
	return toolgw.Capability{Name: name, ToolVersion: version, JSONSchema: json.RawMessage(`{"type":"object"}`),
		BaseRisk: "low", Reversibility: "reversible", Environments: []string{testEnv}}, nil
}

// stubRecorder keeps every decision row and, like PostgresRecorder, reserves the idempotency key of an allowed live
// call: a second one with the same key is ErrConflict (409).
type stubRecorder struct {
	mu       sync.Mutex
	records  []toolgw.AuditRecord
	reserved map[string]bool
}

func (r *stubRecorder) Record(_ context.Context, rec toolgw.AuditRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if rec.Outcome == "allowed" && !rec.DryRun {
		if r.reserved[rec.IdempotencyKey] {
			return toolgw.ErrConflict
		}
		if r.reserved == nil {
			r.reserved = map[string]bool{}
		}
		r.reserved[rec.IdempotencyKey] = true
	}
	r.records = append(r.records, rec)
	return nil
}

func (r *stubRecorder) RecordExecuted(context.Context, toolgw.AuditRecord) error { return nil }

func (r *stubRecorder) last() toolgw.AuditRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.records[len(r.records)-1]
}

func (r *stubRecorder) reasons() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, rec := range r.records {
		out = append(out, rec.Capability+":"+rec.Outcome+":"+rec.Reason)
	}
	return out
}

type stubExecutor struct {
	mu    sync.Mutex
	calls []toolgw.Call
}

func (e *stubExecutor) Execute(_ context.Context, call toolgw.Call) (toolgw.Result, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.calls = append(e.calls, call)
	return toolgw.Result{Output: json.RawMessage(`{"hits":1}`)}, nil
}

func (e *stubExecutor) executed() []toolgw.Call {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]toolgw.Call(nil), e.calls...)
}

// allowLimiter allows and records "<tenant of ctx> <request id>" of each debit.
type allowLimiter struct{ seen *[]string }

func (l allowLimiter) Allow(ctx context.Context, _ *platformv1.ActionEnvelopeV1) error {
	if l.seen != nil {
		scope, _ := tenancy.FromContext(ctx)
		*l.seen = append(*l.seen, scope.TenantID+" "+toolgw.RequestIDFrom(ctx))
	}
	return nil
}

type refuseLimiter struct{ err error }

func (l refuseLimiter) Allow(context.Context, *platformv1.ActionEnvelopeV1) error { return l.err }

type killSwitch struct{ on bool }

func (k killSwitch) Denied(context.Context, toolgw.Call) (bool, error) { return k.on, nil }

type stubTools struct {
	mu         sync.Mutex
	tools      []toolgw.MCPTool
	listErr    error
	latest     int
	latestErr  error
	grants     [][]string
	grantsErr  error
	lists      []string
	latests    []string
	grantReads []string
}

func (s *stubTools) List(ctx context.Context, agentID, environment string) ([]toolgw.MCPTool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	scope, _ := tenancy.FromContext(ctx)
	s.lists = append(s.lists, scope.TenantID+"/"+agentID+"/"+environment)
	return s.tools, s.listErr
}

func (s *stubTools) Latest(ctx context.Context, name, environment string) (int, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	scope, _ := tenancy.FromContext(ctx)
	s.latests = append(s.latests, scope.TenantID+"/"+name+"/"+environment)
	return s.latest, s.latest > 0, s.latestErr
}

func (s *stubTools) Grants(ctx context.Context, agentID, capability, environment string) ([][]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	scope, _ := tenancy.FromContext(ctx)
	s.grantReads = append(s.grantReads, scope.TenantID+"/"+agentID+"/"+capability+"/"+environment)
	return s.grants, s.grantsErr
}

// grantResolver is the delegation store of one grant: testUser to testAgent, kb.search in testEnv, sponsored by
// testUser, the agent's registry sponsor.
type grantResolver struct{}

func (grantResolver) Delegations(_ context.Context, grantor, grantee string) ([]delegation.Delegation, error) {
	if grantor != testUser || grantee != testAgent {
		return nil, nil
	}
	now := time.Now()
	return []delegation.Delegation{{ID: "01999999-0000-7000-8000-00000000e0d1", TenantID: testTenant, GrantorPrincipalID: testUser,
		GranteePrincipalID: testAgent, Capabilities: []string{"kb.search"}, Environments: []string{testEnv}, NotBefore: now.Add(-time.Hour),
		ExpiresAt: now.Add(time.Hour), ChainDepth: 1, SponsorPrincipalID: testUser, State: delegation.StateActive, CreatedAt: now.Add(-time.Hour)}}, nil
}

func (grantResolver) AgentSponsor(context.Context, string) (string, bool, error) {
	return testUser, true, nil
}

type fixture struct {
	h        *Handler
	gw       *toolgw.Gateway
	auth     *stubAuth
	recorder *stubRecorder
	executor *stubExecutor
	tools    *stubTools
	metrics  *prometheus.Registry
}

// newFixture builds the endpoint in front of a real gateway (fakes only at its ports) and resets the process hooks:
// an allowing limiter, a recording executor, no kill and the shared delegation checker over grantResolver. With
// identity, agp.identity is on for the gateway, so its delegation gate decides every call.
func newFixture(t *testing.T, identity ...bool) *fixture {
	t.Helper()
	f := &fixture{auth: agentAuth(), recorder: &stubRecorder{}, executor: &stubExecutor{}, tools: &stubTools{latest: 2}, metrics: prometheus.NewRegistry()}
	for _, err := range []error{toolgw.RegisterLimiter(allowLimiter{}), toolgw.RegisterExecutor(f.executor), toolgw.RegisterKillPoller(killSwitch{}),
		toolgw.RegisterDelegationChecker(toolgw.SharedDelegationChecker{Checker: delegation.Checker{Resolver: grantResolver{}, Now: time.Now}})} {
		if err != nil {
			t.Fatal(err)
		}
	}
	identityOn := len(identity) > 0 && identity[0]
	var err error
	f.gw, err = toolgw.New(toolgw.Options{Authenticator: f.auth, Capabilities: stubCaps{}, Recorder: f.recorder,
		Policy: policy.New("mcp-test", map[string]string{"authz.rego": testPolicy}), PackEnabled: func(context.Context) bool { return true },
		IdentityPackEnabled: func(context.Context) bool { return identityOn }})
	if err != nil {
		t.Fatal(err)
	}
	f.h, err = New(Options{Gateway: f.gw, Authenticator: f.auth, Tools: f.tools, Environment: testEnv,
		PackEnabled: func(context.Context) bool { return true }, Registerer: f.metrics})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

type rpcReply struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int             `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	} `json:"error"`
}

// post sends one MCP request with the headers a conforming client sends: Mcp-Method is method, Mcp-Name is name
// when it is not empty.
func post(t *testing.T, h http.Handler, method, name, body string, mutate ...func(*http.Request)) (*httptest.ResponseRecorder, rpcReply) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderProtocolVersion, ProtocolVersion)
	req.Header.Set(HeaderMethod, method)
	if name != "" {
		req.Header.Set(HeaderName, name)
	}
	for _, m := range mutate {
		m(req)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var reply rpcReply
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil {
			t.Fatalf("reply is not JSON: %v %s", err, rec.Body.String())
		}
	}
	return rec, reply
}

func callBody(name, arguments, meta string) string {
	params := fmt.Sprintf(`{"name":%q`, name)
	if arguments != "" {
		params += `,"arguments":` + arguments
	}
	if meta != "" {
		params += `,"_meta":` + meta
	}
	return `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":` + params + `}}`
}

func errorCode(t *testing.T, reply rpcReply) (int, string) {
	t.Helper()
	if reply.Error == nil {
		t.Fatalf("no JSON-RPC error in %+v", reply)
	}
	var data struct {
		Code string `json:"code"`
	}
	if reply.Error.Data != nil {
		if err := json.Unmarshal(reply.Error.Data, &data); err != nil {
			t.Fatalf("error data is not an object: %s", reply.Error.Data)
		}
	}
	return reply.Error.Code, data.Code
}

// TestToolsCallGoesThroughTheGateway: an allowed tools/call is one gateway invoke: the executor gets the
// capability from Mcp-Name, the arguments, the deployment environment, the authenticated tenant and agent, the
// default purpose and the version Latest resolved; the decision row names the capability; the tool result is
// the gateway's output with its request, action and version in _meta.
func TestToolsCallGoesThroughTheGateway(t *testing.T) {
	f := newFixture(t)
	traceID, _ := trace.TraceIDFromHex("0af7651916cd43dd8448eb211c80319c")
	spanID, _ := trace.SpanIDFromHex("b7ad6b7169203331")
	span := trace.NewSpanContext(trace.SpanContextConfig{TraceID: traceID, SpanID: spanID, TraceFlags: trace.FlagsSampled})
	rec, reply := post(t, f.h, MethodToolsCall, "kb.search", callBody("kb.search", `{"q":"mcp"}`, ""), func(r *http.Request) {
		*r = *r.WithContext(trace.ContextWithSpanContext(r.Context(), span))
	})
	if rec.Code != http.StatusOK || reply.Error != nil || reply.JSONRPC != "2.0" || string(reply.ID) != "7" {
		t.Fatalf("tools/call = %d %s", rec.Code, rec.Body.String())
	}
	var result struct {
		Content []struct{ Type, Text string } `json:"content"`
		IsError bool                          `json:"isError"`
		Meta    map[string]any                `json:"_meta"`
	}
	if err := json.Unmarshal(reply.Result, &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Content) != 1 || result.Content[0].Type != "text" || result.Content[0].Text != `{"hits":1}` || result.IsError {
		t.Fatalf("result = %+v", result)
	}
	if result.Meta[MetaToolVersion] != float64(2) || result.Meta[MetaRequestID] == "" || result.Meta[MetaActionID] == "" || result.Meta[MetaRedactions] != float64(0) {
		t.Fatalf("result _meta = %v", result.Meta)
	}
	calls := f.executor.executed()
	if len(calls) != 1 {
		t.Fatalf("executor calls = %d, want 1", len(calls))
	}
	c := calls[0]
	if c.Capability != "kb.search" || c.ToolVersion != 2 || c.TenantID != testTenant || c.AgentID != testAgent || c.Environment != testEnv ||
		c.Purpose != DefaultPurpose || string(c.Arguments) != `{"q":"mcp"}` || c.DryRun {
		t.Fatalf("executed call = %+v", c)
	}
	if fmt.Sprint(f.tools.latests) != "["+testTenant+"/kb.search/"+testEnv+"]" {
		t.Fatalf("Latest reads = %v", f.tools.latests)
	}
	if got := f.recorder.reasons(); len(got) == 0 || !strings.HasPrefix(got[0], "kb.search:") {
		t.Fatalf("decision rows = %v", got)
	}
	row := f.recorder.last()
	if row.TraceID != traceID.String() || row.SpanID != spanID.String() || row.ActionID != result.Meta[MetaActionID] || row.IdempotencyKey != "mcp:"+row.ActionID {
		t.Fatalf("row trace %s/%s, action %s, key %s: want the request's span and mcp:<action id>", row.TraceID, row.SpanID, row.ActionID, row.IdempotencyKey)
	}
}

// TestPolicyReadsMcpMethod: the first gate sees input.labels.mcp_method on an MCP call and the
// capability equal to Mcp-Name, so the test policy denies kb.mcp_blocked through MCP; the same call through
// the invoke route without the label is allowed; an invoke body that names the label itself is refused 400.
func TestPolicyReadsMcpMethod(t *testing.T) {
	f := newFixture(t)
	_, reply := post(t, f.h, MethodToolsCall, "kb.mcp_blocked", callBody("kb.mcp_blocked", `{}`, `{"io.pingalert.agentguard/tool_version":1}`))
	if code, data := errorCode(t, reply); code != CodeRefused || data != "ERROR_CODE_V1_PERMISSION_DENIED" {
		t.Fatalf("MCP call of kb.mcp_blocked = %d %s, want refused permission denied", code, data)
	}
	if got := f.recorder.reasons(); len(got) != 1 || got[0] != "kb.mcp_blocked:denied:policy_risk_high" {
		t.Fatalf("decision rows = %v", got)
	}
	if len(f.executor.executed()) != 0 {
		t.Fatal("a denied MCP call reached the executor")
	}
	rest := func(labels map[string]string) int {
		t.Helper()
		envelope := map[string]any{"version": "1", "action_id": "01999999-0000-7000-8000-00000000e0a1", "tenant_id": testTenant,
			"principal": map[string]any{"id": testAgent, "type": "PRINCIPAL_TYPE_V1_AGENT"}, "purpose": "rest", "capability": "kb.mcp_blocked",
			"resource": map[string]any{"type": "doc", "id": "01999999-0000-7000-8000-00000000e0a2"}, "environment": testEnv, "labels": labels,
			"classification": []string{"internal"},
			"risk":           map[string]any{"level": "RISK_LEVEL_V1_LOW", "score": 0}, "policy": map[string]any{"bundle_id": "b", "version": "v", "digest": "d"},
			"trace":       map[string]any{"trace_id": "0af7651916cd43dd8448eb211c80319c", "span_id": "b7ad6b7169203331"},
			"occurred_at": "2026-12-02T10:00:00Z", "idempotency_key": "rest-" + fmt.Sprint(len(labels))}
		raw, err := json.Marshal(map[string]any{"envelope": envelope, "tool_version": 1, "arguments": map[string]any{}})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/invoke", bytes.NewReader(raw))
		rec := httptest.NewRecorder()
		f.gw.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := rest(map[string]string{}); code != http.StatusOK {
		t.Fatalf("invoke route without the label = %d, want 200", code)
	}
	if code := rest(map[string]string{toolgw.MCPMethodLabel: MethodToolsCall}); code != http.StatusBadRequest {
		t.Fatalf("invoke route naming %s = %d, want 400", toolgw.MCPMethodLabel, code)
	}
}

// TestKillStopsAnMCPCall: the gateway's kill stage decides an MCP call: refused, recorded, never executed.
func TestKillStopsAnMCPCall(t *testing.T) {
	f := newFixture(t)
	if err := toolgw.RegisterKillPoller(killSwitch{on: true}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = toolgw.RegisterKillPoller(killSwitch{}) })
	_, reply := post(t, f.h, MethodToolsCall, "kb.search", callBody("kb.search", `{}`, ""))
	if code, data := errorCode(t, reply); code != CodeRefused || data != "ERROR_CODE_V1_PERMISSION_DENIED" {
		t.Fatalf("killed call = %d %s", code, data)
	}
	if got := f.recorder.reasons(); len(got) != 1 || got[0] != "kb.search:denied:kill_switch" {
		t.Fatalf("decision rows = %v", got)
	}
	if len(f.executor.executed()) != 0 {
		t.Fatal("a killed MCP call reached the executor")
	}
}

// TestAuthenticatedOnce: a tools/call verifies its credential once, at the endpoint, and the gateway reuses that
// verification; a gateway with another authenticator verifies again and its refusal is the endpoint's 401.
func TestAuthenticatedOnce(t *testing.T) {
	f := newFixture(t)
	if rec, reply := post(t, f.h, MethodToolsCall, "kb.search", callBody("kb.search", `{}`, "")); rec.Code != http.StatusOK || reply.Error != nil {
		t.Fatalf("tools/call = %d %s", rec.Code, rec.Body.String())
	}
	if n := f.auth.count(); n != 1 {
		t.Fatalf("credential verified %d times, want 1", n)
	}
	refusing := &stubAuth{}
	gw, err := toolgw.New(toolgw.Options{Authenticator: refusing, Capabilities: stubCaps{}, Recorder: f.recorder,
		Policy: policy.New("mcp-test", map[string]string{"authz.rego": testPolicy}), PackEnabled: func(context.Context) bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(Options{Gateway: gw, Authenticator: f.auth, Tools: f.tools, Environment: testEnv, PackEnabled: func(context.Context) bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	rec, reply := post(t, h, MethodToolsCall, "kb.search", callBody("kb.search", `{}`, ""))
	if code, _ := errorCode(t, reply); rec.Code != http.StatusUnauthorized || code != CodeUnauthenticated || refusing.count() != 1 {
		t.Fatalf("gateway with another authenticator = %d %d (its verifications %d), want 401", rec.Code, code, refusing.count())
	}
	if len(f.executor.executed()) != 1 {
		t.Fatal("the refused call reached the executor")
	}
}

// TestRefusedBeforeTheGateway: authentication, the pack, the media type, the protocol version, the JSON-RPC shape
// and the MCP headers are checked before anything runs; a notification runs nothing; an unknown method is -32601.
func TestRefusedBeforeTheGateway(t *testing.T) {
	list := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	call := callBody("kb.search", `{}`, "")
	cases := []struct {
		name, method, tool, body string
		mutate                   func(*http.Request)
		status, code             int
	}{
		{"wrong content type", MethodToolsList, "", list, func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, http.StatusUnsupportedMediaType, CodeInvalidRequest},
		{"old protocol version", MethodToolsList, "", list, func(r *http.Request) { r.Header.Set(HeaderProtocolVersion, "2025-06-18") }, http.StatusBadRequest, CodeInvalidRequest},
		{"no protocol version", MethodToolsList, "", list, func(r *http.Request) { r.Header.Del(HeaderProtocolVersion) }, http.StatusBadRequest, CodeInvalidRequest},
		{"not JSON", MethodToolsList, "", `{"jsonrpc":`, nil, http.StatusBadRequest, CodeParseError},
		{"batch", MethodToolsList, "", "[" + list + "]", nil, http.StatusBadRequest, CodeInvalidRequest},
		{"unknown member", MethodToolsList, "", `{"jsonrpc":"2.0","id":1,"method":"tools/list","extra":1}`, nil, http.StatusBadRequest, CodeInvalidRequest},
		{"jsonrpc 1.0", MethodToolsList, "", `{"jsonrpc":"1.0","id":1,"method":"tools/list"}`, nil, http.StatusBadRequest, CodeInvalidRequest},
		{"null id", MethodToolsList, "", `{"jsonrpc":"2.0","id":null,"method":"tools/list"}`, nil, http.StatusBadRequest, CodeInvalidRequest},
		{"object id", MethodToolsList, "", `{"jsonrpc":"2.0","id":{},"method":"tools/list"}`, nil, http.StatusBadRequest, CodeInvalidRequest},
		{"params not an object", MethodToolsList, "", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":[]}`, nil, http.StatusBadRequest, CodeInvalidRequest},
		{"too large", MethodToolsList, "", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"pad":"` + strings.Repeat("a", maxBodyBytes) + `"}}}`, nil, http.StatusBadRequest, CodeInvalidRequest},
		{"no Mcp-Method", MethodToolsCall, "kb.search", call, func(r *http.Request) { r.Header.Del(HeaderMethod) }, http.StatusBadRequest, CodeInvalidRequest},
		{"Mcp-Method differs", MethodToolsList, "kb.search", call, nil, http.StatusBadRequest, CodeInvalidRequest},
		{"two Mcp-Method values", MethodToolsCall, "kb.search", call, func(r *http.Request) { r.Header.Add(HeaderMethod, MethodToolsCall) }, http.StatusBadRequest, CodeInvalidRequest},
		{"no Mcp-Name", MethodToolsCall, "", call, nil, http.StatusBadRequest, CodeInvalidRequest},
		{"Mcp-Name differs", MethodToolsCall, "kb.mcp_blocked", call, nil, http.StatusBadRequest, CodeInvalidRequest},
		{"two Mcp-Name values", MethodToolsCall, "kb.search", call, func(r *http.Request) { r.Header.Add(HeaderName, "kb.search") }, http.StatusBadRequest, CodeInvalidRequest},
		{"Mcp-Name on tools/list", MethodToolsList, "kb.search", list, nil, http.StatusBadRequest, CodeInvalidRequest},
		{"unknown method", "resources/list", "", `{"jsonrpc":"2.0","id":1,"method":"resources/list"}`, nil, http.StatusOK, CodeMethodNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			var mutate []func(*http.Request)
			if tc.mutate != nil {
				mutate = append(mutate, tc.mutate)
			}
			rec, reply := post(t, f.h, tc.method, tc.tool, tc.body, mutate...)
			if code, _ := errorCode(t, reply); rec.Code != tc.status || code != tc.code {
				t.Fatalf("%s = %d %d, want %d %d (%s)", tc.name, rec.Code, code, tc.status, tc.code, rec.Body.String())
			}
			if len(f.executor.executed()) != 0 || len(f.recorder.reasons()) != 0 || len(f.tools.lists) != 0 {
				t.Fatalf("%s ran something: executed %d, rows %v, lists %v", tc.name, len(f.executor.executed()), f.recorder.reasons(), f.tools.lists)
			}
		})
	}
	f := newFixture(t)
	rec, _ := post(t, f.h, MethodToolsCall, "kb.search", `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"kb.search"}}`)
	if rec.Code != http.StatusAccepted || rec.Body.Len() != 0 || len(f.executor.executed()) != 0 || len(f.recorder.reasons()) != 0 {
		t.Fatalf("notification = %d %q, executed %d", rec.Code, rec.Body.String(), len(f.executor.executed()))
	}
}

// TestUnauthenticatedAndPackOff: no credential is 401 before anything else; the pack off (or no pack function)
// is 404 for an authenticated caller.
func TestUnauthenticatedAndPackOff(t *testing.T) {
	f := newFixture(t)
	f.auth.trusted = nil
	rec, reply := post(t, f.h, MethodToolsList, "", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") })
	if code, _ := errorCode(t, reply); rec.Code != http.StatusUnauthorized || code != CodeUnauthenticated || string(reply.ID) != "null" {
		t.Fatalf("no credential = %d %s", rec.Code, rec.Body.String())
	}
	for _, pack := range []func(context.Context) bool{nil, func(context.Context) bool { return false }} {
		g := newFixture(t)
		h, err := New(Options{Gateway: g.gw, Authenticator: g.auth, Tools: g.tools, Environment: testEnv, PackEnabled: pack})
		if err != nil {
			t.Fatal(err)
		}
		rec, reply = post(t, h, MethodToolsList, "", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		if code, _ := errorCode(t, reply); rec.Code != http.StatusNotFound || code != CodeRefused || len(g.tools.lists) != 0 {
			t.Fatalf("pack off = %d %s", rec.Code, rec.Body.String())
		}
	}
	for _, opts := range []Options{{Authenticator: f.auth, Tools: f.tools, Environment: testEnv}, {Gateway: f.gw, Tools: f.tools, Environment: testEnv},
		{Gateway: f.gw, Authenticator: f.auth, Environment: testEnv}, {Gateway: f.gw, Authenticator: f.auth, Tools: f.tools}} {
		if _, err := New(opts); err == nil {
			t.Fatalf("New(%+v) accepted a missing option", opts)
		}
	}
}

// TestToolsListGrantedOnly: tools/list debits the gateway quota of the caller's tenant, then lists the agent's granted tools in the
// deployment environment, at most toolgw.MaxMCPTools, each with its version in _meta. A quota denial, a registry
// failure and a cursor are refused; a principal that is not an agent is listed nothing.
func TestToolsListGrantedOnly(t *testing.T) {
	f := newFixture(t)
	var seen []string
	if err := toolgw.RegisterLimiter(allowLimiter{seen: &seen}); err != nil {
		t.Fatal(err)
	}
	for i := range toolgw.MaxMCPTools + 3 {
		f.tools.tools = append(f.tools.tools, toolgw.MCPTool{Name: fmt.Sprintf("kb.t%03d", i), Description: "d", ToolVersion: 3, InputSchema: json.RawMessage(`{"type":"object"}`)})
	}
	rec, reply := post(t, f.h, MethodToolsList, "", `{"jsonrpc":"2.0","id":"a","method":"tools/list","params":{}}`)
	var result struct {
		Tools []struct {
			Name        string          `json:"name"`
			Description string          `json:"description"`
			InputSchema json.RawMessage `json:"inputSchema"`
			Meta        map[string]any  `json:"_meta"`
		} `json:"tools"`
	}
	if rec.Code != http.StatusOK || reply.Error != nil || json.Unmarshal(reply.Result, &result) != nil || string(reply.ID) != `"a"` {
		t.Fatalf("tools/list = %d %s", rec.Code, rec.Body.String())
	}
	if len(result.Tools) != toolgw.MaxMCPTools || result.Tools[0].Name != "kb.t000" || result.Tools[0].Description != "d" ||
		string(result.Tools[0].InputSchema) != `{"type":"object"}` || result.Tools[0].Meta[MetaToolVersion] != float64(3) {
		t.Fatalf("listed %d tools, first %+v", len(result.Tools), result.Tools[0])
	}
	if fmt.Sprint(f.tools.lists) != "["+testTenant+"/"+testAgent+"/"+testEnv+"]" || len(seen) != 1 || !strings.HasPrefix(seen[0], testTenant+" ") ||
		len(seen[0]) == len(testTenant)+1 {
		t.Fatalf("List reads %v, limiter calls %v, want one debit of the caller's tenant with a request id", f.tools.lists, seen)
	}
	if err := toolgw.RegisterLimiter(refuseLimiter{err: &toolgw.RateLimitedError{RetryAfter: 1500 * time.Millisecond}}); err != nil {
		t.Fatal(err)
	}
	rec, reply = post(t, f.h, MethodToolsList, "", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if code, data := errorCode(t, reply); code != CodeRefused || data != "ERROR_CODE_V1_RESOURCE_EXHAUSTED" || rec.Header().Get("Retry-After") != "2" || len(f.tools.lists) != 1 {
		t.Fatalf("rate limited tools/list = %d %s %s", code, data, rec.Header().Get("Retry-After"))
	}
	if err := toolgw.RegisterLimiter(refuseLimiter{err: errors.New("valkey down")}); err != nil {
		t.Fatal(err)
	}
	if _, reply = post(t, f.h, MethodToolsList, "", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); func() bool { c, d := errorCode(t, reply); return c != CodeRefused || d != "ERROR_CODE_V1_UNAVAILABLE" }() || len(f.tools.lists) != 1 {
		t.Fatalf("limiter failure = %+v, lists %v", reply.Error, f.tools.lists)
	}
	if err := toolgw.RegisterLimiter(allowLimiter{}); err != nil {
		t.Fatal(err)
	}
	f.tools.listErr = toolgw.ErrDependency
	if _, reply = post(t, f.h, MethodToolsList, "", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); func() bool { c, d := errorCode(t, reply); return c != CodeRefused || d != "ERROR_CODE_V1_UNAVAILABLE" }() {
		t.Fatalf("registry failure = %+v", reply.Error)
	}
	if _, reply = post(t, f.h, MethodToolsList, "", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":"x"}}`); func() bool { c, _ := errorCode(t, reply); return c != CodeInvalidParams }() {
		t.Fatalf("cursor = %+v", reply.Error)
	}
	f.tools.listErr = nil
	before := len(f.tools.lists)
	f.auth.trusted.PrincipalType, f.auth.trusted.PrincipalID = platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER, testUser
	rec, reply = post(t, f.h, MethodToolsList, "", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if rec.Code != http.StatusOK || reply.Error != nil || string(reply.Result) != `{"tools":[]}` || len(f.tools.lists) != before {
		t.Fatalf("user tools/list = %d %s", rec.Code, rec.Body.String())
	}
}

// TestToolsCallParams: the params a tools/call is refused for (a name that is not a capability, bad arguments, a bad
// _meta version, purpose, idempotency key or chain) never reach the registry or the gateway; a _meta version,
// purpose, idempotency key and delegation chain reach the envelope, and a replayed key is the gateway's 409; a
// registry failure resolving the version is refused unavailable; a tool with no version here is sent as version 1
// and the gateway records its own deny.
func TestToolsCallParams(t *testing.T) {
	for _, tc := range []struct{ name, arguments, meta string }{
		{"arguments not an object", `[1]`, ""},
		{"arguments null", `null`, ""},
		{"version zero", `{}`, `{"io.pingalert.agentguard/tool_version":0}`},
		{"version not a number", `{}`, `{"io.pingalert.agentguard/tool_version":"2"}`},
		{"purpose with a space", `{}`, `{"io.pingalert.agentguard/purpose":"a b"}`},
		{"purpose not a string", `{}`, `{"io.pingalert.agentguard/purpose":5}`},
		{"chain not an array", `{}`, `{"io.pingalert.agentguard/delegation_chain":{}}`},
		{"key with a space", `{}`, `{"io.pingalert.agentguard/idempotency_key":"a b"}`},
		{"key naming a token", `{}`, `{"io.pingalert.agentguard/idempotency_key":"retry-token-1"}`},
		{"key empty", `{}`, `{"io.pingalert.agentguard/idempotency_key":""}`},
		{"key not a string", `{}`, `{"io.pingalert.agentguard/idempotency_key":5}`},
	} {
		f := newFixture(t)
		_, reply := post(t, f.h, MethodToolsCall, "kb.search", callBody("kb.search", tc.arguments, tc.meta))
		if code, _ := errorCode(t, reply); code != CodeInvalidParams || len(reply.Error.Data) != 0 || len(f.recorder.reasons()) != 0 || len(f.executor.executed()) != 0 {
			t.Fatalf("%s = %d %s, rows %v, want the endpoint's own invalid params (no data)", tc.name, code, reply.Error.Data, f.recorder.reasons())
		}
	}
	f := newFixture(t)
	if _, reply := post(t, f.h, MethodToolsCall, "KB.Search", callBody("KB.Search", `{}`, "")); func() bool { c, _ := errorCode(t, reply); return c != CodeInvalidParams || len(reply.Error.Data) != 0 }() ||
		len(f.tools.latests) != 0 || len(f.tools.grantReads) != 0 || len(f.recorder.reasons()) != 0 {
		t.Fatalf("a name that is not a capability = %+v, Latest reads %v, rows %v", reply.Error, f.tools.latests, f.recorder.reasons())
	}
	if _, reply := post(t, f.h, MethodToolsCall, "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":""}}`, func(r *http.Request) { r.Header.Set(HeaderName, "") }); func() bool { c, _ := errorCode(t, reply); return c != CodeInvalidParams || len(reply.Error.Data) != 0 }() {
		t.Fatalf("empty name = %+v", reply.Error)
	}
	_, reply := post(t, f.h, MethodToolsCall, "kb.search", callBody("kb.search", "", `{"io.pingalert.agentguard/tool_version":1,"io.pingalert.agentguard/purpose":"triage:mcp"}`))
	calls := f.executor.executed()
	if reply.Error != nil || len(calls) != 1 || calls[0].ToolVersion != 1 || calls[0].Purpose != "triage:mcp" || string(calls[0].Arguments) != `{}` || len(f.tools.latests) != 0 {
		t.Fatalf("_meta version and purpose: %+v %+v latests %v", reply.Error, calls, f.tools.latests)
	}
	chain := `[{"id":"` + testUser + `","type":"PRINCIPAL_TYPE_V1_USER"}]`
	_, reply = post(t, f.h, MethodToolsCall, "kb.search", callBody("kb.search", `{}`, `{"io.pingalert.agentguard/delegation_chain":`+chain+`}`))
	if calls = f.executor.executed(); reply.Error != nil || len(calls) != 2 || fmt.Sprint(calls[1].DelegationChain) != "["+testUser+"]" {
		t.Fatalf("delegation chain: %+v %+v", reply.Error, calls)
	}
	_, reply = post(t, f.h, MethodToolsCall, "kb.search", callBody("kb.search", `{}`, `{"io.pingalert.agentguard/delegation_chain":[{"id":"x","type":"PRINCIPAL_TYPE_V1_USER"}]}`))
	if code, data := errorCode(t, reply); code != CodeInvalidParams || data != "ERROR_CODE_V1_INVALID_ARGUMENT" || len(f.executor.executed()) != 2 {
		t.Fatalf("malformed chain = %d %s, want the gateway's invalid params", code, data)
	}
	keyed := callBody("kb.search", `{}`, `{"io.pingalert.agentguard/idempotency_key":"client:retry/7"}`)
	_, reply = post(t, f.h, MethodToolsCall, "kb.search", keyed)
	if calls = f.executor.executed(); reply.Error != nil || len(calls) != 3 || calls[2].IdempotencyKey != "client:retry/7" {
		t.Fatalf("client idempotency key: %+v %+v", reply.Error, calls)
	}
	_, reply = post(t, f.h, MethodToolsCall, "kb.search", keyed)
	if code, data := errorCode(t, reply); code != CodeRefused || data != "ERROR_CODE_V1_ALREADY_EXISTS" || len(f.executor.executed()) != 3 {
		t.Fatalf("replayed key = %d %s, executed %d, want the gateway's 409 and no second execution", code, data, len(f.executor.executed()))
	}
	f.tools.latestErr = toolgw.ErrDependency
	_, reply = post(t, f.h, MethodToolsCall, "kb.search", callBody("kb.search", `{}`, ""))
	if code, data := errorCode(t, reply); code != CodeRefused || data != "ERROR_CODE_V1_UNAVAILABLE" || len(f.executor.executed()) != 3 {
		t.Fatalf("Latest failure = %d %s", code, data)
	}
	f.tools.latestErr, f.tools.latest = nil, 0
	_, reply = post(t, f.h, MethodToolsCall, "kb.unknown", callBody("kb.unknown", `{}`, ""))
	if code, data := errorCode(t, reply); code != CodeRefused || data != "ERROR_CODE_V1_PERMISSION_DENIED" {
		t.Fatalf("unknown tool = %d %s", code, data)
	}
	if got, last := f.recorder.reasons(), f.recorder.last(); got[len(got)-1] != "kb.unknown:denied:no_capability" || last.ToolVersion != 1 {
		t.Fatalf("unknown tool rows = %v, version %d, want no_capability at version 1", got, last.ToolVersion)
	}
}

// TestAnswerMapping: a gateway answer becomes the endpoint's: the 412 and 409 bodies pass through verbatim as data,
// a 429 keeps Retry-After, a 400 is invalid params, a 401 is the endpoint's 401, a 200 carries the output headers,
// an error body the endpoint cannot read is refused unavailable, and a 200 it cannot read is CodeOutcomeUnknown
// with its own data and no Retry-After or output header (the tool ran: never a retryable answer).
func TestAnswerMapping(t *testing.T) {
	precondition := `{"code":"ERROR_CODE_V1_FAILED_PRECONDITION","message":"failed precondition","request_id":"r","details":["reason=hitl_required","risk_score=70"],"decision_id":"d","reason_class":"approval"}`
	cases := []struct {
		name         string
		status       int
		header       map[string]string
		body         string
		httpStatus   int
		code         int
		data         string
		headerCopied map[string]string
	}{
		{"approval", http.StatusPreconditionFailed, nil, precondition, http.StatusOK, CodeRefused, precondition, nil},
		{"quota", http.StatusTooManyRequests, map[string]string{"Retry-After": "3"}, `{"code":"ERROR_CODE_V1_RESOURCE_EXHAUSTED"}`, http.StatusOK, CodeRefused, `{"code":"ERROR_CODE_V1_RESOURCE_EXHAUSTED"}`, map[string]string{"Retry-After": "3"}},
		{"bad envelope", http.StatusBadRequest, nil, `{"code":"ERROR_CODE_V1_INVALID_ARGUMENT"}`, http.StatusOK, CodeInvalidParams, `{"code":"ERROR_CODE_V1_INVALID_ARGUMENT"}`, nil},
		{"unauthenticated", http.StatusUnauthorized, nil, `{"code":"ERROR_CODE_V1_UNAUTHENTICATED"}`, http.StatusUnauthorized, CodeUnauthenticated, "", nil},
		{"not JSON", http.StatusServiceUnavailable, nil, `upstream`, http.StatusOK, CodeRefused, `{"code":"ERROR_CODE_V1_UNAVAILABLE","message":"unavailable"}`, nil},
		{"200 unreadable", http.StatusOK, map[string]string{"X-Agent-Guard-Output-Injection-Score": "93", "Retry-After": "1"}, `{"output":`, http.StatusOK, CodeOutcomeUnknown,
			string(outcomeUnknownData), map[string]string{"X-Agent-Guard-Output-Injection-Score": "", "Retry-After": ""}},
		{"200 without output", http.StatusOK, nil, `{"request_id":"r"}`, http.StatusOK, CodeOutcomeUnknown, string(outcomeUnknownData), map[string]string{"Retry-After": ""}},
		{"200 scored", http.StatusOK, map[string]string{"X-Agent-Guard-Output-Injection-Score": "93", "X-Agent-Guard-Output-Spotlit": "datamark-v1", "X-Other": "no"},
			`{"request_id":"r","action_id":"a","tool_version":2,"output":{"spotlight":"datamark-v1"},"redactions":1}`, http.StatusOK, 0, "",
			map[string]string{"X-Agent-Guard-Output-Injection-Score": "93", "X-Agent-Guard-Output-Spotlit": "datamark-v1", "X-Other": ""}},
		{"replayed key", http.StatusConflict, nil, `{"code":"ERROR_CODE_V1_ALREADY_EXISTS","message":"conflict"}`, http.StatusOK, CodeRefused,
			`{"code":"ERROR_CODE_V1_ALREADY_EXISTS","message":"conflict"}`, nil},
	}
	for _, tc := range cases {
		f := newFixture(t)
		f.h.invoke = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			for k, v := range tc.header {
				w.Header().Set(k, v)
			}
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(tc.body))
		})
		rec, reply := post(t, f.h, MethodToolsCall, "kb.search", callBody("kb.search", `{}`, ""))
		if rec.Code != tc.httpStatus {
			t.Fatalf("%s: HTTP %d, want %d", tc.name, rec.Code, tc.httpStatus)
		}
		for k, v := range tc.headerCopied {
			if got := rec.Header().Get(k); got != v {
				t.Fatalf("%s: header %s = %q, want %q", tc.name, k, got, v)
			}
		}
		if tc.code == 0 {
			if reply.Error != nil || !strings.Contains(string(reply.Result), `"text":"{\"spotlight\":\"datamark-v1\"}"`) || !strings.Contains(string(reply.Result), `"io.pingalert.agentguard/redactions":1`) {
				t.Fatalf("%s: result %s", tc.name, rec.Body.String())
			}
			continue
		}
		if reply.Error == nil || reply.Error.Code != tc.code || string(reply.Error.Data) != tc.data {
			t.Fatalf("%s: error %s, want code %d data %s", tc.name, rec.Body.String(), tc.code, tc.data)
		}
		if tc.code == CodeOutcomeUnknown && (reply.Error.Message != outcomeUnknownMessage || strings.Contains(string(reply.Error.Data), "ERROR_CODE_V1_")) {
			t.Fatalf("%s: %s, want the fixed do-not-retry answer with no ErrorV1 code", tc.name, rec.Body.String())
		}
	}
}

// TestRequestsMetric: toolgw_mcp_requests_total counts each request by method and result: a gateway refusal is
// refused; the endpoint's own quota denial and registry or limiter failure are rate_limited and unavailable; a
// gateway 200 it cannot read is outcome_unknown.
func TestRequestsMetric(t *testing.T) {
	f := newFixture(t)
	post(t, f.h, MethodToolsCall, "kb.search", callBody("kb.search", `{}`, ""))
	post(t, f.h, MethodToolsCall, "kb.mcp_blocked", callBody("kb.mcp_blocked", `{}`, `{"io.pingalert.agentguard/tool_version":1}`))
	post(t, f.h, MethodToolsList, "", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	post(t, f.h, "ping", "", `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	if err := toolgw.RegisterLimiter(refuseLimiter{err: &toolgw.RateLimitedError{RetryAfter: time.Second}}); err != nil {
		t.Fatal(err)
	}
	post(t, f.h, MethodToolsList, "", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if err := toolgw.RegisterLimiter(refuseLimiter{err: errors.New("valkey down")}); err != nil {
		t.Fatal(err)
	}
	post(t, f.h, MethodToolsList, "", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	f.h.invoke = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"output":`)) })
	post(t, f.h, MethodToolsCall, "kb.search", callBody("kb.search", `{}`, ""))
	f.auth.trusted = nil
	post(t, f.h, MethodToolsList, "", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	for _, want := range []struct {
		method, result string
		n              float64
	}{{MethodToolsCall, resultOK, 1}, {MethodToolsCall, resultRefused, 1}, {MethodToolsList, resultOK, 1}, {"other", resultUnknownMethod, 1},
		{MethodToolsList, resultRateLimited, 1}, {MethodToolsList, resultUnavailable, 1}, {MethodToolsCall, resultOutcomeUnknown, 1}, {"other", resultUnauthenticated, 1}} {
		var m dto.Metric
		if err := f.h.requests.WithLabelValues(want.method, want.result).Write(&m); err != nil || m.GetCounter().GetValue() != want.n {
			got := m.GetCounter().GetValue()
			t.Fatalf("toolgw_mcp_requests_total{%s,%s} = %v, want %v", want.method, want.result, got, want.n)
		}
	}
	families, err := f.metrics.Gather()
	if err != nil || len(families) != 1 || families[0].GetName() != "toolgw_mcp_requests_total" || len(families[0].GetMetric()) != 8 {
		t.Fatalf("gathered %v %v, want 8 series of toolgw_mcp_requests_total", families, err)
	}
}

// TestProposedDelegationChain (the user's ruling on O-5): with agp.identity on, an agent's tools/call whose
// _meta names no chain carries the chain of the agent's one direct grant, and the delegation gate verifies it; with
// no grant or two, nothing is proposed and the gate denies delegation_missing; a chain in _meta is never replaced; a
// failed grant read is refused unavailable; a user's call reads no grant.
func TestProposedDelegationChain(t *testing.T) {
	f := newFixture(t, true)
	f.tools.grants = [][]string{{testUser}}
	_, reply := post(t, f.h, MethodToolsCall, "kb.search", callBody("kb.search", `{}`, ""))
	calls := f.executor.executed()
	if reply.Error != nil || len(calls) != 1 || fmt.Sprint(calls[0].DelegationChain) != "["+testUser+"]" {
		t.Fatalf("one grant: %+v, executed %+v", reply.Error, calls)
	}
	if fmt.Sprint(f.tools.grantReads) != "["+testTenant+"/"+testAgent+"/kb.search/"+testEnv+"]" {
		t.Fatalf("grant reads = %v", f.tools.grantReads)
	}
	for _, grants := range [][][]string{nil, {{testUser}, {testUser}}} {
		f.tools.grants = grants
		_, reply = post(t, f.h, MethodToolsCall, "kb.search", callBody("kb.search", `{}`, ""))
		if code, data := errorCode(t, reply); code != CodeRefused || data != "ERROR_CODE_V1_PERMISSION_DENIED" || len(f.executor.executed()) != 1 {
			t.Fatalf("%d grants = %d %s, want the delegation gate's deny", len(grants), code, data)
		}
		if got := f.recorder.reasons(); got[len(got)-1] != "kb.search:denied:delegation_missing" {
			t.Fatalf("%d grants: rows %v, want delegation_missing", len(grants), got)
		}
	}
	f.tools.grants = [][]string{{testUser}}
	before := len(f.tools.grantReads)
	_, reply = post(t, f.h, MethodToolsCall, "kb.search", callBody("kb.search", `{}`, `{"io.pingalert.agentguard/delegation_chain":[]}`))
	if code, _ := errorCode(t, reply); code != CodeRefused || len(f.tools.grantReads) != before || len(f.executor.executed()) != 1 {
		t.Fatalf("a chain in _meta = %d, grant reads %v: it must be sent as given", code, f.tools.grantReads)
	}
	f.tools.grantsErr = toolgw.ErrDependency
	_, reply = post(t, f.h, MethodToolsCall, "kb.search", callBody("kb.search", `{}`, ""))
	if code, data := errorCode(t, reply); code != CodeRefused || data != "ERROR_CODE_V1_UNAVAILABLE" || len(f.executor.executed()) != 1 {
		t.Fatalf("grant read failure = %d %s", code, data)
	}
	f.tools.grantsErr = nil
	before = len(f.tools.grantReads)
	f.auth.trusted.PrincipalType, f.auth.trusted.PrincipalID = platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER, testUser
	_, reply = post(t, f.h, MethodToolsCall, "kb.search", callBody("kb.search", `{}`, ""))
	if reply.Error != nil || len(f.tools.grantReads) != before || len(f.executor.executed()) != 2 {
		t.Fatalf("a user's call: %+v, grant reads %v", reply.Error, f.tools.grantReads)
	}
}
