package extproc

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

// --- parity fixture -----------------------------------------------------------------------

type parityFixture struct {
	ModelRequest  modelgw.ModelRequest `json:"model_request"`
	OtherTenantID string               `json:"other_tenant_id"`
	BearerTokens  struct {
		Tenant          string `json:"tenant"`
		LowBudgetTenant string `json:"low_budget_tenant"`
	} `json:"bearer_tokens"`
	BudgetsMicros struct {
		Tenant          int64 `json:"tenant"`
		LowBudgetTenant int64 `json:"low_budget_tenant"`
	} `json:"budgets_micros"`
	Model struct {
		Name                 string `json:"name"`
		Provider             string `json:"provider"`
		SecretName           string `json:"secret_name"`
		SecretValue          string `json:"secret_value"`
		ReserveMicros        int64  `json:"reserve_micros"`
		InputMicrosPerToken  int64  `json:"input_micros_per_token"`
		OutputMicrosPerToken int64  `json:"output_micros_per_token"`
	} `json:"model"`
	Prompt struct {
		PromptRef string `json:"prompt_ref"`
		Text      string `json:"text"`
		SHA256    string `json:"sha256"`
	} `json:"prompt"`
	ProviderResponse struct {
		Output       string `json:"output"`
		InputTokens  int64  `json:"input_tokens"`
		OutputTokens int64  `json:"output_tokens"`
	} `json:"provider_response"`
	ExpectedResponseSHA256 string `json:"expected_response_sha256"`
}

func testdataPath(name string) string { return filepath.Join("testdata", name) }

// parityJSON is embedded so the kind helper binary (copied into a pod without
// its testdata directory) replays the same fixture.
//
//go:embed testdata/parity-model-request.json
var parityJSON []byte

func loadParity(t testing.TB) parityFixture {
	t.Helper()
	var f parityFixture
	dec := json.NewDecoder(bytes.NewReader(parityJSON))
	if err := dec.Decode(&f); err != nil {
		t.Fatalf("parity fixture: %v", err)
	}
	if f.ModelRequest.TenantID == "" || f.BearerTokens.Tenant == "" || f.ExpectedResponseSHA256 == "" {
		t.Fatal("parity fixture is incomplete")
	}
	return f
}

// lowBudgetTenant is a second synthetic tenant whose budget is below the
// model reservation, so Complete denies it with ErrBudgetExceeded.
func (f parityFixture) lowBudgetTenant() string { return f.OtherTenantID }

// body is the HTTP body of the parity request: the ModelRequest minus
// tenant_id, which comes only from authenticated context.
func (f parityFixture) body(t testing.TB) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"purpose": f.ModelRequest.Purpose, "classification": f.ModelRequest.Classification,
		"model": f.ModelRequest.Model, "prompt_ref": f.ModelRequest.PromptRef,
		"idempotency_key": f.ModelRequest.IdempotencyKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// --- in-process fixture gateway (recorded fake provider; never dials) ----------------------

// recordedProvider replays the fixture's recorded response. It has no network
// endpoint: default CI never opens a socket to a paid model API.
type recordedProvider struct {
	mu      sync.Mutex
	f       parityFixture
	calls   int
	block   chan struct{} // when non-nil, Complete waits for it or ctx.Done()
	entered chan struct{}
}

func (p *recordedProvider) Complete(ctx context.Context, req modelgw.ProviderRequest) (modelgw.ProviderResponse, error) {
	p.mu.Lock()
	p.calls++
	block, entered := p.block, p.entered
	p.mu.Unlock()
	if block != nil {
		if entered != nil {
			entered <- struct{}{}
		}
		select {
		case <-block:
		case <-ctx.Done():
			return modelgw.ProviderResponse{}, ctx.Err()
		}
	}
	if string(req.APIKey) != p.f.Model.SecretValue {
		return modelgw.ProviderResponse{}, errors.New("recorded provider: invalid key")
	}
	sum := sha256.Sum256(req.Prompt)
	if req.Model != p.f.Model.Name || hex.EncodeToString(sum[:]) != p.f.Prompt.SHA256 {
		return modelgw.ProviderResponse{}, errors.New("recorded provider: no recorded response")
	}
	return modelgw.ProviderResponse{Output: p.f.ProviderResponse.Output,
		Usage: modelgw.Usage{InputTokens: p.f.ProviderResponse.InputTokens, OutputTokens: p.f.ProviderResponse.OutputTokens}}, nil
}

func (p *recordedProvider) callCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

type memObjects struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func (m *memObjects) Put(ref object.ObjectRef, body []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.objects == nil {
		m.objects = map[string][]byte{}
	}
	m.objects[ref.Key] = append([]byte(nil), body...)
	return nil
}

func (m *memObjects) Get(tenantID, key string) (object.ObjectRef, []byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !strings.HasPrefix(key, "tenants/"+tenantID+"/") {
		return object.ObjectRef{}, nil, object.ErrNotFound
	}
	body, ok := m.objects[key]
	if !ok {
		return object.ObjectRef{}, nil, object.ErrNotFound
	}
	return object.ObjectRef{TenantID: tenantID, Key: key}, append([]byte(nil), body...), nil
}

type memBudget struct {
	mu          sync.Mutex
	spent       map[string]int64
	unavailable bool
}

func (b *memBudget) Reserve(_ context.Context, tenantID string, micros, limit int64) (int64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.unavailable {
		return 0, modelgw.ErrBudgetUnavailable
	}
	if b.spent == nil {
		b.spent = map[string]int64{}
	}
	if b.spent[tenantID]+micros > limit {
		return b.spent[tenantID], modelgw.ErrBudgetExceeded
	}
	b.spent[tenantID] += micros
	return b.spent[tenantID], nil
}

func (b *memBudget) Adjust(_ context.Context, tenantID string, delta int64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.spent == nil {
		b.spent = map[string]int64{}
	}
	b.spent[tenantID] += delta
	return nil
}

func (b *memBudget) Spent(_ context.Context, tenantID string) (int64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.spent[tenantID], nil
}

func (b *memBudget) setUnavailable(v bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.unavailable = v
}

// fixtureEnv is one fully wired, deterministic model gateway built from the
// parity fixture. Two environments built from the same fixture answer the
// same request with the same bytes.
type fixtureEnv struct {
	f        parityFixture
	gateway  *modelgw.Gateway
	provider *recordedProvider
	budget   *memBudget
}

func newFixtureEnv(t testing.TB, f parityFixture) *fixtureEnv {
	t.Helper()
	provider := &recordedProvider{f: f}
	budget := &memBudget{}
	prompts := &memObjects{}
	for _, tenant := range []string{f.ModelRequest.TenantID, f.lowBudgetTenant()} {
		key, err := object.TenantKey(tenant, f.Prompt.PromptRef)
		if err != nil {
			t.Fatal(err)
		}
		if err := prompts.Put(object.ObjectRef{TenantID: tenant, Key: key}, []byte(f.Prompt.Text)); err != nil {
			t.Fatal(err)
		}
	}
	gw, err := modelgw.New(modelgw.Options{
		Providers: map[string]modelgw.Provider{f.Model.Provider: provider},
		Models: map[string]modelgw.ModelConfig{f.Model.Name: {
			Provider: f.Model.Provider, SecretName: f.Model.SecretName, ReserveMicros: f.Model.ReserveMicros,
			InputMicrosPerToken: f.Model.InputMicrosPerToken, OutputMicrosPerToken: f.Model.OutputMicrosPerToken}},
		Secrets: secrets.NewLocalStub(map[string][]byte{f.Model.SecretName: []byte(f.Model.SecretValue)}),
		Prompts: prompts,
		Budget:  budget,
		BudgetFor: func(tenant string) int64 {
			switch tenant {
			case f.ModelRequest.TenantID:
				return f.BudgetsMicros.Tenant
			case f.lowBudgetTenant():
				return f.BudgetsMicros.LowBudgetTenant
			}
			return 0
		},
		LogHandler: slog.DiscardHandler,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &fixtureEnv{f: f, gateway: gw, provider: provider, budget: budget}
}

// fixtureAuthenticator maps the fixture's synthetic bearer tokens to tenants.
// It stands in for the P0 session/token verifier that cmd/control-api wires.
func fixtureAuthenticator(f parityFixture) Authenticator {
	tokens := map[string]string{
		f.BearerTokens.Tenant:          f.ModelRequest.TenantID,
		f.BearerTokens.LowBudgetTenant: f.lowBudgetTenant(),
	}
	return AuthenticatorFunc(func(r *http.Request) (string, error) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			return "", errors.New("no bearer token")
		}
		tenant, ok := tokens[token]
		if !ok {
			return "", errors.New("unknown token")
		}
		return tenant, nil
	})
}

// direct runs the request straight through ModelGateway.Complete (no HTTP, no
// Envoy) and encodes the result exactly as the Go proxy does.
func (e *fixtureEnv) direct(t testing.TB, req modelgw.ModelRequest) ([]byte, error) {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), req.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := e.gateway.Complete(ctx, req)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(resp); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), nil
}

// goProxy serves the rollback path: the P2 Go proxy handler behind a test
// tenant middleware that binds the tenant the fixture authenticator resolves.
func (e *fixtureEnv) goProxy() http.Handler {
	auth := fixtureAuthenticator(e.f)
	h := modelgw.NewHandler(e.gateway)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tenant, err := auth.Authenticate(r); err == nil {
			ctx, err := tenancy.WithTenant(r.Context(), tenant)
			if err == nil {
				r = r.WithContext(ctx)
			}
		}
		h.ServeHTTP(w, r)
	})
}

// --- in-process ext_proc client (unit helper only; NOT sufficient for done) --------------

type unitClient struct {
	server *Server
	conn   *grpc.ClientConn
	client extprocv3.ExternalProcessorClient
}

func newUnitClient(t testing.TB, server *Server) *unitClient {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	gs := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(gs, server)
	go func() { _ = gs.Serve(lis) }()
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(); gs.Stop() })
	return &unitClient{server: server, conn: conn, client: extprocv3.NewExternalProcessorClient(conn)}
}

// exchange sends messages one at a time, receiving the reply to each, and
// stops after an ImmediateResponse. It returns every reply and the first
// stream error.
func (c *unitClient) exchange(t testing.TB, ctx context.Context, msgs []*extprocv3.ProcessingRequest) ([]*extprocv3.ProcessingResponse, error) {
	t.Helper()
	stream, err := c.client.Process(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var out []*extprocv3.ProcessingResponse
	for _, m := range msgs {
		if err := stream.Send(m); err != nil {
			if err == io.EOF {
				break
			}
			return out, err
		}
		resp, err := stream.Recv()
		if err != nil {
			return out, err
		}
		out = append(out, resp)
		if resp.GetImmediateResponse() != nil {
			break
		}
	}
	_ = stream.CloseSend()
	return out, nil
}

func headerMsg(pairs [][2]string, eos bool) *extprocv3.ProcessingRequest {
	hm := &corev3.HeaderMap{}
	for _, p := range pairs {
		hm.Headers = append(hm.Headers, &corev3.HeaderValue{Key: p[0], RawValue: []byte(p[1])})
	}
	return &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{
		RequestHeaders: &extprocv3.HttpHeaders{Headers: hm, EndOfStream: eos}}}
}

func bodyMsg(body []byte, eos bool) *extprocv3.ProcessingRequest {
	return &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestBody{
		RequestBody: &extprocv3.HttpBody{Body: body, EndOfStream: eos}}}
}

func requestHeaders(method, path, token string) [][2]string {
	h := [][2]string{{":method", method}, {":path", path}, {":scheme", "http"}, {":authority", "envoy-ai-gw"}, {"content-type", "application/json"}}
	if token != "" {
		h = append(h, [2]string{"authorization", "Bearer " + token})
	}
	return h
}

// immediate extracts the status, headers and body of an ImmediateResponse.
func immediate(t testing.TB, resps []*extprocv3.ProcessingResponse) (int, map[string]string, []byte) {
	t.Helper()
	if len(resps) == 0 {
		t.Fatal("no ext_proc response")
	}
	ir := resps[len(resps)-1].GetImmediateResponse()
	if ir == nil {
		t.Fatalf("last ext_proc response is not an ImmediateResponse: %v", resps[len(resps)-1])
	}
	headers := map[string]string{}
	for _, h := range ir.GetHeaders().GetSetHeaders() {
		v := h.GetHeader().GetValue()
		if raw := h.GetHeader().GetRawValue(); len(raw) > 0 {
			v = string(raw)
		}
		headers[strings.ToLower(h.GetHeader().GetKey())] = v
	}
	return int(ir.GetStatus().GetCode()), headers, ir.GetBody()
}

// assertNoBodyContinue fails if any reply would let Envoy forward the request
// body upstream: the only allowed continue is the header phase.
func assertNoBodyContinue(t testing.TB, resps []*extprocv3.ProcessingResponse) {
	t.Helper()
	for _, r := range resps {
		if r.GetRequestBody() != nil || r.GetRequestTrailers() != nil || r.GetResponseHeaders() != nil || r.GetResponseBody() != nil {
			t.Fatalf("ext_proc returned a pass-through reply (policy bypass): %v", r)
		}
	}
}

type errorV1 struct {
	Code      string   `json:"code"`
	Message   string   `json:"message"`
	RequestID string   `json:"request_id"`
	Details   []string `json:"details"`
}

func decodeErrorV1(t testing.TB, body []byte) errorV1 {
	t.Helper()
	var e errorV1
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		t.Fatalf("not an ErrorV1 body %q: %v", body, err)
	}
	if e.Code == "" || e.Message == "" || e.Details == nil {
		t.Fatalf("incomplete ErrorV1 %q", body)
	}
	return e
}

func newTestServer(t testing.TB, env *fixtureEnv) *Server {
	t.Helper()
	s, err := NewServer(Options{Gateway: env.gateway, Authenticator: fixtureAuthenticator(env.f)})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// goProxyStatus runs the same HTTP request through the Go proxy (rollback
// path) and returns its status and ErrorV1 code, for deny parity.
func goProxyStatus(t testing.TB, env *fixtureEnv, method, path, token string, body []byte) (int, string) {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle(modelgw.RoutePattern, env.goProxy())
	r := httptest.NewRequest(method, path, bytes.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	code := ""
	if w.Code != http.StatusOK {
		var e errorV1
		_ = json.Unmarshal(w.Body.Bytes(), &e)
		code = e.Code
	}
	status := w.Code
	return status, code
}

// TestExtProcDenyMirrorsComplete proves deny propagation: every refusal
// ModelGateway.Complete (or the Go proxy in front of it) makes is returned by
// ext_proc as an ImmediateResponse with the same HTTP status and ErrorV1 code,
// before any provider call and without ever passing the body upstream.
func TestExtProcDenyMirrorsComplete(t *testing.T) {
	f := loadParity(t)
	route := "/api/v1/model-gateway/completions"
	good := f.body(t)
	with := func(mut func(map[string]any)) []byte {
		var m map[string]any
		if err := json.Unmarshal(good, &m); err != nil {
			t.Fatal(err)
		}
		mut(m)
		b, _ := json.Marshal(m)
		return b
	}
	cases := []struct {
		name       string
		method     string
		path       string
		token      string
		body       []byte
		noBody     bool
		skipProxy  bool // the Go mux answers an absent route with a plain 404/405, not ErrorV1
		setup      func(*fixtureEnv)
		direct     *modelgw.ModelRequest // when set, Complete's own error must map to the same status
		wantStatus int
		wantCode   string
	}{
		{name: "unauthenticated", method: "POST", path: route, body: good, wantStatus: 401, wantCode: "ERROR_CODE_V1_UNAUTHENTICATED"},
		{name: "unknown token", method: "POST", path: route, token: "not-a-token", body: good, wantStatus: 401, wantCode: "ERROR_CODE_V1_UNAUTHENTICATED"},
		{name: "tenant_id in body is rejected", method: "POST", path: route, token: f.BearerTokens.Tenant,
			body: with(func(m map[string]any) { m["tenant_id"] = f.OtherTenantID }), wantStatus: 400, wantCode: "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{name: "malformed json", method: "POST", path: route, token: f.BearerTokens.Tenant, body: []byte(`{"model":`), wantStatus: 400, wantCode: "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{name: "oversized body", method: "POST", path: route, token: f.BearerTokens.Tenant, body: append(append([]byte(`{"purpose":"`), bytes.Repeat([]byte("a"), 70<<10)...), []byte(`"}`)...), wantStatus: 400, wantCode: "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{name: "missing body", method: "POST", path: route, token: f.BearerTokens.Tenant, noBody: true, wantStatus: 400, wantCode: "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{name: "model not allowlisted", method: "POST", path: route, token: f.BearerTokens.Tenant,
			body:       with(func(m map[string]any) { m["model"] = "gpt-paid" }),
			direct:     &modelgw.ModelRequest{TenantID: f.ModelRequest.TenantID, Purpose: f.ModelRequest.Purpose, Classification: f.ModelRequest.Classification, Model: "gpt-paid", PromptRef: f.ModelRequest.PromptRef, IdempotencyKey: f.ModelRequest.IdempotencyKey},
			wantStatus: 400, wantCode: "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{name: "prompt not found", method: "POST", path: route, token: f.BearerTokens.Tenant,
			body:       with(func(m map[string]any) { m["prompt_ref"] = "prompts/missing.txt" }),
			direct:     &modelgw.ModelRequest{TenantID: f.ModelRequest.TenantID, Purpose: f.ModelRequest.Purpose, Classification: f.ModelRequest.Classification, Model: f.ModelRequest.Model, PromptRef: "prompts/missing.txt", IdempotencyKey: f.ModelRequest.IdempotencyKey},
			wantStatus: 404, wantCode: "ERROR_CODE_V1_NOT_FOUND"},
		{name: "budget exceeded", method: "POST", path: route, token: f.BearerTokens.LowBudgetTenant, body: good,
			direct:     &modelgw.ModelRequest{TenantID: f.lowBudgetTenant(), Purpose: f.ModelRequest.Purpose, Classification: f.ModelRequest.Classification, Model: f.ModelRequest.Model, PromptRef: f.ModelRequest.PromptRef, IdempotencyKey: f.ModelRequest.IdempotencyKey},
			wantStatus: 429, wantCode: "ERROR_CODE_V1_RESOURCE_EXHAUSTED"},
		{name: "budget store unavailable", method: "POST", path: route, token: f.BearerTokens.Tenant, body: good,
			setup: func(e *fixtureEnv) { e.budget.setUnavailable(true) }, direct: &f.ModelRequest,
			wantStatus: 503, wantCode: "ERROR_CODE_V1_UNAVAILABLE"},
		{name: "unknown path", method: "POST", path: "/api/v1/other", token: f.BearerTokens.Tenant, body: good, skipProxy: true, wantStatus: 404, wantCode: "ERROR_CODE_V1_NOT_FOUND"},
		{name: "trailing slash is another route", method: "POST", path: route + "/", token: f.BearerTokens.Tenant, body: good, skipProxy: true, wantStatus: 404, wantCode: "ERROR_CODE_V1_NOT_FOUND"},
		{name: "wrong method", method: "GET", path: route, token: f.BearerTokens.Tenant, noBody: true, skipProxy: true, wantStatus: 404, wantCode: "ERROR_CODE_V1_NOT_FOUND"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newFixtureEnv(t, f)
			if tc.setup != nil {
				tc.setup(env)
			}
			if tc.direct != nil {
				_, err := env.direct(t, *tc.direct)
				if err == nil {
					t.Fatal("direct Complete allowed a request the case expects denied")
				}
				status, code, _ := modelgw.StatusFor(err)
				if status != tc.wantStatus || code != tc.wantCode {
					t.Fatalf("direct Complete denies with %d %s, case expects %d %s", status, code, tc.wantStatus, tc.wantCode)
				}
			}
			if !tc.skipProxy {
				proxyStatus, proxyCode := goProxyStatus(t, env, tc.method, tc.path, tc.token, tc.body)
				if proxyStatus != tc.wantStatus || proxyCode != tc.wantCode {
					t.Fatalf("Go proxy answers %d %s, case expects %d %s", proxyStatus, proxyCode, tc.wantStatus, tc.wantCode)
				}
			}
			callsBefore := env.provider.callCount()
			c := newUnitClient(t, newTestServer(t, env))
			msgs := []*extprocv3.ProcessingRequest{headerMsg(requestHeaders(tc.method, tc.path, tc.token), tc.noBody)}
			if !tc.noBody {
				msgs = append(msgs, bodyMsg(tc.body, true))
			}
			resps, err := c.exchange(t, context.Background(), msgs)
			if err != nil {
				t.Fatalf("ext_proc stream error: %v", err)
			}
			assertNoBodyContinue(t, resps)
			status, headers, body := immediate(t, resps)
			if status != tc.wantStatus {
				t.Fatalf("ext_proc status %d, want %d (body %s)", status, tc.wantStatus, body)
			}
			if e := decodeErrorV1(t, body); e.Code != tc.wantCode {
				t.Fatalf("ext_proc ErrorV1 code %s, want %s", e.Code, tc.wantCode)
			}
			if headers["content-type"] != "application/json" || headers["cache-control"] != "no-store" {
				t.Fatalf("deny response headers %v", headers)
			}
			if got := env.provider.callCount(); got != callsBefore {
				t.Fatalf("provider called %d times on a denied request (deny must precede the upstream call)", got-callsBefore)
			}
			if strings.Contains(string(body), f.Prompt.Text) || strings.Contains(string(body), f.Model.SecretValue) {
				t.Fatal("deny body leaks the prompt or the provider key")
			}
		})
	}
}

// TestExtProcDeniesAtHeaderPhaseBeforeBody proves unauthenticated or
// off-route requests are refused on the header message: Envoy never buffers
// or forwards their body.
func TestExtProcDeniesAtHeaderPhaseBeforeBody(t *testing.T) {
	f := loadParity(t)
	env := newFixtureEnv(t, f)
	c := newUnitClient(t, newTestServer(t, env))
	for _, h := range [][2]string{{"POST", ""}, {"DELETE", f.BearerTokens.Tenant}} {
		resps, err := c.exchange(t, context.Background(), []*extprocv3.ProcessingRequest{
			headerMsg(requestHeaders(h[0], "/api/v1/model-gateway/completions", h[1]), false),
			bodyMsg(f.body(t), true),
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(resps) != 1 || resps[0].GetImmediateResponse() == nil {
			t.Fatalf("%s: expected one ImmediateResponse on the header phase, got %v", h[0], resps)
		}
	}
}

// TestExtProcCancelledStreamNeverContinues models an Envoy message_timeout
// (Envoy resets the stream): the in-flight Complete is cancelled and ext_proc
// never emits a pass-through reply.
func TestExtProcCancelledStreamNeverContinues(t *testing.T) {
	f := loadParity(t)
	env := newFixtureEnv(t, f)
	env.provider.block = make(chan struct{})
	env.provider.entered = make(chan struct{}, 1)
	c := newUnitClient(t, newTestServer(t, env))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream, err := c.client.Process(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(headerMsg(requestHeaders("POST", "/api/v1/model-gateway/completions", f.BearerTokens.Tenant), false)); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(bodyMsg(f.body(t), true)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-env.provider.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("provider never reached")
	}
	cancel()
	resp, err := stream.Recv()
	if err == nil {
		t.Fatalf("cancelled stream produced a reply: %v", resp)
	}
	// The server-side Complete observes the cancellation and releases its
	// reservation; wait for that (bounded) rather than sleeping.
	deadline := time.Now().Add(10 * time.Second)
	for {
		spent, _ := env.budget.Spent(context.Background(), f.ModelRequest.TenantID)
		if spent == 0 && env.provider.callCount() == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("cancelled request left %d micros reserved", spent)
		}
		runtime.Gosched()
	}
}

// requireEnvoyBody compares response bytes with the direct Complete bytes.
func requireSameBytes(t testing.TB, label string, got, want []byte) {
	t.Helper()
	if !bytes.Equal(got, want) {
		t.Fatalf("%s: response bytes differ from direct Complete\n got: %q\nwant: %q", label, got, want)
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func mustB64(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		panic(fmt.Sprintf("bad base64 in fixture: %v", err))
	}
	return b
}

// --- helpers shared by the Envoy-starting tests (integration, kind, staging tags) -------

// sentinelUpstream stands in for Envoy's upstream cluster. ext_proc answers
// every request itself, so any hit here means a request got past policy.
type sentinelUpstream struct {
	mu   sync.Mutex
	hits int
}

func (s *sentinelUpstream) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	s.hits++
	s.mu.Unlock()
	w.WriteHeader(http.StatusTeapot)
	_, _ = io.WriteString(w, "sentinel upstream reached: policy bypass\n")
}

func (s *sentinelUpstream) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hits
}

func (p *recordedProvider) setBlock(block chan struct{}) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.block = block
}

type httpResult struct {
	status int
	header http.Header
	body   []byte
}

// postCompletion sends the completions request to baseURL (Envoy or the Go
// proxy) with an optional bearer token.
func postCompletion(t testing.TB, client *http.Client, baseURL, path, token string, body []byte) httpResult {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, baseURL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", baseURL+path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return httpResult{status: resp.StatusCode, header: resp.Header, body: b}
}

// renderedBootstrap renders the chart's Envoy objects with the committed
// fragment switched on and the given replacements, and returns the Envoy
// bootstrap from the rendered ConfigMap plus the full rendered documents.
func renderedBootstrap(t testing.TB, replace ...string) (bootstrap string, docs string) {
	t.Helper()
	out, err := helmRender(t, enabledFragment(t, replace...), "values-ci.yaml")
	if err != nil {
		t.Fatalf("helm render: %v", err)
	}
	dec := yamlDecoder(out)
	for {
		var doc struct {
			Kind string            `yaml:"kind"`
			Data map[string]string `yaml:"data"`
		}
		if err := dec.Decode(&doc); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			t.Fatal(err)
		}
		if doc.Kind == "ConfigMap" && doc.Data["envoy.yaml"] != "" {
			bootstrap = doc.Data["envoy.yaml"]
		}
	}
	if bootstrap == "" {
		t.Fatal("rendered chart has no Envoy bootstrap")
	}
	if !strings.Contains(bootstrap, "failure_mode_allow: false") {
		t.Fatal("rendered bootstrap is not fail-closed")
	}
	return bootstrap, out
}

// envoyEvidence collects what the Envoy-starting tests observed, for the
// commit-bound evidence the e2e scripts write.
type envoyEvidence struct {
	EnvoyVersion        string         `json:"envoy_version"`
	Image               string         `json:"image"`
	ImageDigestObserved string         `json:"image_digest_observed"`
	ExtProcStreams      int64          `json:"ext_proc_streams"`
	ResponseSHA256      string         `json:"response_sha256"`
	ParityDirect        bool           `json:"parity_direct_complete"`
	ParityGoProxy       bool           `json:"parity_go_proxy"`
	DenyStatuses        map[string]int `json:"deny_statuses"`
	UpstreamHits        int            `json:"upstream_sentinel_hits"`
	ProviderCallsOnDeny int            `json:"provider_calls_on_deny"`
	TimeoutStatus       int            `json:"ext_proc_timeout_status"`
	ExtProcDownStatus   int            `json:"ext_proc_down_status"`
	RollbackGoProxy     bool           `json:"rollback_flag_off_go_proxy_parity"`
	RollbackRendersNone bool           `json:"rollback_flag_off_renders_no_envoy"`
}

func writeEvidence(t testing.TB, ev envoyEvidence) {
	t.Helper()
	path := os.Getenv("ENVOY_EXTPROC_REPORT")
	b, err := json.MarshalIndent(ev, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("observed: %s", b)
	if path == "" {
		return
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

// goProxyMux mounts the Go proxy route the way cmd/control-api does, behind
// the fixture tenant middleware.
func (e *fixtureEnv) goProxyMux() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("POST "+completionPath, e.goProxy())
	return mux
}
