package modelgw

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/prometheus/client_golang/prometheus"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// Obviously fake provider key. It exists only in test code and reaches the
// gateway exclusively through the SecretProvider test double.
const fakeProviderKey = "FAKE-modelgw-test-key-0000-not-a-real-secret"

const (
	tenantA = "01999999-2000-7000-8000-00000000000a"
	tenantB = "01999999-2000-7000-8000-00000000000b"
)

// --- recorded fake-provider fixture ---------------------------------------------------

type fixturePrompt struct {
	PromptRef      string   `json:"prompt_ref"`
	Classification []string `json:"classification"`
	Text           string   `json:"text"`
}

type fixtureResponse struct {
	Model        string `json:"model"`
	PromptSHA256 string `json:"prompt_sha256"`
	Output       string `json:"output"`
	InputTokens  int64  `json:"input_tokens"`
	OutputTokens int64  `json:"output_tokens"`
	FailEcho     bool   `json:"fail_echo"`
}

type fixtureModel struct {
	Provider             string `json:"provider"`
	SecretName           string `json:"secret_name"`
	ReserveMicros        int64  `json:"reserve_micros"`
	InputMicrosPerToken  int64  `json:"input_micros_per_token"`
	OutputMicrosPerToken int64  `json:"output_micros_per_token"`
}

type fakeFixture struct {
	Schema    string                   `json:"schema"`
	Note      string                   `json:"note"`
	Provider  string                   `json:"provider"`
	Models    map[string]fixtureModel  `json:"models"`
	Prompts   map[string]fixturePrompt `json:"prompts"`
	Responses []fixtureResponse        `json:"responses"`
}

func loadFixture(t *testing.T) fakeFixture {
	t.Helper()
	raw, err := os.ReadFile("testdata/fake-provider.json")
	if err != nil {
		t.Fatal(err)
	}
	var f fakeFixture
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&f); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	if f.Schema != "ent-harness/modelgw/fake-provider/v1" || f.Provider != "fake" {
		t.Fatalf("unexpected fixture schema/provider: %q %q", f.Schema, f.Provider)
	}
	for _, r := range f.Responses {
		if r.FailEcho {
			continue
		}
		if r.Output == "" || r.InputTokens < 1 || r.OutputTokens < 1 {
			t.Fatalf("fixture response for %s is incomplete", r.PromptSHA256)
		}
	}
	return f
}

func (f fakeFixture) modelConfigs() map[string]ModelConfig {
	out := make(map[string]ModelConfig, len(f.Models))
	for name, m := range f.Models {
		out[name] = ModelConfig{Provider: m.Provider, SecretName: m.SecretName, ReserveMicros: m.ReserveMicros,
			InputMicrosPerToken: m.InputMicrosPerToken, OutputMicrosPerToken: m.OutputMicrosPerToken}
	}
	return out
}

// fakeProvider replays recorded responses. It requires the exact key the
// SecretProvider double holds, so a test passes only if the key really came
// from the SecretProvider. It never dials the network.
type fakeProvider struct {
	mu        sync.Mutex
	wantKey   string
	responses map[string]fixtureResponse
	calls     int
	keys      []string
}

func newFakeProvider(f fakeFixture, wantKey string) *fakeProvider {
	p := &fakeProvider{wantKey: wantKey, responses: map[string]fixtureResponse{}}
	for _, r := range f.Responses {
		p.responses[r.Model+"/"+r.PromptSHA256] = r
	}
	return p
}

func (p *fakeProvider) Complete(_ context.Context, req ProviderRequest) (ProviderResponse, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	p.keys = append(p.keys, string(req.APIKey))
	if string(req.APIKey) != p.wantKey {
		return ProviderResponse{}, errors.New("fake provider: 401 invalid api key")
	}
	sum := sha256.Sum256(req.Prompt)
	r, ok := p.responses[req.Model+"/"+hex.EncodeToString(sum[:])]
	if !ok {
		return ProviderResponse{}, errors.New("fake provider: no recorded response")
	}
	if r.FailEcho {
		// A misbehaving upstream that echoes the prompt and the credential
		// back in its error. The gateway must never let this reach a log.
		return ProviderResponse{}, fmt.Errorf("upstream 500: key=%s prompt=%q", req.APIKey, req.Prompt)
	}
	return ProviderResponse{Output: r.Output, Usage: Usage{InputTokens: r.InputTokens, OutputTokens: r.OutputTokens}}, nil
}

func (p *fakeProvider) callCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

// --- in-memory ObjectStore double (P0 object.ObjectStore contract) ---------------------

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
	// Mirrors object.Store.Get: a key outside the caller's tenant prefix is
	// indistinguishable from a missing one.
	if !strings.HasPrefix(key, "tenants/"+tenantID+"/") {
		return object.ObjectRef{}, nil, object.ErrNotFound
	}
	body, ok := m.objects[key]
	if !ok {
		return object.ObjectRef{}, nil, object.ErrNotFound
	}
	return object.ObjectRef{TenantID: tenantID, Key: key}, append([]byte(nil), body...), nil
}

func putPrompt(t *testing.T, store object.ObjectStore, tenantID string, p fixturePrompt) {
	t.Helper()
	key, err := object.TenantKey(tenantID, p.PromptRef)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Put(object.ObjectRef{TenantID: tenantID, Key: key}, []byte(p.Text)); err != nil {
		t.Fatal(err)
	}
}

// --- in-memory Budget double ------------------------------------------------------------

type memBudget struct {
	mu          sync.Mutex
	spent       map[string]int64
	unavailable bool
}

func (b *memBudget) Reserve(_ context.Context, tenantID string, micros, limit int64) (int64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.unavailable {
		return 0, ErrBudgetUnavailable
	}
	if b.spent == nil {
		b.spent = map[string]int64{}
	}
	if b.spent[tenantID]+micros > limit {
		return b.spent[tenantID], ErrBudgetExceeded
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

// --- harness ---------------------------------------------------------------------------

type harness struct {
	fixture  fakeFixture
	provider *fakeProvider
	objects  *memObjects
	budget   Budget
	gateway  *Gateway
	logs     *bytes.Buffer
	spans    *tracetest.SpanRecorder
	server   *httptest.Server
}

type harnessOptions struct {
	budget  Budget
	limits  map[string]int64
	secrets map[string][]byte
	// recorder is the optional audit recorder; nil records nothing, as before.
	recorder Recorder
	// visibility is every fixture model's visibility (nil: private, so the fixture's pii
	// prompts keep completing); runTaint installs the run-taint stage (nil: not installed);
	// registerer receives the gateway metrics (nil: none).
	visibility *taint.Visibility
	runTaint   *RunTaint
	registerer prometheus.Registerer
	// kill installs the kill stage (nil: not installed).
	kill *kill.Guard
}

func newHarness(t *testing.T, opts harnessOptions) *harness {
	t.Helper()
	f := loadFixture(t)
	h := &harness{fixture: f, provider: newFakeProvider(f, fakeProviderKey), objects: &memObjects{}, logs: &bytes.Buffer{}, spans: tracetest.NewSpanRecorder()}
	h.budget = opts.budget
	if h.budget == nil {
		h.budget = &memBudget{}
	}
	secretValues := opts.secrets
	if secretValues == nil {
		secretValues = map[string][]byte{"modelgw/providers/fake/api-key": []byte(fakeProviderKey)}
	}
	limits := opts.limits
	if limits == nil {
		limits = map[string]int64{tenantA: 1_000_000, tenantB: 1_000_000}
	}
	for _, tenant := range []string{tenantA, tenantB} {
		for _, p := range f.Prompts {
			putPrompt(t, h.objects, tenant, p)
		}
	}
	visibility := taint.VisibilityPrivate
	if opts.visibility != nil {
		visibility = *opts.visibility
	}
	models := f.modelConfigs()
	for name, m := range models {
		m.Visibility = visibility
		models[name] = m
	}
	gw, err := New(Options{
		Providers:  map[string]Provider{"fake": h.provider},
		Models:     models,
		Secrets:    secrets.NewLocalStub(secretValues),
		Prompts:    h.objects,
		Budget:     h.budget,
		BudgetFor:  func(tenantID string) int64 { return limits[tenantID] },
		LogHandler: slog.NewJSONHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug}),
		Tracer:     sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(h.spans)).Tracer("modelgw-test"),
		Recorder:   opts.recorder,
		RunTaint:   opts.runTaint,
		Registerer: opts.registerer,
		Kill:       opts.kill,
	})
	if err != nil {
		t.Fatal(err)
	}
	h.gateway = gw
	mux := http.NewServeMux()
	resolved, err := kernel.Registry{Packs: []kernel.Pack{Pack{}}, Entitlements: kernel.Entitlements{PackID: kernel.PackEnabled}}.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	mounted, err := Register(mux, resolved, Config{Enabled: true, Gateway: gw})
	if err != nil || !mounted {
		t.Fatalf("register: mounted=%v err=%v", mounted, err)
	}
	h.server = httptest.NewServer(withTestTenant(mux))
	t.Cleanup(h.server.Close)
	return h
}

// withTestTenant stands in for the P0 authentication middleware: the tenant
// comes from a trusted header set only by this test, never from the body.
func withTestTenant(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tenant := r.Header.Get("X-Test-Tenant"); tenant != "" {
			ctx, err := tenancy.WithTenant(r.Context(), tenant)
			if err != nil {
				http.Error(w, "bad test tenant", http.StatusBadRequest)
				return
			}
			r = r.WithContext(ctx)
		}
		next.ServeHTTP(w, r)
	})
}

type apiResult struct {
	status int
	header http.Header
	body   map[string]any
}

func (h *harness) post(t *testing.T, tenant string, body map[string]any) apiResult {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, h.server.URL+"/api/v1/model-gateway/completions", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if tenant != "" {
		req.Header.Set("X-Test-Tenant", tenant)
	}
	resp, err := h.server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out := apiResult{status: resp.StatusCode, header: resp.Header, body: map[string]any{}}
	if err := json.NewDecoder(resp.Body).Decode(&out.body); err != nil {
		t.Fatalf("decode response (status %d): %v", resp.StatusCode, err)
	}
	return out
}

func completion(p fixturePrompt, key string) map[string]any {
	classification := make([]any, 0, len(p.Classification))
	for _, c := range p.Classification {
		classification = append(classification, c)
	}
	return map[string]any{"purpose": "eval.judge", "classification": classification, "model": "fake-judge-small", "prompt_ref": p.PromptRef, "idempotency_key": key}
}

func assertErrorV1(t *testing.T, got apiResult, status int, code string) {
	t.Helper()
	if got.status != status {
		t.Fatalf("status = %d, want %d (body %v)", got.status, status, got.body)
	}
	if got.body["code"] != code {
		t.Fatalf("code = %v, want %s", got.body["code"], code)
	}
	if _, ok := got.body["request_id"].(string); !ok {
		t.Fatalf("ErrorV1 missing request_id: %v", got.body)
	}
	if _, ok := got.body["details"].([]any); !ok {
		t.Fatalf("ErrorV1 missing details[]: %v", got.body)
	}
}

// --- named unit tests (plan command 1) ------------------------------------------------

func TestBudgetExceededReturns429(t *testing.T) {
	// reserve 5000 per call, settled cost 20*10 + 12*30 = 560 micros.
	// limit 6000: call1 reserves to 5000 (ok, settles 560), call2 5560 (ok,
	// settles 1120), call3 would reach 6120 > 6000 and must be refused.
	budget := &memBudget{}
	h := newHarness(t, harnessOptions{budget: budget, limits: map[string]int64{tenantA: 6000, tenantB: 6000}})
	public := h.fixture.Prompts["public"]
	for i := 1; i <= 2; i++ {
		got := h.post(t, tenantA, completion(public, fmt.Sprintf("idem-429-%d", i)))
		if got.status != http.StatusOK {
			t.Fatalf("call %d status = %d body=%v", i, got.status, got.body)
		}
		if got.body["cost_micros"] != float64(560) {
			t.Fatalf("call %d cost_micros = %v, want 560", i, got.body["cost_micros"])
		}
	}
	before, _ := budget.Spent(context.Background(), tenantA)
	if before != 1120 {
		t.Fatalf("spent after two calls = %d, want 1120", before)
	}
	got := h.post(t, tenantA, completion(public, "idem-429-3"))
	assertErrorV1(t, got, http.StatusTooManyRequests, "ERROR_CODE_V1_RESOURCE_EXHAUSTED")
	if h.provider.callCount() != 2 {
		t.Fatalf("provider calls = %d; a budget denial must not reach the provider", h.provider.callCount())
	}
	after, _ := budget.Spent(context.Background(), tenantA)
	if after != before {
		t.Fatalf("denied call changed spend %d -> %d", before, after)
	}
	// Zero/absent budget fails closed with 429 as well.
	h2 := newHarness(t, harnessOptions{limits: map[string]int64{}})
	assertErrorV1(t, h2.post(t, tenantA, completion(public, "idem-429-none")), http.StatusTooManyRequests, "ERROR_CODE_V1_RESOURCE_EXHAUSTED")
	if h2.provider.callCount() != 0 {
		t.Fatal("tenant without a budget reached the provider")
	}
}

func TestRedactionOnLogs(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	pii := h.fixture.Prompts["pii"]
	echo := h.fixture.Prompts["pii_echo_failure"]
	public := h.fixture.Prompts["public"]

	if got := h.post(t, tenantA, completion(pii, "idem-redact-pii")); got.status != http.StatusOK {
		t.Fatalf("pii completion status %d %v", got.status, got.body)
	}
	if got := h.post(t, tenantA, completion(public, "idem-redact-public")); got.status != http.StatusOK {
		t.Fatalf("public completion status %d %v", got.status, got.body)
	}
	// The upstream echoes key and prompt into its error; the gateway logs
	// that error, so this is the path most likely to leak.
	got := h.post(t, tenantA, completion(echo, "idem-redact-echo"))
	assertErrorV1(t, got, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
	if strings.Contains(fmt.Sprint(got.body), "SSN") || strings.Contains(fmt.Sprint(got.body), fakeProviderKey) {
		t.Fatalf("error response leaked upstream detail: %v", got.body)
	}

	// A caller that logs a prompt or key attribute directly through the
	// gateway logger is also redacted by key name.
	h.gateway.Logger().Info("direct", "prompt", pii.Text, "api_key", fakeProviderKey, "authorization", "Bearer "+fakeProviderKey)

	logs := h.logs.String()
	for _, want := range []string{"modelgw.complete", "modelgw.provider_error", `"classified_pii":true`, "prompt_sha256", "[REDACTED]"} {
		if !strings.Contains(logs, want) {
			t.Fatalf("log output missing %q (redaction test would be vacuous):\n%s", want, logs)
		}
	}
	forbidden := []string{fakeProviderKey, pii.Text, echo.Text, public.Text, "000-12-3456", "000-65-4321", "4000 0000 0000 0002", "jane.example@example.invalid", "Jane Example"}
	for _, secret := range forbidden {
		if strings.Contains(logs, secret) {
			t.Fatalf("log output contains %q:\n%s", secret, logs)
		}
	}
	// PII-classified prompts must not even carry a digest (low-entropy PII is
	// dictionary-attackable); unclassified prompts may.
	piiSum := sha256.Sum256([]byte(pii.Text))
	if strings.Contains(logs, hex.EncodeToString(piiSum[:])) {
		t.Fatal("log output carries the digest of a PII-classified prompt")
	}
	publicSum := sha256.Sum256([]byte(public.Text))
	if !strings.Contains(logs, hex.EncodeToString(publicSum[:])) {
		t.Fatal("unclassified prompt digest missing from logs")
	}
	// Every line must still be valid JSON after redaction.
	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		if !json.Valid([]byte(line)) {
			t.Fatalf("redaction produced invalid JSON log line: %s", line)
		}
	}
}

// --- other named failure cases ----------------------------------------------------------

func TestRedactionOnSpans(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	pii := h.fixture.Prompts["pii"]
	echo := h.fixture.Prompts["pii_echo_failure"]
	h.post(t, tenantA, completion(pii, "idem-span-pii"))
	h.post(t, tenantA, completion(echo, "idem-span-echo"))
	spans := h.spans.Ended()
	if len(spans) < 2 {
		t.Fatalf("expected modelgw spans, got %d", len(spans))
	}
	for _, span := range spans {
		dump := fmt.Sprintf("%s %v %v %v", span.Name(), span.Attributes(), span.Events(), span.Status())
		for _, secret := range []string{fakeProviderKey, pii.Text, echo.Text, "000-12-3456", "000-65-4321", tenantA} {
			if strings.Contains(dump, secret) {
				t.Fatalf("span %s leaks %q: %s", span.Name(), secret, dump)
			}
		}
	}
}

func TestProviderKeyComesFromSecretProvider(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	if got := h.post(t, tenantA, completion(h.fixture.Prompts["public"], "idem-key")); got.status != http.StatusOK {
		t.Fatalf("status %d %v", got.status, got.body)
	}
	if len(h.provider.keys) != 1 || h.provider.keys[0] != fakeProviderKey {
		t.Fatalf("provider did not receive the SecretProvider key: %v", len(h.provider.keys))
	}
}

func TestModelRequestContractIsStable(t *testing.T) {
	// spec: ModelRequest{tenant_id,purpose,classification[],model,prompt_ref,idempotency_key}.
	// This is the P5 Envoy ext_proc replacement contract; it never carries a
	// provider key. Adding or renaming a field must be a reviewed change.
	want := []string{"tenant_id", "purpose", "classification", "model", "prompt_ref", "idempotency_key"}
	typ := reflect.TypeOf(ModelRequest{})
	if typ.NumField() != len(want) {
		t.Fatalf("ModelRequest has %d fields, want %d", typ.NumField(), len(want))
	}
	for i, name := range want {
		if tag := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]; tag != name {
			t.Fatalf("ModelRequest field %d json=%q, want %q", i, tag, name)
		}
	}
	if typ.Field(2).Type.Kind() != reflect.Slice {
		t.Fatal("classification must be a list")
	}
	resp := reflect.TypeOf(ModelResponse{})
	for i := 0; i < resp.NumField(); i++ {
		if k := resp.Field(i).Type.String(); strings.Contains(k, "time.") {
			t.Fatalf("ModelResponse field %s carries a clock (breaks Envoy parity)", resp.Field(i).Name)
		}
	}
}

func TestMissingSecretReturns503(t *testing.T) {
	budget := &memBudget{}
	h := newHarness(t, harnessOptions{budget: budget, secrets: map[string][]byte{"unrelated": []byte("x")}})
	got := h.post(t, tenantA, completion(h.fixture.Prompts["public"], "idem-nosecret"))
	assertErrorV1(t, got, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
	if h.provider.callCount() != 0 {
		t.Fatal("provider called without a key")
	}
	if spent, _ := budget.Spent(context.Background(), tenantA); spent != 0 {
		t.Fatalf("missing secret debited budget: %d", spent)
	}
}

func TestBudgetStoreUnavailableReturns503(t *testing.T) {
	h := newHarness(t, harnessOptions{budget: &memBudget{unavailable: true}})
	assertErrorV1(t, h.post(t, tenantA, completion(h.fixture.Prompts["public"], "idem-valkey-down")), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
	if h.provider.callCount() != 0 {
		t.Fatal("unmeasured request reached the provider")
	}
}

func TestProviderFailureReleasesReservation(t *testing.T) {
	budget := &memBudget{}
	h := newHarness(t, harnessOptions{budget: budget})
	assertErrorV1(t, h.post(t, tenantA, completion(h.fixture.Prompts["pii_echo_failure"], "idem-release")), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
	if spent, _ := budget.Spent(context.Background(), tenantA); spent != 0 {
		t.Fatalf("failed provider call left a reservation: %d", spent)
	}
}

func TestCrossTenantPromptRefIsNotFound(t *testing.T) {
	budget := &memBudget{}
	h := newHarness(t, harnessOptions{budget: budget})
	// Tenant A names a ref that exists for tenant B too; it must resolve only
	// under A's prefix. A ref only B has is 404 for A, same as a missing ref.
	onlyB := fixturePrompt{PromptRef: "prompts/only-b.txt", Text: "tenant b private prompt"}
	putPrompt(t, h.objects, tenantB, onlyB)
	missing := h.post(t, tenantA, completion(fixturePrompt{PromptRef: "prompts/does-not-exist.txt"}, "idem-missing"))
	foreign := h.post(t, tenantA, completion(onlyB, "idem-foreign"))
	assertErrorV1(t, missing, http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND")
	assertErrorV1(t, foreign, http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND")
	if missing.body["message"] != foreign.body["message"] {
		t.Fatalf("foreign and missing refs are distinguishable: %v vs %v", missing.body["message"], foreign.body["message"])
	}
	if spent, _ := budget.Spent(context.Background(), tenantA); spent != 0 {
		t.Fatalf("404 debited budget: %d", spent)
	}
	// Complete itself refuses a request whose tenant differs from context.
	ctx, _ := tenancy.WithTenant(context.Background(), tenantA)
	_, err := h.gateway.Complete(ctx, ModelRequest{TenantID: tenantB, Purpose: "eval.judge", Model: "fake-judge-small", PromptRef: onlyB.PromptRef, IdempotencyKey: "idem-x"})
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant Complete err = %v, want ErrNotFound", err)
	}
}

func TestUnauthenticatedReturns401(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	assertErrorV1(t, h.post(t, "", completion(h.fixture.Prompts["public"], "idem-anon")), http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED")
}

func TestInvalidRequestsReturn400(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	public := h.fixture.Prompts["public"]
	cases := map[string]map[string]any{}
	withTenant := completion(public, "idem-bad-1")
	withTenant["tenant_id"] = tenantB // tenant comes only from authenticated context
	cases["tenant_id in body"] = withTenant
	traversal := completion(public, "idem-bad-2")
	traversal["prompt_ref"] = "../" + tenantB + "/prompts/judge-public.txt"
	cases["traversal prompt_ref"] = traversal
	encoded := completion(public, "idem-bad-3")
	encoded["prompt_ref"] = "prompts%2F..%2F..%2Fx"
	cases["encoded prompt_ref"] = encoded
	unknownModel := completion(public, "idem-bad-4")
	unknownModel["model"] = "gpt-real-paid-model"
	cases["unknown model"] = unknownModel
	noKey := completion(public, "")
	cases["missing idempotency_key"] = noKey
	badClass := completion(public, "idem-bad-5")
	badClass["classification"] = []any{"PII; drop table"}
	cases["invalid classification"] = badClass
	badPurpose := completion(public, "idem-bad-6")
	badPurpose["purpose"] = "Jane Example SSN 000-12-3456"
	cases["free-text purpose"] = badPurpose
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			assertErrorV1(t, h.post(t, tenantA, body), http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT")
		})
	}
	if h.provider.callCount() != 0 {
		t.Fatal("invalid request reached the provider")
	}
}

func TestPackDisabledRouteAbsent(t *testing.T) {
	gw := newHarness(t, harnessOptions{}).gateway
	for name, tc := range map[string]struct {
		enabled bool
		state   kernel.PackState
	}{
		"values disabled":     {false, kernel.PackEnabled},
		"entitlement off":     {true, kernel.PackOff},
		"entitlement license": {true, kernel.PackLicensed},
	} {
		t.Run(name, func(t *testing.T) {
			resolved, err := kernel.Registry{Packs: []kernel.Pack{Pack{}}, Entitlements: kernel.Entitlements{PackID: tc.state}}.Resolve()
			if err != nil {
				t.Fatal(err)
			}
			mux := http.NewServeMux()
			mounted, err := Register(mux, resolved, Config{Enabled: tc.enabled, Gateway: gw})
			if err != nil || mounted {
				t.Fatalf("mounted=%v err=%v; disabled pack must not mount", mounted, err)
			}
			ctx, _ := tenancy.WithTenant(context.Background(), tenantA)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/model-gateway/completions", strings.NewReader("{}")).WithContext(ctx)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("disabled route status = %d, want 404", rec.Code)
			}
			for _, route := range resolved.Routes {
				// The kernel resolution reflects entitlement only; the values
				// flag is enforced at mount time (asserted by the 404 above).
				if tc.state != kernel.PackEnabled && route == RoutePattern {
					t.Fatal("disabled pack still contributes its route to the resolution")
				}
			}
		})
	}
	resolved, _ := kernel.Registry{Packs: []kernel.Pack{Pack{}}, Entitlements: kernel.Entitlements{PackID: kernel.PackEnabled}}.Resolve()
	if _, err := Register(http.NewServeMux(), resolved, Config{Enabled: true}); err == nil {
		t.Fatal("enabled registration without a gateway must fail closed")
	}
}

func TestNewRejectsIncompleteOptions(t *testing.T) {
	f := loadFixture(t)
	base := Options{
		Providers: map[string]Provider{"fake": newFakeProvider(f, fakeProviderKey)},
		Models:    f.modelConfigs(),
		Secrets:   secrets.NewLocalStub(map[string][]byte{"a": []byte("b")}),
		Prompts:   &memObjects{},
		Budget:    &memBudget{},
		BudgetFor: func(string) int64 { return 1 },
	}
	if _, err := New(base); err != nil {
		t.Fatalf("complete options rejected: %v", err)
	}
	orphan := base
	orphan.Models = map[string]ModelConfig{"m": {Provider: "not-configured", SecretName: "s", ReserveMicros: 1}}
	for name, opts := range map[string]Options{
		"no secrets":   func() Options { o := base; o.Secrets = nil; return o }(),
		"no prompts":   func() Options { o := base; o.Prompts = nil; return o }(),
		"no budget":    func() Options { o := base; o.Budget = nil; return o }(),
		"no budgetFor": func() Options { o := base; o.BudgetFor = nil; return o }(),
		"orphan model": orphan,
		"zero reserve": func() Options {
			o := base
			o.Models = map[string]ModelConfig{"m": {Provider: "fake", SecretName: "s"}}
			return o
		}(),
	} {
		if _, err := New(opts); err == nil {
			t.Errorf("%s: New accepted incomplete options", name)
		}
	}
}

func TestResponseIsDeterministicForEnvoyParity(t *testing.T) {
	// P5 ext_proc parity requires byte-identical ModelResponse for the same
	// request, so the response must not embed clocks or random ids.
	h := newHarness(t, harnessOptions{})
	ctx, _ := tenancy.WithTenant(context.Background(), tenantA)
	req := ModelRequest{TenantID: tenantA, Purpose: "eval.judge", Classification: []string{"internal"}, Model: "fake-judge-small", PromptRef: h.fixture.Prompts["public"].PromptRef, IdempotencyKey: "idem-parity"}
	first, err := h.gateway.Complete(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	second, err := h.gateway.Complete(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(first)
	b, _ := json.Marshal(second)
	if !bytes.Equal(a, b) {
		t.Fatalf("ModelResponse not deterministic:\n%s\n%s", a, b)
	}
	var _ ModelGateway = h.gateway
}

func TestBudgetKeyFormat(t *testing.T) {
	if got := BudgetKey("", tenantA); got != "modelgw:"+tenantA+":micros" {
		t.Fatalf("BudgetKey = %q", got)
	}
	if got := BudgetKey("ns:", tenantA); got != "ns:modelgw:"+tenantA+":micros" {
		t.Fatalf("namespaced BudgetKey = %q", got)
	}
}

func TestMetricsCarryNoTenantOrPayloadLabels(t *testing.T) {
	f := loadFixture(t)
	objects := &memObjects{}
	putPrompt(t, objects, tenantA, f.Prompts["public"])
	reg := prometheus.NewRegistry()
	gw, err := New(Options{
		Providers: map[string]Provider{"fake": newFakeProvider(f, fakeProviderKey)},
		Models:    f.modelConfigs(),
		Secrets:   secrets.NewLocalStub(map[string][]byte{"modelgw/providers/fake/api-key": []byte(fakeProviderKey)}),
		Prompts:   objects, Budget: &memBudget{}, BudgetFor: func(string) int64 { return 1_000_000 },
		LogHandler: slog.NewJSONHandler(io.Discard, nil), Registerer: reg,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, _ := tenancy.WithTenant(context.Background(), tenantA)
	if _, err := gw.Complete(ctx, ModelRequest{TenantID: tenantA, Purpose: "eval.judge", Model: "fake-judge-small", PromptRef: f.Prompts["public"].PromptRef, IdempotencyKey: "idem-metrics"}); err != nil {
		t.Fatal(err)
	}
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, family := range families {
		seen[family.GetName()] = true
		for _, metric := range family.GetMetric() {
			for _, label := range metric.GetLabel() {
				if label.GetName() != "result" && label.GetName() != "model" {
					t.Fatalf("%s has unexpected label %s", family.GetName(), label.GetName())
				}
				if strings.Contains(label.GetValue(), tenantA) || strings.Contains(label.GetValue(), "France") {
					t.Fatalf("%s label leaks tenant or prompt", family.GetName())
				}
			}
		}
	}
	for _, name := range []string{"modelgw_requests_total", "modelgw_cost_micros_total", "modelgw_request_duration_seconds"} {
		if !seen[name] {
			t.Fatalf("metric %s not emitted", name)
		}
	}
}
