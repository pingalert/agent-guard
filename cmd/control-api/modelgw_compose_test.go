package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
)

// stubObjects is an in-memory ObjectStore (tenant prefix keys, as object.TenantKey builds them).
type stubObjects struct {
	mu sync.Mutex
	m  map[string][]byte
}

func newStubObjects() *stubObjects { return &stubObjects{m: map[string][]byte{}} }

func (o *stubObjects) Put(ref object.ObjectRef, body []byte) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.m[ref.TenantID+"|"+ref.Key] = append([]byte(nil), body...)
	return nil
}

func (o *stubObjects) Get(tenantID, key string) (object.ObjectRef, []byte, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	body, ok := o.m[tenantID+"|"+key]
	if !ok {
		return object.ObjectRef{}, nil, object.ErrNotFound
	}
	return object.ObjectRef{TenantID: tenantID, Key: key}, append([]byte(nil), body...), nil
}

func (o *stubObjects) Delete(tenantID, key string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.m, tenantID+"|"+key)
	return nil
}

// seedPrompt stores a prompt under the tenant prefix the gateway resolves prompt_ref to.
func (o *stubObjects) seedPrompt(t *testing.T, tenant, ref, prompt string) {
	t.Helper()
	key, err := object.TenantKey(tenant, ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.Put(object.ObjectRef{TenantID: tenant, Key: key}, []byte(prompt)); err != nil {
		t.Fatal(err)
	}
}

// memBudget is the in-memory gateway budget (d.gatewayBudget test override).
type memBudget struct {
	mu    sync.Mutex
	spent map[string]int64
}

func newMemBudget() *memBudget { return &memBudget{spent: map[string]int64{}} }

func (b *memBudget) Reserve(_ context.Context, tenantID string, micros, limit int64) (int64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.spent[tenantID]+micros > limit {
		return b.spent[tenantID], modelgw.ErrBudgetExceeded
	}
	b.spent[tenantID] += micros
	return b.spent[tenantID], nil
}

func (b *memBudget) Adjust(_ context.Context, tenantID string, delta int64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.spent[tenantID] += delta
	return nil
}

func (b *memBudget) Spent(_ context.Context, tenantID string) (int64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.spent[tenantID], nil
}

const upstreamKey = "upstream-test-key-9c1e"

// upstreamFor returns a provider pointed at srv that trusts its test certificate.
func upstreamFor(srv *httptest.Server, path string) *upstreamProvider {
	p := newUpstreamProvider(srv.URL+path, "demo-chat-model")
	p.client.Transport = srv.Client().Transport
	return p
}

// TestUpstreamProvider (F18): the OpenAI-compatible chat-completions provider. Only a 200 with
// a well-formed body completes; non-200, redirects (never followed), oversize and malformed
// bodies and timeouts are ErrProviderFailed with no upstream text; the key travels only in
// the Authorization header.
func TestUpstreamProvider(t *testing.T) {
	const upstreamSecret = "upstream-body-secret-4b2d"
	var mu sync.Mutex
	var seen []*http.Request
	var bodies []string
	followed := false
	mux := http.NewServeMux()
	record := func(r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen = append(seen, r.Clone(context.Background()))
		bodies = append(bodies, string(raw))
		mu.Unlock()
	}
	mux.HandleFunc("POST /ok", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"x","choices":[{"index":0,"message":{"role":"assistant","content":"hello"}}],"usage":{"prompt_tokens":7,"completion_tokens":3}}`)
	})
	mux.HandleFunc("POST /status_500", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, upstreamSecret)
	})
	mux.HandleFunc("POST /redirect", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		http.Redirect(w, r, "/ok", http.StatusTemporaryRedirect)
	})
	// a valid completion body under a non-200 status must still fail.
	const validBody = `{"choices":[{"message":{"content":"hello"}}],"usage":{"prompt_tokens":7,"completion_tokens":3}}`
	mux.HandleFunc("POST /status_201_valid_body", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, validBody)
	})
	mux.HandleFunc("POST /status_302_valid_body", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.WriteHeader(http.StatusFound)
		_, _ = io.WriteString(w, validBody)
	})
	mux.HandleFunc("POST /oversize", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"`+strings.Repeat("a", 1<<20)+`"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`)
	})
	mux.HandleFunc("POST /malformed", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		_, _ = io.WriteString(w, `{"choices":[],"usage":{"prompt_tokens":1,"completion_tokens":1},"error":"`+upstreamSecret+`"}`)
	})
	mux.HandleFunc("POST /negative", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"x"}}],"usage":{"prompt_tokens":-1,"completion_tokens":1}}`)
	})
	mux.HandleFunc("POST /slow", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if r.URL.Path == "/ok" && len(seen) > 0 && seen[len(seen)-1].URL.Path == "/redirect" {
			followed = true
		}
		mu.Unlock()
		mux.ServeHTTP(w, r)
	}))
	defer srv.Close()
	req := modelgw.ProviderRequest{Model: "demo-chat", Prompt: []byte("prompt text"), APIKey: []byte(upstreamKey), IdempotencyKey: "idem-1"}
	t.Run("ok", func(t *testing.T) {
		got, err := upstreamFor(srv, "/ok").Complete(context.Background(), req)
		if err != nil || got.Output != "hello" || got.Usage.InputTokens != 7 || got.Usage.OutputTokens != 3 {
			t.Fatalf("ok = %+v %v", got, err)
		}
		mu.Lock()
		r, body := seen[len(seen)-1], bodies[len(bodies)-1]
		mu.Unlock()
		var sent struct {
			Model    string `json:"model"`
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		dec := json.NewDecoder(strings.NewReader(body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&sent); err != nil || sent.Model != "demo-chat-model" || len(sent.Messages) != 1 || sent.Messages[0].Role != "user" ||
			sent.Messages[0].Content != "prompt text" {
			t.Fatalf("request body %s: %v", body, err)
		}
		if r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Idempotency-Key") != "idem-1" {
			t.Fatalf("request headers %v", r.Header)
		}
	})
	t.Run("auth_header_only", func(t *testing.T) {
		mu.Lock()
		r, body := seen[len(seen)-1], bodies[len(bodies)-1]
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+upstreamKey {
			t.Fatalf("Authorization = %q", r.Header.Get("Authorization"))
		}
		for name, values := range r.Header {
			if name == "Authorization" {
				continue
			}
			for _, v := range values {
				if strings.Contains(v, upstreamKey) {
					t.Fatalf("key in header %s", name)
				}
			}
		}
		if strings.Contains(body, upstreamKey) || strings.Contains(r.URL.String(), upstreamKey) {
			t.Fatal("key outside the Authorization header")
		}
	})
	for _, path := range []string{"/status_500", "/status_201_valid_body", "/status_302_valid_body", "/redirect", "/oversize", "/malformed", "/negative"} {
		t.Run(strings.TrimPrefix(path, "/"), func(t *testing.T) {
			got, err := upstreamFor(srv, path).Complete(context.Background(), req)
			if !errors.Is(err, modelgw.ErrProviderFailed) || got.Output != "" {
				t.Fatalf("%s = %+v %v, want ErrProviderFailed", path, got, err)
			}
			if err.Error() != modelgw.ErrProviderFailed.Error() {
				t.Fatalf("%s error carries detail: %q", path, err)
			}
		})
	}
	mu.Lock()
	wasFollowed := followed
	mu.Unlock()
	if wasFollowed {
		t.Fatal("redirect followed")
	}
	t.Run("no_echo", func(t *testing.T) {
		for _, path := range []string{"/status_500", "/malformed"} {
			_, err := upstreamFor(srv, path).Complete(context.Background(), req)
			if err == nil || strings.Contains(err.Error(), upstreamSecret) || strings.Contains(err.Error(), upstreamKey) {
				t.Fatalf("%s error echoes upstream text or key: %v", path, err)
			}
		}
	})
	t.Run("timeout", func(t *testing.T) {
		p := upstreamFor(srv, "/slow")
		p.client.Timeout = 100 * time.Millisecond
		if _, err := p.Complete(context.Background(), req); !errors.Is(err, modelgw.ErrProviderFailed) {
			t.Fatalf("timeout = %v", err)
		}
	})
	t.Run("client_bounds", func(t *testing.T) {
		p := newUpstreamProvider("https://llm.example/v1", "m")
		if p.client.Timeout != 20*time.Second || p.client.Timeout >= serverWriteTimeout || p.client.CheckRedirect == nil {
			t.Fatalf("client %+v", p.client)
		}
		tr, ok := p.client.Transport.(*http.Transport)
		if !ok || tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion < 0x0303 {
			t.Fatalf("transport TLS %+v", p.client.Transport)
		}
	})
}

// TestMockProviderDeterministic (F15): the in-process mock answers without a network call,
// deterministically, and never echoes prompt text.
func TestMockProviderDeterministic(t *testing.T) {
	prompt := "a confidential prompt"
	sum := sha256.Sum256([]byte(prompt))
	want := "mock-echo sha256=" + hex.EncodeToString(sum[:])[:16] + " bytes=21"
	for i := 0; i < 2; i++ {
		got, err := (mockProvider{}).Complete(context.Background(), modelgw.ProviderRequest{Model: "mock-echo", Prompt: []byte(prompt), APIKey: []byte("mock")})
		if err != nil || got.Output != want || got.Usage.InputTokens != 6 || got.Usage.OutputTokens != 8 {
			t.Fatalf("mock = %+v %v, want %q 6/8", got, err, want)
		}
		if strings.Contains(got.Output, "confidential") {
			t.Fatal("mock echoes the prompt")
		}
	}
}

func completionBody(model, ref, key string) string {
	return `{"purpose":"evaluate","classification":["internal"],"model":"` + model + `","prompt_ref":"` + ref + `","idempotency_key":"` + key + `"}`
}

// TestModelGatewayComposedOnlyWhenConfigured (F14, F15): unset, d.gateway stays nil and the
// completions route is 503; with the mock the route completes through the composed gateway
// and the budget is debited.
func TestModelGatewayComposedOnlyWhenConfigured(t *testing.T) {
	resolved, install, err := resolveInstall(allInstall(), false, envMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		mock bool
	}{{"unset", false}, {"mock", true}} {
		t.Run(tc.name, func(t *testing.T) {
			objects, budget := newStubObjects(), newMemBudget()
			objects.seedPrompt(t, tenantA, "prompts/demo.txt", "hello gateway")
			comp, d, ents := testComposition(t, func(d *deps) {
				d.resolved, d.install, d.objects, d.gatewayBudget = resolved, install, objects, budget
				d.cfg.completion.gatewayMock = tc.mock
				d.metrics = newCompositionMetrics()
				if err := d.composeCompletion(&boot{}); err != nil {
					t.Fatal(err)
				}
			})
			if (d.gateway != nil) != tc.mock {
				t.Fatalf("gateway composed = %v", d.gateway != nil)
			}
			ents.set(tenantA, string(modelgw.PackID), "enabled")
			w := do(comp.handler, sessionRequest(http.MethodPost, "/api/v1/model-gateway/completions", completionBody("mock-echo", "prompts/demo.txt", "k-1"), csrfA))
			if !tc.mock {
				if w.Code != http.StatusServiceUnavailable {
					t.Fatalf("unset gateway route = %d", w.Code)
				}
				return
			}
			var resp modelgw.ModelResponse
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &resp) != nil || resp.Model != "mock-echo" ||
				!strings.HasPrefix(resp.Output, "mock-echo sha256=") || resp.CostMicros != 4+8 {
				t.Fatalf("mock completion = %d %s", w.Code, w.Body.String())
			}
			if spent, _ := budget.Spent(context.Background(), tenantA); spent != 12 {
				t.Fatalf("budget spent %d, want 12", spent)
			}
		})
	}
}

// TestExtprocCompletesThroughMockGateway (F17): with the gateway composed, an ext_proc stream
// (authenticated header phase, then the buffered body) completes through the mock gateway.
func TestExtprocCompletesThroughMockGateway(t *testing.T) {
	d, ents := extprocDeps(t, true, true)
	d.gateway = nil
	objects := newStubObjects()
	objects.seedPrompt(t, tenantA, "prompts/demo.txt", "hello ext_proc")
	d.objects, d.gatewayBudget, d.metrics = objects, newMemBudget(), newCompositionMetrics()
	d.cfg.completion.gatewayMock = true
	if err := d.composeCompletion(&boot{}); err != nil {
		t.Fatal(err)
	}
	if d.gateway == nil {
		t.Fatal("gateway not composed")
	}
	ents.set(tenantA, string(modelgw.PackID), "enabled")
	srv, registered, err := newExtprocServer(d)
	if err != nil || registered == nil {
		t.Fatalf("ext_proc not registered: %v", err)
	}
	c := extprocClient(t, srv)
	stream, err := c.Process(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(extprocHeaders(sessionA)); err != nil {
		t.Fatal(err)
	}
	head, err := stream.Recv()
	if err != nil || head.GetRequestHeaders() == nil {
		t.Fatalf("header phase = %v %v", head, err)
	}
	body := []byte(completionBody("mock-echo", "prompts/demo.txt", "ext-1"))
	if err := stream.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestBody{
		RequestBody: &extprocv3.HttpBody{Body: body, EndOfStream: true}}}); err != nil {
		t.Fatal(err)
	}
	resp, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	_ = stream.CloseSend()
	ir := resp.GetImmediateResponse()
	var out modelgw.ModelResponse
	if ir == nil || ir.GetStatus().GetCode() != 200 || json.Unmarshal(ir.GetBody(), &out) != nil || out.Model != "mock-echo" ||
		!strings.HasPrefix(out.Output, "mock-echo sha256=") || strings.Contains(string(ir.GetBody()), "hello ext_proc") {
		t.Fatalf("ext_proc completion = %v", resp)
	}
}

// TestGatewayFileVisibility (F14): each file model may set visibility, exactly public or private; an
// unmarked model is public, so a file without the field (every existing one) still loads; anything
// else is refused with a fixed reason and no file bytes.
func TestGatewayFileVisibility(t *testing.T) {
	dir := t.TempDir()
	key := writeFile(t, dir, "model-key", "model-key-value")
	parse := func(edit ...string) (*gatewayFile, error) {
		return parseGatewayFile([]byte(gatewayJSON(key, edit...)), false)
	}
	const after = `"output_micros_per_token":30`
	f, err := parse()
	if err != nil || f.models["demo-chat"].visibility != taint.VisibilityPublic {
		t.Fatalf("unmarked demo-chat = %+v %v, want public", f, err)
	}
	for _, v := range []taint.Visibility{taint.VisibilityPrivate, taint.VisibilityPublic} {
		f, err := parse(after, after+`,"visibility":"`+string(v)+`"`)
		if err != nil || f.models["demo-chat"].visibility != v {
			t.Fatalf("visibility %s = %+v %v", v, f, err)
		}
	}
	for _, raw := range []string{`"Private"`, `"internal"`, `""`, `1`, `null`} {
		_, err := parse(after, after+`,"visibility":`+raw)
		if !errors.Is(err, errGatewayFile) || !strings.Contains(err.Error(), "visibility must be public or private") {
			t.Errorf("visibility %s: err = %v", raw, err)
		}
	}
	if _, err := parse(`"input_micros_per_token":10,`, "", after, after+`,"visibility":"private"`); !errors.Is(err, errGatewayFile) {
		t.Errorf("visibility without input_micros_per_token: err = %v", err)
	}
	if _, err := parse(after, after+`,"visibility":"private","visibility":"public"`); !errors.Is(err, errGatewayFile) {
		t.Errorf("duplicate visibility: err = %v", err)
	}
	file := writeFile(t, dir, "gateway.json", gatewayJSON(key, after, after+`,"visibility":"`+completionSentinel+`"`))
	_, err = loadConfig(envMap(withEnv(completionBase(t, dir), "CONTROL_API_MODEL_GATEWAY_FILE", file)))
	if err == nil || !strings.Contains(err.Error(), "CONTROL_API_MODEL_GATEWAY_FILE") {
		t.Fatalf("loadConfig with a bad visibility = %v", err)
	}
	if strings.Contains(err.Error(), completionSentinel) || strings.Contains(err.Error(), "model-key-value") {
		t.Fatalf("error prints file bytes: %q", err)
	}
}

// readingRunStore is a fakeRunStore that can also read (taint.RunReader): every Get answers its
// taint and is recorded as tenant/run.
type readingRunStore struct {
	*fakeRunStore
	answer taint.Taint
	readMu sync.Mutex
	reads  []string
}

func (r *readingRunStore) Get(_ context.Context, tenantID, runID string) (taint.Taint, error) {
	r.readMu.Lock()
	defer r.readMu.Unlock()
	r.reads = append(r.reads, tenantID+"/"+runID)
	return r.answer, nil
}

func (r *readingRunStore) readLog() []string {
	r.readMu.Lock()
	defer r.readMu.Unlock()
	return slices.Clone(r.reads)
}

// TestModelGatewayRunTaintComposed (F15): control-api always installs the run-taint stage: without
// CONTROL_API_RUN_TAINT a completion that names a run is 503; with it the reader is the run store
// (the runStore override when it can read, otherwise the Valkey run store), and the file's
// visibility and the private mock-echo reach the gateway.
func TestModelGatewayRunTaintComposed(t *testing.T) {
	const run = "01900000-0000-7000-8000-0000000000e1"
	var upstreamCalls atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"hello"}}],"usage":{"prompt_tokens":7,"completion_tokens":3}}`)
	}))
	defer upstream.Close()
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("upstream-test-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	newDeps := func(t *testing.T, set func(*deps)) *deps {
		t.Helper()
		objects := newStubObjects()
		objects.seedPrompt(t, tenantA, "prompts/demo.txt", "hello gateway")
		model := func(v taint.Visibility) gatewayModel {
			return gatewayModel{upstream: upstream.URL + "/v1/chat/completions", upstreamModel: "m", keyFile: keyFile, reserve: 5000,
				inputPrice: 10, outputPrice: 30, visibility: v}
		}
		d := &deps{cfg: config{completion: completionConfig{gatewayMock: true, gateway: &gatewayFile{tenantBudget: 1_000_000,
			models: map[string]gatewayModel{"ext-public": model(taint.VisibilityPublic), "ext-private": model(taint.VisibilityPrivate)}}}},
			metrics: newCompositionMetrics(), objects: objects, gatewayBudget: newMemBudget(), killChecker: noKills{}}
		if set != nil {
			set(d)
		}
		return d
	}
	compose := func(t *testing.T, d *deps) {
		t.Helper()
		if err := d.composeModelGateway(); err != nil || d.gateway == nil {
			t.Fatalf("compose = %v (gateway %v)", err, d.gateway != nil)
		}
	}
	idem := 0
	complete := func(t *testing.T, d *deps, model, runID string) error {
		t.Helper()
		ctx, err := tenancy.WithTenant(context.Background(), tenantA)
		if err != nil {
			t.Fatal(err)
		}
		if runID != "" {
			ctx = modelgw.WithAttribution(ctx, modelgw.Attribution{AgentRunID: runID})
		}
		idem++
		_, err = d.gateway.Complete(ctx, modelgw.ModelRequest{TenantID: tenantA, Purpose: "evaluate", Classification: []string{"internal"},
			Model: model, PromptRef: "prompts/demo.txt", IdempotencyKey: "rt-composed-" + strconv.Itoa(idem)})
		return err
	}

	t.Run("1 run taint off", func(t *testing.T) {
		d := newDeps(t, nil)
		compose(t, d)
		if err := complete(t, d, mockModelName, run); !errors.Is(err, modelgw.ErrRunTaintUnavailable) {
			t.Fatalf("named run with run taint off = %v, want ErrRunTaintUnavailable", err)
		}
		if err := complete(t, d, mockModelName, ""); err != nil {
			t.Fatalf("no run named = %v", err)
		}
	})
	t.Run("2 run store reads", func(t *testing.T) {
		store := &readingRunStore{fakeRunStore: &fakeRunStore{}, answer: taint.Taint{Classes: []taint.Classification{taint.Secret}}}
		d := newDeps(t, func(d *deps) { enableRunTaint(d, store) })
		compose(t, d)
		before := upstreamCalls.Load()
		for _, model := range []string{mockModelName, "ext-private"} {
			if err := complete(t, d, model, run); err != nil {
				t.Fatalf("%s with a secret run = %v", model, err)
			}
		}
		err := complete(t, d, "ext-public", run)
		if status, _, _ := modelgw.StatusFor(err); !errors.Is(err, modelgw.ErrDenied) || status != http.StatusForbidden {
			t.Fatalf("ext-public with a secret run = %v (%d)", err, status)
		}
		if got := upstreamCalls.Load() - before; got != 1 {
			t.Fatalf("upstream requests = %d, want 1 (ext-private)", got)
		}
		if reads := store.readLog(); len(reads) != 3 || slices.ContainsFunc(reads, func(r string) bool { return r != tenantA+"/"+run }) {
			t.Fatalf("store reads = %v", reads)
		}
	})
	t.Run("3 valkey run store", func(t *testing.T) {
		d := newDeps(t, func(d *deps) {
			d.cfg.runTaint, d.cfg.valkeyAddr, d.cfg.valkeyPassword = true, "127.0.0.1:1", "x"
		})
		rt, err := d.modelGatewayRunTaint()
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := rt.Reader.(*taint.ValkeyRunStore); !ok {
			t.Fatalf("reader = %T, want *taint.ValkeyRunStore", rt.Reader)
		}
		compose(t, d)
		if err := complete(t, d, mockModelName, run); !errors.Is(err, modelgw.ErrRunTaintUnavailable) {
			t.Fatalf("named run on an unreachable store = %v, want ErrRunTaintUnavailable", err)
		}
	})
	t.Run("4 no valkey address", func(t *testing.T) {
		d := newDeps(t, func(d *deps) { d.cfg.runTaint = true })
		if err := d.composeModelGateway(); err == nil {
			t.Fatal("composed run taint without a Valkey address")
		}
	})
}

// TestModelGatewayBudgetNeedsDatabase: the gateway's budget is the Postgres spend ledger, so control-api
// refuses to compose the gateway without the database, even with Valkey configured; the d.gatewayBudget test override
// still composes (C2).
func TestModelGatewayBudgetNeedsDatabase(t *testing.T) {
	newDeps := func(budget modelgw.Budget) *deps {
		return &deps{cfg: config{valkeyAddr: "127.0.0.1:1", completion: completionConfig{gatewayMock: true}},
			metrics: newCompositionMetrics(), objects: newStubObjects(), gatewayBudget: budget}
	}
	d := newDeps(nil)
	err := d.composeModelGateway()
	if err == nil || !strings.Contains(err.Error(), "CONTROL_API_DATABASE_URL_FILE") {
		t.Fatalf("compose without a database = %v, want an error naming CONTROL_API_DATABASE_URL_FILE", err)
	}
	if d.gateway != nil {
		t.Fatal("gateway composed without a database")
	}
	d = newDeps(newMemBudget())
	if err := d.composeModelGateway(); err != nil || d.gateway == nil {
		t.Fatalf("compose with the budget override = %v (gateway %v)", err, d.gateway != nil)
	}
}
