package openai

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/runtoken"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/wim"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

const (
	chatTenant  = "01999999-3000-7000-8000-00000000000a"
	otherTenant = "01999999-3000-7000-8000-00000000000b"
	chatAgent   = "01999999-3000-7000-8000-0000000000a1"
	otherAgent  = "01999999-3000-7000-8000-0000000000a2"
	chatRun     = "01999999-3000-7000-8000-0000000000e1"
	otherRun    = "01999999-3000-7000-8000-0000000000e2"
	chatRun2    = "01999999-3000-7000-8000-0000000000e3"
	chatVersion = "01999999-3000-7000-8000-0000000000c1"
	otherVer    = "01999999-3000-7000-8000-0000000000c2"
	chatModel   = "gpt-test"
	// Obvious placeholder provider key (L-0002): it reaches the gateway only through the SecretProvider stub.
	chatSecretName  = "modelgw/models/gpt-test/key"
	chatProviderKey = "FAKE-0123456789abcdef-not-a-provider-key"
	chatReserve     = 5000
	trustDomain     = "example.org"
)

// --- doubles -----------------------------------------------------------------------------

// recordedProvider answers every chat request with the recorded upstream answer (testdata), parsed by
// ParseUpstream as control-api's adapter does (an answer ParseUpstream refuses is unusable and returns its
// usage); fail makes it fail, reject makes it reject the request, and gate, when set, holds every call
// until it is closed. It records what it received.
type recordedProvider struct {
	mu       sync.Mutex
	answer   []byte
	fail     bool
	reject   bool
	gate     chan struct{}
	requests []modelgw.ProviderRequest
}

func (p *recordedProvider) Complete(_ context.Context, req modelgw.ProviderRequest) (modelgw.ProviderResponse, error) {
	p.mu.Lock()
	p.requests = append(p.requests, req)
	answer, fail, reject, gate := p.answer, p.fail, p.reject, p.gate
	p.mu.Unlock()
	if gate != nil {
		<-gate
	}
	switch {
	case fail || string(req.APIKey) != chatProviderKey || req.Format != modelgw.ChatFormat:
		return modelgw.ProviderResponse{}, errors.New("recorded provider: refused")
	case reject:
		return modelgw.ProviderResponse{}, modelgw.ErrProviderRejected
	}
	out, err := ParseUpstream(answer)
	if err != nil {
		return out, modelgw.ErrProviderUnusable
	}
	return out, nil
}

func (p *recordedProvider) calls() []modelgw.ProviderRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]modelgw.ProviderRequest(nil), p.requests...)
}

// runRecorder resolves chatAgent's running run chatRun (version chatVersion) and otherAgent's running run
// otherRun (version otherVer); ended makes no run running, down makes the audit store unreachable. It
// keeps every record.
type runRecorder struct {
	mu      sync.Mutex
	ended   bool
	down    bool
	records []modelgw.CompletionRecord
}

func (r *runRecorder) Resolve(_ context.Context, agentID, runID string) (modelgw.Link, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case r.down:
		return modelgw.Link{}, errors.New("audit store down")
	case r.ended:
		return modelgw.Link{}, modelgw.ErrNotFound
	case agentID == chatAgent && runID == chatRun:
		return modelgw.Link{AgentID: chatAgent, AgentRunID: chatRun, AgentVersionID: chatVersion}, nil
	case agentID == chatAgent && runID == chatRun2:
		return modelgw.Link{AgentID: chatAgent, AgentRunID: chatRun2, AgentVersionID: chatVersion}, nil
	case agentID == otherAgent && runID == otherRun:
		return modelgw.Link{AgentID: otherAgent, AgentRunID: otherRun, AgentVersionID: otherVer}, nil
	}
	return modelgw.Link{}, modelgw.ErrNotFound
}

func (r *runRecorder) Record(_ context.Context, rec modelgw.CompletionRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.records = append(r.records, rec)
	return nil
}

func (r *runRecorder) all() []modelgw.CompletionRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]modelgw.CompletionRecord(nil), r.records...)
}

func (r *runRecorder) set(ended, down bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ended, r.down = ended, down
}

// killRecords decides with kill.Evaluate over its records; err makes the guard unable to decide.
type killRecords struct {
	mu      sync.Mutex
	records []kill.KillRecord
	err     error
}

func (k *killRecords) Check(_ context.Context, s kill.Subject) (kill.Decision, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.err != nil {
		return kill.Decision{}, k.err
	}
	return kill.Evaluate(kill.KillSnapshotV1{TenantID: s.TenantID, Entries: k.records}, s, time.Now()), nil
}

// runTaint is the run's taint; set changes it between two requests.
type runTaint struct {
	mu    sync.Mutex
	taint taint.Taint
}

func (r *runTaint) Get(context.Context, string, string) (taint.Taint, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.taint, nil
}

func (r *runTaint) set(t taint.Taint) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.taint = t
}

// spend is an in-memory budget that counts reservations.
type spend struct {
	mu       sync.Mutex
	spent    int64
	reserves int
	down     bool
}

func (s *spend) Reserve(_ context.Context, _ string, micros, limit int64) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.down {
		return 0, modelgw.ErrBudgetUnavailable
	}
	if s.spent+micros > limit {
		return s.spent, modelgw.ErrBudgetExceeded
	}
	s.reserves++
	s.spent += micros
	return s.spent, nil
}

func (s *spend) Adjust(_ context.Context, _ string, delta int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.spent += delta
	return nil
}

func (s *spend) Spent(context.Context, string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.spent, nil
}

func (s *spend) state() (int64, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.spent, s.reserves
}

// noPrompts is an object store with nothing in it: a chat request never reads it.
type noPrompts struct{}

func (noPrompts) Put(object.ObjectRef, []byte) error { return errors.New("no prompts") }
func (noPrompts) Get(string, string) (object.ObjectRef, []byte, error) {
	return object.ObjectRef{}, nil, object.ErrNotFound
}

// memReplay is an in-memory ReplayStore; down makes every call fail, failComplete its Complete and
// failRelease its Release.
type memReplay struct {
	mu           sync.Mutex
	entries      map[string]modelgw.ReplayEntry
	down         bool
	failComplete bool
	failRelease  bool
}

func (m *memReplay) Claim(_ context.Context, key string, pending modelgw.ReplayEntry) (modelgw.ReplayEntry, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.down {
		return modelgw.ReplayEntry{}, false, errors.New("replay down")
	}
	if existing, ok := m.entries[key]; ok {
		return existing, false, nil
	}
	m.entries[key] = pending
	return modelgw.ReplayEntry{}, true, nil
}

func (m *memReplay) Complete(_ context.Context, key string, done modelgw.ReplayEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failComplete {
		return errors.New("replay complete failed")
	}
	m.entries[key] = done
	return nil
}

func (m *memReplay) Release(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failRelease {
		return errors.New("replay release failed")
	}
	delete(m.entries, key)
	return nil
}

func (m *memReplay) size() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.entries)
}

// only is the one stored entry.
func (m *memReplay) only(t *testing.T) modelgw.ReplayEntry {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.entries) != 1 {
		t.Fatalf("%d replay entries, want 1", len(m.entries))
	}
	for _, e := range m.entries {
		return e
	}
	return modelgw.ReplayEntry{}
}

// --- run tokens ----------------------------------------------------------------------------

type tokenKit struct {
	key      *ecdsa.PrivateKey
	issuer   *runtoken.Issuer
	verifier *runtoken.Verifier
	ring     *runtoken.Keyring
}

func newTokenKit(t *testing.T, td string) tokenKit {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, pub, err := runtoken.EncodePublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"key_id": id, "public_key": pub, "status": runtoken.KeyActive}}})
	ring, err := runtoken.ParseKeyring(raw)
	if err != nil {
		t.Fatal(err)
	}
	k := tokenKit{key: key, ring: ring}.inDomain(t, td)
	if k.verifier, err = runtoken.NewVerifier(ring, nil); err != nil {
		t.Fatal(err)
	}
	return k
}

// inDomain is the kit with an issuer on the same key and keyring for the agents of trust domain td.
func (k tokenKit) inDomain(t *testing.T, td string) tokenKit {
	t.Helper()
	issuer, err := runtoken.NewIssuer(k.key, k.ring, spiffeid.RequireTrustDomainFromString(td), nil)
	if err != nil {
		t.Fatal(err)
	}
	k.issuer = issuer
	return k
}

func (k tokenKit) issue(t *testing.T, tenant, agent, version, run string) string {
	t.Helper()
	token, _, err := k.issuer.Issue(runtoken.Subject{TenantID: tenant, AgentID: agent, AgentVersionID: version, RunID: run}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// token is a token of chatTenant's run chatRun.
func (k tokenKit) token(t *testing.T, agent, version string) string {
	t.Helper()
	return k.issue(t, chatTenant, agent, version, chatRun)
}

// --- the surface -----------------------------------------------------------------------------

type callerKey struct{}

// withTestIdentity stands in for control-api's authentication chain: the tenant and the agent principal
// come from headers only this test sets. X-Test-Caller-Tenant makes the principal one of another tenant
// than the bound one (something control-api's chain never produces).
func withTestIdentity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if tenant := r.Header.Get("X-Test-Tenant"); tenant != "" {
			var err error
			if ctx, err = tenancy.WithTenant(ctx, tenant); err != nil {
				http.Error(w, "bad test tenant", http.StatusBadRequest)
				return
			}
		}
		if agent := r.Header.Get("X-Test-Agent"); agent != "" {
			tenant := r.Header.Get("X-Test-Tenant")
			if other := r.Header.Get("X-Test-Caller-Tenant"); other != "" {
				tenant = other
			}
			id, err := wim.AgentSPIFFEID(spiffeid.RequireTrustDomainFromString(trustDomain), tenant, agent)
			if err != nil {
				http.Error(w, "bad test agent", http.StatusBadRequest)
				return
			}
			ctx = context.WithValue(ctx, callerKey{}, Caller{TenantID: tenant, AgentID: agent,
				AgentVersionID: r.Header.Get("X-Test-Version"), SPIFFEID: id.String()})
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func testCaller(ctx context.Context) (Caller, bool) {
	c, ok := ctx.Value(callerKey{}).(Caller)
	return c, ok
}

type surface struct {
	server   *httptest.Server
	provider *recordedProvider
	recorder *runRecorder
	kills    *killRecords
	taint    *runTaint
	budget   *spend
	replay   *memReplay
	tokens   tokenKit
	registry *prometheus.Registry
	// handler is the surface's handler, for a test that serves it behind another chain.
	handler http.Handler
}

type surfaceOptions struct {
	taint      taint.Taint
	visibility taint.Visibility
	limit      int64
	verifier   *runtoken.Verifier // overrides the kit's
	noVerifier bool
	noSecret   bool
	// stages leaves the named gateway stage out: "recorder", "kill" or "runtaint".
	without string
	// provider, when set, is the gateway's provider built over the recorded one (a streaming one).
	provider func(*recordedProvider) modelgw.Provider
}

func newSurface(t *testing.T, opts surfaceOptions) *surface {
	t.Helper()
	answer, err := os.ReadFile("testdata/upstream-chat-completion.json")
	if err != nil {
		t.Fatal(err)
	}
	if opts.visibility == "" {
		opts.visibility = taint.VisibilityPrivate
	}
	if len(opts.taint.Classes) == 0 {
		opts.taint = taint.Taint{Classes: []taint.Classification{taint.Internal}}
	}
	if opts.limit == 0 {
		opts.limit = 1_000_000
	}
	s := &surface{provider: &recordedProvider{answer: answer}, recorder: &runRecorder{}, kills: &killRecords{}, taint: &runTaint{taint: opts.taint},
		budget: &spend{}, replay: &memReplay{entries: map[string]modelgw.ReplayEntry{}}, tokens: newTokenKit(t, trustDomain),
		registry: prometheus.NewRegistry()}
	guard, err := kill.NewGuard(s.kills)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string][]byte{chatSecretName: []byte(chatProviderKey)}
	if opts.noSecret {
		keys = map[string][]byte{}
	}
	var provider modelgw.Provider = s.provider
	if opts.provider != nil {
		provider = opts.provider(s.provider)
	}
	gwOpts := modelgw.Options{
		Providers: map[string]modelgw.Provider{"upstream:gpt-test": provider},
		Models: map[string]modelgw.ModelConfig{chatModel: {Provider: "upstream:gpt-test", SecretName: chatSecretName, ReserveMicros: chatReserve,
			InputMicrosPerToken: 10, OutputMicrosPerToken: 30, Visibility: opts.visibility}},
		Secrets: secrets.NewLocalStub(keys), Prompts: noPrompts{}, Budget: s.budget,
		BudgetFor: func(string) int64 { return opts.limit }, Recorder: s.recorder, Kill: guard,
		RunTaint: &modelgw.RunTaint{Reader: s.taint}, Replay: s.replay, Registerer: s.registry,
	}
	switch opts.without {
	case "recorder":
		gwOpts.Recorder = nil
	case "kill":
		gwOpts.Kill = nil
	case "runtaint":
		gwOpts.RunTaint = nil
	}
	gw, err := modelgw.New(gwOpts)
	if err != nil {
		t.Fatal(err)
	}
	verifier := s.tokens.verifier
	if opts.verifier != nil {
		verifier = opts.verifier
	}
	if opts.noVerifier {
		verifier = nil
	}
	h, err := NewHandler(gw, Options{Caller: testCaller, RunTokens: verifier, Now: func() time.Time { return time.Unix(1764633600, 0) },
		Registerer: s.registry})
	if err != nil {
		t.Fatal(err)
	}
	s.handler = h
	mux := http.NewServeMux()
	mux.Handle(RoutePattern, h)
	s.server = httptest.NewServer(withTestIdentity(mux))
	t.Cleanup(s.server.Close)
	return s
}

// replayEvents reads modelgw_replay_events_total{result=event}; an event that is not registered fails the
// test.
func (s *surface) replayEvents(t *testing.T, event string) float64 {
	t.Helper()
	families, err := s.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() != "modelgw_replay_events_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "result" && l.GetValue() == event {
					return m.GetCounter().GetValue()
				}
			}
		}
	}
	t.Fatalf("modelgw_replay_events_total{result=%q} is not registered", event)
	return 0
}

// chatBody is a request with a system turn, a user turn, an assistant tool call, its tool answer and one
// tool.
const chatBody = `{"model":"gpt-test","messages":[
 {"role":"system","content":"You are the billing agent."},
 {"role":"user","content":"Refund order 42."},
 {"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"lookup_order","arguments":"{\"id\":42}"}}]},
 {"role":"tool","tool_call_id":"call_1","content":"order 42: paid"}],
 "tools":[{"type":"function","function":{"name":"refund","description":"Refund an order","parameters":{"type":"object","properties":{"id":{"type":"integer"}}}}}],
 "temperature":0}`

type reply struct {
	status int
	header http.Header
	body   map[string]any
	raw    []byte
}

// send posts body with the given headers; agent "" sends no agent principal. It reports instead of
// failing the test, so that a request can be sent from another goroutine.
func (s *surface) send(agent, body string, headers map[string][]string) (reply, error) {
	req, err := http.NewRequest(http.MethodPost, s.server.URL+"/v1/chat/completions", strings.NewReader(body))
	if err != nil {
		return reply{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test-Tenant", chatTenant)
	if agent != "" {
		req.Header.Set("X-Test-Agent", agent)
	}
	for name, values := range headers {
		for _, v := range values {
			req.Header.Add(name, v)
		}
	}
	resp, err := s.server.Client().Do(req)
	if err != nil {
		return reply{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return reply{}, err
	}
	out := reply{status: resp.StatusCode, header: resp.Header, raw: raw, body: map[string]any{}}
	if err := json.Unmarshal(raw, &out.body); err != nil {
		return out, fmt.Errorf("decode (status %d): %w", resp.StatusCode, err)
	}
	return out, nil
}

// post is send that fails the test on a transport or decoding error.
func (s *surface) post(t *testing.T, agent, body string, headers map[string][]string) reply {
	t.Helper()
	out, err := s.send(agent, body, headers)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (s *surface) withToken(t *testing.T) map[string][]string {
	return map[string][]string{runtoken.Header: {s.tokens.token(t, chatAgent, chatVersion)}}
}

// withKey is chatAgent's token and the Idempotency-Key key.
func (s *surface) withKey(t *testing.T, key string) map[string][]string {
	h := s.withToken(t)
	h[IdempotencyHeader] = []string{key}
	return h
}

// errorOf returns the OpenAI error's type and code ("" for null).
func errorOf(t *testing.T, r reply) (string, string) {
	t.Helper()
	e, ok := r.body["error"].(map[string]any)
	if !ok {
		t.Fatalf("not an OpenAI error (%d): %s", r.status, r.raw)
	}
	code, _ := e["code"].(string)
	typ, _ := e["type"].(string)
	return typ, code
}

// nothingSpent asserts the refusal reached no provider and reserved no budget.
func (s *surface) nothingSpent(t *testing.T, what string) {
	t.Helper()
	if n := len(s.provider.calls()); n != 0 {
		t.Fatalf("%s: the provider was called %d times", what, n)
	}
	if spent, reserves := s.budget.state(); spent != 0 || reserves != 0 {
		t.Fatalf("%s: spent %d in %d reservations", what, spent, reserves)
	}
}

// canonicalOf is body's canonical encoding.
func canonicalOf(t *testing.T, body string) []byte {
	t.Helper()
	req, err := DecodeRequest(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := req.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return canonical
}

// --- tests ---------------------------------------------------------------------------------

// TestChatCompletionThroughTheGateway: a chat request of an agent with its run token is decided by the
// gateway as the agent's completion in the token's run: the provider receives the canonical request in the
// chat format with the key from the SecretProvider, the budget is reserved and settled to the metered cost,
// the audit row names the SVID's agent and the token's run, and the answer is a chat.completion with the
// upstream's tool call.
func TestChatCompletionThroughTheGateway(t *testing.T) {
	s := newSurface(t, surfaceOptions{})
	got := s.post(t, chatAgent, chatBody, s.withToken(t))
	if got.status != http.StatusOK {
		t.Fatalf("status %d: %s", got.status, got.raw)
	}
	if got.body["object"] != "chat.completion" || got.body["model"] != chatModel || !strings.HasPrefix(got.body["id"].(string), "chatcmpl-") {
		t.Fatalf("answer = %s", got.raw)
	}
	choice := got.body["choices"].([]any)[0].(map[string]any)
	message := choice["message"].(map[string]any)
	calls, _ := message["tool_calls"].([]any)
	if choice["finish_reason"] != "tool_calls" || message["role"] != "assistant" || len(calls) != 1 || message["upstream_extra"] != nil {
		t.Fatalf("choice = %v", choice)
	}
	usage := got.body["usage"].(map[string]any)
	if usage["prompt_tokens"] != float64(57) || usage["completion_tokens"] != float64(21) || usage["total_tokens"] != float64(78) {
		t.Fatalf("usage = %v", usage)
	}
	sent := s.provider.calls()
	if len(sent) != 1 || sent[0].Format != modelgw.ChatFormat || !bytes.Equal(sent[0].Prompt, canonicalOf(t, chatBody)) || sent[0].Model != chatModel {
		t.Fatalf("provider received %+v", sent)
	}
	if spent, reserves := s.budget.state(); reserves != 1 || spent != 57*10+21*30 {
		t.Fatalf("spent %d in %d reservations, want %d in 1", spent, reserves, 57*10+21*30)
	}
	records := s.recorder.all()
	if len(records) != 1 || records[0].Reason != "completed" || records[0].Purpose != Purpose ||
		records[0].Link != (modelgw.Link{AgentID: chatAgent, AgentRunID: chatRun, AgentVersionID: chatVersion}) {
		t.Fatalf("records = %+v", records)
	}
	// An unkeyed request's upstream key is "chat-" and its request id; the next one sends another.
	if want := "chat-" + got.header.Get("X-Request-Id"); got.header.Get("X-Request-Id") == "" || sent[0].IdempotencyKey != want {
		t.Fatalf("upstream key %q, want %q", sent[0].IdempotencyKey, want)
	}
	// The body never names the agent or the run.
	for _, member := range []string{"agent_id", "agent_run_id", "user", "tenant_id"} {
		body := strings.Replace(chatBody, `"temperature":0`, `"temperature":0,"`+member+`":"`+otherAgent+`"`, 1)
		r := s.post(t, chatAgent, body, s.withToken(t))
		if typ, code := errorOf(t, r); r.status != http.StatusBadRequest || typ != "invalid_request_error" || code != "unsupported_parameter" ||
			r.body["error"].(map[string]any)["param"] != member {
			t.Fatalf("%s: %d %s", member, r.status, r.raw)
		}
	}
	if n := len(s.provider.calls()); n != 1 {
		t.Fatalf("refused bodies reached the provider: %d calls", n)
	}
	if again := s.post(t, chatAgent, chatBody, s.withToken(t)); again.status != http.StatusOK || len(s.provider.calls()) != 2 ||
		s.provider.calls()[1].IdempotencyKey == sent[0].IdempotencyKey {
		t.Fatalf("second unkeyed request: %d, upstream keys %+v", again.status, s.provider.calls())
	}
}

// TestChatRunTokenRefusals: the run comes only from a verified run token held by the caller's SVID. Every
// refusal is decided before the gateway: nothing reaches a provider, nothing is reserved and nothing is
// audited. A caller of another tenant than the bound one is refused before its token is read, and a
// gateway without a keyring answers 503 with its request id.
func TestChatRunTokenRefusals(t *testing.T) {
	s := newSurface(t, surfaceOptions{})
	foreign := newTokenKit(t, trustDomain)
	otherDomain := newTokenKit(t, "other.example")
	expired := func() *runtoken.Verifier {
		v, err := runtoken.NewVerifier(s.tokens.ring, func() time.Time { return time.Now().Add(2 * time.Hour) })
		if err != nil {
			t.Fatal(err)
		}
		return v
	}()
	sExpired := newSurface(t, surfaceOptions{verifier: expired})
	good := s.tokens.token(t, chatAgent, chatVersion)
	cases := []struct {
		name    string
		s       *surface
		agent   string
		version string
		tokens  []string
		status  int
		code    string
	}{
		{"no token", s, chatAgent, "", nil, http.StatusUnauthorized, "run_token_required"},
		{"two tokens", s, chatAgent, "", []string{good, good}, http.StatusUnauthorized, "run_token_invalid"},
		{"not a token", s, chatAgent, "", []string{"not-a-run-token"}, http.StatusUnauthorized, "run_token_invalid"},
		{"a token of the size limit", s, chatAgent, "", []string{strings.Repeat("A", runtoken.MaxBytes)}, http.StatusUnauthorized, "run_token_invalid"},
		{"a token over the size limit", s, chatAgent, "", []string{strings.Repeat("A", runtoken.MaxBytes+1)}, http.StatusUnauthorized, "run_token_invalid"},
		{"unknown key", s, chatAgent, "", []string{foreign.token(t, chatAgent, chatVersion)}, http.StatusUnauthorized, "run_token_invalid"},
		{"untrusted domain key", s, chatAgent, "", []string{otherDomain.token(t, chatAgent, chatVersion)}, http.StatusUnauthorized, "run_token_invalid"},
		{"expired", sExpired, chatAgent, "", []string{good}, http.StatusUnauthorized, "run_token_expired"},
		{"another agent's token", s, chatAgent, "", []string{s.tokens.token(t, otherAgent, chatVersion)}, http.StatusForbidden, "run_token_not_holder"},
		{"another tenant's token", s, chatAgent, "", []string{s.tokens.issue(t, otherTenant, chatAgent, chatVersion, chatRun)}, http.StatusForbidden, "run_token_not_holder"},
		{"the same key for another trust domain", s, chatAgent, "", []string{s.tokens.inDomain(t, "other.example").token(t, chatAgent, chatVersion)}, http.StatusForbidden, "run_token_not_holder"},
		{"the holder is another agent", s, otherAgent, "", []string{good}, http.StatusForbidden, "run_token_not_holder"},
		{"another proven version", s, chatAgent, otherVer, []string{good}, http.StatusForbidden, "run_token_not_holder"},
	}
	for _, c := range cases {
		headers := map[string][]string{runtoken.Header: c.tokens}
		if c.version != "" {
			headers["X-Test-Version"] = []string{c.version}
		}
		got := c.s.post(t, c.agent, chatBody, headers)
		typ, code := errorOf(t, got)
		if got.status != c.status || code != c.code || (c.status == http.StatusUnauthorized) != (typ == "authentication_error") {
			t.Fatalf("%s: %d %s, want %d %s", c.name, got.status, got.raw, c.status, c.code)
		}
		if strings.Contains(string(got.raw), good) {
			t.Fatalf("%s: the answer echoes the token", c.name)
		}
		c.s.nothingSpent(t, c.name)
		if n := len(c.s.recorder.all()); n != 0 {
			t.Fatalf("%s: %d audit rows for a refusal before the gateway", c.name, n)
		}
	}
	// A principal of another tenant than the bound one, with a token of its own tenant, is refused as
	// not an agent of this tenant.
	cross := s.post(t, chatAgent, chatBody, map[string][]string{runtoken.Header: {s.tokens.issue(t, otherTenant, chatAgent, chatVersion, chatRun)},
		"X-Test-Caller-Tenant": {otherTenant}})
	if typ, code := errorOf(t, cross); cross.status != http.StatusForbidden || typ != "permission_error" || code != "" {
		t.Fatalf("a caller of another tenant: %d %s", cross.status, cross.raw)
	}
	s.nothingSpent(t, "a caller of another tenant")
	// The SVID's own version holds the token of a run of that version.
	if got := s.post(t, chatAgent, chatBody, map[string][]string{runtoken.Header: {good}, "X-Test-Version": {chatVersion}}); got.status != http.StatusOK {
		t.Fatalf("matching version: %d %s", got.status, got.raw)
	}
	// Not an agent principal, no tenant, no keyring.
	if got := s.post(t, "", chatBody, map[string][]string{runtoken.Header: {good}}); got.status != http.StatusForbidden {
		t.Fatalf("no agent principal: %d %s", got.status, got.raw)
	} else if typ, code := errorOf(t, got); typ != "permission_error" || code != "" {
		t.Fatalf("no agent principal: %s %s, want the caller refusal before the run token", typ, code)
	}
	none := newSurface(t, surfaceOptions{noVerifier: true})
	got := none.post(t, chatAgent, chatBody, none.withToken(t))
	if got.status != http.StatusServiceUnavailable || got.header.Get("X-Request-Id") == "" {
		t.Fatalf("no keyring: %d %s, request id %q", got.status, got.raw, got.header.Get("X-Request-Id"))
	}
	none.nothingSpent(t, "no keyring")
}

// TestChatSurfaceIsNoSecondDoor: every refusal of the gateway applies to a chat request as to any
// completion, before anything is spent: the agent's kill, an unreadable kill switch, the run's taint
// against a public model, an ended run, the tenant budget, and a gateway without one of its stages. A
// keyed request that fails after its claim (the budget store down, no provider key) releases the claim;
// an unreachable audit store refuses before the claim.
func TestChatSurfaceIsNoSecondDoor(t *testing.T) {
	cases := []struct {
		name   string
		opts   surfaceOptions
		setup  func(s *surface)
		key    string
		status int
		typ    string
	}{
		{"agent killed", surfaceOptions{}, func(s *surface) {
			s.kills.records = []kill.KillRecord{{ID: "01999999-3000-7000-8000-0000000000f1", TenantID: chatTenant, Scope: kill.ScopeAgent,
				ScopeID: chatAgent, CreatedAt: time.Now().Add(-time.Minute).UTC()}}
		}, "", http.StatusForbidden, "permission_error"},
		{"purpose killed", surfaceOptions{}, func(s *surface) {
			s.kills.records = []kill.KillRecord{{ID: "01999999-3000-7000-8000-0000000000f2", TenantID: chatTenant, Scope: kill.ScopePurpose,
				ScopeID: "agent.chat", CreatedAt: time.Now().Add(-time.Minute).UTC()}}
		}, "", http.StatusForbidden, "permission_error"},
		{"kill unreadable", surfaceOptions{}, func(s *surface) { s.kills.err = errors.New("kill store down") }, "", http.StatusServiceUnavailable, "server_error"},
		{"secret run to a public model", surfaceOptions{visibility: taint.VisibilityPublic,
			taint: taint.Taint{Classes: []taint.Classification{taint.Secret}}}, nil, "", http.StatusForbidden, "permission_error"},
		{"run ended", surfaceOptions{}, func(s *surface) { s.recorder.set(true, false) }, "", http.StatusNotFound, "not_found_error"},
		{"budget exceeded", surfaceOptions{limit: chatReserve - 1}, nil, "", http.StatusTooManyRequests, "insufficient_quota"},
		{"no recorder", surfaceOptions{without: "recorder"}, nil, "", http.StatusServiceUnavailable, "server_error"},
		{"no kill switch", surfaceOptions{without: "kill"}, nil, "", http.StatusServiceUnavailable, "server_error"},
		{"no run taint", surfaceOptions{without: "runtaint"}, nil, "", http.StatusServiceUnavailable, "server_error"},
		{"budget store down, keyed", surfaceOptions{}, func(s *surface) { s.budget.down = true }, "budget-down-key", http.StatusServiceUnavailable, "server_error"},
		{"no provider key, keyed", surfaceOptions{noSecret: true}, nil, "no-secret-key", http.StatusServiceUnavailable, "server_error"},
		{"audit store down, keyed", surfaceOptions{}, func(s *surface) { s.recorder.set(false, true) }, "audit-down-key", http.StatusServiceUnavailable, "server_error"},
	}
	for _, c := range cases {
		s := newSurface(t, c.opts)
		if c.setup != nil {
			c.setup(s)
		}
		headers := s.withToken(t)
		if c.key != "" {
			headers = s.withKey(t, c.key)
		}
		got := s.post(t, chatAgent, chatBody, headers)
		if typ, _ := errorOf(t, got); got.status != c.status || typ != c.typ {
			t.Fatalf("%s: %d %s, want %d %s", c.name, got.status, got.raw, c.status, c.typ)
		}
		if spent, _ := s.budget.state(); len(s.provider.calls()) != 0 || spent != 0 || s.replay.size() != 0 {
			t.Fatalf("%s: spent %d with %d provider calls, %d replay entries left", c.name, spent, len(s.provider.calls()), s.replay.size())
		}
	}
}

// TestChatReplay: with an Idempotency-Key a retry is answered from the cache, byte for byte except created
// (the time of each answer; the handler's clock is fixed here, so the bytes are equal), without a provider
// call or a reservation, and audited as replayed; the
// upstream never sees the caller's key; another agent's request with the same key and body is its own
// attempt; the key reused for another request, a key in progress, an unreadable cache and a bad key are
// refused before anything is spent; a failed attempt releases its key; a lost completion leaves the key in
// progress; the answers of a pii or a secret run are not kept, so their retry is 409 not replayable; a
// replay after the run ended, after the run's taint rose or after the agent was killed is refused like any
// completion.
func TestChatReplay(t *testing.T) {
	s := newSurface(t, surfaceOptions{})
	const key = "retry-0123456789abcdef"
	first := s.post(t, chatAgent, chatBody, s.withKey(t, key))
	second := s.post(t, chatAgent, chatBody, s.withKey(t, key))
	if first.status != http.StatusOK || second.status != http.StatusOK || !bytes.Equal(first.raw, second.raw) {
		t.Fatalf("replay differs:\n%s\n%s", first.raw, second.raw)
	}
	if first.body["id"] != "chatcmpl-0c00a82f991e87cec8cbde62fa5e671b" {
		t.Fatalf("id %v, want the known answer of (tenant, agent, key)", first.body["id"])
	}
	spent, reserves := s.budget.state()
	if len(s.provider.calls()) != 1 || reserves != 1 || spent != 57*10+21*30 {
		t.Fatalf("a replay spent: %d provider calls, %d reservations, %d spent", len(s.provider.calls()), reserves, spent)
	}
	records := s.recorder.all()
	if len(records) != 2 || records[1].Reason != "replayed" || records[1].Outcome != modelgw.OutcomeSuccess || records[1].CostMicros != 0 {
		t.Fatalf("records = %+v", records)
	}
	// The upstream's key is derived, never the caller's, and differs by agent, run and body.
	canonical := canonicalOf(t, chatBody)
	upstream := s.provider.calls()[0].IdempotencyKey
	if strings.Contains(upstream, key) || upstream != upstreamKey(chatTenant, chatAgent, chatRun, key, canonical) ||
		upstream == upstreamKey(chatTenant, otherAgent, otherRun, key, canonical) ||
		upstream == upstreamKey(chatTenant, chatAgent, chatRun, key, canonicalOf(t, strings.Replace(chatBody, `"temperature":0`, `"temperature":1`, 1))) {
		t.Fatalf("upstream key %q", upstream)
	}
	if known := upstreamKey(chatTenant, chatAgent, chatRun, key, []byte(`{"model":"gpt-test"}`)); known != "chat-c9f811ff0534e4b08eb4e2cb5f2bc47f" {
		t.Fatalf("upstream key %q, want the known answer", known)
	}
	// Another agent of the tenant, in its own run, with the same key and body: its own paid attempt.
	other := s.post(t, otherAgent, chatBody, map[string][]string{runtoken.Header: {s.tokens.issue(t, chatTenant, otherAgent, otherVer, otherRun)},
		IdempotencyHeader: {key}})
	if calls := s.provider.calls(); other.status != http.StatusOK || len(calls) != 2 || calls[1].IdempotencyKey == upstream {
		t.Fatalf("another agent's request: %d %s, %d provider calls", other.status, other.raw, len(calls))
	}
	// The same agent in another running run, with the same key and body: the digest binds the run.
	if got := s.post(t, chatAgent, chatBody, map[string][]string{runtoken.Header: {s.tokens.issue(t, chatTenant, chatAgent, chatVersion, chatRun2)},
		IdempotencyHeader: {key}}); got.status != http.StatusBadRequest || len(s.provider.calls()) != 2 {
		t.Fatalf("another run's request: %d %s, %d provider calls", got.status, got.raw, len(s.provider.calls()))
	} else if _, code := errorOf(t, got); code != "idempotency_key_reused" {
		t.Fatalf("another run's code %q", code)
	}
	// The same key for another request.
	changed := strings.Replace(chatBody, `"temperature":0`, `"temperature":1`, 1)
	if got := s.post(t, chatAgent, changed, s.withKey(t, key)); got.status != http.StatusBadRequest {
		t.Fatalf("reused key: %d %s", got.status, got.raw)
	} else if _, code := errorOf(t, got); code != "idempotency_key_reused" {
		t.Fatalf("reused key code %q", code)
	}
	// A key whose attempt is still in progress.
	pending := newSurface(t, surfaceOptions{})
	if got := pending.post(t, chatAgent, chatBody, pending.withKey(t, "pending-key")); got.status != http.StatusOK {
		t.Fatalf("first attempt: %d %s", got.status, got.raw)
	}
	pending.replay.mu.Lock()
	for k, entry := range pending.replay.entries {
		entry.Done = false
		pending.replay.entries[k] = entry
	}
	pending.replay.mu.Unlock()
	if got := pending.post(t, chatAgent, chatBody, pending.withKey(t, "pending-key")); got.status != http.StatusConflict {
		t.Fatalf("in progress: %d %s", got.status, got.raw)
	} else if _, code := errorOf(t, got); code != "idempotency_in_progress" {
		t.Fatalf("in progress code %q", code)
	}
	if len(pending.provider.calls()) != 1 {
		t.Fatalf("an attempt in progress reached the provider")
	}
	// A bad key, two keys, a key over the limit; a key at the limit is served.
	for _, keys := range [][]string{{"bad key"}, {"a", "b"}, {strings.Repeat("k", 129)}} {
		h := s.withToken(t)
		h[IdempotencyHeader] = keys
		if got := s.post(t, chatAgent, chatBody, h); got.status != http.StatusBadRequest || got.body["error"].(map[string]any)["param"] != IdempotencyHeader {
			t.Fatalf("key %q: %d %s", keys, got.status, got.raw)
		}
	}
	if got := s.post(t, chatAgent, chatBody, s.withKey(t, strings.Repeat("k", 128))); got.status != http.StatusOK {
		t.Fatalf("a key of 128 characters: %d %s", got.status, got.raw)
	}
	// An unreadable cache: nothing spent, counted.
	down := newSurface(t, surfaceOptions{})
	down.replay.down = true
	if got := down.post(t, chatAgent, chatBody, down.withKey(t, "down-key")); got.status != http.StatusServiceUnavailable {
		t.Fatalf("cache down: %d %s", got.status, got.raw)
	}
	down.nothingSpent(t, "cache down")
	if n := down.replayEvents(t, "claim_unavailable"); n != 1 {
		t.Fatalf("claim_unavailable %v", n)
	}
	// A failed attempt releases its key: the retry is a new attempt.
	failing := newSurface(t, surfaceOptions{})
	failing.provider.fail = true
	h := failing.withKey(t, "fail-key")
	if got := failing.post(t, chatAgent, chatBody, h); got.status != http.StatusServiceUnavailable {
		t.Fatalf("failing provider: %d %s", got.status, got.raw)
	}
	if failing.replay.size() != 0 {
		t.Fatal("a failed attempt kept its claim")
	}
	failing.provider.mu.Lock()
	failing.provider.fail = false
	failing.provider.mu.Unlock()
	if got := failing.post(t, chatAgent, chatBody, h); got.status != http.StatusOK || len(failing.provider.calls()) != 2 {
		t.Fatalf("retry after a failure: %d, %d provider calls", got.status, len(failing.provider.calls()))
	}
	// A failed release is counted (the claim then expires); every replay event is registered at zero.
	stuck := newSurface(t, surfaceOptions{})
	stuck.provider.fail, stuck.replay.failRelease = true, true
	if got := stuck.post(t, chatAgent, chatBody, stuck.withKey(t, "stuck-key")); got.status != http.StatusServiceUnavailable {
		t.Fatalf("failed release: %d %s", got.status, got.raw)
	}
	if stuck.replayEvents(t, "release_failed") != 1 || stuck.replayEvents(t, "complete_failed") != 0 || stuck.replayEvents(t, "entry_too_large") != 0 {
		t.Fatal("replay events after a failed release")
	}
	// A completion the store loses: the answer is returned and counted, and the retry is 409, never a
	// second spend.
	lost := newSurface(t, surfaceOptions{})
	lost.replay.failComplete = true
	if got := lost.post(t, chatAgent, chatBody, lost.withKey(t, "lost-key")); got.status != http.StatusOK {
		t.Fatalf("lost completion: %d %s", got.status, got.raw)
	}
	if got := lost.post(t, chatAgent, chatBody, lost.withKey(t, "lost-key")); got.status != http.StatusConflict {
		t.Fatalf("retry after a lost completion: %d %s", got.status, got.raw)
	}
	if len(lost.provider.calls()) != 1 || lost.replayEvents(t, "complete_failed") != 1 {
		t.Fatalf("lost completion: %d provider calls, complete_failed %v", len(lost.provider.calls()), lost.replayEvents(t, "complete_failed"))
	}
	// The answers of a pii or a secret run are not kept: the retry is 409 not replayable.
	for name, classes := range map[string]taint.Taint{
		"pii":    {Classes: []taint.Classification{taint.Internal}, Labels: []taint.Label{taint.PII}},
		"secret": {Classes: []taint.Classification{taint.Secret}},
	} {
		w := newSurface(t, surfaceOptions{taint: classes})
		if got := w.post(t, chatAgent, chatBody, w.withKey(t, "withheld-key")); got.status != http.StatusOK {
			t.Fatalf("%s run: %d %s", name, got.status, got.raw)
		}
		got := w.post(t, chatAgent, chatBody, w.withKey(t, "withheld-key"))
		if _, code := errorOf(t, got); got.status != http.StatusConflict || code != "idempotency_not_replayable" {
			t.Fatalf("%s retry: %d %s", name, got.status, got.raw)
		}
		if entry := w.replay.only(t); len(w.provider.calls()) != 1 || !entry.Done || !entry.Withheld || entry.Message != nil || entry.Usage.InputTokens != 57 {
			t.Fatalf("%s run: %d provider calls, entry %+v", name, len(w.provider.calls()), entry)
		}
	}
	// A replay once the run's taint rose to secret on a public model, then once the run ended.
	later := newSurface(t, surfaceOptions{visibility: taint.VisibilityPublic})
	if got := later.post(t, chatAgent, chatBody, later.withKey(t, "later-key")); got.status != http.StatusOK {
		t.Fatalf("public model: %d %s", got.status, got.raw)
	}
	later.taint.set(taint.Taint{Classes: []taint.Classification{taint.Secret}})
	if got := later.post(t, chatAgent, chatBody, later.withKey(t, "later-key")); got.status != http.StatusForbidden {
		t.Fatalf("replay after the taint rose: %d %s", got.status, got.raw)
	}
	later.recorder.set(true, false)
	if got := later.post(t, chatAgent, chatBody, later.withKey(t, "later-key")); got.status != http.StatusNotFound {
		t.Fatalf("replay after the run ended: %d %s", got.status, got.raw)
	}
	if len(later.provider.calls()) != 1 {
		t.Fatalf("a refused replay reached the provider")
	}
	// A killed agent's replay is refused.
	s.kills.mu.Lock()
	s.kills.records = []kill.KillRecord{{ID: "01999999-3000-7000-8000-0000000000f3", TenantID: chatTenant, Scope: kill.ScopeAgent,
		ScopeID: chatAgent, CreatedAt: time.Now().Add(-time.Minute).UTC()}}
	s.kills.mu.Unlock()
	if got := s.post(t, chatAgent, chatBody, s.withKey(t, key)); got.status != http.StatusForbidden {
		t.Fatalf("killed replay: %d %s", got.status, got.raw)
	}
}

// TestChatReplayConcurrent: two requests with the same Idempotency-Key at once: one is the attempt and the
// other is 409 idempotency_in_progress, with one provider call and one reservation; once the attempt ends,
// a third request replays its answer.
func TestChatReplayConcurrent(t *testing.T) {
	s := newSurface(t, surfaceOptions{})
	gate := make(chan struct{})
	release := sync.OnceFunc(func() { close(gate) })
	t.Cleanup(release)
	s.provider.mu.Lock()
	s.provider.gate = gate
	s.provider.mu.Unlock()
	headers := s.withKey(t, "concurrent-key")
	type outcome struct {
		reply reply
		err   error
	}
	firstDone := make(chan outcome, 1)
	go func() {
		got, err := s.send(chatAgent, chatBody, headers)
		firstDone <- outcome{got, err}
	}()
	for deadline := time.Now().Add(10 * time.Second); len(s.provider.calls()) == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the first attempt never reached the provider")
		}
	}
	second := s.post(t, chatAgent, chatBody, headers)
	release()
	first := <-firstDone
	if first.err != nil || first.reply.status != http.StatusOK {
		t.Fatalf("first attempt: %v %d %s", first.err, first.reply.status, first.reply.raw)
	}
	if _, code := errorOf(t, second); second.status != http.StatusConflict || code != "idempotency_in_progress" {
		t.Fatalf("concurrent attempt: %d %s", second.status, second.raw)
	}
	if spent, reserves := s.budget.state(); len(s.provider.calls()) != 1 || reserves != 1 || spent != 57*10+21*30 {
		t.Fatalf("%d provider calls, %d reservations, %d spent", len(s.provider.calls()), reserves, spent)
	}
	third := s.post(t, chatAgent, chatBody, headers)
	if third.status != http.StatusOK || !bytes.Equal(third.raw, first.reply.raw) || len(s.provider.calls()) != 1 {
		t.Fatalf("replay after the attempt: %d %s, %d provider calls", third.status, third.raw, len(s.provider.calls()))
	}
}

// TestChatProviderRejection: a request the provider rejects as invalid is 400 upstream_rejected, not
// retryable: the reservation is returned and the replay claim released.
func TestChatProviderRejection(t *testing.T) {
	s := newSurface(t, surfaceOptions{})
	s.provider.reject = true
	got := s.post(t, chatAgent, chatBody, s.withKey(t, "rejected-key"))
	if typ, code := errorOf(t, got); got.status != http.StatusBadRequest || typ != "invalid_request_error" || code != "upstream_rejected" {
		t.Fatalf("rejected: %d %s", got.status, got.raw)
	}
	if spent, reserves := s.budget.state(); spent != 0 || reserves != 1 || len(s.provider.calls()) != 1 || s.replay.size() != 0 {
		t.Fatalf("rejected: spent %d in %d reservations, %d provider calls, %d replay entries", spent, reserves, len(s.provider.calls()), s.replay.size())
	}
}

// requestWith is a request of one user turn with extra top-level members (a JSON fragment, "" none).
func requestWith(extra string, messages ...string) string {
	if len(messages) == 0 {
		messages = []string{`{"role":"user","content":"hi"}`}
	}
	if extra != "" {
		extra = "," + extra
	}
	return `{"model":"gpt-test","messages":[` + strings.Join(messages, ",") + `]` + extra + `}`
}

// repeated is n copies of item, joined by commas, item's %d replaced by the index.
func repeated(n int, item string) string {
	out := make([]string, n)
	for i := range out {
		out[i] = strings.ReplaceAll(item, "%d", strconv.Itoa(i))
	}
	return strings.Join(out, ",")
}

// TestChatRequestShape: the surface takes the accepted subset only, and refuses streaming, n > 1,
// non-text content, a refusal outside an assistant turn and every member over its limit with the member's
// name and never its value; a body or a canonical form over MaxBodyBytes is refused before anything is
// claimed or spent. At each limit the request is served; explicit nulls are absent members, and nested
// case-variant or duplicate members reach the provider only in their canonical form.
func TestChatRequestShape(t *testing.T) {
	s := newSurface(t, surfaceOptions{})
	user := `{"role":"user","content":"m"}`
	tool := `{"type":"function","function":{"name":"f%d"}}`
	prefix, suffix := `{"model":"gpt-test","messages":[{"role":"user","content":"`, `"}]}`
	cases := map[string]struct{ body, param, code string }{
		"stream":            {`{"model":"gpt-test","stream":true,"messages":[{"role":"user","content":"hi"}]}`, "stream", "unsupported_parameter"},
		"n":                 {`{"model":"gpt-test","n":2,"messages":[{"role":"user","content":"hi"}]}`, "n", "unsupported_parameter"},
		"image":             {`{"model":"gpt-test","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://example.invalid/x.png"}}]}]}`, "messages[0]", "invalid_value"},
		"image part":        {`{"model":"gpt-test","messages":[{"role":"user","content":[{"type":"image_url","text":"x"}]}]}`, "messages[0]", "invalid_value"},
		"role":              {`{"model":"gpt-test","messages":[{"role":"root","content":"hi"}]}`, "messages[0].role", "invalid_value"},
		"no messages":       {`{"model":"gpt-test","messages":[]}`, "messages", "invalid_value"},
		"model":             {`{"model":"GPT 4","messages":[{"role":"user","content":"hi"}]}`, "model", "invalid_value"},
		"tool no id":        {`{"model":"gpt-test","messages":[{"role":"tool","content":"x"}]}`, "messages[0]", "invalid_value"},
		"null content":      {`{"model":"gpt-test","messages":[{"role":"assistant","content":null}]}`, "messages[0]", "invalid_value"},
		"nested unknown":    {`{"model":"gpt-test","messages":[{"role":"user","content":"hi","secret":"x"}]}`, "", "invalid_value"},
		"two objects":       {`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}]} {}`, "", "invalid_value"},
		"logprobs":          {`{"model":"gpt-test","logprobs":true,"messages":[{"role":"user","content":"hi"}]}`, "logprobs", "unsupported_parameter"},
		"refusal by a user": {requestWith("", `{"role":"user","content":"hi","refusal":"no"}`), "messages[0]", "invalid_value"},
		"messages + 1":      {requestWith("", repeated(MaxMessages+1, user)), "messages", "invalid_value"},
		"tools + 1":         {requestWith(`"tools":[` + repeated(MaxTools+1, tool) + `]`), "tools", "invalid_value"},
		"stop + 1":          {requestWith(`"stop":["a","b","c","d","e"]`), "stop", "invalid_value"},
		"name + 1":          {requestWith("", `{"role":"user","content":"hi","name":"`+strings.Repeat("n", 65)+`"}`), "messages[0].name", "invalid_value"},
		"body + 1":          {prefix + strings.Repeat("a", MaxBodyBytes+1-len(prefix)-len(suffix)) + suffix, "", "invalid_value"},
	}
	for name, c := range cases {
		got := s.post(t, chatAgent, c.body, s.withToken(t))
		e, _ := got.body["error"].(map[string]any)
		param, _ := e["param"].(string)
		if got.status != http.StatusBadRequest || e["code"] != c.code || param != c.param {
			t.Fatalf("%s: %d %.300s, want param %q code %q", name, got.status, got.raw, c.param, c.code)
		}
		if strings.Contains(string(got.raw), "example.invalid") {
			t.Fatalf("%s: the error echoes the request", name)
		}
	}
	// A body within the limit whose canonical form is not: each U+2028 becomes six bytes.
	inflated := s.post(t, chatAgent, prefix+strings.Repeat(" ", 200_000)+suffix, s.withKey(t, "inflated-key"))
	if e, _ := inflated.body["error"].(map[string]any); inflated.status != http.StatusBadRequest || e["code"] != "invalid_value" || e["param"] != nil {
		t.Fatalf("canonical over the limit: %d %.300s", inflated.status, inflated.raw)
	}
	if s.replay.size() != 0 {
		t.Fatal("a refused shape left a replay claim")
	}
	s.nothingSpent(t, "refused shapes")
	// Unknown models are the gateway's refusal.
	if got := s.post(t, chatAgent, `{"model":"not-allowlisted","messages":[{"role":"user","content":"hi"}]}`, s.withToken(t)); got.status != http.StatusBadRequest {
		t.Fatalf("unknown model: %d %s", got.status, got.raw)
	}
	// At each limit the request is served: a body of exactly MaxBodyBytes (its < are not escaped, so its
	// canonical form is no longer), MaxMessages, MaxTools, MaxStop, a 64-character name, explicit nulls.
	ok := newSurface(t, surfaceOptions{})
	served := map[string]string{
		"body at the limit": prefix + strings.Repeat("<", MaxBodyBytes-len(prefix)-len(suffix)) + suffix,
		"messages":          requestWith("", repeated(MaxMessages, user)),
		"tools":             requestWith(`"tools":[` + repeated(MaxTools, tool) + `]`),
		"stop":              requestWith(`"stop":["a","b","c","d"]`),
		"name":              requestWith("", `{"role":"user","content":"hi","name":"`+strings.Repeat("n", 64)+`"}`),
		"explicit nulls":    requestWith(`"stop":null,"tool_choice":null,"response_format":null`),
	}
	for name, body := range served {
		if got := ok.post(t, chatAgent, body, ok.withToken(t)); got.status != http.StatusOK {
			t.Fatalf("%s: %d %.300s", name, got.status, got.raw)
		}
	}
	// Nested case-variant and duplicate members reach the provider in their canonical form only.
	for name, c := range map[string]struct{ body, want string }{
		"case-variant member": {requestWith(`"tool_choice":{"Type":"function","Function":{"Name":"f"}}`, `{"role":"user","content":[{"TYPE":"text","Text":"hi"}]}`),
			`{"model":"gpt-test","messages":[{"role":"user","content":[{"type":"text","text":"hi"}]}],"tool_choice":{"type":"function","function":{"name":"f"}}}`},
		"duplicate member": {requestWith(`"response_format":{"type":"json_schema","type":"text"}`, `{"role":"user","content":[{"type":"image_url","type":"text","text":"hi"}]}`),
			`{"model":"gpt-test","messages":[{"role":"user","content":[{"type":"text","text":"hi"}]}],"response_format":{"type":"text"}}`},
		"explicit nulls": {requestWith(`"stop":null,"tool_choice":null,"response_format":null`), `{"model":"gpt-test","messages":[{"role":"user","content":"hi"}]}`},
	} {
		if got := ok.post(t, chatAgent, c.body, ok.withToken(t)); got.status != http.StatusOK {
			t.Fatalf("%s: %d %s", name, got.status, got.raw)
		}
		calls := ok.provider.calls()
		if sent := string(calls[len(calls)-1].Prompt); sent != c.want {
			t.Fatalf("%s: the provider received %s", name, sent)
		}
	}
}
