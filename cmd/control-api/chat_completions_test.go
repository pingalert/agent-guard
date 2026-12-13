package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/exec/modelgw/openai"
	"github.com/pingalert/agent-guard/internal/shared/runtoken"
	"github.com/pingalert/agent-guard/internal/shared/valkey"
	"github.com/pingalert/agent-guard/internal/shared/wim"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

const (
	chatVersionA = "01900000-0000-7000-8000-0000000000c7"
	chatVersionB = "01900000-0000-7000-8000-0000000000c8"
	chatRunA     = "01900000-0000-7000-8000-0000000000e7"
)

// TestChatCallerIsTheAgentBearer: the chat route's caller is an agent principal of the local
// issuer, with its agent SPIFFE ID in the agents' trust domain and the version its SVID proves; a person,
// the local mock, a service, a relayed agent, no identity and no trust domain are not.
func TestChatCallerIsTheAgentBearer(t *testing.T) {
	d := &deps{cfg: newAgentKeys(t).config()}
	agent := verified{TenantID: tenantA, PrincipalID: agentA, Role: agentRole, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT,
		Agent: true, AgentVersionID: chatVersionA}
	got, ok := d.chatCaller(withVerified(context.Background(), agent))
	want := openai.Caller{TenantID: tenantA, AgentID: agentA, AgentVersionID: chatVersionA, SPIFFEID: "spiffe://" + agentTD + "/tenant/" + tenantA + "/agent/" + agentA}
	if !ok || got != want {
		t.Fatalf("agent caller = %+v %v, want %+v", got, ok, want)
	}
	person := verified{TenantID: tenantA, PrincipalID: principalA, Role: "ops", PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER}
	mock := person
	mock.Mock = true
	service := verified{TenantID: tenantA, PrincipalID: principalA, Service: &serviceCaller{IDDigest: "digest"}}
	relayed := agent
	relayed.Relay = &serviceCaller{IDDigest: "digest"}
	typed := verified{TenantID: tenantA, PrincipalID: agentA, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, Service: &serviceCaller{}}
	for name, v := range map[string]verified{"person": person, "mock": mock, "service": service, "relayed agent": relayed, "service typed agent": typed} {
		if c, ok := d.chatCaller(withVerified(context.Background(), v)); ok {
			t.Fatalf("%s is a chat caller: %+v", name, c)
		}
	}
	if _, ok := d.chatCaller(context.Background()); ok {
		t.Fatal("no identity is a chat caller")
	}
	if _, ok := (&deps{}).chatCaller(withVerified(context.Background(), agent)); ok {
		t.Fatal("a caller without the agents' trust domain")
	}
}

// composeChat composes the mock model gateway into d, with the run-token keyring when ring is true.
func composeChat(t *testing.T, d *deps, ring bool) {
	t.Helper()
	resolved, install, err := resolveInstall(allInstall(), false, envMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	if ring {
		_, keyFile, ringFile := runTokenFiles(t, runtoken.KeyActive, false)
		if err := loadRunTokenConfig(&d.cfg, func(key string) string {
			return map[string]string{envRunKeyFile: keyFile, envRunKeyringFile: ringFile, envRunTrustDomain: agentTD}[key]
		}); err != nil {
			t.Fatal(err)
		}
	}
	d.resolved, d.install, d.objects, d.gatewayBudget = resolved, install, newStubObjects(), newMemBudget()
	d.cfg.completion.gatewayMock = true
	d.metrics = newCompositionMetrics()
	if err := d.composeCompletion(&boot{}); err != nil {
		t.Fatal(err)
	}
}

// chatComposition composes the mock gateway, the agent identity, the local mock identity and the
// run-token keyring.
func chatComposition(t *testing.T, k *agentKeys) (*composition, *deps) {
	t.Helper()
	return agentComposition(t, k, func(d *deps) {
		d.cfg.local = true
		composeChat(t, d, true)
	})
}

// chatPost posts a chat request to the composition with the agent bearer and the run tokens given.
func chatPost(t *testing.T, comp *composition, bearer string, tokens ...string) (int, openai.ErrorBody) {
	t.Helper()
	r := bearerRequest(http.MethodPost, "/v1/chat/completions", `{"model":"mock-echo","messages":[{"role":"user","content":"hi"}]}`, bearer)
	for _, token := range tokens {
		r.Header.Add(runtoken.Header, token)
	}
	w := do(comp.handler, r)
	var body openai.ErrorBody
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	return w.Code, body
}

// TestChatRouteComposed: control-api mounts the chat route behind the exec.modelgw pack for an
// agent bearer only, with the run-token keyring of CONTROL_API_RUN_TOKEN_KEYRING_FILE: the agent's token
// reaches the gateway (here 503: the fake database has no audit store, so nothing is spent), another
// agent's token and another proven version's are refused, a person, the local mock identity and a service
// identity are refused 403 with nothing spent, and without the keyring every request is 503.
func TestChatRouteComposed(t *testing.T) {
	k := newAgentKeys(t)
	comp, d := chatComposition(t, k)
	if d.gateway == nil || d.cfg.runTokenVerifier == nil {
		t.Fatal("gateway or run-token verifier not composed")
	}
	bearer := k.mint(t, "control-api", tenantA, agentA, 5*time.Minute)
	issue := func(agent, version string) string {
		token, _, err := d.cfg.runTokens.Issue(runtoken.Subject{TenantID: tenantA, AgentID: agent, AgentVersionID: version, RunID: chatRunA},
			time.Now().Add(10*time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	own := issue(agentA, chatVersionA)
	if code, body := chatPost(t, comp, bearer, own); code != http.StatusServiceUnavailable || body.Error.Type != "server_error" {
		t.Fatalf("the agent's own token = %d %+v, want the gateway's 503", code, body)
	}
	if code, body := chatPost(t, comp, bearer); code != http.StatusUnauthorized || body.Error.Code == nil || *body.Error.Code != "run_token_required" {
		t.Fatalf("no token = %d %+v", code, body)
	}
	if code, body := chatPost(t, comp, bearer, issue("01900000-0000-7000-8000-0000000000e2", chatVersionA)); code != http.StatusForbidden ||
		body.Error.Code == nil || *body.Error.Code != "run_token_not_holder" {
		t.Fatalf("another agent's token = %d %+v", code, body)
	}
	// A versioned SVID of version B holds no token of a run of version A.
	issuer, err := wim.NewLocalIssuer("local", spiffeid.RequireTrustDomainFromString(agentTD), "control-api", agentIssuerName, k.private, nil)
	if err != nil {
		t.Fatal(err)
	}
	versioned, err := issuer.Mint(wim.WorkloadID{TenantID: tenantA, AgentID: agentA, AgentVersionID: chatVersionB}, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if code, body := chatPost(t, comp, versioned, own); code != http.StatusForbidden || body.Error.Code == nil || *body.Error.Code != "run_token_not_holder" {
		t.Fatalf("another proven version = %d %+v", code, body)
	}
	if code, _ := chatPost(t, comp, versioned, issue(agentA, chatVersionB)); code != http.StatusServiceUnavailable {
		t.Fatalf("the proven version's own token = %d", code)
	}
	// A person's session and the local mock identity reach the handler, which refuses them as no agent.
	person := sessionRequest(http.MethodPost, "/v1/chat/completions", `{"model":"mock-echo","messages":[{"role":"user","content":"hi"}]}`, csrfA)
	mock := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"mock-echo","messages":[{"role":"user","content":"hi"}]}`))
	mock.Header.Set(localTenantHeader, tenantA)
	mock.Header.Set(localPrincipalHeader, principalA)
	mock.Header.Set(localRoleHeader, "admin")
	for name, r := range map[string]*http.Request{"a person": person, "the mock identity": mock} {
		r.Header.Add(runtoken.Header, own)
		w := do(comp.handler, r)
		var body openai.ErrorBody
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != http.StatusForbidden || body.Error.Type != "permission_error" ||
			body.Error.Code != nil || modelgwSpent(t, d) != 0 {
			t.Fatalf("%s = %d %s", name, w.Code, w.Body.String())
		}
	}
	// A service identity (the bearer path of a ci listener, which has no agent issuer) never reaches the
	// gateway: the service guard refuses a route the service allowlist does not name.
	minter := newSVIDMinter(t)
	svc, sd, ents := testComposition(t, func(d *deps) {
		d.cfg.environment, d.cfg.plaintextBearer = "ci", true
		d.services = bearerServiceVerifier(t, minter)
		composeChat(t, d, true)
	})
	for _, id := range composedPackIDs() {
		ents.set(tenantA, string(id), "enabled")
	}
	service := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"mock-echo","messages":[{"role":"user","content":"hi"}]}`))
	service.Header.Set("Authorization", "Bearer "+minter.valid(t))
	service.Header.Set(serviceTenantHeader, tenantA)
	service.Header.Set(runtoken.Header, own)
	if w := do(svc.handler, service); w.Code != http.StatusForbidden || modelgwSpent(t, sd) != 0 {
		t.Fatalf("a service identity = %d %s", w.Code, w.Body.String())
	}
	// Without the keyring every request is 503.
	noRing, _ := agentComposition(t, k, func(d *deps) { composeChat(t, d, false) })
	if code, _ := chatPost(t, noRing, bearer, own); code != http.StatusServiceUnavailable {
		t.Fatalf("no keyring = %d", code)
	}
}

// TestReplayClaimOutlivesTheAttempt: a replay claim outlives the longest attempt it covers, so a
// retry cannot claim the key while the first attempt can still spend: three Valkey commands (the claim's
// SET and GET, the completion's SET) under the client's command timeout, the reservation and the
// settlement on the ledger under its 3 s bound (spend_ledger.go ledgerTimeout) and the upstream call
// (upstreamTimeout).
func TestReplayClaimOutlivesTheAttempt(t *testing.T) {
	const ledgerBound = 3 * time.Second
	if attempt := 3*valkey.DefaultCommandTimeout + 2*ledgerBound + upstreamTimeout; attempt >= modelgw.ReplayPendingTTL {
		t.Fatalf("an attempt may take %s, the claim lasts %s", attempt, modelgw.ReplayPendingTTL)
	}
}

func modelgwSpent(t *testing.T, d *deps) int64 {
	t.Helper()
	spent, err := d.gatewayBudget.Spent(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	return spent
}

// TestUpstreamProviderForwardsChat: a chat request reaches the OpenAI-compatible upstream as
// its canonical body with the upstream model and the key in the Authorization header only, and the answer
// is the upstream's assistant message. For a chat request, an upstream that refuses the request itself
// (400, 404, 413, 422) is ErrProviderRejected; a 200 the gateway cannot use is ErrProviderUnusable with
// the usage it reports (none for an oversize body), and no upstream text; a refused credential, a rate
// limit and an upstream failure stay ErrProviderFailed. A plain prompt is still one user message, and any
// of its failures ErrProviderFailed.
func TestUpstreamProviderForwardsChat(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	var auth []string
	answer := `{"id":"x","choices":[{"index":0,"message":{"role":"assistant","content":"hello","extra":"dropped"},"finish_reason":"stop"}],` +
		`"usage":{"prompt_tokens":7,"completion_tokens":3}}`
	statuses := map[string]int{"/reject": http.StatusBadRequest, "/missing": http.StatusNotFound, "/too-large": http.StatusRequestEntityTooLarge,
		"/unprocessable": http.StatusUnprocessableEntity, "/forbidden": http.StatusForbidden, "/timeout": http.StatusRequestTimeout,
		"/error": http.StatusInternalServerError, "/denied": http.StatusUnauthorized, "/limit": http.StatusTooManyRequests, "/down": http.StatusBadGateway}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies, auth = append(bodies, string(raw)), append(auth, r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if status, ok := statuses[r.URL.Path]; ok {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, `{"error":{"message":"upstream-text-4b2d"}}`)
			return
		}
		switch r.URL.Path {
		case "/bad":
			_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"user","content":"upstream-text-4b2d"},"finish_reason":"stop"}],"usage":{"prompt_tokens":4,"completion_tokens":5}}`)
		case "/huge":
			_, _ = io.WriteString(w, `{"pad":"`+strings.Repeat("x", maxUpstreamBody)+`"}`)
		default:
			_, _ = io.WriteString(w, answer)
		}
	}))
	t.Cleanup(srv.Close)
	canonical := `{"model":"gpt-test","messages":[{"role":"system","content":"be brief"},{"role":"user","content":"hi"}],"temperature":0}`
	chat := func(path string) (modelgw.ProviderResponse, error) {
		return upstreamFor(srv, path).Complete(context.Background(), modelgw.ProviderRequest{Model: "gpt-test", Prompt: []byte(canonical),
			APIKey: []byte(upstreamKey), IdempotencyKey: "k-1", Format: modelgw.ChatFormat})
	}
	out, err := chat("/ok")
	if err != nil || string(out.Message) != `{"role":"assistant","content":"hello"}` || out.FinishReason != "stop" || out.Usage.InputTokens != 7 {
		t.Fatalf("chat answer %+v %v", out, err)
	}
	var sent map[string]json.RawMessage
	if err := json.Unmarshal([]byte(bodies[0]), &sent); err != nil || string(sent["model"]) != `"demo-chat-model"` ||
		string(sent["messages"]) != `[{"role":"system","content":"be brief"},{"role":"user","content":"hi"}]` || auth[0] != "Bearer "+upstreamKey ||
		strings.Contains(bodies[0], upstreamKey) {
		t.Fatalf("upstream body %s auth %q", bodies[0], auth[0])
	}
	for path, want := range map[string]error{"/reject": modelgw.ErrProviderRejected, "/missing": modelgw.ErrProviderRejected,
		"/too-large": modelgw.ErrProviderRejected, "/unprocessable": modelgw.ErrProviderRejected, "/denied": modelgw.ErrProviderFailed,
		"/limit": modelgw.ErrProviderFailed, "/down": modelgw.ErrProviderFailed, "/forbidden": modelgw.ErrProviderFailed,
		"/timeout": modelgw.ErrProviderFailed, "/error": modelgw.ErrProviderFailed} {
		if out, err := chat(path); err != want || out.Message != nil || out.Usage != (modelgw.Usage{}) {
			t.Fatalf("%s: %+v %v, want %v", path, out, err, want)
		}
	}
	if out, err := chat("/bad"); err != modelgw.ErrProviderUnusable || out.Usage != (modelgw.Usage{InputTokens: 4, OutputTokens: 5}) || out.Message != nil {
		t.Fatalf("an unusable chat answer: %+v %v", out, err)
	}
	if out, err := chat("/huge"); err != modelgw.ErrProviderUnusable || out.Usage != (modelgw.Usage{}) {
		t.Fatalf("an oversize chat answer: %+v %v", out, err)
	}
	plain := modelgw.ProviderRequest{Model: "gpt-test", Prompt: []byte("plain prompt"), APIKey: []byte(upstreamKey)}
	if _, err := upstreamFor(srv, "/ok").Complete(context.Background(), plain); err != nil || !strings.Contains(bodies[len(bodies)-1], `"messages":[{"role":"user","content":"plain prompt"}]`) {
		t.Fatalf("plain prompt: %v %s", err, bodies[len(bodies)-1])
	}
	if _, err := upstreamFor(srv, "/reject").Complete(context.Background(), plain); err != modelgw.ErrProviderFailed {
		t.Fatalf("a plain prompt the upstream rejects: %v", err)
	}
}
