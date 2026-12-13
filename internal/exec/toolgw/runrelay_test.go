package toolgw

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/pingalert/agent-guard/internal/shared/wim"
	"github.com/prometheus/client_golang/prometheus"
)

// unit tests of the hosted run relay (runrelay.go). No Docker: a FakeIssuer verifier behind
// NewWorkloadAuthenticator, a TLS fake control-api that records what reaches it, an in-memory counter
// and a logger over a mutex-guarded buffer.

const (
	relayAgentA   = "01999999-0000-7000-8000-0000000013a1"
	relayAgentB   = "01999999-0000-7000-8000-0000000013b1"
	relayAgentC   = "01999999-0000-7000-8000-0000000013c1" // tenantB's agent
	relayVersion  = "01999999-0000-7000-8000-0000000013f1"
	relayVersion2 = "01999999-0000-7000-8000-0000000013f2"
	relayRun      = "01999999-0000-7000-8000-0000000013d1"
	relayRun2     = "01999999-0000-7000-8000-0000000013d2"
)

// relayCounter is an in-memory ratelimit.Counter: its error can be switched on, it can block until its
// context ends, and it records the deadline it was given.
type relayCounter struct {
	mu        sync.Mutex
	counts    map[string]int64
	calls     int
	fail      bool
	block     bool
	deadlines []time.Duration
}

func newRelayCounter() *relayCounter { return &relayCounter{counts: map[string]int64{}} }

func (c *relayCounter) IncrWindow(ctx context.Context, key string, _ time.Duration) (int64, time.Duration, error) {
	c.mu.Lock()
	c.calls++
	if dl, ok := ctx.Deadline(); ok {
		c.deadlines = append(c.deadlines, time.Until(dl))
	}
	block, fail := c.block, c.fail
	c.mu.Unlock()
	if block {
		<-ctx.Done()
		return 0, 0, ctx.Err()
	}
	if fail {
		return 0, 0, errors.New("valkey down")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.counts[key]++
	return c.counts[key], 42 * time.Second, nil
}

func (c *relayCounter) set(fail, block bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fail, c.block = fail, block
}

func (c *relayCounter) callCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

// relayLog is a mutex-guarded log buffer.
type relayLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *relayLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *relayLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// relaySeen is one request that reached the fake control-api.
type relaySeen struct {
	method, path string
	header       http.Header
	body         []byte
}

// relayUpstream is the fake control-api service listener.
type relayUpstream struct {
	srv      *httptest.Server
	mu       sync.Mutex
	seen     []relaySeen
	answer   func(w http.ResponseWriter, r *http.Request, body []byte)
	returned chan struct{}
}

func newRelayUpstream(t *testing.T) *relayUpstream {
	t.Helper()
	up := &relayUpstream{answer: relayEcho, returned: make(chan struct{}, 256)}
	up.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { up.returned <- struct{}{} }()
		body, _ := io.ReadAll(r.Body)
		up.mu.Lock()
		up.seen = append(up.seen, relaySeen{method: r.Method, path: r.URL.Path, header: r.Header.Clone(), body: body})
		answer := up.answer
		up.mu.Unlock()
		answer(w, r, body)
	}))
	t.Cleanup(up.srv.Close)
	return up
}

func (up *relayUpstream) setAnswer(a func(w http.ResponseWriter, r *http.Request, body []byte)) {
	up.mu.Lock()
	defer up.mu.Unlock()
	up.answer = a
}

func (up *relayUpstream) requests() []relaySeen {
	up.mu.Lock()
	defer up.mu.Unlock()
	return append([]relaySeen(nil), up.seen...)
}

// waitReturned waits for n fake handlers to return.
func (up *relayUpstream) waitReturned(t *testing.T, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		select {
		case <-up.returned:
		case <-time.After(10 * time.Second):
			t.Fatalf("fake control-api handler did not return")
		}
	}
}

// client is the fake's TLS client, never following a redirect (as cmd/tool-gw's).
func (up *relayUpstream) client() *http.Client {
	c := *up.srv.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

// relayEcho answers as control-api would for the caller named in the headers: a start's 201 attached
// run of the header tenant and the asked version, an end's 200 run of the path agent and run.
func relayEcho(w http.ResponseWriter, r *http.Request, body []byte) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	w.Header().Set("Content-Type", "application/json")
	if strings.HasSuffix(r.URL.Path, "/end") && len(parts) == 6 {
		var in map[string]any
		_ = json.Unmarshal(body, &in)
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": parts[4], "agent_id": parts[2], "state": in["state"]})
		return
	}
	var in map[string]any
	_ = json.Unmarshal(body, &in)
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"id": relayRun, "tenant_id": r.Header.Get(RunRelayTenantHeader),
		"agent_version_id": in["agent_version_id"], "attached": true, "state": "running", "lease_until": "2026-11-29T10:30:00Z"})
}

// relayJSON answers status with a fixed JSON body.
func relayJSON(status int, v any) func(http.ResponseWriter, *http.Request, []byte) {
	return func(w http.ResponseWriter, _ *http.Request, _ []byte) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
}

// relayErrorV1 is a valid ErrorV1 body.
func relayErrorV1(t *testing.T, code, message string) map[string]any {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"code": code, "message": message, "request_id": id, "details": []string{}}
}

// relayHold holds the request up to d or until its context ends, then answers the echo.
func relayHold(d time.Duration, ended chan<- time.Time) func(http.ResponseWriter, *http.Request, []byte) {
	return relayHoldStarted(d, nil, ended)
}

// relayHoldStarted is relayHold that first signals started (a buffered channel, never blocking): the handler has
// the request, body read, so a cancel after the signal is seen on the request's context.
func relayHoldStarted(d time.Duration, started chan<- struct{}, ended chan<- time.Time) func(http.ResponseWriter, *http.Request, []byte) {
	return func(w http.ResponseWriter, r *http.Request, body []byte) {
		if started != nil {
			select {
			case started <- struct{}{}:
			default:
			}
		}
		select {
		case <-time.After(d):
			relayEcho(w, r, body)
		case <-r.Context().Done():
			if ended != nil {
				ended <- time.Now()
			}
		}
	}
}

type relayHarness struct {
	start, end http.Handler
	up         *relayUpstream
	counter    *relayCounter
	log        *relayLog
	reg        *prometheus.Registry
	fake       *wim.FakeIssuer
	mint       *wimClock
}

func newRelayHarness(t *testing.T, edit func(*RunRelayOptions)) *relayHarness {
	t.Helper()
	return newRelayHarnessWith(t, func(_ *relayHarness, o *RunRelayOptions) {
		if edit != nil {
			edit(o)
		}
	})
}

// newRelayHarnessWith is newRelayHarness with an edit that may also change the harness's fakes.
func newRelayHarnessWith(t *testing.T, edit func(*relayHarness, *RunRelayOptions)) *relayHarness {
	t.Helper()
	h := &relayHarness{up: newRelayUpstream(t), counter: newRelayCounter(), log: &relayLog{}, reg: prometheus.NewRegistry(),
		mint: newTestClock(time.Now())}
	fake, err := wim.NewFakeIssuer(wim.EnvLocal, platformTrustDomain, "tool-gw", h.mint.Now)
	if err != nil {
		t.Fatal(err)
	}
	h.fake = fake
	verifier, err := fake.VerifierAt(nil)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(h.log, nil))
	auth, err := NewWorkloadAuthenticator(verifier, logger)
	if err != nil {
		t.Fatal(err)
	}
	o := RunRelayOptions{Upstream: h.up.srv.URL, Client: h.up.client(), Counter: h.counter, Logger: logger, Registerer: h.reg}
	edit(h, &o)
	if h.start, h.end, err = NewRunRelay(auth, o); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *relayHarness) token(t *testing.T, tenant, agent string) string {
	t.Helper()
	token, err := h.fake.Mint(wim.WorkloadID{TenantID: tenant, AgentID: agent}, 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// relayStartBody and relayEndBody are valid request bodies.
func relayStartBody(version string) string {
	return `{"agent_version_id":"` + version + `","purpose":"coding session","environment":"staging"}`
}

func relayEndBody(run, state string) string {
	return `{"run_id":"` + run + `","state":"` + state + `"}`
}

// relayRequestFor builds a relay request with a bearer (none when token is ""), a key (none when "") and body.
func relayRequestFor(token, key, body string) *http.Request {
	path := "/v1/tool-gateway/runs"
	if strings.Contains(body, `"run_id"`) {
		path += "/end"
	}
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	return r
}

func relayServe(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

// relayServeWithin serves r and fails when the answer takes longer than limit (a hung relay).
func relayServeWithin(t *testing.T, h http.Handler, r *http.Request, limit time.Duration) (*httptest.ResponseRecorder, time.Duration) {
	t.Helper()
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	begun := time.Now()
	go func() {
		defer close(done)
		h.ServeHTTP(rec, r)
	}()
	select {
	case <-done:
	case <-time.After(limit):
		t.Fatalf("the relay did not answer within %s", limit)
	}
	return rec, time.Since(begun)
}

func relayAssertError(t *testing.T, rec *httptest.ResponseRecorder, status int, code, message string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d: %s", rec.Code, status, rec.Body.String())
	}
	if _, err := contracts.ParseErrorJSON(rec.Body.Bytes()); err != nil {
		t.Fatalf("not an ErrorV1 (%v): %s", err, rec.Body.String())
	}
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body["code"] != code || body["message"] != message {
		t.Fatalf("error = %v %v, want %s %q", body["code"], body["message"], code, message)
	}
}

// relayMetric reads toolgw_run_relay_total{route,result}.
func relayMetric(t *testing.T, reg *prometheus.Registry, route, result string) float64 {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() != "toolgw_run_relay_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			labels := map[string]string{}
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = l.GetValue()
			}
			if labels["route"] == route && labels["result"] == result {
				return m.GetCounter().GetValue()
			}
		}
	}
	t.Fatalf("no series toolgw_run_relay_total{route=%q,result=%q}", route, result)
	return 0
}

// relayMetricTotal is the sum over results of one route.
func relayMetricTotal(t *testing.T, reg *prometheus.Registry, route string) float64 {
	t.Helper()
	total := 0.0
	for _, result := range relayResults {
		total += relayMetric(t, reg, route, result)
	}
	return total
}

func TestRunRelayNamesTheVerifiedCaller(t *testing.T) {
	h := newRelayHarness(t, nil)
	r := relayRequestFor(h.token(t, tenantA, relayAgentA), "agent-guard-hook.run.k1", relayStartBody(relayVersion))
	r.Header.Set(RunRelayAgentHeader, relayAgentB)
	r.Header.Set(RunRelayTenantHeader, tenantB)
	r.Header.Set("X-Probe", "probe")
	rec := relayServe(h.start, r)
	if rec.Code != http.StatusCreated {
		t.Fatalf("start = %d: %s", rec.Code, rec.Body.String())
	}
	seen := h.up.requests()
	if len(seen) != 1 {
		t.Fatalf("upstream requests = %d, want 1", len(seen))
	}
	got := seen[0]
	if got.method != http.MethodPost || got.path != "/v1/agents/"+relayAgentA+"/runs" {
		t.Fatalf("upstream = %s %s", got.method, got.path)
	}
	if v := got.header.Values(RunRelayTenantHeader); len(v) != 1 || v[0] != tenantA {
		t.Fatalf("upstream tenant header = %v", v)
	}
	if v := got.header.Values(RunRelayAgentHeader); len(v) != 1 || v[0] != relayAgentA {
		t.Fatalf("upstream agent header = %v", v)
	}
	if got.header.Get("Authorization") != "" || got.header.Get("X-Probe") != "" {
		t.Fatalf("inbound headers forwarded: %v", got.header)
	}
	if v := got.header.Values("Idempotency-Key"); len(v) != 1 || v[0] != "agent-guard-hook.run.k1" {
		t.Fatalf("upstream key = %v", v)
	}
	if got.header.Get("Content-Type") != "application/json" {
		t.Fatalf("upstream content type = %q", got.header.Get("Content-Type"))
	}
	want := `{"agent_version_id":"` + relayVersion + `","attached":true,"environment":"staging","purpose":"coding session"}`
	if string(got.body) != want {
		t.Fatalf("upstream body = %s, want %s", got.body, want)
	}
	// The answer is the fake's 201, verbatim: the fake's own answer to the request it saw.
	req := httptest.NewRequest(http.MethodPost, got.path, nil)
	req.Header.Set(RunRelayTenantHeader, tenantA)
	echo := httptest.NewRecorder()
	relayEcho(echo, req, got.body)
	if rec.Body.String() != echo.Body.String() {
		t.Fatalf("answer = %s, want the fake's %s", rec.Body.String(), echo.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("answer headers = %v", rec.Header())
	}
	if relayMetric(t, h.reg, "start", relayRelayed) != 1 {
		t.Fatalf("relayed start not counted")
	}

	// An end by A with spoofed headers names A's path; the body is the state only.
	r = relayRequestFor(h.token(t, tenantA, relayAgentA), "agent-guard-hook.end.k2", relayEndBody(relayRun, "succeeded"))
	r.Header.Set(RunRelayAgentHeader, relayAgentB)
	r.Header.Set(RunRelayTenantHeader, tenantB)
	if rec = relayServe(h.end, r); rec.Code != http.StatusOK {
		t.Fatalf("end = %d: %s", rec.Code, rec.Body.String())
	}
	seen = h.up.requests()
	got = seen[len(seen)-1]
	if got.path != "/v1/agents/"+relayAgentA+"/runs/"+relayRun+"/end" || string(got.body) != `{"state":"succeeded"}` {
		t.Fatalf("upstream end = %s %s", got.path, got.body)
	}
	if got.header.Get(RunRelayTenantHeader) != tenantA || got.header.Get(RunRelayAgentHeader) != relayAgentA || got.header.Get("Authorization") != "" {
		t.Fatalf("upstream end headers = %v", got.header)
	}

	// A second tenant's agent sees its own tenant and agent upstream.
	rec = relayServe(h.start, relayRequestFor(h.token(t, tenantB, relayAgentC), "agent-guard-hook.run.k3", relayStartBody(relayVersion)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("tenant B start = %d: %s", rec.Code, rec.Body.String())
	}
	seen = h.up.requests()
	got = seen[len(seen)-1]
	if got.path != "/v1/agents/"+relayAgentC+"/runs" || got.header.Get(RunRelayTenantHeader) != tenantB || got.header.Get(RunRelayAgentHeader) != relayAgentC {
		t.Fatalf("tenant B upstream = %s %v", got.path, got.header)
	}
}

func TestRunRelayKinds(t *testing.T) {
	for kind, want := range map[wim.Kind]bool{wim.KindX509: true, wim.KindJWT: true, wim.Kind("federated-jwt"): false, "": false} {
		if relayKind(kind) != want {
			t.Errorf("relayKind(%q) = %v, want %v", kind, !want, want)
		}
	}
}

func TestRunRelayRefusesBeforeUpstream(t *testing.T) {
	h := newRelayHarness(t, nil)
	other, err := wim.NewFakeIssuer(wim.EnvLocal, platformTrustDomain, "control-api", nil)
	if err != nil {
		t.Fatal(err)
	}
	otherAudience, err := other.Mint(wim.WorkloadID{TenantID: tenantA, AgentID: relayAgentA}, 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	h.mint.Set(time.Now().Add(-time.Hour))
	expired := h.token(t, tenantA, relayAgentA)
	h.mint.Set(time.Now())
	valid := h.token(t, tenantA, relayAgentA)
	cases := map[string]func(*http.Request){
		"no credential": func(*http.Request) {},
		"static key":    func(r *http.Request) { r.Header.Set("X-Api-Key", "agent-static") },
		"expired token": func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+expired) },
		"another audience": func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer "+otherAudience)
		},
		"two authorization headers": func(r *http.Request) {
			r.Header.Add("Authorization", "Bearer "+valid)
			r.Header.Add("Authorization", "Bearer "+valid)
		},
	}
	for name, edit := range cases {
		for _, end := range []bool{false, true} {
			body, handler := relayStartBody(relayVersion), h.start
			if end {
				body, handler = relayEndBody(relayRun, "succeeded"), h.end
			}
			r := relayRequestFor("", "agent-guard-hook.run.k1", body)
			edit(r)
			relayAssertError(t, relayServe(handler, r), http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required")
			if h.counter.callCount() != 0 || len(h.up.requests()) != 0 {
				t.Fatalf("%s (end %v): counted %d, upstream %d", name, end, h.counter.callCount(), len(h.up.requests()))
			}
		}
	}
	if relayMetric(t, h.reg, "start", relayUnauthenticated) != float64(len(cases)) {
		t.Fatalf("unauthenticated starts not counted")
	}
}

func TestRunRelayRefusesMalformedBodies(t *testing.T) {
	h := newRelayHarness(t, nil)
	token := h.token(t, tenantA, relayAgentA)
	long := strings.Repeat("x", maxRelayBody)
	type tc struct {
		end  bool
		body string
		keys []string
	}
	key := []string{"agent-guard-hook.run.k1"}
	cases := map[string]tc{
		"empty body":             {body: "", keys: key},
		"body over 4 KiB":        {body: `{"agent_version_id":"` + relayVersion + `","purpose":"` + long + `","environment":"staging"}`, keys: key},
		"attached false":         {body: `{"agent_version_id":"` + relayVersion + `","purpose":"p","environment":"e","attached":false}`, keys: key},
		"agent_id":               {body: `{"agent_version_id":"` + relayVersion + `","purpose":"p","environment":"e","agent_id":"` + relayAgentB + `"}`, keys: key},
		"trailing data":          {body: relayStartBody(relayVersion) + ` {}`, keys: key},
		"missing version":        {body: `{"purpose":"p","environment":"e"}`, keys: key},
		"UUIDv4 version":         {body: relayStartBody("01999999-0000-4000-8000-0000000013f1"), keys: key},
		"empty purpose":          {body: `{"agent_version_id":"` + relayVersion + `","purpose":"","environment":"e"}`, keys: key},
		"257-byte purpose":       {body: `{"agent_version_id":"` + relayVersion + `","purpose":"` + strings.Repeat("p", 257) + `","environment":"e"}`, keys: key},
		"control char purpose":   {body: `{"agent_version_id":"` + relayVersion + `","purpose":"a\nb","environment":"e"}`, keys: key},
		"end run_id ../x":        {end: true, body: relayEndBody("../x", "succeeded"), keys: key},
		"end run_id empty":       {end: true, body: relayEndBody("", "succeeded"), keys: key},
		"end run_id upper-case":  {end: true, body: relayEndBody(strings.ToUpper("01999999-0000-7000-8000-0000000013dA"), "succeeded"), keys: key},
		"end state running":      {end: true, body: relayEndBody(relayRun, "running"), keys: key},
		"no Idempotency-Key":     {body: relayStartBody(relayVersion)},
		"two Idempotency-Keys":   {body: relayStartBody(relayVersion), keys: []string{"agent-guard-hook.run.k1", "agent-guard-hook.run.k2"}},
		"credential-like key":    {body: relayStartBody(relayVersion), keys: []string{"secret-1"}},
		"end no Idempotency-Key": {end: true, body: relayEndBody(relayRun, "succeeded")},
	}
	for name, c := range cases {
		handler, path := h.start, "/v1/tool-gateway/runs"
		if c.end {
			handler, path = h.end, "/v1/tool-gateway/runs/end"
		}
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(c.body))
		r.Header.Set("Authorization", "Bearer "+token)
		for _, k := range c.keys {
			r.Header.Add("Idempotency-Key", k)
		}
		rec := relayServe(handler, r)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: status %d: %s", name, rec.Code, rec.Body.String())
		}
		relayAssertError(t, rec, http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
		if n := len(h.up.requests()); n != 0 {
			t.Fatalf("%s: %d upstream requests", name, n)
		}
	}
}

func TestRunRelayLimitsStartsPerAgent(t *testing.T) {
	h := newRelayHarness(t, func(o *RunRelayOptions) { o.PerMinute = 2 })
	tokenA, tokenB := h.token(t, tenantA, relayAgentA), h.token(t, tenantA, relayAgentB)
	for i := 0; i < 2; i++ {
		if rec := relayServe(h.start, relayRequestFor(tokenA, "agent-guard-hook.run.a", relayStartBody(relayVersion))); rec.Code != http.StatusCreated {
			t.Fatalf("A start %d = %d: %s", i+1, rec.Code, rec.Body.String())
		}
	}
	rec := relayServe(h.start, relayRequestFor(tokenA, "agent-guard-hook.run.a", relayStartBody(relayVersion)))
	relayAssertError(t, rec, http.StatusTooManyRequests, "ERROR_CODE_V1_RESOURCE_EXHAUSTED", "rate limited")
	if rec.Header().Get("Retry-After") == "" {
		t.Fatalf("429 without Retry-After")
	}
	if rec := relayServe(h.start, relayRequestFor(tokenB, "agent-guard-hook.run.b", relayStartBody(relayVersion))); rec.Code != http.StatusCreated {
		t.Fatalf("B start = %d: %s", rec.Code, rec.Body.String())
	}
	// Ends have their own count, at twice the starts' ceiling.
	for i := 0; i < 4; i++ {
		if rec := relayServe(h.end, relayRequestFor(tokenA, "agent-guard-hook.end.a", relayEndBody(relayRun, "succeeded"))); rec.Code != http.StatusOK {
			t.Fatalf("A end %d = %d: %s", i+1, rec.Code, rec.Body.String())
		}
	}
	before := len(h.up.requests())
	rec = relayServe(h.end, relayRequestFor(tokenA, "agent-guard-hook.end.a", relayEndBody(relayRun, "succeeded")))
	relayAssertError(t, rec, http.StatusTooManyRequests, "ERROR_CODE_V1_RESOURCE_EXHAUSTED", "rate limited")
	if rec.Header().Get("Retry-After") == "" || len(h.up.requests()) != before {
		t.Fatalf("fifth end: Retry-After %q, upstream %d -> %d", rec.Header().Get("Retry-After"), before, len(h.up.requests()))
	}
	if rec := relayServe(h.end, relayRequestFor(tokenB, "agent-guard-hook.end.b", relayEndBody(relayRun, "succeeded"))); rec.Code != http.StatusOK {
		t.Fatalf("B end = %d: %s", rec.Code, rec.Body.String())
	}
	if relayMetric(t, h.reg, "start", relayLimited) != 1 || relayMetric(t, h.reg, "end", relayLimited) != 1 {
		t.Fatalf("limited not counted once per route")
	}
	// A counter in error refuses a start and an end, with no upstream request.
	h.counter.set(true, false)
	before = len(h.up.requests())
	relayAssertError(t, relayServe(h.start, relayRequestFor(tokenA, "agent-guard-hook.run.c", relayStartBody(relayVersion))),
		http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
	relayAssertError(t, relayServe(h.end, relayRequestFor(tokenA, "agent-guard-hook.end.c", relayEndBody(relayRun, "succeeded"))),
		http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
	if len(h.up.requests()) != before {
		t.Fatalf("counter in error: upstream reached")
	}
	if relayMetric(t, h.reg, "start", relayLimiterDown) != 1 || relayMetric(t, h.reg, "end", relayLimiterDown) != 1 {
		t.Fatalf("limiter_unavailable not counted")
	}
}

func TestRunRelayUpstreamDeadline(t *testing.T) {
	t.Run("upstream held past the timeout", func(t *testing.T) {
		h := newRelayHarness(t, func(o *RunRelayOptions) { o.Timeout = 200 * time.Millisecond })
		h.up.setAnswer(relayHold(3*time.Second, nil))
		rec, took := relayServeWithin(t, h.start, relayRequestFor(h.token(t, tenantA, relayAgentA), "agent-guard-hook.run.k", relayStartBody(relayVersion)), 30*time.Second)
		relayAssertError(t, rec, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
		if took >= 1500*time.Millisecond {
			t.Fatalf("answered after %s, want under 1.5s", took)
		}
		h.up.waitReturned(t, 1)
	})
	t.Run("caller gives up", func(t *testing.T) {
		h := newRelayHarness(t, func(o *RunRelayOptions) { o.Timeout = 5 * time.Second })
		ended := make(chan time.Time, 1)
		started := make(chan struct{}, 1)
		h.up.setAnswer(relayHoldStarted(10*time.Second, started, ended))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		r := relayRequestFor(h.token(t, tenantA, relayAgentA), "agent-guard-hook.run.k", relayStartBody(relayVersion)).WithContext(ctx)
		// The caller gives up once the upstream has the request (: a fixed timer raced the relay's work
		// before the upstream call). The wait is bounded; a request that never arrives is asserted below.
		cancelled := make(chan time.Time, 1)
		var missed atomic.Bool
		go func() {
			select {
			case <-started:
			case <-time.After(20 * time.Second):
				missed.Store(true)
			}
			cancelled <- time.Now()
			cancel()
		}()
		rec, _ := relayServeWithin(t, h.start, r, 30*time.Second)
		at := <-cancelled
		if missed.Load() {
			t.Fatalf("upstream never received the request")
		}
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("cancelled start = %d", rec.Code)
		}
		select {
		case seen := <-ended:
			if seen.Sub(at) > time.Second {
				t.Fatalf("upstream saw the cancel after %s", seen.Sub(at))
			}
		case <-time.After(30 * time.Second):
			t.Fatalf("upstream never saw its request context end")
		}
		h.up.waitReturned(t, 1)
	})
	t.Run("counter within the deadline", func(t *testing.T) {
		h := newRelayHarness(t, func(o *RunRelayOptions) { o.Timeout = 200 * time.Millisecond })
		h.counter.set(false, true)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		r := relayRequestFor(h.token(t, tenantA, relayAgentA), "agent-guard-hook.run.k", relayStartBody(relayVersion)).WithContext(ctx)
		rec, took := relayServeWithin(t, h.start, r, 30*time.Second)
		relayAssertError(t, rec, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
		if took >= 1500*time.Millisecond {
			t.Fatalf("answered after %s, want under 1.5s", took)
		}
		if relayMetric(t, h.reg, "start", relayLimiterDown) != 1 || len(h.up.requests()) != 0 {
			t.Fatalf("limiter_unavailable %v, upstream %d", relayMetric(t, h.reg, "start", relayLimiterDown), len(h.up.requests()))
		}
	})
}

// relayWarn returns the toolgw.run_relay_upstream_unavailable lines of the log.
func relayWarn(log string) []string {
	var lines []string
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, "msg=toolgw.run_relay_upstream_unavailable") {
			lines = append(lines, line)
		}
	}
	return lines
}

func TestRunRelayUpstreamReasons(t *testing.T) {
	type tc struct {
		edit    func(*testing.T, *relayHarness, *RunRelayOptions)
		cancel  bool // the caller gives up at 100 ms
		onStart bool // the caller gives up once the upstream holds the request
		returns int  // fake handlers to wait for
		reason  string
		result  string
	}
	closed := httptest.NewTLSServer(http.NotFoundHandler())
	closedURL := closed.URL
	closed.Close()
	cases := map[string]tc{
		"tls": {reason: relayReasonTLS, result: relayUpstreamDown, edit: func(_ *testing.T, _ *relayHarness, o *RunRelayOptions) {
			o.Client = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS12}}}
		}},
		"connect": {reason: relayReasonConnect, result: relayUpstreamDown, edit: func(_ *testing.T, _ *relayHarness, o *RunRelayOptions) {
			o.Upstream = closedURL
		}},
		"status_5xx": {reason: relayReasonStatus5xx, result: relayUpstreamDown, returns: 1, edit: func(t *testing.T, h *relayHarness, _ *RunRelayOptions) {
			h.up.setAnswer(relayJSON(http.StatusInternalServerError, relayErrorV1(t, "ERROR_CODE_V1_INTERNAL", "internal error")))
		}},
		"read": {reason: relayReasonRead, result: relayUpstreamDown, returns: 1, edit: func(_ *testing.T, h *relayHarness, _ *RunRelayOptions) {
			h.up.setAnswer(func(w http.ResponseWriter, _ *http.Request, _ []byte) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Length", "100")
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"id"`))
			})
		}},
		"timeout": {reason: relayReasonTimeout, result: relayUpstreamDown, returns: 1, edit: func(_ *testing.T, h *relayHarness, o *RunRelayOptions) {
			o.Timeout = 200 * time.Millisecond
			h.up.setAnswer(relayHold(3*time.Second, nil))
		}},
		"canceled": {reason: relayReasonCanceled, result: relayCanceled, onStart: true, returns: 1},
		// a caller that gives up while the counter runs is canceled, not limiter_unavailable.
		"canceled in the counter": {reason: relayReasonCanceled, result: relayCanceled, cancel: true, edit: func(_ *testing.T, h *relayHarness, _ *RunRelayOptions) {
			h.counter.set(false, true)
		}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h := newRelayHarnessWith(t, func(h *relayHarness, o *RunRelayOptions) {
				if c.edit != nil {
					c.edit(t, h, o)
				}
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if c.cancel {
				time.AfterFunc(100*time.Millisecond, cancel)
			}
			var missed atomic.Bool
			if c.onStart {
				started := make(chan struct{}, 1)
				h.up.setAnswer(relayHoldStarted(10*time.Second, started, nil))
				go func() {
					select {
					case <-started:
					case <-time.After(20 * time.Second):
						missed.Store(true)
					}
					cancel()
				}()
			}
			r := relayRequestFor(h.token(t, tenantA, relayAgentA), "agent-guard-hook.run.k", relayStartBody(relayVersion)).WithContext(ctx)
			rec, _ := relayServeWithin(t, h.start, r, 30*time.Second)
			if missed.Load() {
				t.Fatalf("upstream never received the request")
			}
			h.up.waitReturned(t, c.returns)
			relayAssertError(t, rec, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
			log := h.log.String()
			lines := relayWarn(log)
			if len(lines) != 1 || !strings.Contains(lines[0], "level=WARN") || !strings.Contains(lines[0], " route=start ") ||
				!strings.HasSuffix(lines[0], " reason="+c.reason) {
				t.Fatalf("WARN lines = %q, want one with reason=%s", lines, c.reason)
			}
			for _, raw := range []string{h.up.srv.URL, closedURL} {
				u, _ := url.Parse(raw)
				if strings.Contains(log, u.Host) {
					t.Fatalf("log names the upstream %s: %s", u.Host, log)
				}
			}
			if relayMetric(t, h.reg, "start", c.result) != 1 || relayMetricTotal(t, h.reg, "start") != 1 {
				t.Fatalf("metric: %s = %v, total %v", c.result, relayMetric(t, h.reg, "start", c.result), relayMetricTotal(t, h.reg, "start"))
			}
		})
	}
}

func TestRunRelayMapsUpstreamAnswers(t *testing.T) {
	big := map[string]any{"id": relayRun, "tenant_id": tenantA, "agent_version_id": relayVersion, "attached": true,
		"pad": strings.Repeat("x", 2<<20)}
	type tc struct {
		end    bool
		answer func(*testing.T) func(http.ResponseWriter, *http.Request, []byte)
		status int
		result string
		same   bool // the answer is passed on verbatim
	}
	errorV1 := func(status int, code string) func(*testing.T) func(http.ResponseWriter, *http.Request, []byte) {
		return func(t *testing.T) func(http.ResponseWriter, *http.Request, []byte) {
			return relayJSON(status, relayErrorV1(t, code, "refused"))
		}
	}
	fixed := func(status int, v any) func(*testing.T) func(http.ResponseWriter, *http.Request, []byte) {
		return func(*testing.T) func(http.ResponseWriter, *http.Request, []byte) { return relayJSON(status, v) }
	}
	startRun := func(edit func(map[string]any)) map[string]any {
		run := map[string]any{"id": relayRun, "tenant_id": tenantA, "agent_version_id": relayVersion, "attached": true, "state": "running"}
		edit(run)
		return run
	}
	endRun := func(edit func(map[string]any)) map[string]any {
		run := map[string]any{"id": relayRun, "agent_id": relayAgentA, "state": "succeeded"}
		edit(run)
		return run
	}
	cases := map[string]tc{
		"the expected 201":      {answer: fixed(201, startRun(func(map[string]any) {})), status: 201, result: relayRelayed, same: true},
		"the expected end 200":  {end: true, answer: fixed(200, endRun(func(map[string]any) {})), status: 200, result: relayRelayed, same: true},
		"404 ErrorV1":           {answer: errorV1(404, "ERROR_CODE_V1_NOT_FOUND"), status: 404, result: relayUpstreamRejected, same: true},
		"409 ErrorV1":           {answer: errorV1(409, "ERROR_CODE_V1_ALREADY_EXISTS"), status: 409, result: relayUpstreamRejected, same: true},
		"412 ErrorV1":           {answer: errorV1(412, "ERROR_CODE_V1_FAILED_PRECONDITION"), status: 412, result: relayUpstreamRejected, same: true},
		"end 404 ErrorV1":       {end: true, answer: errorV1(404, "ERROR_CODE_V1_NOT_FOUND"), status: 404, result: relayUpstreamRejected, same: true},
		"401 ErrorV1":           {answer: errorV1(401, "ERROR_CODE_V1_UNAUTHENTICATED"), status: 502, result: relayUpstreamRefused},
		"403 ErrorV1":           {answer: errorV1(403, "ERROR_CODE_V1_PERMISSION_DENIED"), status: 502, result: relayUpstreamRefused},
		"500":                   {answer: fixed(500, map[string]any{"error": "x"}), status: 503, result: relayUpstreamDown},
		"503":                   {answer: errorV1(503, "ERROR_CODE_V1_UNAVAILABLE"), status: 503, result: relayUpstreamDown},
		"201 another tenant":    {answer: fixed(201, startRun(func(m map[string]any) { m["tenant_id"] = tenantB })), status: 502, result: relayUpstreamRefused},
		"201 another version":   {answer: fixed(201, startRun(func(m map[string]any) { m["agent_version_id"] = relayVersion2 })), status: 502, result: relayUpstreamRefused},
		"201 without attached":  {answer: fixed(201, startRun(func(m map[string]any) { delete(m, "attached") })), status: 502, result: relayUpstreamRefused},
		"end 200 another agent": {end: true, answer: fixed(200, endRun(func(m map[string]any) { m["agent_id"] = relayAgentB })), status: 502, result: relayUpstreamRefused},
		"end 200 another run":   {end: true, answer: fixed(200, endRun(func(m map[string]any) { m["id"] = relayRun2 })), status: 502, result: relayUpstreamRefused},
		"2 MiB body":            {answer: fixed(201, big), status: 502, result: relayUpstreamRefused},
		"400 not ErrorV1":       {answer: fixed(400, map[string]any{"error": "bad"}), status: 502, result: relayUpstreamRefused},
		"302": {answer: func(*testing.T) func(http.ResponseWriter, *http.Request, []byte) {
			return func(w http.ResponseWriter, _ *http.Request, _ []byte) {
				w.Header().Set("Location", "https://example.invalid/v1/agents")
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusFound)
				_, _ = w.Write([]byte(`{}`))
			}
		}, status: 502, result: relayUpstreamRefused},
		"201 text/plain": {answer: func(*testing.T) func(http.ResponseWriter, *http.Request, []byte) {
			return func(w http.ResponseWriter, _ *http.Request, _ []byte) {
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusCreated)
				raw, _ := json.Marshal(startRun(func(map[string]any) {}))
				_, _ = w.Write(raw)
			}
		}, status: 502, result: relayUpstreamRefused},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h := newRelayHarness(t, nil)
			answer := c.answer(t)
			h.up.setAnswer(answer)
			route, handler, body := "start", h.start, relayStartBody(relayVersion)
			if c.end {
				route, handler, body = "end", h.end, relayEndBody(relayRun, "succeeded")
			}
			rec := relayServe(handler, relayRequestFor(h.token(t, tenantA, relayAgentA), "agent-guard-hook.run.k", body))
			h.up.waitReturned(t, 1)
			if rec.Code != c.status {
				t.Fatalf("status = %d, want %d: %.200s", rec.Code, c.status, rec.Body.String())
			}
			if c.same {
				direct := httptest.NewRecorder()
				answer(direct, httptest.NewRequest(http.MethodPost, "/", nil), nil)
				if rec.Body.String() != direct.Body.String() {
					t.Fatalf("answer = %s, want the upstream's %s", rec.Body.String(), direct.Body.String())
				}
			} else if _, err := contracts.ParseErrorJSON(rec.Body.Bytes()); err != nil {
				t.Fatalf("relay error is not an ErrorV1: %s", rec.Body.String())
			}
			if relayMetric(t, h.reg, route, c.result) != 1 || relayMetricTotal(t, h.reg, route) != 1 {
				t.Fatalf("metric %s = %v, total %v", c.result, relayMetric(t, h.reg, route, c.result), relayMetricTotal(t, h.reg, route))
			}
		})
	}
}

// TestRunRelayPassesTheRunToken: control-api's start answer carries the agent's run token;
// the relay passes the 201 on byte-identical (it rebuilds nothing of the answer, and relayable checks
// only its expected fields). The token value is a placeholder: the relay never reads it.
func TestRunRelayPassesTheRunToken(t *testing.T) {
	h := newRelayHarness(t, nil)
	upstream := `{"id":"` + relayRun + `","tenant_id":"` + tenantA + `","agent_version_id":"` + relayVersion +
		`","attached":true,"state":"running","run_token":"placeholder-run-token-not-a-jws",` +
		`"run_token_expires_at":"2026-11-29T13:00:00Z"}` + "\n"
	h.up.setAnswer(func(w http.ResponseWriter, _ *http.Request, _ []byte) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(upstream))
	})
	rec := relayServe(h.start, relayRequestFor(h.token(t, tenantA, relayAgentA), "agent-guard-hook.run.k1", relayStartBody(relayVersion)))
	h.up.waitReturned(t, 1)
	if rec.Code != http.StatusCreated {
		t.Fatalf("start = %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Body.String() != upstream {
		t.Fatalf("answer = %q, want the upstream's %q byte for byte", rec.Body.String(), upstream)
	}
	if relayMetric(t, h.reg, "start", relayRelayed) != 1 {
		t.Fatalf("relayed start not counted")
	}
}

func TestNewRunRelayOptions(t *testing.T) {
	fake, err := wim.NewFakeIssuer(wim.EnvLocal, platformTrustDomain, "tool-gw", nil)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := fake.VerifierAt(nil)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := NewWorkloadAuthenticator(verifier, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	valid := func() RunRelayOptions {
		return RunRelayOptions{Upstream: "https://control-api:8444", Client: &http.Client{}, Counter: newRelayCounter(),
			Registerer: prometheus.NewRegistry(), Logger: quietLogger()}
	}
	cases := map[string]func(*RunRelayOptions){
		"http upstream":     func(o *RunRelayOptions) { o.Upstream = "http://control-api:8444" },
		"upstream path":     func(o *RunRelayOptions) { o.Upstream = "https://control-api:8444/v1" },
		"upstream query":    func(o *RunRelayOptions) { o.Upstream = "https://control-api:8444?a=1" },
		"nil client":        func(o *RunRelayOptions) { o.Client = nil },
		"nil counter":       func(o *RunRelayOptions) { o.Counter = nil },
		"nil registerer":    func(o *RunRelayOptions) { o.Registerer = nil },
		"per-minute 601":    func(o *RunRelayOptions) { o.PerMinute = 601 },
		"timeout 11s":       func(o *RunRelayOptions) { o.Timeout = 11 * time.Second },
		"negative timeout":  func(o *RunRelayOptions) { o.Timeout = -time.Second },
		"upstream fragment": func(o *RunRelayOptions) { o.Upstream = "https://control-api:8444#x" },
	}
	for name, edit := range cases {
		o := valid()
		edit(&o)
		if _, _, err := NewRunRelay(auth, o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, _, err := NewRunRelay(nil, valid()); err == nil {
		t.Errorf("nil authenticator: accepted")
	}
	if _, _, err := NewRunRelay(auth, valid()); err != nil {
		t.Fatalf("valid options: %v", err)
	}
	// The defaults: 30 starts per minute, and the counter runs under a 5 s deadline.
	if DefaultRunRelayPerMinute != 30 || DefaultRunRelayTimeout != 5*time.Second {
		t.Fatalf("defaults = %d, %s", DefaultRunRelayPerMinute, DefaultRunRelayTimeout)
	}
	h := newRelayHarness(t, nil)
	token := h.token(t, tenantA, relayAgentA)
	h.counter.counts["toolgw/run-relay/"+tenantA+"/"+relayAgentA] = 29
	if rec := relayServe(h.start, relayRequestFor(token, "agent-guard-hook.run.k", relayStartBody(relayVersion))); rec.Code != http.StatusCreated {
		t.Fatalf("30th start = %d", rec.Code)
	}
	if rec := relayServe(h.start, relayRequestFor(token, "agent-guard-hook.run.k", relayStartBody(relayVersion))); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("31st start = %d, want 429", rec.Code)
	}
	h.counter.mu.Lock()
	deadlines := append([]time.Duration(nil), h.counter.deadlines...)
	h.counter.mu.Unlock()
	if len(deadlines) == 0 || deadlines[0] > 5*time.Second || deadlines[0] < 4*time.Second {
		t.Fatalf("counter deadlines = %v, want about 5s", deadlines)
	}
}
