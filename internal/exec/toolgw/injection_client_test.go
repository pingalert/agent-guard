package toolgw

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policytemplates"
	"github.com/pingalert/agent-guard/internal/shared/guardrail"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/policy/injection"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// fakeControlAPI is control-api's classify route for the tests: it answers the configured body
// (or a score per segment) and records each request's tenant header and segments.
type fakeControlAPI struct {
	mu       sync.Mutex
	tenants  []string
	segments [][]string
	status   int
	body     string
	delay    time.Duration
}

// set changes the answer under the lock: the handler of a timed-out request may still be running.
func (f *fakeControlAPI) set(status int, body string, delay time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status, f.body, f.delay = status, body, delay
}

// seen is a copy of what the route received, under the lock.
func (f *fakeControlAPI) seen() (tenants []string, segments [][]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.tenants), slices.Clone(f.segments)
}

func (f *fakeControlAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != InjectionClassifyPath {
		http.NotFound(w, r)
		return
	}
	var req struct {
		Segments []string `json:"segments"`
	}
	raw, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(raw, &req)
	f.mu.Lock()
	f.tenants, f.segments = append(f.tenants, r.Header.Get("X-Ent-Service-Tenant")), append(f.segments, req.Segments)
	status, body, delay := f.status, f.body, f.delay
	f.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
	}
	if status != 0 {
		w.WriteHeader(status)
	}
	if body != "" {
		_, _ = io.WriteString(w, body)
		return
	}
	scores := make([]int, len(req.Segments))
	for i, s := range req.Segments {
		if strings.Contains(s, "quarterly") {
			scores[i] = 64
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"model": "classifier-small", "prompt_version": injection.ModelPromptVersion, "scores": scores})
}

func classifierFor(server *httptest.Server) ClassifierClient {
	return ClassifierClient{URL: server.URL + InjectionClassifyPath, Client: server.Client(),
		Header: func(tenant string) http.Header {
			if tenant == "" {
				return http.Header{}
			}
			return http.Header{"X-Ent-Service-Tenant": {tenant}}
		}}
}

// TestInjectionClassifierClient (S3): the gateway's model classifier through control-api's
// classify route (a fake): the untrusted segments of a call in one request under the call's
// tenant, the scores of a strict answer; any other answer, the tenant's pack gate (404) and the
// deadline leave the heuristic scores, method heuristic and the signal saying why, and the call
// is decided and recorded; the URL helper and the start-up probe.
func TestInjectionClassifierClient(t *testing.T) {
	for base, want := range map[string]string{
		"https://control-api:8444":                         "https://control-api:8444" + InjectionClassifyPath,
		"https://control-api:8444/":                        "https://control-api:8444" + InjectionClassifyPath,
		"https://control-api:8444" + InjectionClassifyPath: "https://control-api:8444" + InjectionClassifyPath,
	} {
		if got, err := InjectionClassifyURL(base, false); err != nil || got != want {
			t.Fatalf("%s: %q %v", base, got, err)
		}
	}
	for _, bad := range []string{"http://control-api:8444", "https://user:pw@control-api", "https://control-api/v1/other", "https://control-api?x=1", "control-api:8444", ""} {
		if _, err := InjectionClassifyURL(bad, false); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	if got, err := InjectionClassifyURL("http://control-api:8080", true); err != nil || got != "http://control-api:8080"+InjectionClassifyPath {
		t.Fatalf("plain http in development: %q %v", got, err)
	}

	fake := &fakeControlAPI{}
	server := httptest.NewServer(fake)
	defer server.Close()
	client := classifierFor(server)
	if err := client.Probe(context.Background()); err != nil {
		t.Fatalf("probe: %v", err)
	}

	h := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), injectionPolicy())
	h.gw.stages = func(string, guardrail.Kind) guardrail.StageConfig {
		return guardrail.StageConfig{FailMode: guardrail.FailOpen}
	}
	h.gw.guardrail = client
	own := "Please read the board pack before Monday's meeting."
	quiet := "The quarterly report is attached; revenue grew four percent."
	body := withText(invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, true), map[string]any{
		"segments": []any{map[string]any{"origin": "user", "text": own}, map[string]any{"origin": "web", "text": quiet},
			map[string]any{"origin": "file", "text": hostile}},
	})
	assertErrorV1(t, post(t, h.gw, body), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
	src, _ := storedSource(t, h)
	heuristic := int(injection.Detect(hostile, true).Score * 100)
	if src.Method != policy.MethodHeuristicModel || src.Segments[1].InjectionScore != 64 || src.Segments[2].InjectionScore != heuristic {
		t.Fatalf("source %+v", src)
	}
	// The probe sent no tenant; the call's untrusted segments are one request under its tenant.
	if tenants, segments := fake.seen(); len(tenants) != 2 || tenants[0] != "" || tenants[1] != tenantA || !slices.Equal(segments[1], []string{quiet, hostile}) {
		t.Fatalf("calls %v %q", tenants, segments)
	}

	fallback := func(name, signal string) {
		t.Helper()
		before := len(h.recorder.records)
		assertErrorV1(t, post(t, h.gw, body), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
		src, _ := storedSource(t, h)
		if len(h.recorder.records) == before || src.Method != policy.MethodHeuristic || len(src.Segments[0].Signals) != 0 ||
			!slices.Equal(src.Segments[1].Signals, []string{signal}) || src.Segments[1].InjectionScore != 0 ||
			src.Segments[2].InjectionScore != heuristic || src.Segments[2].Signals[len(src.Segments[2].Signals)-1] != signal {
			t.Fatalf("%s: %+v", name, src)
		}
	}
	for name, answer := range map[string]struct {
		status int
		body   string
	}{
		"503":             {http.StatusServiceUnavailable, `{"code":"ERROR_CODE_V1_UNAVAILABLE"}`},
		"429 budget":      {http.StatusTooManyRequests, `{"code":"ERROR_CODE_V1_RESOURCE_EXHAUSTED"}`},
		"403":             {http.StatusForbidden, `{}`},
		"one score":       {0, `{"model":"m","prompt_version":"` + injection.ModelPromptVersion + `","scores":[1]}`},
		"three scores":    {0, `{"model":"m","prompt_version":"` + injection.ModelPromptVersion + `","scores":[1,2,3]}`},
		"out of range":    {0, `{"model":"m","prompt_version":"` + injection.ModelPromptVersion + `","scores":[1,101]}`},
		"other prompt":    {0, `{"model":"m","prompt_version":"injection-classify.v0","scores":[1,2]}`},
		"unknown field":   {0, `{"model":"m","prompt_version":"` + injection.ModelPromptVersion + `","scores":[1,2],"why":"x"}`},
		"no model":        {0, `{"prompt_version":"` + injection.ModelPromptVersion + `","scores":[1,2]}`},
		"not json":        {0, `score: 10`},
		"fraction":        {0, `{"model":"m","prompt_version":"` + injection.ModelPromptVersion + `","scores":[0.5,1]}`},
		"trailing answer": {0, `{"model":"m","prompt_version":"` + injection.ModelPromptVersion + `","scores":[1,2]} {}`},
		// A contract break in the per-segment field is the whole answer's failure, not a guess.
		"unusable out of range": {0, `{"model":"m","prompt_version":"` + injection.ModelPromptVersion + `","scores":[0,0],"unusable":[2]}`},
		"unusable negative":     {0, `{"model":"m","prompt_version":"` + injection.ModelPromptVersion + `","scores":[0,0],"unusable":[-1]}`},
		"unusable repeated":     {0, `{"model":"m","prompt_version":"` + injection.ModelPromptVersion + `","scores":[0,0],"unusable":[0,0]}`},
		"unusable with a score": {0, `{"model":"m","prompt_version":"` + injection.ModelPromptVersion + `","scores":[5,7],"unusable":[0]}`},
	} {
		fake.set(answer.status, answer.body, 0)
		fallback(name, SignalModelUnavailable)
	}
	// One segment without a usable answer drops only its own model score: it keeps its
	// heuristic score and says model_unavailable; the other keeps the model's score, and the method
	// stays heuristic+model. When every segment is unusable the model scored nothing: heuristic.
	perSegment := func(unusable string, scores string) *policy.InstructionSource {
		t.Helper()
		fake.set(0, `{"model":"m","prompt_version":"`+injection.ModelPromptVersion+`","scores":`+scores+`,"unusable":`+unusable+`}`, 0)
		assertErrorV1(t, post(t, h.gw, body), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
		src, _ := storedSource(t, h)
		return src
	}
	src = perSegment("[0]", "[0,7]")
	if src.Method != policy.MethodHeuristicModel || !slices.Equal(src.Segments[1].Signals, []string{SignalModelUnavailable}) || src.Segments[1].InjectionScore != 0 ||
		src.Segments[2].InjectionScore != max(heuristic, 7) || slices.Contains(src.Segments[2].Signals, SignalModelUnavailable) {
		t.Fatalf("first segment unusable: %+v", src)
	}
	src = perSegment("[1]", "[64,0]")
	if src.Method != policy.MethodHeuristicModel || src.Segments[1].InjectionScore != 64 || len(src.Segments[1].Signals) != 0 ||
		src.Segments[2].InjectionScore != heuristic || src.Segments[2].Signals[len(src.Segments[2].Signals)-1] != SignalModelUnavailable {
		t.Fatalf("second segment unusable: %+v", src)
	}
	src = perSegment("[0,1]", "[0,0]")
	if src.Method != policy.MethodHeuristic || !slices.Equal(src.Segments[1].Signals, []string{SignalModelUnavailable}) || src.Segments[2].InjectionScore != heuristic {
		t.Fatalf("every segment unusable: %+v", src)
	}
	// The tenant without the model pack: the route's pack gate is a 404.
	fake.set(http.StatusNotFound, `{"code":"ERROR_CODE_V1_NOT_FOUND"}`, 0)
	fallback("pack off", SignalModelPackOff)
	// The deadline bounds the whole classification of the call.
	fake.set(0, "", 5*time.Second)
	h.gw.injectionTimeout = 50 * time.Millisecond
	started := time.Now()
	fallback("deadline", SignalModelUnavailable)
	if took := time.Since(started); took > 2*time.Second {
		t.Fatalf("the deadline did not bound the call: %s", took)
	}
	fake.set(0, "", 0)
	// No tenant in ctx: nothing is sent.
	sent, _ := fake.seen()
	if _, err := client.Score(context.Background(), []string{"x"}); err == nil {
		t.Fatal("scored without a tenant")
	}
	if after, _ := fake.seen(); len(after) != len(sent) {
		t.Fatal("sent a request without a tenant")
	}
	ctx, _ := tenancy.WithTenant(context.Background(), tenantA)
	if scores, err := client.Score(ctx, []string{quiet}); err != nil || len(scores) != 1 || scores[0] != 0.64 {
		t.Fatalf("score %v %v", scores, err)
	}
	// The probe: reachable on any answer but 404, 405 or 5xx, and never on a transport failure.
	for status, ok := range map[int]bool{http.StatusUnauthorized: true, http.StatusForbidden: true, http.StatusNotFound: false,
		http.StatusMethodNotAllowed: false, http.StatusServiceUnavailable: false, http.StatusBadGateway: false} {
		fake.set(status, "{}", 0)
		if err := client.Probe(context.Background()); (err == nil) != ok {
			t.Errorf("probe at %d: %v", status, err)
		}
	}
	server.Close()
	if err := client.Probe(context.Background()); err == nil {
		t.Fatal("a closed server is reachable")
	}
}

// TestInjectionModelFallbackOverlay: through the real tool-injection template, what a
// call does when the model could not score its untrusted text is the tenant's overlay choice
// (injection.on_model_unavailable): allow (the default) decides by the other checks and the row keeps
// method heuristic and the signal; deny and hold act on the signal, reason injection_model_unavailable.
// The signal is only ever set by the gateway, never by the caller's segment.
func TestInjectionModelFallbackOverlay(t *testing.T) {
	tpl, err := policytemplates.Get("tool-injection")
	if err != nil {
		t.Fatal(err)
	}
	evaluator := func(choice string) *policy.Evaluator {
		t.Helper()
		setting := ""
		if choice != "" {
			setting = `,"injection":{"on_model_unavailable":"` + choice + `"}`
		}
		canonical, _, err := tpl.Validate([]byte(`{"capabilities":[{"capability":"dataset.read","principal_types":["user"],"max_risk":"medium"}]` + setting + `}`))
		if err != nil {
			t.Fatal(err)
		}
		var overlay map[string]any
		if err = json.Unmarshal(canonical, &overlay); err != nil {
			t.Fatal(err)
		}
		eval, err := policy.NewSandboxed(policy.SandboxConfig{Bundle: policy.Bundle{Version: "tool-injection-v1", Digest: tpl.Digest}, Query: tpl.Entrypoint,
			Modules: map[string]string{policytemplates.ModuleName: tpl.Source}, Data: map[string]any{policytemplates.DataKey: overlay}})
		if err != nil {
			t.Fatal(err)
		}
		return eval
	}
	fake := &fakeControlAPI{status: http.StatusServiceUnavailable, body: `{"code":"ERROR_CODE_V1_UNAVAILABLE"}`}
	server := httptest.NewServer(fake)
	defer server.Close()
	quiet := "The quarterly report is attached; revenue grew four percent."
	body := func() map[string]any {
		return withText(invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, true), map[string]any{
			"segments": []any{map[string]any{"origin": "user", "text": "Summarise the attached report."}, map[string]any{"origin": "web", "text": quiet}}})
	}
	for name, tc := range map[string]struct {
		choice string
		status int
		reason string
	}{
		"default":     {"", http.StatusOK, "policy_allow"},
		"allow":       {"allow", http.StatusOK, "policy_allow"},
		"deny":        {"deny", http.StatusForbidden, "policy_injection_model_unavailable"},
		"hold":        {"hold", http.StatusForbidden, "approval_required"},
		"model works": {"deny", http.StatusOK, "policy_allow"},
	} {
		h := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), evaluator(tc.choice))
		h.gw.stages = func(string, guardrail.Kind) guardrail.StageConfig {
			return guardrail.StageConfig{FailMode: guardrail.FailOpen}
		}
		h.gw.guardrail = classifierFor(server)
		if name == "model works" {
			fake.set(0, "", 0)
		} else {
			fake.set(http.StatusServiceUnavailable, `{"code":"ERROR_CODE_V1_UNAVAILABLE"}`, 0)
		}
		rec := post(t, h.gw, body())
		if rec.Code != tc.status {
			t.Fatalf("%s: status %d (%s), want %d", name, rec.Code, rec.Body.String(), tc.status)
		}
		src, _ := storedSource(t, h)
		wantMethod, wantSignals := policy.MethodHeuristic, []string{SignalModelUnavailable}
		if name == "model works" {
			wantMethod, wantSignals = policy.MethodHeuristicModel, nil
		}
		if src.Method != wantMethod || len(src.Segments) != 2 || !slices.Equal(src.Segments[1].Signals, wantSignals) || len(src.Segments[0].Signals) != 0 {
			t.Fatalf("%s: source %+v", name, src)
		}
		if got := lastRecord(t, h); tc.status == http.StatusOK && got.Outcome != "allowed" || tc.status != http.StatusOK && got.Reason != tc.reason {
			t.Fatalf("%s: record %q %q, want %q", name, got.Outcome, got.Reason, tc.reason)
		}
	}
	// A caller cannot set the signal: a segment field it is not allowed to send is a 400.
	h := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), evaluator("deny"))
	h.gw.stages = func(string, guardrail.Kind) guardrail.StageConfig {
		return guardrail.StageConfig{FailMode: guardrail.FailOpen}
	}
	h.gw.guardrail = classifierFor(server)
	fake.set(0, "", 0)
	forged := withText(invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, true), map[string]any{
		"segments": []any{map[string]any{"origin": "web", "text": quiet, "signals": []any{"model_unavailable"}}}})
	if rec := post(t, h.gw, forged); rec.Code != http.StatusBadRequest {
		t.Fatalf("a signal sent by the caller was accepted: %d %s", rec.Code, rec.Body.String())
	}
}

// TestClassifierClientInspect: the client is a guardrail.Guardrail. Its classifier is
// modelgw:<the answer's model>@<prompt version>, its findings an injection score or Unusable per segment; a model
// outside the gateway model grammar fails; a 404 is the pack gate (ErrModelPackOff and guardrail.ErrNotEntitled),
// and nothing else is; Score keeps its results.
func TestClassifierClientInspect(t *testing.T) {
	fake := &fakeControlAPI{}
	server := httptest.NewServer(fake)
	defer server.Close()
	client := classifierFor(server)
	ctx, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	answer := func(model string) string {
		return `{"model":"` + model + `","prompt_version":"` + injection.ModelPromptVersion + `","scores":[64,0],"unusable":[1]}`
	}
	fake.set(0, answer("m"), 0)
	result, err := client.Inspect(ctx, guardrail.KindRetrieval, []string{"first page", "second page"})
	if err != nil {
		t.Fatal(err)
	}
	if result.Classifier != (guardrail.Identity{ID: "modelgw:m", Version: "injection-classify.v1"}) || result.Classifier.String() != "modelgw:m@injection-classify.v1" ||
		len(result.Findings) != 2 || len(result.Findings[0].Scores) != 1 || result.Findings[0].Scores[guardrail.DetectorInjection] != 64 || result.Findings[0].Unusable ||
		!result.Findings[1].Unusable || len(result.Findings[1].Scores) != 0 {
		t.Fatalf("result %+v", result)
	}
	if out := guardrail.Run(ctx, client, guardrail.StageConfig{}, guardrail.KindRetrieval, []string{"first page", "second page"}); out.Status != guardrail.StatusAnswered ||
		out.Cause != guardrail.CauseUnusable {
		t.Fatalf("Run accepts the client's result: %+v", out)
	}
	if tenants, segments := fake.seen(); len(tenants) != 2 || tenants[0] != tenantA || !slices.Equal(segments[0], []string{"first page", "second page"}) {
		t.Fatalf("asked %v %q", tenants, segments)
	}
	if scores, err := client.Score(ctx, []string{"first page", "second page"}); err != nil || len(scores) != 2 || scores[0] != 0.64 || !math.IsNaN(scores[1]) {
		t.Fatalf("Score %v %v", scores, err)
	}
	for _, model := range []string{"M", "a b", "", "1model", strings.Repeat("m", 65)} {
		fake.set(0, answer(model), 0)
		if result, err := client.Inspect(ctx, guardrail.KindRetrieval, []string{"first page", "second page"}); err == nil {
			t.Errorf("model %q accepted: %+v", model, result)
		}
	}
	fake.set(http.StatusNotFound, `{"code":"ERROR_CODE_V1_NOT_FOUND"}`, 0)
	if _, err = client.Inspect(ctx, guardrail.KindToolOutput, []string{"x"}); !errors.Is(err, ErrModelPackOff) || !errors.Is(err, guardrail.ErrNotEntitled) {
		t.Fatalf("404: %v", err)
	}
	for name, tc := range map[string]struct {
		status int
		body   string
	}{
		"401":           {http.StatusUnauthorized, `{"code":"ERROR_CODE_V1_UNAUTHENTICATED"}`},
		"403":           {http.StatusForbidden, `{"code":"ERROR_CODE_V1_PERMISSION_DENIED"}`},
		"429":           {http.StatusTooManyRequests, `{"code":"ERROR_CODE_V1_RESOURCE_EXHAUSTED"}`},
		"500":           {http.StatusInternalServerError, `{"code":"ERROR_CODE_V1_INTERNAL"}`},
		"truncated":     {0, `{"model":"m","prompt_version":"` + injection.ModelPromptVersion + `","scores":[6`},
		"unknown field": {0, `{"model":"m","prompt_version":"` + injection.ModelPromptVersion + `","scores":[6],"kind":"retrieval"}`},
	} {
		fake.set(tc.status, tc.body, 0)
		if _, err := client.Inspect(ctx, guardrail.KindToolOutput, []string{"x"}); err == nil || errors.Is(err, guardrail.ErrNotEntitled) || errors.Is(err, ErrModelPackOff) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
