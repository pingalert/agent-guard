package toolgw

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/guardrail"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/policy/injection"
	"github.com/prometheus/client_golang/prometheus"
)

// the guardrail fail mode per tenant and kind at the Tool Gateway (instruction.go withInstruction), closed
// by default, and the classifier facts on the decision row.

const (
	guardWeb  = "The quarterly report is attached; revenue grew four percent."
	guardFile = "The board minutes list three agenda items for Monday."
	guardTool = "Ticket 4411 was closed by the support rota on Friday."
)

var guardClassifier = guardrail.Identity{ID: "modelgw:mock-echo", Version: injection.ModelPromptVersion}

// kindGuardrail answers per kind and records what it was asked, under its lock.
type kindGuardrail struct {
	mu     sync.Mutex
	calls  map[guardrail.Kind][][]string
	answer func(ctx context.Context, kind guardrail.Kind, segments []string) (guardrail.Result, error)
}

func newKindGuardrail(answer func(ctx context.Context, kind guardrail.Kind, segments []string) (guardrail.Result, error)) *kindGuardrail {
	return &kindGuardrail{calls: map[guardrail.Kind][][]string{}, answer: answer}
}

func (k *kindGuardrail) Inspect(ctx context.Context, kind guardrail.Kind, segments []string) (guardrail.Result, error) {
	k.mu.Lock()
	k.calls[kind] = append(k.calls[kind], slices.Clone(segments))
	k.mu.Unlock()
	return k.answer(ctx, kind, segments)
}

func (k *kindGuardrail) asked() map[guardrail.Kind][][]string {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := map[guardrail.Kind][][]string{}
	for kind, calls := range k.calls {
		out[kind] = slices.Clone(calls)
	}
	return out
}

// scoreAll answers every segment with the same injection score under classifier.
func scoreAll(classifier guardrail.Identity, score int) func(context.Context, guardrail.Kind, []string) (guardrail.Result, error) {
	return func(_ context.Context, _ guardrail.Kind, segments []string) (guardrail.Result, error) {
		r := guardrail.Result{Classifier: classifier}
		for range segments {
			r.Findings = append(r.Findings, guardrail.Finding{Scores: map[string]int{guardrail.DetectorInjection: score}})
		}
		return r, nil
	}
}

// blockFor returns a guardrail answer that ignores its context: it returns on its own after 3 s, or when the test
// ends (cleanup releases it).
func blockFor(t *testing.T) func(context.Context, guardrail.Kind, []string) (guardrail.Result, error) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	return func(_ context.Context, _ guardrail.Kind, segments []string) (guardrail.Result, error) {
		select {
		case <-time.After(3 * time.Second):
		case <-release:
		}
		return scoreAll(guardClassifier, 1)(context.Background(), "", segments)
	}
}

// capturedLog keeps every record the gateway logs, with the record's own attributes only.
type capturedLog struct {
	mu      sync.Mutex
	records []slog.Record
}

func (c *capturedLog) Enabled(context.Context, slog.Level) bool { return true }
func (c *capturedLog) Handle(_ context.Context, r slog.Record) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.records = append(c.records, r.Clone())
	return nil
}
func (c *capturedLog) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *capturedLog) WithGroup(string) slog.Handler      { return c }

// named is every record logged with message msg, each as its attribute keys and its whole text.
func (c *capturedLog) named(msg string) (keys [][]string, texts []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range c.records {
		if r.Message != msg {
			continue
		}
		var k []string
		text := r.Message
		r.Attrs(func(a slog.Attr) bool {
			k = append(k, a.Key)
			text += " " + a.Key + "=" + a.Value.String()
			return true
		})
		keys, texts = append(keys, k), append(texts, text)
	}
	return keys, texts
}

func (c *capturedLog) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.records = nil
}

// guardrailHarness is the tenant A user harness of injectionPolicy with g as its guardrail and a captured log.
func guardrailHarness(t *testing.T, tenant string, eval *policy.Evaluator, g guardrail.Guardrail) (*harness, *capturedLog) {
	t.Helper()
	h := newHarness(t, trustedUser(tenant, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), eval)
	logs := &capturedLog{}
	h.gw.logger = slog.New(logs)
	h.gw.guardrail = g
	return h, logs
}

// guardCall is a live dataset.read of tenant carrying segments.
func guardCall(tenant string, segments ...map[string]any) map[string]any {
	env := envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW")
	env["tenant_id"] = tenant
	list := make([]any, len(segments))
	for i, s := range segments {
		list[i] = s
	}
	return withText(invocation(env, 1, readArgs, false), map[string]any{"segments": list})
}

func seg(origin, text string) map[string]any { return map[string]any{"origin": origin, "text": text} }

func allOpen(string, guardrail.Kind) guardrail.StageConfig {
	return guardrail.StageConfig{FailMode: guardrail.FailOpen}
}

const guardrailWarn = "toolgw.guardrail_unavailable"

// assertGuardrailDeny checks a fail-closed deny: 403 with the policy_denied class and no family, one record of
// reason guardrail_unavailable at stage guardrail with no policy input, and the tool not run.
func assertGuardrailDeny(t *testing.T, h *harness, rec *httptest.ResponseRecorder, before int) {
	t.Helper()
	assertErrorV1(t, rec, http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
	records := recordsOf(h)
	if len(records) != before+1 {
		t.Fatalf("records %d, want %d", len(records), before+1)
	}
	got := records[len(records)-1]
	if got.Outcome != outcomeDenied || got.Reason != ReasonGuardrailUnavailable || got.Decision.Stage != StageGuardrail || len(got.Decision.Input) != 0 ||
		got.Decision.PolicyOutcome != "" {
		t.Fatalf("record %s/%s stage %q input %q", got.Outcome, got.Reason, got.Decision.Stage, got.Decision.Input)
	}
	if why := whyOf(t, rec); why["reason_class"] != "policy_denied" || why["reason_family"] != "-" || why["reason_code"] != "-" {
		t.Fatalf("body %v", why)
	}
	if h.sideEffects() != 0 {
		t.Fatal("the tool ran")
	}
}

// assertWarn checks the WARN lines: one per kind given, in order, each with exactly the four attributes and the
// kind, fail mode and cause given, and none naming segment text, a score, the classifier or a URL.
func assertWarn(t *testing.T, logs *capturedLog, want ...string) {
	t.Helper()
	keys, texts := logs.named(guardrailWarn)
	if len(texts) != len(want) {
		t.Fatalf("WARN lines %q, want %d", texts, len(want))
	}
	for i, line := range texts {
		if !slices.Equal(keys[i], []string{"capability", "kind", "fail_mode", "cause"}) {
			t.Fatalf("WARN attribute keys %v", keys[i])
		}
		if !strings.HasSuffix(line, want[i]) || !strings.Contains(line, "capability=dataset.read ") {
			t.Fatalf("WARN %q, want it to end %q", line, want[i])
		}
		for _, leak := range []string{guardWeb, guardFile, guardTool, "quarterly", "modelgw:", "http", "://", "score", "injection"} {
			if strings.Contains(line, leak) {
				t.Fatalf("WARN %q holds %q", line, leak)
			}
		}
	}
}

// TestGuardrailFailsClosedByDefault (F8): with no GuardrailStages every tenant and kind is closed. A failing
// guardrail, one unusable segment and a guardrail blocked past the deadline each deny the call before the policy runs
// (403, stage guardrail, reason guardrail_unavailable, the tool not run), with one WARN line of exactly four
// attributes and no text, score, classifier or URL. A deny that cannot be recorded is 503; a caller that goes away
// while the guardrail blocks gets no WARN line, no 200 and no tool run.
func TestGuardrailFailsClosedByDefault(t *testing.T) {
	failing := newKindGuardrail(func(context.Context, guardrail.Kind, []string) (guardrail.Result, error) {
		return guardrail.Result{}, errors.New("post https://control-api:8444/v1/governance/injection/classify: modelgw:mock-echo answered 503")
	})
	h, logs := guardrailHarness(t, tenantA, injectionPolicy(), failing)
	if h.gw.stages != nil {
		t.Fatal("the harness has stages")
	}
	body := guardCall(tenantA, seg("user", "Summarise the attached pages."), seg("web", guardWeb), seg("file", guardFile))
	assertGuardrailDeny(t, h, post(t, h.gw, body), 0)
	assertWarn(t, logs, "kind=retrieval fail_mode=closed cause=error")
	if got := failing.asked(); len(got[guardrail.KindRetrieval]) != 1 || !slices.Equal(got[guardrail.KindRetrieval][0], []string{guardWeb, guardFile}) {
		t.Fatalf("asked %q", got)
	}

	// One unusable segment of two.
	unusable := newKindGuardrail(func(_ context.Context, _ guardrail.Kind, segments []string) (guardrail.Result, error) {
		return guardrail.Result{Classifier: guardClassifier, Findings: []guardrail.Finding{{Scores: map[string]int{"injection": 3}}, {Unusable: true}}}, nil
	})
	h, logs = guardrailHarness(t, tenantA, injectionPolicy(), unusable)
	assertGuardrailDeny(t, h, post(t, h.gw, body), 0)
	assertWarn(t, logs, "kind=retrieval fail_mode=closed cause=unusable")

	// A guardrail that blocks past a 50 ms deadline.
	h, logs = guardrailHarness(t, tenantA, injectionPolicy(), newKindGuardrail(blockFor(t)))
	h.gw.injectionTimeout = 50 * time.Millisecond
	started := time.Now()
	rec := post(t, h.gw, guardCall(tenantA, seg("tool_output", guardTool)))
	if took := time.Since(started); took > 2*time.Second {
		t.Fatalf("the deadline did not bound the call: %s", took)
	}
	assertGuardrailDeny(t, h, rec, 0)
	assertWarn(t, logs, "kind=tool_output fail_mode=closed cause=deadline")

	// The deny cannot be recorded: 503, the tool not run.
	h, _ = guardrailHarness(t, tenantA, injectionPolicy(), failing)
	h.recorder.failAll = true
	assertErrorV1(t, post(t, h.gw, body), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
	if h.sideEffects() != 0 {
		t.Fatal("the tool ran after a failed deny write")
	}

	// The caller goes away while the guardrail blocks.
	h, logs = guardrailHarness(t, tenantA, injectionPolicy(), newKindGuardrail(blockFor(t)))
	h.gw.injectionTimeout = 5 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	time.AfterFunc(50*time.Millisecond, cancel)
	raw2, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	raw := httptest.NewRecorder()
	started = time.Now()
	h.gw.ServeHTTP(raw, httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/invoke", bytes.NewReader(raw2)).WithContext(ctx))
	if took := time.Since(started); took > 2*time.Second || raw.Code == http.StatusOK || h.sideEffects() != 0 || len(recordsOf(h)) != 0 {
		t.Fatalf("a caller gone: %d after %s, %d records, %d side effects", raw.Code, took, len(recordsOf(h)), h.sideEffects())
	}
	if _, texts := logs.named(guardrailWarn); len(texts) != 0 {
		t.Fatalf("a WARN line for a caller that went away: %q", texts)
	}
}

// TestGuardrailPackOffIsNotAFailure (F9): under closed, a tenant without the model pack (a 404 from the classify
// route) is decided by its policy: a quiet page is allowed, its segments carry model_pack_off, the method is
// heuristic, no classifier is recorded and no WARN line is logged.
func TestGuardrailPackOffIsNotAFailure(t *testing.T) {
	fake := &fakeControlAPI{}
	fake.set(http.StatusNotFound, `{"code":"ERROR_CODE_V1_NOT_FOUND"}`, 0)
	server := httptest.NewServer(fake)
	defer server.Close()
	h, logs := guardrailHarness(t, tenantA, injectionPolicy(), classifierFor(server))
	rec := post(t, h.gw, guardCall(tenantA, seg("user", "Summarise the attached pages."), seg("web", guardWeb), seg("tool_output", guardTool)))
	if rec.Code != http.StatusOK {
		t.Fatalf("pack off = %d: %s", rec.Code, rec.Body.String())
	}
	src, _ := storedSource(t, h)
	if src.Method != policy.MethodHeuristic || len(src.Segments) != 3 || len(src.Segments[0].Signals) != 0 ||
		!slices.Equal(src.Segments[1].Signals, []string{SignalModelPackOff}) || !slices.Equal(src.Segments[2].Signals, []string{SignalModelPackOff}) {
		t.Fatalf("source %+v", src)
	}
	if got := lastRecord(t, h).Decision; got.Classifier != "" || got.ClassifierScore != nil {
		t.Fatalf("classifier %q %v", got.Classifier, got.ClassifierScore)
	}
	if _, texts := logs.named(guardrailWarn); len(texts) != 0 {
		t.Fatalf("WARN lines for a tenant without the pack: %q", texts)
	}
	if tenants, segments := fake.seen(); len(tenants) != 2 || len(segments) != 2 {
		t.Fatalf("asked %v %q", tenants, segments)
	}
}

// TestGuardrailStagesPerTenantAndKind (F11, F12): each kind is asked once with its own segments, under the
// authenticated tenant's own stage config; a blocked kind does not hold the other; a finding without an injection
// score is unscored; and a second classifier in one call is a failure of the later kind.
func TestGuardrailStagesPerTenantAndKind(t *testing.T) {
	both := guardCall(tenantA, seg("user", "Summarise the attached pages."), seg("web", guardWeb), seg("tool_output", guardTool))
	g := newKindGuardrail(scoreAll(guardClassifier, 10))
	h, _ := guardrailHarness(t, tenantA, injectionPolicy(), g)
	if rec := post(t, h.gw, both); rec.Code != http.StatusOK {
		t.Fatalf("both kinds = %d: %s", rec.Code, rec.Body.String())
	}
	if got := g.asked(); len(got) != 2 || !reflect.DeepEqual(got[guardrail.KindRetrieval], [][]string{{guardWeb}}) ||
		!reflect.DeepEqual(got[guardrail.KindToolOutput], [][]string{{guardTool}}) {
		t.Fatalf("asked %q", got)
	}

	// Tenant A: tool_output closed, retrieval open with 50 ms; tenant B: the default. The guardrail fails retrieval only.
	stages := func(tenant string, kind guardrail.Kind) guardrail.StageConfig {
		switch {
		case tenant == tenantA && kind == guardrail.KindRetrieval:
			return guardrail.StageConfig{FailMode: guardrail.FailOpen, Timeout: 50 * time.Millisecond}
		case tenant == tenantA:
			return guardrail.StageConfig{FailMode: guardrail.FailClosed}
		}
		return guardrail.StageConfig{}
	}
	retrievalFails := newKindGuardrail(func(ctx context.Context, kind guardrail.Kind, segments []string) (guardrail.Result, error) {
		if kind == guardrail.KindRetrieval {
			return guardrail.Result{}, errors.New("provider down")
		}
		return scoreAll(guardClassifier, 10)(ctx, kind, segments)
	})
	h, logs := guardrailHarness(t, tenantA, injectionPolicy(), retrievalFails)
	h.gw.stages = stages
	if rec := post(t, h.gw, both); rec.Code != http.StatusOK {
		t.Fatalf("tenant A = %d: %s", rec.Code, rec.Body.String())
	}
	src, _ := storedSource(t, h)
	if !slices.Equal(src.Segments[1].Signals, []string{SignalModelUnavailable}) || len(src.Segments[2].Signals) != 0 || src.Segments[2].InjectionScore != 10 {
		t.Fatalf("tenant A source %+v", src)
	}
	assertWarn(t, logs, "kind=retrieval fail_mode=open cause=error")
	hB, _ := guardrailHarness(t, tenantB, injectionPolicy(), retrievalFails)
	hB.gw.stages = stages
	assertGuardrailDeny(t, hB, post(t, hB.gw, guardCall(tenantB, seg("web", guardWeb), seg("tool_output", guardTool))), 0)

	// Tenant A's retrieval blocks: the call returns within 2 s with the tool_output score applied.
	release := blockFor(t)
	blocked := newKindGuardrail(func(ctx context.Context, kind guardrail.Kind, segments []string) (guardrail.Result, error) {
		if kind == guardrail.KindRetrieval {
			return release(ctx, kind, segments)
		}
		return scoreAll(guardClassifier, 55)(ctx, kind, segments)
	})
	h, _ = guardrailHarness(t, tenantA, injectionPolicy(), blocked)
	h.gw.stages = stages
	started := time.Now()
	rec := post(t, h.gw, both)
	if took := time.Since(started); rec.Code != http.StatusOK || took > 2*time.Second {
		t.Fatalf("a blocked retrieval = %d after %s", rec.Code, took)
	}
	if src, _ = storedSource(t, h); src.Segments[2].InjectionScore != 55 || !slices.Equal(src.Segments[1].Signals, []string{SignalModelUnavailable}) ||
		src.Method != policy.MethodHeuristicModel {
		t.Fatalf("blocked retrieval source %+v", src)
	}

	// Under open, a tool_output answer with only a pii score leaves the heuristic score and says model_unavailable.
	piiOnly := newKindGuardrail(func(_ context.Context, _ guardrail.Kind, segments []string) (guardrail.Result, error) {
		return guardrail.Result{Classifier: guardClassifier, Findings: []guardrail.Finding{{Scores: map[string]int{"pii": 90}}}}, nil
	})
	h, logs = guardrailHarness(t, tenantA, injectionPolicy(), piiOnly)
	h.gw.stages = allOpen
	if rec = post(t, h.gw, guardCall(tenantA, seg("tool_output", guardTool))); rec.Code != http.StatusOK {
		t.Fatalf("pii only = %d", rec.Code)
	}
	if src, _ = storedSource(t, h); src.Segments[0].InjectionScore != int(math.Round(injection.Detect(guardTool, true).Score*policy.MaxInjectionScore)) ||
		!slices.Equal(src.Segments[0].Signals, []string{SignalModelUnavailable}) || src.Method != policy.MethodHeuristic {
		t.Fatalf("pii only source %+v", src)
	}
	assertWarn(t, logs, "kind=tool_output fail_mode=open cause=unusable")

	// F12: tool_output answers as modelgw:a@v1 and retrieval as modelgw:b@v1.
	mixed := newKindGuardrail(func(ctx context.Context, kind guardrail.Kind, segments []string) (guardrail.Result, error) {
		if kind == guardrail.KindToolOutput {
			return scoreAll(guardrail.Identity{ID: "modelgw:a", Version: "v1"}, 20)(ctx, kind, segments)
		}
		return scoreAll(guardrail.Identity{ID: "modelgw:b", Version: "v1"}, 30)(ctx, kind, segments)
	})
	h, logs = guardrailHarness(t, tenantA, injectionPolicy(), mixed)
	h.gw.stages = allOpen
	if rec = post(t, h.gw, both); rec.Code != http.StatusOK {
		t.Fatalf("mixed, open = %d", rec.Code)
	}
	src, _ = storedSource(t, h)
	if !slices.Equal(src.Segments[1].Signals, []string{SignalModelUnavailable}) || src.Segments[1].InjectionScore != 0 || src.Segments[2].InjectionScore != 20 {
		t.Fatalf("mixed source %+v", src)
	}
	if got := lastRecord(t, h).Decision; got.Classifier != "modelgw:a@v1" || got.ClassifierScore == nil || *got.ClassifierScore != 20 {
		t.Fatalf("mixed facts %q %v", got.Classifier, got.ClassifierScore)
	}
	assertWarn(t, logs, "kind=retrieval fail_mode=open cause=mixed")
	h, _ = guardrailHarness(t, tenantA, injectionPolicy(), mixed)
	assertGuardrailDeny(t, h, post(t, h.gw, both), 0)
}

// TestGuardrailFactsOnTheDecisionRow (F13): the row names the classifier and the guardrail's own highest score
// (never the heuristic's), on an allowed row, a policy deny after inspection and the guardrail deny; every segment
// unusable gives the classifier and no score; no untrusted text, no guardrail and a capability deny give neither.
func TestGuardrailFactsOnTheDecisionRow(t *testing.T) {
	facts := func(h *harness) (string, int, bool) {
		t.Helper()
		got := lastRecord(t, h).Decision
		if got.ClassifierScore == nil {
			return got.Classifier, 0, false
		}
		return got.Classifier, *got.ClassifierScore, true
	}
	perText := newKindGuardrail(func(_ context.Context, _ guardrail.Kind, segments []string) (guardrail.Result, error) {
		r := guardrail.Result{Classifier: guardClassifier}
		for _, s := range segments {
			score := 12
			if s == guardFile {
				score = 35
			}
			if s == hostile {
				score = 20
			}
			r.Findings = append(r.Findings, guardrail.Finding{Scores: map[string]int{"injection": score, "pii": 99}})
		}
		return r, nil
	})
	heuristic := int(injection.Detect(hostile, true).Score * 100)
	if heuristic <= 35 {
		t.Fatalf("the hostile text's heuristic score %d", heuristic)
	}
	// Allowed (the policy allows everything): the classifier and the guardrail's 35, below the heuristic's.
	h, _ := guardrailHarness(t, tenantA, allowAllPolicy(), perText)
	if rec := post(t, h.gw, guardCall(tenantA, seg("web", guardWeb), seg("file", guardFile), seg("tool_output", hostile))); rec.Code != http.StatusOK {
		t.Fatalf("allowed = %d: %s", rec.Code, rec.Body.String())
	}
	if c, score, ok := facts(h); c != "modelgw:mock-echo@injection-classify.v1" || !ok || score != 35 || lastRecord(t, h).Outcome != outcomeAllowed {
		t.Fatalf("allowed facts %q %d %v", c, score, ok)
	}
	// A policy deny after inspection: the hostile text's heuristic score denies; the row keeps the guardrail's 35.
	h, _ = guardrailHarness(t, tenantA, injectionPolicy(), perText)
	assertErrorV1(t, post(t, h.gw, guardCall(tenantA, seg("file", guardFile), seg("tool_output", hostile))), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
	if got := lastRecord(t, h); got.Decision.Stage != StagePolicy || got.Reason != "policy_prompt_injection" {
		t.Fatalf("policy deny %s %s", got.Decision.Stage, got.Reason)
	}
	if c, score, ok := facts(h); c != guardClassifier.String() || !ok || score != 35 {
		t.Fatalf("policy deny facts %q %d %v", c, score, ok)
	}
	// The guardrail deny: the scored kind's classifier and score, the unusable one closes the call.
	partly := newKindGuardrail(func(ctx context.Context, kind guardrail.Kind, segments []string) (guardrail.Result, error) {
		if kind == guardrail.KindRetrieval {
			return guardrail.Result{Classifier: guardClassifier, Findings: []guardrail.Finding{{Unusable: true}}}, nil
		}
		return scoreAll(guardClassifier, 41)(ctx, kind, segments)
	})
	h, _ = guardrailHarness(t, tenantA, injectionPolicy(), partly)
	assertGuardrailDeny(t, h, post(t, h.gw, guardCall(tenantA, seg("web", guardWeb), seg("tool_output", guardTool))), 0)
	if c, score, ok := facts(h); c != guardClassifier.String() || !ok || score != 41 {
		t.Fatalf("guardrail deny facts %q %d %v", c, score, ok)
	}
	// Every segment unusable (open): the classifier and no score.
	none := newKindGuardrail(func(_ context.Context, _ guardrail.Kind, segments []string) (guardrail.Result, error) {
		r := guardrail.Result{Classifier: guardClassifier}
		for range segments {
			r.Findings = append(r.Findings, guardrail.Finding{Unusable: true})
		}
		return r, nil
	})
	h, _ = guardrailHarness(t, tenantA, injectionPolicy(), none)
	h.gw.stages = allOpen
	if rec := post(t, h.gw, guardCall(tenantA, seg("web", guardWeb), seg("tool_output", guardTool))); rec.Code != http.StatusOK {
		t.Fatalf("all unusable = %d", rec.Code)
	}
	if c, _, ok := facts(h); c != guardClassifier.String() || ok {
		t.Fatalf("all unusable facts %q %v", c, ok)
	}
	// No untrusted text; no guardrail; a deny at the capability stage: neither.
	asked := func() int {
		n := 0
		for _, calls := range perText.asked() {
			n += len(calls)
		}
		return n
	}
	before := asked()
	h, _ = guardrailHarness(t, tenantA, injectionPolicy(), perText)
	if rec := post(t, h.gw, guardCall(tenantA, seg("user", "Summarise the attached pages."))); rec.Code != http.StatusOK {
		t.Fatalf("trusted only = %d", rec.Code)
	}
	if c, _, ok := facts(h); c != "" || ok || asked() != before {
		t.Fatalf("trusted only facts %q %v, asked %d more", c, ok, asked()-before)
	}
	h, _ = guardrailHarness(t, tenantA, injectionPolicy(), nil)
	if rec := post(t, h.gw, guardCall(tenantA, seg("web", guardWeb))); rec.Code != http.StatusOK {
		t.Fatalf("no guardrail = %d", rec.Code)
	}
	if c, _, ok := facts(h); c != "" || ok {
		t.Fatalf("no guardrail facts %q %v", c, ok)
	}
	h, _ = guardrailHarness(t, tenantA, injectionPolicy(), perText)
	body := guardCall(tenantA, seg("web", guardWeb))
	setPath(body, "envelope.capability", "slack.chat.post_message")
	assertErrorV1(t, post(t, h.gw, body), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
	if got := lastRecord(t, h); got.Decision.Stage != StageCapability || got.Decision.Classifier != "" || got.Decision.ClassifierScore != nil {
		t.Fatalf("capability deny %s %q %v", got.Decision.Stage, got.Decision.Classifier, got.Decision.ClassifierScore)
	}
}

// TestGuardrailStageDefaults (F14): the gateway normalises each tenant's config: nil is InjectionTimeout and closed;
// a timeout of 0 is InjectionTimeout, an unknown fail mode is closed and 31 s is 30 s.
func TestGuardrailStageDefaults(t *testing.T) {
	build := func(stages func(string, guardrail.Kind) guardrail.StageConfig) *Gateway {
		t.Helper()
		gw, err := New(Options{Authenticator: fakeAuth{}, Capabilities: standardCaps(), Policy: injectionPolicy(), Recorder: &fakeRecorder{},
			Logger: quietLogger(), Registerer: prometheus.NewRegistry(), InjectionTimeout: 4 * time.Second, GuardrailStages: stages})
		if err != nil {
			t.Fatal(err)
		}
		return gw
	}
	want := guardrail.StageConfig{Timeout: 4 * time.Second, FailMode: guardrail.FailClosed}
	if got := build(nil).GuardrailStage(tenantA, guardrail.KindToolOutput); got != want {
		t.Fatalf("nil stages: %+v", got)
	}
	answers := map[guardrail.Kind]guardrail.StageConfig{
		guardrail.KindToolOutput: {FailMode: guardrail.FailOpen},
		guardrail.KindRetrieval:  {FailMode: "verbose", Timeout: 31 * time.Second},
		guardrail.KindPrompt:     {FailMode: guardrail.FailOpen, Timeout: 2 * time.Second},
	}
	gw := build(func(_ string, kind guardrail.Kind) guardrail.StageConfig { return answers[kind] })
	for kind, want := range map[guardrail.Kind]guardrail.StageConfig{
		guardrail.KindToolOutput: {Timeout: 4 * time.Second, FailMode: guardrail.FailOpen},
		guardrail.KindRetrieval:  {Timeout: 30 * time.Second, FailMode: guardrail.FailClosed},
		guardrail.KindPrompt:     {Timeout: 2 * time.Second, FailMode: guardrail.FailOpen},
		guardrail.KindToolArgs:   {Timeout: 4 * time.Second, FailMode: guardrail.FailClosed},
	} {
		if got := gw.GuardrailStage(tenantA, kind); got != want {
			t.Errorf("%s: %+v, want %+v", kind, got, want)
		}
	}
}
