package modelgw

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

// fakeRunReader answers every read with its taint or its error and records each read as tenant/run.
type fakeRunReader struct {
	mu    sync.Mutex
	taint taint.Taint
	err   error
	reads []string
}

func (f *fakeRunReader) Get(_ context.Context, tenantID, runID string) (taint.Taint, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads = append(f.reads, tenantID+"/"+runID)
	return f.taint, f.err
}

func (f *fakeRunReader) set(t taint.Taint, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.taint, f.err = t, err
}

func (f *fakeRunReader) readLog() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.reads)
}

func visibilityOf(v taint.Visibility) *taint.Visibility { return &v }

func levels(cs ...taint.Classification) []taint.Classification { return cs }
func labels(ls ...taint.Label) []taint.Label                   { return ls }

// otherRun is a well-formed run id the fake recorder does not know (404).
const otherRun = "01999999-2000-7000-8000-0000000000e2"

var runTaintIdem atomic.Int64

// rtCase is one harness with a fake recorder, the fixture's public prompt and an in-memory budget.
type rtCase struct {
	h        *harness
	recorder *fakeRecorder
	reader   *fakeRunReader
	budget   *memBudget
}

// newRTCase builds a harness whose fixture model has the given visibility. reader nil with install
// true installs the stage without a reader (RunTaint{}); install false leaves it out.
func newRTCase(t *testing.T, visibility taint.Visibility, reader *fakeRunReader, install bool) rtCase {
	t.Helper()
	c := rtCase{recorder: &fakeRecorder{}, reader: reader, budget: &memBudget{}}
	opts := harnessOptions{recorder: c.recorder, budget: c.budget, visibility: visibilityOf(visibility)}
	if install {
		opts.runTaint = &RunTaint{}
		if reader != nil {
			opts.runTaint.Reader = reader
		}
	}
	c.h = newHarness(t, opts)
	return c
}

// call posts the public prompt with the classification (nil keeps the fixture's ["internal"]),
// naming recRun (and recAgent) when run is set, and a fresh idempotency key.
func (c rtCase) call(t *testing.T, classification []any, run string) apiResult {
	t.Helper()
	body := completion(c.h.fixture.Prompts["public"], fmt.Sprintf("idem-rt-%d", runTaintIdem.Add(1)))
	if classification != nil {
		body["classification"] = classification
	}
	if run != "" {
		body = attributed(body, map[string]any{"agent_id": recAgent, "agent_run_id": run})
	}
	return c.h.post(t, tenantA, body)
}

func (c rtCase) lastRecord(t *testing.T) CompletionRecord {
	t.Helper()
	_, records := c.recorder.snapshot()
	if len(records) == 0 {
		t.Fatal("no completion record")
	}
	return records[len(records)-1]
}

// assertNothingSpent: the provider was never called and the tenant's budget is untouched.
func (c rtCase) assertNothingSpent(t *testing.T) {
	t.Helper()
	if n := c.h.provider.callCount(); n != 0 {
		t.Fatalf("provider called %d times by a refused completion", n)
	}
	if spent, _ := c.budget.Spent(context.Background(), tenantA); spent != 0 {
		t.Fatalf("refused completion spent %d micros", spent)
	}
}

// assertRefused: the status and code, empty details, and the record failed with reason.
func (c rtCase) assertRefused(t *testing.T, got apiResult, status int, code, reason string) {
	t.Helper()
	assertErrorV1(t, got, status, code)
	if details, _ := got.body["details"].([]any); len(details) != 0 {
		t.Fatalf("details = %v, want none", got.body["details"])
	}
	if rec := c.lastRecord(t); rec.Outcome != OutcomeFailed || rec.Reason != reason {
		t.Fatalf("record outcome=%s reason=%s, want failed %s", rec.Outcome, rec.Reason, reason)
	}
}

// assertLogsCarryNoIDs: no log line names the tenant or the run.
func (c rtCase) assertLogsCarryNoIDs(t *testing.T) {
	t.Helper()
	logs := c.h.logs.String()
	for _, id := range []string{tenantA, recRun} {
		if strings.Contains(logs, id) {
			t.Fatalf("logs carry %s:\n%s", id, logs)
		}
	}
}

// logLine returns the first JSON log line whose msg is msg.
func (c rtCase) logLine(t *testing.T, msg string) map[string]any {
	t.Helper()
	for _, line := range strings.Split(strings.TrimSpace(c.h.logs.String()), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil && m["msg"] == msg {
			return m
		}
	}
	t.Fatalf("no %s log line:\n%s", msg, c.h.logs.String())
	return nil
}

// TestEffectiveClassification (F1): the request's tokens joined with the run's levels and labels,
// sorted and deduplicated, nothing removed, and the caller's slice untouched.
func TestEffectiveClassification(t *testing.T) {
	for _, tc := range []struct {
		name      string
		requested []string
		run       taint.Taint
		want      []string
	}{
		{"levels and labels", []string{"internal"}, taint.Taint{Classes: levels(taint.Confidential), Labels: labels(taint.PII, taint.Retrieved)},
			[]string{"confidential", "internal", "pii", "retrieved"}},
		{"nothing", nil, taint.Taint{}, []string{}},
		{"deduplicated", []string{"pii", "pii"}, taint.Taint{}, []string{"pii"}},
		{"secret level", []string{"eval"}, taint.Taint{Classes: levels(taint.Secret)}, []string{"eval", "secret"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := effectiveClassification(tc.requested, tc.run); len(got) != len(tc.want) || (len(got) > 0 && !reflect.DeepEqual(got, tc.want)) {
				t.Fatalf("effectiveClassification(%v, %+v) = %v, want %v", tc.requested, tc.run, got, tc.want)
			}
		})
	}
	requested := []string{"retrieved", "internal"}
	if got := effectiveClassification(requested, taint.Taint{}); !reflect.DeepEqual(got, []string{"internal", "retrieved"}) {
		t.Fatalf("sorted = %v", got)
	}
	if !reflect.DeepEqual(requested, []string{"retrieved", "internal"}) {
		t.Fatalf("the caller's slice was modified: %v", requested)
	}
}

// TestFlowReason (F3, F4): a model that is not private receives nothing classified exactly secret
// (checked first) and nothing labelled exactly pii; other tokens and private models pass.
func TestFlowReason(t *testing.T) {
	for _, tc := range []struct {
		name           string
		visibility     taint.Visibility
		classification []string
		want           string
	}{
		{"public secret", taint.VisibilityPublic, []string{"secret"}, taint.ReasonSecretToPublic},
		{"public pii", taint.VisibilityPublic, []string{"pii"}, taint.ReasonPIIToPublic},
		{"public both", taint.VisibilityPublic, []string{"pii", "secret"}, taint.ReasonSecretToPublic},
		{"unmarked secret", "", []string{"secret"}, taint.ReasonSecretToPublic},
		{"unmarked pii", "", []string{"pii"}, taint.ReasonPIIToPublic},
		{"public pii_redacted", taint.VisibilityPublic, []string{"pii_redacted"}, ""},
		{"public pii.email", taint.VisibilityPublic, []string{"pii.email"}, ""},
		{"public other levels", taint.VisibilityPublic, []string{"confidential", "internal", "retrieved"}, ""},
		{"public nothing", taint.VisibilityPublic, nil, ""},
		{"private secret and pii", taint.VisibilityPrivate, []string{"secret", "pii"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := flowReason(tc.visibility, tc.classification); got != tc.want {
				t.Fatalf("flowReason(%q, %v) = %q, want %q", tc.visibility, tc.classification, got, tc.want)
			}
		})
	}
}

// TestVisibilityRule (F1-F4, F8, F10, F17, F19): the rule on the effective classification through
// the completions route; refusals are 403, audited with their reason and spend nothing.
func TestVisibilityRule(t *testing.T) {
	secretRun := taint.Taint{Classes: levels(taint.Secret)}
	t.Run("1 secret run on a public model", func(t *testing.T) {
		c := newRTCase(t, taint.VisibilityPublic, &fakeRunReader{taint: secretRun}, true)
		got := c.call(t, nil, recRun)
		c.assertRefused(t, got, http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", taint.ReasonSecretToPublic)
		c.assertNothingSpent(t)
		if rec := c.lastRecord(t); rec.Link.AgentRunID != recRun {
			t.Fatalf("refusal not linked to the run: %+v", rec.Link)
		}
		c.assertLogsCarryNoIDs(t)
		if line := c.logLine(t, "modelgw.flow_denied"); line["model"] != "fake-judge-small" || line["reason"] != taint.ReasonSecretToPublic {
			t.Fatalf("flow_denied line = %v", line)
		}
		if !strings.Contains(c.h.logs.String(), `"reason":"secret_to_public"`) {
			t.Fatal(`flow_denied line lacks "reason":"secret_to_public"`)
		}
	})
	for _, tc := range []struct {
		name   string
		run    taint.Taint
		reason string
	}{
		{"2 pii run", taint.Taint{Labels: labels(taint.PII)}, taint.ReasonPIIToPublic},
		{"3 secret and pii run", taint.Taint{Classes: levels(taint.Secret), Labels: labels(taint.PII)}, taint.ReasonSecretToPublic},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newRTCase(t, taint.VisibilityPublic, &fakeRunReader{taint: tc.run}, true)
			c.assertRefused(t, c.call(t, nil, recRun), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", tc.reason)
			c.assertNothingSpent(t)
		})
	}
	t.Run("4 clean run", func(t *testing.T) {
		c := newRTCase(t, taint.VisibilityPublic, &fakeRunReader{}, true)
		if got := c.call(t, nil, recRun); got.status != http.StatusOK {
			t.Fatalf("clean run = %d %v", got.status, got.body)
		}
	})
	t.Run("5 clean run never lowers the caller's pii", func(t *testing.T) {
		c := newRTCase(t, taint.VisibilityPublic, &fakeRunReader{}, true)
		c.assertRefused(t, c.call(t, []any{"pii"}, recRun), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", taint.ReasonPIIToPublic)
		c.assertNothingSpent(t)
	})
	for _, tc := range []struct {
		name, token, reason string
	}{{"6 no run, pii", "pii", taint.ReasonPIIToPublic}, {"7 no run, secret", "secret", taint.ReasonSecretToPublic}} {
		t.Run(tc.name, func(t *testing.T) {
			c := newRTCase(t, taint.VisibilityPublic, &fakeRunReader{taint: secretRun}, true)
			c.assertRefused(t, c.call(t, []any{tc.token}, ""), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", tc.reason)
			c.assertNothingSpent(t)
			if rec := c.lastRecord(t); rec.Link != (Link{}) {
				t.Fatalf("unattributed refusal linked: %+v", rec.Link)
			}
			if reads := c.reader.readLog(); len(reads) != 0 {
				t.Fatalf("reader read %v for a completion that names no run", reads)
			}
		})
	}
	t.Run("8 pii_redacted is not the pii label", func(t *testing.T) {
		c := newRTCase(t, taint.VisibilityPublic, &fakeRunReader{}, true)
		if got := c.call(t, []any{"pii_redacted"}, ""); got.status != http.StatusOK {
			t.Fatalf("pii_redacted = %d %v", got.status, got.body)
		}
	})
	t.Run("9 unmarked model is public", func(t *testing.T) {
		c := newRTCase(t, "", &fakeRunReader{taint: secretRun}, true)
		c.assertRefused(t, c.call(t, nil, recRun), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", taint.ReasonSecretToPublic)
		c.assertNothingSpent(t)
	})
	t.Run("10 private model receives anything", func(t *testing.T) {
		c := newRTCase(t, taint.VisibilityPrivate, &fakeRunReader{taint: taint.Taint{Classes: levels(taint.Secret), Labels: labels(taint.PII)}}, true)
		if got := c.call(t, nil, recRun); got.status != http.StatusOK || c.h.provider.callCount() != 1 {
			t.Fatalf("private model = %d %v, provider calls %d", got.status, got.body, c.h.provider.callCount())
		}
	})
	t.Run("11 case variants are refused by validation", func(t *testing.T) {
		c := newRTCase(t, taint.VisibilityPublic, &fakeRunReader{}, true)
		for _, token := range []string{"PII", "Secret"} {
			assertErrorV1(t, c.call(t, []any{token}, ""), http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT")
		}
		if n := c.h.provider.callCount(); n != 0 {
			t.Fatalf("a case variant reached the provider %d times", n)
		}
	})
}

// TestRunTaintFailsClosed (F5-F10, F17, F18): a named run is decided on its taint or refused: a lost
// or foreign run is 403 run_taint_lost, a store that cannot be read is 503, never the request alone.
func TestRunTaintFailsClosed(t *testing.T) {
	denied := map[string]map[string]any{}
	body := func(got apiResult) map[string]any {
		out := map[string]any{}
		for k, v := range got.body {
			if k != "request_id" {
				out[k] = v
			}
		}
		return out
	}
	t.Run("1 lost run", func(t *testing.T) {
		c := newRTCase(t, taint.VisibilityPublic, &fakeRunReader{err: taint.ErrRunTaintLost}, true)
		got := c.call(t, nil, recRun)
		c.assertRefused(t, got, http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", ReasonRunTaintLost)
		c.assertNothingSpent(t)
		c.assertLogsCarryNoIDs(t)
		denied["lost"] = body(got)
	})
	t.Run("2 foreign run reads as lost", func(t *testing.T) {
		c := newRTCase(t, taint.VisibilityPublic, &fakeRunReader{err: taint.ErrRunTenantMismatch}, true)
		got := c.call(t, nil, recRun)
		c.assertRefused(t, got, http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", ReasonRunTaintLost)
		c.assertNothingSpent(t)
		c.assertLogsCarryNoIDs(t)
		c.logLine(t, "modelgw.run_tenant_mismatch")
		denied["foreign"] = body(got)
	})
	for _, tc := range []struct {
		name  string
		err   error
		cause string
	}{
		{"3 store unavailable", taint.ErrRunStoreUnavailable, "store"},
		{"3 invalid member", taint.ErrInvalidTaint, "invalid"},
		{"3 any other error", errors.New("x"), "store"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newRTCase(t, taint.VisibilityPublic, &fakeRunReader{err: tc.err}, true)
			c.assertRefused(t, c.call(t, nil, recRun), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "run_taint_unavailable")
			c.assertNothingSpent(t)
			c.assertLogsCarryNoIDs(t)
			if line := c.logLine(t, "modelgw.run_taint_unavailable"); line["cause"] != tc.cause {
				t.Fatalf("cause = %v, want %s", line["cause"], tc.cause)
			}
		})
	}
	t.Run("4 no reader", func(t *testing.T) {
		c := newRTCase(t, taint.VisibilityPublic, nil, true)
		c.assertRefused(t, c.call(t, nil, recRun), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "run_taint_unavailable")
		c.assertNothingSpent(t)
		c.assertLogsCarryNoIDs(t)
		if line := c.logLine(t, "modelgw.run_taint_unavailable"); line["cause"] != "no_store" {
			t.Fatalf("cause = %v, want no_store", line["cause"])
		}
		if got := c.call(t, nil, ""); got.status != http.StatusOK {
			t.Fatalf("no run named without a reader = %d %v", got.status, got.body)
		}
	})
	t.Run("5 not installed", func(t *testing.T) {
		c := newRTCase(t, taint.VisibilityPrivate, nil, false)
		if got := c.call(t, nil, recRun); got.status != http.StatusOK {
			t.Fatalf("stage not installed = %d %v", got.status, got.body)
		}
		if rec := c.lastRecord(t); rec.Link.AgentRunID != recRun {
			t.Fatalf("record not linked: %+v", rec.Link)
		}
	})
	t.Run("6 unknown run is 404 before the read", func(t *testing.T) {
		c := newRTCase(t, taint.VisibilityPublic, &fakeRunReader{}, true)
		assertErrorV1(t, c.call(t, nil, otherRun), http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND")
		if reads := c.reader.readLog(); len(reads) != 0 {
			t.Fatalf("the stage read %v after the attribution check refused the run", reads)
		}
	})
	t.Run("7 one body for every reason", func(t *testing.T) {
		c := newRTCase(t, taint.VisibilityPublic, &fakeRunReader{taint: taint.Taint{Classes: levels(taint.Secret)}}, true)
		got := c.call(t, nil, recRun)
		if got.status != http.StatusForbidden {
			t.Fatalf("secret run = %d %v", got.status, got.body)
		}
		flow := body(got)
		want := map[string]any{"code": "ERROR_CODE_V1_PERMISSION_DENIED", "message": "permission denied", "details": []any{}}
		for name, b := range map[string]map[string]any{"lost": denied["lost"], "foreign": denied["foreign"], "flow": flow} {
			if !reflect.DeepEqual(b, want) {
				t.Fatalf("%s 403 body = %v, want %v", name, b, want)
			}
		}
	})
	t.Run("8 a cancelled read is not a store outage", func(t *testing.T) {
		c := newRTCase(t, taint.VisibilityPublic, &fakeRunReader{err: taint.ErrRunStoreUnavailable}, true)
		ctx, err := tenancy.WithTenant(context.Background(), tenantA)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(WithAttribution(ctx, Attribution{AgentID: recAgent, AgentRunID: recRun}))
		cancel()
		_, err = c.h.gateway.Complete(ctx, ModelRequest{TenantID: tenantA, Purpose: "eval.judge", Classification: []string{"internal"},
			Model: "fake-judge-small", PromptRef: c.h.fixture.Prompts["public"].PromptRef, IdempotencyKey: "idem-rt-cancelled"})
		if !errors.Is(err, ErrRunTaintUnavailable) {
			t.Fatalf("cancelled read = %v, want ErrRunTaintUnavailable", err)
		}
		if line := c.logLine(t, "modelgw.run_taint_unavailable"); line["cause"] != "cancelled" {
			t.Fatalf("cause = %v, want cancelled", line["cause"])
		}
	})
}

// TestRunTaintJoinsClassification (F12): the run's pii label redacts the prompt digest from the log
// even when the request declares no pii.
func TestRunTaintJoinsClassification(t *testing.T) {
	reader := &fakeRunReader{taint: taint.Taint{Classes: levels(taint.Confidential), Labels: labels(taint.PII, taint.Retrieved)}}
	c := newRTCase(t, taint.VisibilityPrivate, reader, true)
	if got := c.call(t, nil, recRun); got.status != http.StatusOK {
		t.Fatalf("completion = %d %v", got.status, got.body)
	}
	if reads := reader.readLog(); !reflect.DeepEqual(reads, []string{tenantA + "/" + recRun}) {
		t.Fatalf("reads = %v", reads)
	}
	line := c.logLine(t, "modelgw.complete")
	if line["classified_pii"] != true {
		t.Fatalf("classified_pii = %v", line["classified_pii"])
	}
	if _, ok := line["prompt_sha256"]; ok {
		t.Fatalf("a pii-tainted run's prompt digest was logged: %v", line)
	}
	clean := newRTCase(t, taint.VisibilityPrivate, &fakeRunReader{}, true)
	if got := clean.call(t, nil, recRun); got.status != http.StatusOK {
		t.Fatalf("clean completion = %d %v", got.status, got.body)
	}
	if _, ok := clean.logLine(t, "modelgw.complete")["prompt_sha256"]; !ok {
		t.Fatal("a clean run's completion logs no prompt digest (the difference must be the run's label)")
	}
}

func counterValue(t *testing.T, c *prometheus.CounterVec, label string) float64 {
	t.Helper()
	var m dto.Metric
	if err := c.WithLabelValues(label).Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetCounter().GetValue()
}

// TestRunTaintMetrics (F11): modelgw_run_taint_total is exported from zero for every result and
// counts each; modelgw_requests_total gains the four new results.
func TestRunTaintMetrics(t *testing.T) {
	reg := prometheus.NewRegistry()
	reader := &fakeRunReader{}
	recorder := &fakeRecorder{}
	h := newHarness(t, harnessOptions{recorder: recorder, visibility: visibilityOf(taint.VisibilityPublic), runTaint: &RunTaint{Reader: reader}, registerer: reg})
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	exported := map[string]float64{}
	for _, f := range families {
		if f.GetName() != "modelgw_run_taint_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "result" {
					exported[l.GetValue()] = m.GetCounter().GetValue()
				}
			}
		}
	}
	if want := map[string]float64{"merged": 0, "no_run": 0, "lost": 0, "tenant_mismatch": 0, "unavailable": 0}; !reflect.DeepEqual(exported, want) {
		t.Fatalf("modelgw_run_taint_total at start = %v, want %v", exported, want)
	}
	m := h.gateway.metrics
	call := func(classification []any, run string) {
		t.Helper()
		body := completion(h.fixture.Prompts["public"], fmt.Sprintf("idem-rt-%d", runTaintIdem.Add(1)))
		if classification != nil {
			body["classification"] = classification
		}
		if run != "" {
			body = attributed(body, map[string]any{"agent_run_id": run})
		}
		h.post(t, tenantA, body)
	}
	for _, step := range []struct {
		name           string
		taint          taint.Taint
		err            error
		classification []any
		run            string
		stage, request string
	}{
		{"clean run", taint.Taint{}, nil, nil, recRun, "merged", "ok"},
		{"no run", taint.Taint{}, nil, nil, "", "no_run", "ok"},
		{"lost", taint.Taint{}, taint.ErrRunTaintLost, nil, recRun, "lost", "run_taint_lost"},
		{"foreign", taint.Taint{}, taint.ErrRunTenantMismatch, nil, recRun, "tenant_mismatch", "run_taint_lost"},
		{"store error", taint.Taint{}, taint.ErrRunStoreUnavailable, nil, recRun, "unavailable", "run_taint_unavailable"},
		{"secret run", taint.Taint{Classes: levels(taint.Secret)}, nil, nil, recRun, "merged", "secret_to_public"},
		{"pii, no run", taint.Taint{}, nil, []any{"pii"}, "", "no_run", "pii_to_public"},
	} {
		reader.set(step.taint, step.err)
		stageBefore, requestBefore := counterValue(t, m.runTaint, step.stage), counterValue(t, m.requests, step.request)
		call(step.classification, step.run)
		if d := counterValue(t, m.runTaint, step.stage) - stageBefore; d != 1 {
			t.Errorf("%s: modelgw_run_taint_total{result=%q} rose by %v, want 1", step.name, step.stage, d)
		}
		if d := counterValue(t, m.requests, step.request) - requestBefore; d != 1 {
			t.Errorf("%s: modelgw_requests_total{result=%q} rose by %v, want 1", step.name, step.request, d)
		}
	}
}

// TestNewValidatesVisibility (F13): New accepts only an empty, public or private visibility.
func TestNewValidatesVisibility(t *testing.T) {
	f := loadFixture(t)
	options := func(v taint.Visibility) Options {
		models := f.modelConfigs()
		for name, m := range models {
			m.Visibility = v
			models[name] = m
		}
		return Options{Providers: map[string]Provider{"fake": newFakeProvider(f, fakeProviderKey)}, Models: models,
			Secrets: secrets.NewLocalStub(map[string][]byte{"a": []byte("b")}), Prompts: &memObjects{}, Budget: &memBudget{},
			BudgetFor: func(string) int64 { return 1 }, LogHandler: slog.NewJSONHandler(io.Discard, nil)}
	}
	for _, v := range []taint.Visibility{"", taint.VisibilityPublic, taint.VisibilityPrivate} {
		if _, err := New(options(v)); err != nil {
			t.Errorf("visibility %q refused: %v", v, err)
		}
	}
	for _, v := range []taint.Visibility{"PUBLIC", "internal", "secret"} {
		if _, err := New(options(v)); err == nil || !strings.Contains(err.Error(), "visibility must be public or private") {
			t.Errorf("visibility %q: err = %v", v, err)
		}
	}
}
