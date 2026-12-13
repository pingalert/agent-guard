package webhook

import (
	"context"
	"encoding/json"
	"log/slog"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/prometheus/client_golang/prometheus"
)

// countSchema is the output_schema approved for dataset.read in these tests: {"count": <integer from 0>} and nothing else.
var countSchema = json.RawMessage(`{"type":"object","required":["count"],"properties":{"count":{"type":"integer","minimum":0}},"additionalProperties":false}`)

// schemaCaps is fakeCaps with an approved output_schema on dataset.read (nil: no approved schema).
type schemaCaps struct {
	fakeCaps
	schema json.RawMessage
}

func (c schemaCaps) Lookup(ctx context.Context, name string, version int) (toolgw.Capability, error) {
	capability, err := c.fakeCaps.Lookup(ctx, name, version)
	if err == nil {
		capability.OutputSchema = c.schema
	}
	return capability, err
}

// newSchemaHarness is newHarness with the webhook output check set as given, dataset.read's approved output_schema
// set to schema, and the customer's executor answering body.
func newSchemaHarness(t testing.TB, check bool, schema json.RawMessage, body string) *gwHarness {
	t.Helper()
	h := newHarness(t, func(c *Config) { c.CheckWebhookOutputSchema = check })
	h.fake.mu.Lock()
	h.fake.body = []byte(body)
	h.fake.mu.Unlock()
	var err error
	h.gw, err = toolgw.New(toolgw.Options{
		Authenticator: fakeAuth{}, Capabilities: schemaCaps{schema: schema}, Policy: platformPolicy(t), Recorder: h.recorder,
		PackEnabled: func(context.Context) bool { return true }, Secrets: h.secrets,
		Logger: slog.New(slog.NewJSONHandler(h.logs, nil)), Registerer: prometheus.NewRegistry(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// lastRow is the newest decision row the harness's recorder holds.
func (h *gwHarness) lastRow(t testing.TB) toolgw.AuditRecord {
	t.Helper()
	h.recorder.mu.Lock()
	defer h.recorder.mu.Unlock()
	if len(h.recorder.records) == 0 {
		t.Fatal("no decision row was written")
	}
	return h.recorder.records[len(h.recorder.records)-1]
}

// TestWebhookOutputSchema: with the setting on and an approved output_schema, a response that conforms is
// returned; a response that does not (the wrong type, an extra member, not an object, null, the last of duplicated
// keys) is withheld: 503, a failed decision row output_schema_mismatch at stage executor, no completion row, nothing of
// it in the answer or the logs, the callback sent once. An approved schema the gateway cannot use withholds the
// response too (executor_error). A tool without an approved schema is not checked. A retry with the same idempotency
// key is refused 409 and never reaches the executor. Repeated mismatches open the breaker.
func TestWebhookOutputSchema(t *testing.T) {
	const marker = "MARKER-0123456789abcdef"
	unusable := json.RawMessage(`{"type":"object","properties":{"count":{"$ref":"https://schemas.example.invalid/count.json"}}}`)
	for name, tc := range map[string]struct {
		schema       json.RawMessage
		body         string
		status       int
		attempt, row string // the executor's attempt label; the failed decision row's reason ("" for a 200)
	}{
		"conforms":           {countSchema, `{"count":3}`, http.StatusOK, "ok", ""},
		"no approved schema": {nil, `{"count":"` + marker + `"}`, http.StatusOK, "ok", ""},
		"wrong type":         {countSchema, `{"count":"` + marker + `"}`, http.StatusServiceUnavailable, "output_schema_mismatch", toolgw.ReasonOutputSchemaMismatch},
		"extra member":       {countSchema, `{"count":1,"note":"` + marker + `"}`, http.StatusServiceUnavailable, "output_schema_mismatch", toolgw.ReasonOutputSchemaMismatch},
		"not an object":      {countSchema, `["` + marker + `"]`, http.StatusServiceUnavailable, "output_schema_mismatch", toolgw.ReasonOutputSchemaMismatch},
		"null":               {countSchema, `null`, http.StatusServiceUnavailable, "output_schema_mismatch", toolgw.ReasonOutputSchemaMismatch},
		"duplicate member, last does not conform": {countSchema, `{"count":3,"count":"` + marker + `"}`,
			http.StatusServiceUnavailable, "output_schema_mismatch", toolgw.ReasonOutputSchemaMismatch},
		"unusable schema": {unusable, `{"count":"` + marker + `"}`, http.StatusServiceUnavailable, "output_schema_unusable", "executor_error"},
	} {
		h := newSchemaHarness(t, true, tc.schema, tc.body)
		rec := h.invoke(t, "wh-output-"+strconv.Itoa(len(name)))
		if rec.Code != tc.status {
			t.Fatalf("%s: status %d, want %d: %s", name, rec.Code, tc.status, rec.Body.String())
		}
		if got := h.fake.sideEffects.Load(); got != 1 {
			t.Fatalf("%s: the callback was sent %d times, want 1", name, got)
		}
		if attempts := attemptOutcomes(t, h.metrics); attempts[tc.attempt] != 1 || len(attempts) != 1 {
			t.Fatalf("%s: attempts %v, want %s", name, attempts, tc.attempt)
		}
		if tc.row == "" {
			if h.recorder.executedCount() != 1 {
				t.Fatalf("%s: %d completion rows, want 1", name, h.recorder.executedCount())
			}
			continue
		}
		assertErrorV1(t, rec, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
		if got := h.lastRow(t); got.Outcome != "failed" || got.Reason != tc.row || got.Decision.Stage != toolgw.StageExecutor {
			t.Fatalf("%s: last row %s/%s at %s, want failed/%s at executor", name, got.Outcome, got.Reason, got.Decision.Stage, tc.row)
		}
		if h.recorder.executedCount() != 0 {
			t.Fatalf("%s: a withheld response has a completion row", name)
		}
		if strings.Contains(rec.Body.String(), marker) || strings.Contains(h.logs.String(), marker) {
			t.Fatalf("%s: the withheld response reached the answer or the logs", name)
		}
	}

	conforming := newSchemaHarness(t, true, countSchema, `{"count":3}`)
	rec := conforming.invoke(t, "wh-output-body")
	var body struct {
		Output struct {
			Count json.Number `json:"count"`
		} `json:"output"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Output.Count != "3" {
		t.Fatalf("the conforming response was not returned: %d %s", rec.Code, rec.Body.String())
	}

	// Of duplicated keys the last is the one checked and the one returned.
	duplicated := newSchemaHarness(t, true, countSchema, `{"count":"`+marker+`","count":3}`)
	if rec := duplicated.invoke(t, "wh-output-duplicate"); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), marker) || !strings.Contains(rec.Body.String(), `"count":3`) {
		t.Fatalf("duplicated key, the last conforming: %d %s", rec.Code, rec.Body.String())
	}

	// The same idempotency key after a withheld response is refused 409 before execution.
	again := newSchemaHarness(t, true, countSchema, `{"count":"x"}`)
	if rec := again.invoke(t, "wh-output-again"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("first call: %d %s", rec.Code, rec.Body.String())
	}
	if rec := again.invoke(t, "wh-output-again"); rec.Code != http.StatusConflict || again.fake.sideEffects.Load() != 1 {
		t.Fatalf("retry with the same key: %d, %d callbacks: %s", rec.Code, again.fake.sideEffects.Load(), rec.Body.String())
	}

	// Mismatches are breaker failures: five open the breaker (threshold 5), and the sixth call never reaches the executor.
	breaker := newSchemaHarness(t, true, countSchema, `{"count":"x"}`)
	for i := range 6 {
		if rec := breaker.invoke(t, "wh-output-breaker-"+strconv.Itoa(i)); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("call %d: %d %s", i, rec.Code, rec.Body.String())
		}
	}
	if got := breaker.fake.sideEffects.Load(); got != 5 {
		t.Fatalf("%d callbacks after six mismatching calls, want 5 (the breaker opens after five)", got)
	}
}

// attemptOutcomes is toolgw_webhook_attempts_total by its outcome label.
func attemptOutcomes(t testing.TB, reg *prometheus.Registry) map[string]float64 {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for _, f := range families {
		if f.GetName() != "toolgw_webhook_attempts_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			out[m.GetLabel()[0].GetValue()] += m.GetCounter().GetValue()
		}
	}
	return out
}

// TestWebhookOutputSchemaOffByDefault: with Config.CheckWebhookOutputSchema unset a response is returned as
// it was before the check existed: non-conforming responses under an approved output_schema, and a schema the gateway
// cannot use (the validator is never called), all pass with 200 and a completion row each, with no
// output_schema_mismatch row and no breaker failure. Turning on only the MCP setting (CheckOutputSchema) does not turn
// this one on.
func TestWebhookOutputSchemaOffByDefault(t *testing.T) {
	unusable := json.RawMessage(`{"type":"object","properties":{"count":{"$ref":"https://schemas.example.invalid/count.json"}}}`)
	for name, tc := range map[string]struct {
		schema json.RawMessage
		body   string
		mcp    bool // CheckOutputSchema (the MCP setting) on as well
	}{
		"wrong type":               {countSchema, `{"count":"x"}`, false},
		"extra member":             {countSchema, `{"count":1,"note":"x"}`, false},
		"not an object":            {countSchema, `["x"]`, false},
		"null":                     {countSchema, `null`, false},
		"unusable schema":          {unusable, `{"count":"x"}`, false},
		"wrong type, MCP check on": {countSchema, `{"count":"x"}`, true},
	} {
		h := newHarness(t, func(c *Config) { c.CheckOutputSchema = tc.mcp })
		h.fake.mu.Lock()
		h.fake.body = []byte(tc.body)
		h.fake.mu.Unlock()
		var err error
		h.gw, err = toolgw.New(toolgw.Options{
			Authenticator: fakeAuth{}, Capabilities: schemaCaps{schema: tc.schema}, Policy: platformPolicy(t), Recorder: h.recorder,
			PackEnabled: func(context.Context) bool { return true }, Secrets: h.secrets,
			Logger: slog.New(slog.NewJSONHandler(h.logs, nil)), Registerer: prometheus.NewRegistry(),
		})
		if err != nil {
			t.Fatal(err)
		}
		for i := range 6 { // past the breaker's threshold of five: none of them is a failure
			if rec := h.invoke(t, "wh-off-"+strconv.Itoa(len(name))+"-"+strconv.Itoa(i)); rec.Code != http.StatusOK {
				t.Fatalf("%s, call %d with the check off: %d %s", name, i, rec.Code, rec.Body.String())
			}
		}
		if h.recorder.executedCount() != 6 || h.fake.sideEffects.Load() != 6 {
			t.Fatalf("%s: %d completion rows, %d callbacks, want 6 and 6", name, h.recorder.executedCount(), h.fake.sideEffects.Load())
		}
		if attempts := attemptOutcomes(t, h.metrics); attempts["ok"] != 6 || len(attempts) != 1 {
			t.Fatalf("%s: attempts %v, want ok 6", name, attempts)
		}
		h.recorder.mu.Lock()
		for _, row := range h.recorder.records {
			if row.Reason == toolgw.ReasonOutputSchemaMismatch {
				t.Fatalf("%s: a row %s with the check off", name, row.Reason)
			}
		}
		h.recorder.mu.Unlock()
	}
}

// TestWebhookCheckOutputSchemaConfig: TOOLGW_WEBHOOK_CHECK_OUTPUT_SCHEMA is off when unset or "false" and on
// only as "true"; any other value is refused (nothing registers, as for any invalid setting). It is independent of
// TOOLGW_WEBHOOK_MCP_CHECK_OUTPUT_SCHEMA in both directions. An executor built with it on logs one warning that it runs
// an unbudgeted validator; one built with it off, none.
func TestWebhookCheckOutputSchemaConfig(t *testing.T) {
	base := map[string]string{"AGP_TOOLS_ENABLED": "true", EnvAllowedHosts: "executor.example.com:443"}
	configured := func(name, value string) (Config, error) {
		env := maps.Clone(base)
		if value != "" {
			env[name] = value
		}
		cfg, ok, err := configFromEnv(func(k string) string { return env[k] })
		if err == nil && !ok {
			t.Fatalf("%s=%q: not configured", name, value)
		}
		return cfg, err
	}
	for value, want := range map[string]bool{"": false, "false": false, "true": true} {
		cfg, err := configured(EnvCheckOutputSchema, value)
		if err != nil || cfg.CheckWebhookOutputSchema != want || cfg.CheckOutputSchema {
			t.Fatalf("%s=%q: webhook check %t, mcp check %t, err %v; want %t and false", EnvCheckOutputSchema, value, cfg.CheckWebhookOutputSchema, cfg.CheckOutputSchema, err, want)
		}
		logs := &logBuffer{}
		cfg.Logger = slog.New(slog.NewJSONHandler(logs, nil))
		if _, err = New(cfg); err != nil {
			t.Fatal(err)
		}
		warned := strings.Count(logs.String(), `"level":"WARN","msg":"toolgw.webhook.output_schema_check_enabled"`)
		if want && warned != 1 || !want && warned != 0 {
			t.Fatalf("%s=%q: %d startup warnings: %s", EnvCheckOutputSchema, value, warned, logs.String())
		}
	}
	if cfg, err := configured(EnvMCPCheckOutputSchema, "true"); err != nil || cfg.CheckWebhookOutputSchema || !cfg.CheckOutputSchema {
		t.Fatalf("%s=true: webhook check %t, mcp check %t, err %v; want false and true", EnvMCPCheckOutputSchema, cfg.CheckWebhookOutputSchema, cfg.CheckOutputSchema, err)
	}
	for _, value := range []string{"TRUE", "1", "on", "enabled", " true"} {
		if _, err := configured(EnvCheckOutputSchema, value); err == nil {
			t.Fatalf("%s=%q accepted", EnvCheckOutputSchema, value)
		}
	}
}
