package modelgw

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

const (
	recAgent   = "01999999-2000-7000-8000-0000000000a1"
	recRun     = "01999999-2000-7000-8000-0000000000e1"
	recVersion = "01999999-2000-7000-8000-0000000000c1"
	recTrace   = "4bf92f3577b34da6a3ce929d0e0e4736"
)

// fakeRecorder resolves one known agent and run and keeps every record it is handed. Like
// PostgresRecorder it answers a call that names no agent and no run before it reads its store,
// so resolveErr (the store is down) is seen only by a call that names one.
type fakeRecorder struct {
	mu         sync.Mutex
	resolveErr error
	recordErr  error
	resolved   [][2]string
	records    []CompletionRecord
}

func (f *fakeRecorder) Resolve(_ context.Context, agentID, agentRunID string) (Link, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resolved = append(f.resolved, [2]string{agentID, agentRunID})
	if agentID == "" && agentRunID == "" {
		return Link{}, nil
	}
	if f.resolveErr != nil {
		return Link{}, f.resolveErr
	}
	if (agentID != "" && agentID != recAgent) || (agentRunID != "" && agentRunID != recRun) {
		return Link{}, ErrNotFound
	}
	link := Link{AgentID: recAgent}
	if agentRunID != "" {
		link.AgentRunID, link.AgentVersionID = recRun, recVersion
	}
	return link, nil
}

func (f *fakeRecorder) Record(_ context.Context, rec CompletionRecord) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.records = append(f.records, rec)
	return f.recordErr
}

func (f *fakeRecorder) snapshot() ([][2]string, []CompletionRecord) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][2]string(nil), f.resolved...), append([]CompletionRecord(nil), f.records...)
}

func attributed(body map[string]any, fields map[string]any) map[string]any {
	for key, value := range fields {
		body[key] = value
	}
	return body
}

// TestAttributionValidation: the three optional fields are accepted when well formed and
// absent or null; anything malformed is 400 before the gateway is reached; and a field that is
// not one of them is still an unknown field. Without a recorder a valid attribution changes
// nothing about the completion.
func TestAttributionValidation(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	prompt := h.fixture.Prompts["public"]
	plain := h.post(t, tenantA, completion(prompt, "idem-attr-0"))
	if plain.status != http.StatusOK {
		t.Fatalf("plain completion = %d %v", plain.status, plain.body)
	}
	for name, fields := range map[string]map[string]any{
		"all three":  {"agent_id": recAgent, "agent_run_id": recRun, "trace_id": recTrace},
		"run only":   {"agent_run_id": recRun},
		"trace only": {"trace_id": recTrace},
		"nulls":      {"agent_id": nil, "agent_run_id": nil, "trace_id": nil},
		"empty":      {"agent_id": "", "agent_run_id": "", "trace_id": ""},
	} {
		got := h.post(t, tenantA, attributed(completion(prompt, "idem-attr-0"), fields))
		if got.status != http.StatusOK || got.body["output"] != plain.body["output"] || got.body["cost_micros"] != plain.body["cost_micros"] {
			t.Errorf("%s = %d %v", name, got.status, got.body)
		}
	}
	calls := h.provider.callCount()
	for name, fields := range map[string]map[string]any{
		"agent not a uuid":      {"agent_id": "agent-1"},
		"agent uuid v4":         {"agent_id": "01999999-2000-4000-8000-0000000000a1"},
		"agent uppercase":       {"agent_id": strings.ToUpper(recAgent)},
		"run not a uuid":        {"agent_run_id": "run-1"},
		"run with whitespace":   {"agent_run_id": recRun + " "},
		"trace too short":       {"trace_id": recTrace[:31]},
		"trace too long":        {"trace_id": recTrace + "0"},
		"trace uppercase":       {"trace_id": strings.ToUpper(recTrace)},
		"trace all zero":        {"trace_id": strings.Repeat("0", 32)},
		"trace as traceparent":  {"trace_id": "00-" + recTrace + "-00f067aa0ba902b7-01"},
		"agent as number":       {"agent_id": 7},
		"run as object":         {"agent_run_id": map[string]any{"id": recRun}},
		"unknown field span_id": {"span_id": "00f067aa0ba902b7"},
		"unknown field version": {"agent_version_id": recVersion},
		"tenant_id":             {"tenant_id": tenantA},
	} {
		assertErrorV1(t, h.post(t, tenantA, attributed(completion(prompt, "idem-attr-bad"), fields)), http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT")
		if h.provider.callCount() != calls {
			t.Fatalf("%s reached the provider", name)
		}
	}
	for name, a := range map[string]Attribution{"empty": {}, "request id only": {RequestID: "anything"}, "full": {AgentID: recAgent, AgentRunID: recRun, TraceID: recTrace}} {
		if !a.Valid() {
			t.Errorf("%s attribution invalid", name)
		}
	}
}

// TestCompletionIsRecorded: with a recorder every validated attempt is handed over once, with
// the model, the purpose, the usage, the cost, the trace and request ids and the resolved
// link, and with nothing of the prompt or the output; a failed attempt is recorded as failed
// with its reason; a request that fails validation is not an attempt.
func TestCompletionIsRecorded(t *testing.T) {
	recorder := &fakeRecorder{}
	budget := &memBudget{}
	h := newHarness(t, harnessOptions{recorder: recorder, budget: budget, limits: map[string]int64{tenantA: 1_000_000, tenantB: 1}})
	prompt := h.fixture.Prompts["public"]

	got := h.post(t, tenantA, attributed(completion(prompt, "idem-rec-1"), map[string]any{"agent_id": recAgent, "agent_run_id": recRun, "trace_id": recTrace}))
	if got.status != http.StatusOK {
		t.Fatalf("completion = %d %v", got.status, got.body)
	}
	resolved, records := recorder.snapshot()
	if len(resolved) != 1 || resolved[0] != [2]string{recAgent, recRun} || len(records) != 1 {
		t.Fatalf("resolved %v, records %+v", resolved, records)
	}
	rec := records[0]
	usage := got.body["usage"].(map[string]any)
	if rec.Outcome != OutcomeSuccess || rec.Reason != "completed" || rec.Model != "fake-judge-small" || rec.Purpose != "eval.judge" || rec.TraceID != recTrace ||
		!types.Valid(types.AgentRunID(rec.RequestID)) || rec.IdempotencyKey != "idem-rec-1" || rec.Link != (Link{AgentID: recAgent, AgentRunID: recRun, AgentVersionID: recVersion}) ||
		float64(rec.CostMicros) != got.body["cost_micros"].(float64) || rec.CostMicros <= 0 ||
		float64(rec.Usage.InputTokens) != usage["input_tokens"].(float64) || float64(rec.Usage.OutputTokens) != usage["output_tokens"].(float64) {
		t.Fatalf("record = %+v, response %v", rec, got.body)
	}
	raw, _ := json.Marshal(rec)
	if strings.Contains(string(raw), prompt.Text) || strings.Contains(string(raw), got.body["output"].(string)) || strings.Contains(string(raw), fakeProviderKey) {
		t.Fatalf("record carries the prompt, the output or the key: %s", raw)
	}

	// No attribution: recorded with an empty link, and the trace of the gateway's own span.
	if plain := h.post(t, tenantA, completion(prompt, "idem-rec-2")); plain.status != http.StatusOK {
		t.Fatalf("plain = %d %v", plain.status, plain.body)
	}
	_, records = recorder.snapshot()
	if len(records) != 2 || records[1].Link != (Link{}) || records[1].Outcome != OutcomeSuccess || len(records[1].TraceID) != 32 || records[1].TraceID == recTrace {
		t.Fatalf("plain record = %+v", records[len(records)-1])
	}

	// Failed attempts: an exhausted budget and a failing provider.
	assertErrorV1(t, h.post(t, tenantB, attributed(completion(prompt, "idem-rec-3"), map[string]any{"agent_run_id": recRun})), http.StatusTooManyRequests, "ERROR_CODE_V1_RESOURCE_EXHAUSTED")
	assertErrorV1(t, h.post(t, tenantA, completion(h.fixture.Prompts["pii_echo_failure"], "idem-rec-4")), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
	_, records = recorder.snapshot()
	if len(records) != 4 || records[2].Outcome != OutcomeFailed || records[2].Reason != "budget_exceeded" || records[2].CostMicros != 0 || records[2].Usage != (Usage{}) ||
		records[2].Link.AgentRunID != recRun || records[3].Outcome != OutcomeFailed || records[3].Reason != "provider_error" || records[3].CostMicros != 0 {
		t.Fatalf("failed records = %+v", records[2:])
	}
	for _, r := range records {
		raw, _ := json.Marshal(r)
		if strings.Contains(string(raw), h.fixture.Prompts["pii_echo_failure"].Text) || strings.Contains(string(raw), fakeProviderKey) {
			t.Fatalf("record carries a prompt or the key: %s", raw)
		}
	}

	// Not attempts: a request that fails validation, another tenant's request, no tenant.
	before := len(records)
	assertErrorV1(t, h.post(t, tenantA, attributed(completion(prompt, "idem-rec-5"), map[string]any{"model": "unlisted-model"})), http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT")
	assertErrorV1(t, h.post(t, tenantA, attributed(completion(prompt, "idem rec 6"), nil)), http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT")
	assertErrorV1(t, h.post(t, "", completion(prompt, "idem-rec-7")), http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED")
	if _, records = recorder.snapshot(); len(records) != before {
		t.Fatalf("an invalid or anonymous request was recorded: %+v", records[before:])
	}

	// The direct (ext_proc) path: no HTTP attribution, still recorded once.
	ctx, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = h.gateway.Complete(ctx, ModelRequest{TenantID: tenantA, Purpose: "eval.judge", Model: "fake-judge-small", PromptRef: prompt.PromptRef, IdempotencyKey: "idem-rec-8"}); err != nil {
		t.Fatal(err)
	}
	if _, records = recorder.snapshot(); len(records) != before+1 || records[before].RequestID != "" || records[before].Link != (Link{}) {
		t.Fatalf("direct completion record = %+v", records[before:])
	}
	// A malformed attribution placed on the context directly is refused like any bad input.
	_, err = h.gateway.Complete(WithAttribution(ctx, Attribution{AgentRunID: "run-1"}), ModelRequest{TenantID: tenantA, Purpose: "eval.judge",
		Model: "fake-judge-small", PromptRef: prompt.PromptRef, IdempotencyKey: "idem-rec-9"})
	if status, _, _ := StatusFor(err); err == nil || status != http.StatusBadRequest {
		t.Fatalf("malformed context attribution = %v", err)
	}
}

// TestUnknownAttributionRefusedBeforeSpend: an agent or a run the tenant does not have is the
// 404 of any missing resource, and a completion that names an agent or a run while the audit
// store is down is 503; in both cases the provider is not called, nothing is reserved and
// nothing is recorded.
func TestUnknownAttributionRefusedBeforeSpend(t *testing.T) {
	recorder := &fakeRecorder{}
	budget := &memBudget{}
	h := newHarness(t, harnessOptions{recorder: recorder, budget: budget})
	prompt := h.fixture.Prompts["public"]
	other := "01999999-2000-7000-8000-0000000000ff"
	for name, fields := range map[string]map[string]any{"unknown run": {"agent_run_id": other}, "unknown agent": {"agent_id": other},
		"run of another agent": {"agent_id": other, "agent_run_id": recRun}} {
		assertErrorV1(t, h.post(t, tenantA, attributed(completion(prompt, "idem-unknown"), fields)), http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND")
		if h.provider.callCount() != 0 {
			t.Fatalf("%s reached the provider", name)
		}
	}
	recorder.resolveErr = ErrRecordUnavailable
	for name, fields := range map[string]map[string]any{"run": {"agent_run_id": recRun}, "agent": {"agent_id": recAgent},
		"agent and run": {"agent_id": recAgent, "agent_run_id": recRun}} {
		assertErrorV1(t, h.post(t, tenantA, attributed(completion(prompt, "idem-down"), fields)), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
		if h.provider.callCount() != 0 {
			t.Fatalf("%s named while the store is down reached the provider", name)
		}
	}
	spent, _ := budget.Spent(context.Background(), tenantA)
	if _, records := recorder.snapshot(); len(records) != 0 || h.provider.callCount() != 0 || spent != 0 {
		t.Fatalf("refused attempt: records=%d provider calls=%d spent=%d", len(records), h.provider.callCount(), spent)
	}
	if !strings.Contains(h.logs.String(), "modelgw.audit_unavailable") {
		t.Fatalf("the refusal is not logged: %s", h.logs.String())
	}
	if label := resultLabel(ErrRecordUnavailable); label != "audit_unavailable" {
		t.Fatalf("result label = %s", label)
	}
}

// auditFailures returns the modelgw.audit_failed log lines.
func auditFailures(t *testing.T, h *harness) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(h.logs.String()), "\n") {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if entry["msg"] == "modelgw.audit_failed" {
			out = append(out, entry)
		}
	}
	return out
}

// TestRecordFailureKeepsTheResult: the provider already answered (and was paid), so a failed
// audit write is logged for reconciliation and the caller still gets the completion. The log
// line carries the request id, the model, the result and the cost, and nothing else.
func TestRecordFailureKeepsTheResult(t *testing.T) {
	recorder := &fakeRecorder{recordErr: ErrRecordUnavailable}
	h := newHarness(t, harnessOptions{recorder: recorder})
	got := h.post(t, tenantA, completion(h.fixture.Prompts["public"], "idem-audit-down"))
	if got.status != http.StatusOK || got.body["output"] == "" {
		t.Fatalf("completion = %d %v", got.status, got.body)
	}
	_, records := recorder.snapshot()
	failures := auditFailures(t, h)
	if len(records) != 1 || len(failures) != 1 {
		t.Fatalf("records=%d logs=%s", len(records), h.logs.String())
	}
	line := failures[0]
	if line["request_id"] != records[0].RequestID || !types.Valid(types.AgentRunID(records[0].RequestID)) || line["model"] != "fake-judge-small" || line["result"] != "ok" ||
		line["cost_micros"] != got.body["cost_micros"] || got.body["cost_micros"].(float64) <= 0 {
		t.Fatalf("audit failure line = %v, response %v", line, got.body)
	}
	for key := range line {
		switch key {
		case "time", "level", "msg", "request_id", "model", "result", "cost_micros":
		default:
			t.Errorf("audit failure line carries %q: %v", key, line)
		}
	}
	if strings.Contains(h.logs.String(), h.fixture.Prompts["public"].Text) || strings.Contains(h.logs.String(), got.body["output"].(string)) {
		t.Fatal("the audit failure log carries the prompt or the output")
	}
}

// TestUnattributedCompletionWhileAuditStoreIsDown: a completion that names no agent and no run
// is not checked against the audit store before the provider call (the recorder answers it
// without reading the store), so with the store down it is not 503: the provider is called,
// the budget is debited, the caller gets the completion, the audit row is lost and the only
// trace is the modelgw.audit_failed line. The same store refuses a completion that names a run.
func TestUnattributedCompletionWhileAuditStoreIsDown(t *testing.T) {
	recorder := &fakeRecorder{resolveErr: ErrRecordUnavailable, recordErr: ErrRecordUnavailable}
	budget := &memBudget{}
	h := newHarness(t, harnessOptions{recorder: recorder, budget: budget})
	prompt := h.fixture.Prompts["public"]

	assertErrorV1(t, h.post(t, tenantA, attributed(completion(prompt, "idem-down-run"), map[string]any{"agent_run_id": recRun})), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
	if spent, _ := budget.Spent(context.Background(), tenantA); spent != 0 || h.provider.callCount() != 0 || len(auditFailures(t, h)) != 0 {
		t.Fatalf("a completion naming a run with the store down: spent=%d provider calls=%d", spent, h.provider.callCount())
	}

	got := h.post(t, tenantA, completion(prompt, "idem-down-plain"))
	if got.status != http.StatusOK || got.body["output"] == "" {
		t.Fatalf("unattributed completion with the store down = %d %v", got.status, got.body)
	}
	cost := got.body["cost_micros"].(float64)
	spent, _ := budget.Spent(context.Background(), tenantA)
	failures := auditFailures(t, h)
	if h.provider.callCount() != 1 || cost <= 0 || float64(spent) != cost || len(failures) != 1 {
		t.Fatalf("provider calls=%d cost=%v spent=%d audit failures=%d", h.provider.callCount(), cost, spent, len(failures))
	}
	if failures[0]["cost_micros"] != cost || failures[0]["result"] != "ok" || !types.Valid(types.AgentRunID(failures[0]["request_id"].(string))) {
		t.Fatalf("audit failure line = %v", failures[0])
	}
}

// TestAttributionAuthority: a completion is attributed to an agent only by that agent or by a
// role holding agent.manage; no verified identity is never enough.
func TestAttributionAuthority(t *testing.T) {
	const somebody = "01999999-2000-7000-8000-0000000000b7"
	for _, role := range []string{"admin", "operator", "agent-owner"} {
		if !mayAttribute(audit.WithVerifiedIdentity(context.Background(), role, somebody), recAgent) {
			t.Errorf("%s holds agent.manage and may not attribute", role)
		}
	}
	for _, role := range []string{"reviewer", "adjudicator", "auditor", "security-lead", "agent", "unknown"} {
		if mayAttribute(audit.WithVerifiedIdentity(context.Background(), role, somebody), recAgent) {
			t.Errorf("%s may attribute to an agent it is not", role)
		}
		if !mayAttribute(audit.WithVerifiedIdentity(context.Background(), role, recAgent), recAgent) {
			t.Errorf("the agent itself (role %s) may not attribute", role)
		}
	}
	for name, ctx := range map[string]context.Context{"no identity": context.Background(),
		"no role":             audit.WithVerifiedIdentity(context.Background(), "", recAgent),
		"malformed principal": audit.WithVerifiedIdentity(context.Background(), "admin", "agent-1")} {
		if mayAttribute(ctx, recAgent) {
			t.Errorf("%s may attribute", name)
		}
	}
	if AttributionCapability != "agent.manage" || !rbac.Allowed("agent-owner", AttributionCapability) || rbac.Allowed("reviewer", AttributionCapability) {
		t.Fatalf("attribution capability = %s", AttributionCapability)
	}
}

// TestPostgresRecorderRefusesBeforeDatabase: no tenant, no database and malformed input never
// reach a query.
func TestPostgresRecorderRefusesBeforeDatabase(t *testing.T) {
	ctx, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	var p PostgresRecorder
	if link, err := p.Resolve(ctx, "", ""); err != nil || link != (Link{}) {
		t.Fatalf("empty resolve = %+v %v", link, err)
	}
	if _, err := p.Resolve(ctx, "agent-1", ""); err != ErrInvalidRequest {
		t.Fatalf("malformed resolve = %v", err)
	}
	if _, err := p.Resolve(ctx, recAgent, recRun); err != ErrRecordUnavailable {
		t.Fatalf("resolve without a database = %v", err)
	}
	if err := p.Record(ctx, CompletionRecord{Outcome: "allowed"}); err != ErrInvalidRequest {
		t.Fatalf("unknown outcome = %v", err)
	}
	if err := p.Record(context.Background(), CompletionRecord{Outcome: OutcomeSuccess}); err != ErrRecordUnavailable {
		t.Fatalf("record without a tenant = %v", err)
	}
	if got := completionActor(ctx, tenantA); got != "service:modelgw" {
		t.Fatalf("actor without an identity = %s", got)
	}
	if a, b := completionKeyDigest("k1"), completionKeyDigest("k2"); len(a) != 64 || a == b || strings.Contains(a, "k1") {
		t.Fatalf("key digests %s %s", a, b)
	}
}
