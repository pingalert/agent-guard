//go:build integration

// attached runs, the run list, the run timeline and the model gateway's audit record
// through the composed control API against PostgreSQL and Valkey (Testcontainers).

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

func (fx *aeFx) startAttached(t *testing.T, versionID, key string) string {
	t.Helper()
	got := fx.call(t, http.MethodPost, "/v1/agents/"+fx.agentID+"/runs",
		`{"agent_version_id":"`+versionID+`","purpose":"`+aePurpose+`","environment":"`+aeEnv+`","attached":true}`, sessionA, csrfA, key)
	if got.code != http.StatusCreated || !strings.Contains(got.body, `"attached":true`) {
		t.Fatalf("attached start = %d %s", got.code, got.body)
	}
	return runID(t, got)
}

type timelineBody struct {
	Run struct {
		ID, State string
		Attached  bool
	} `json:"run"`
	Events []struct {
		Kind       string  `json:"kind"`
		Outcome    *string `json:"outcome"`
		Reason     *string `json:"reason"`
		Model      *string `json:"model"`
		CostMicros *int64  `json:"cost_micros"`
		TraceID    *string `json:"trace_id"`
		RequestID  *string `json:"request_id"`
	} `json:"events"`
	Totals struct {
		ModelCalls int   `json:"model_calls"`
		CostMicros int64 `json:"cost_micros"`
	} `json:"totals"`
}

func (fx *aeFx) timeline(t *testing.T, run string) timelineBody {
	t.Helper()
	got := fx.call(t, http.MethodGet, "/v1/agent-runs/"+run+"/timeline", "", sessionA, "", "")
	var body timelineBody
	if got.code != http.StatusOK || json.Unmarshal([]byte(got.body), &body) != nil {
		t.Fatalf("timeline = %d %s", got.code, got.body)
	}
	return body
}

// TestAttachedRunStaysRunningUntilEnded: with CONTROL_API_RUNTIME=script (the demo compose) a
// default start still succeeds within moments, while a run started with "attached": true is
// never adopted by the runtime and stays running until POST .../end; the run list and the
// timeline are served behind the same chain (401 anonymous, 403 without the capability, 404
// with the pack off).
func TestAttachedRunStaysRunningUntilEnded(t *testing.T) {
	fx := newRunTaintFx(t, false, withCompletion(t, func(c *completionConfig) { c.runtime, c.runtimeScript = "script", demoScript(t) }))
	m := fx.d.metrics
	v := fx.version(t, "attached-run", nil)

	plain := fx.start(t, v.id, "plain-start")
	if plain.code != http.StatusCreated || strings.Contains(plain.body, "attached") {
		t.Fatalf("default start = %d %s", plain.code, plain.body)
	}
	waitRunState(t, fx, runID(t, plain), "succeeded")
	waitMetric(t, m, "control_api_runtime_handoffs_total", "result", "adopted", 1)

	run := fx.startAttached(t, v.id, "attached-start")
	time.Sleep(400 * time.Millisecond) // the script runtime would have ended it by now
	if state := runState(t, fx, run); state != "running" {
		t.Fatalf("attached run is %s, want running", state)
	}
	if got := metricValue(t, m, "control_api_runtime_handoffs_total", "result", "adopted"); got != 1 || fx.d.runtime.consumer.Depth() != 0 {
		t.Fatalf("the runtime adopted the attached run (adopted=%v, queued=%d)", got, fx.d.runtime.consumer.Depth())
	}

	endPath := "/v1/agents/" + fx.agentID + "/runs/" + run + "/end"
	listPath, timelinePath := "/v1/agent-runs", "/v1/agent-runs/"+run+"/timeline"
	for name, got := range map[string]itResp{
		"anonymous end":      fx.call(t, http.MethodPost, endPath, `{"state":"succeeded"}`, "", "", "end-anon"),
		"anonymous list":     fx.call(t, http.MethodGet, listPath, "", "", "", ""),
		"anonymous timeline": fx.call(t, http.MethodGet, timelinePath, "", "", "", ""),
	} {
		if got.code != http.StatusUnauthorized {
			t.Errorf("%s = %d %s", name, got.code, got.body)
		}
	}
	for name, got := range map[string]itResp{
		"reviewer end":      fx.call(t, http.MethodPost, endPath, `{"state":"succeeded"}`, sessReviewer, csrfR, "end-reviewer"),
		"reviewer list":     fx.call(t, http.MethodGet, listPath, "", sessReviewer, "", ""),
		"reviewer timeline": fx.call(t, http.MethodGet, timelinePath, "", sessReviewer, "", ""),
	} {
		if got.code != http.StatusForbidden {
			t.Errorf("%s = %d %s", name, got.code, got.body)
		}
	}
	for name, got := range map[string]itResp{
		"pack-off end":      fx.call(t, http.MethodPost, endPath, `{"state":"succeeded"}`, sessB, csrfB, "end-b"),
		"pack-off list":     fx.call(t, http.MethodGet, listPath, "", sessB, "", ""),
		"pack-off timeline": fx.call(t, http.MethodGet, timelinePath, "", sessB, "", ""),
	} {
		if got.code != http.StatusNotFound {
			t.Errorf("%s = %d %s", name, got.code, got.body)
		}
	}
	// A state-changing request without the CSRF token is refused by the chain.
	if got := fx.call(t, http.MethodPost, endPath, `{"state":"succeeded"}`, sessionA, "", "end-no-csrf"); got.code/100 != 4 || runState(t, fx, run) != "running" {
		t.Fatalf("end without CSRF = %d %s", got.code, got.body)
	}
	// The default run was ended by its adapter: it is not ended through the API.
	if got := fx.call(t, http.MethodPost, "/v1/agents/"+fx.agentID+"/runs/"+runID(t, plain)+"/end", `{"state":"failed"}`, sessionA, csrfA, "end-plain"); got.code != http.StatusPreconditionFailed {
		t.Fatalf("end of a runtime-driven run = %d %s", got.code, got.body)
	}

	running := fx.call(t, http.MethodGet, listPath+"?state=running", "", sessionA, "", "")
	if running.code != http.StatusOK || !strings.Contains(running.body, run) || strings.Contains(running.body, runID(t, plain)) {
		t.Fatalf("running list = %d %s", running.code, running.body)
	}
	ended := fx.call(t, http.MethodPost, endPath, `{"state":"succeeded"}`, sessionA, csrfA, "attached-end")
	if ended.code != http.StatusOK || !strings.Contains(ended.body, `"state":"succeeded"`) || !strings.Contains(ended.body, `"agent_name":"run-taint-agent"`) {
		t.Fatalf("end = %d %s", ended.code, ended.body)
	}
	if again := fx.call(t, http.MethodPost, endPath, `{"state":"succeeded"}`, sessionA, csrfA, "attached-end"); again.code != http.StatusOK || again.body != ended.body {
		t.Fatalf("replayed end = %d %s", again.code, again.body)
	}
	if other := fx.call(t, http.MethodPost, endPath, `{"state":"cancelled"}`, sessionA, csrfA, "attached-end-2"); other.code != http.StatusConflict {
		t.Fatalf("end in another state = %d %s", other.code, other.body)
	}
	if state := runState(t, fx, run); state != "succeeded" {
		t.Fatalf("run state after end = %s", state)
	}
	var page struct {
		Items []struct {
			ID, State string
			Attached  bool
		} `json:"items"`
		NextCursor *string `json:"next_cursor"`
	}
	all := fx.call(t, http.MethodGet, listPath+"?agent_id="+fx.agentID, "", sessionA, "", "")
	if all.code != http.StatusOK || json.Unmarshal([]byte(all.body), &page) != nil || len(page.Items) != 2 || page.Items[0].ID != run || !page.Items[0].Attached ||
		page.Items[1].ID != runID(t, plain) || page.Items[1].Attached || page.NextCursor != nil {
		t.Fatalf("list = %d %s", all.code, all.body)
	}
	timeline := fx.timeline(t, run)
	if timeline.Run.ID != run || timeline.Run.State != "succeeded" || !timeline.Run.Attached || len(timeline.Events) != 2 ||
		timeline.Events[0].Kind != "run.started" || timeline.Events[1].Kind != "run.ended" {
		t.Fatalf("timeline = %+v", timeline)
	}
	if n := fx.count(t, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'audit.read' AND resource = 'agent_run_timeline'`, tenantA); n != 1 {
		t.Fatalf("timeline read audit rows = %d, want 1", n)
	}
}

// TestModelGatewayCompletionAuditedAndLinked: every completion attempt through the mounted
// route writes one agp.model.complete audit row without the prompt or the output; a call that
// names its agent run is linked to it and its cost lands in the cost ledger, in the timeline
// and in the cost roll-up; ids the tenant does not have are refused before anything is spent;
// malformed ids and unknown fields are still 400.
func TestModelGatewayCompletionAuditedAndLinked(t *testing.T) {
	fx := newRunTaintFx(t, true, withCompletion(t, func(c *completionConfig) { c.gatewayMock = true }))
	if err := fx.objects.Put(object.ObjectRef{TenantID: tenantA, Key: "prompts/demo.txt"}, []byte("hello gateway")); err != nil {
		t.Fatal(err)
	}
	v := fx.version(t, "model-run", nil)
	run := fx.startAttached(t, v.id, "model-run-start")
	const (
		path  = "/api/v1/model-gateway/completions"
		trace = "4bf92f3577b34da6a3ce929d0e0e4736"
	)
	body := func(idem string, extra string) string {
		return `{"purpose":"evaluate","classification":["internal"],"model":"mock-echo","prompt_ref":"prompts/demo.txt","idempotency_key":"` + idem + `"` + extra + `}`
	}
	budgetKey := modelgw.BudgetKey("", tenantA)
	spent := func() string { return fmt.Sprint(valkeyCmd(t, fx.valkeyAddr, fx.valkeyPassword, "GET", budgetKey)) }
	rows := func(where string, args ...any) int {
		return fx.count(t, `SELECT count(*) FROM audit_events e WHERE e.tenant_id = '`+tenantA+`' AND e.action = 'agp.model.complete' AND `+where, args...)
	}

	linked := fx.call(t, http.MethodPost, path, body("mg-1", `,"agent_id":"`+fx.agentID+`","agent_run_id":"`+run+`","trace_id":"`+trace+`"`), sessionA, csrfA, "")
	var resp modelgw.ModelResponse
	if linked.code != http.StatusOK || json.Unmarshal([]byte(linked.body), &resp) != nil || resp.CostMicros != 12 || !strings.HasPrefix(resp.Output, "mock-echo sha256=") {
		t.Fatalf("linked completion = %d %s", linked.code, linked.body)
	}
	var payload, requestID, actor, outcome string
	if err := fx.admin.QueryRow(`SELECT payload_redacted::text, request_id, actor, outcome FROM audit_events WHERE tenant_id = $1 AND action = 'agp.model.complete'
		AND resource = 'agp.model' AND trace_id = $2`, tenantA, trace).Scan(&payload, &requestID, &actor, &outcome); err != nil {
		t.Fatalf("completion audit row: %v", err)
	}
	var fields map[string]string
	if err := json.Unmarshal([]byte(payload), &fields); err != nil {
		t.Fatalf("payload %s: %v", payload, err)
	}
	if outcome != "success" || fields["model"] != "mock-echo" || fields["purpose"] != "evaluate" || fields["cost_micros"] != "12" || fields["usage_input"] != "4" ||
		fields["usage_output"] != "8" || fields["reason"] != "completed" || len(fields["idempotency_key_sha256"]) != 64 || !types.Valid(types.AgentRunID(requestID)) ||
		!strings.HasPrefix(actor, "principal:") || len(actor) != len("principal:")+64 {
		t.Fatalf("audit row outcome=%s request=%s actor=%s payload=%s", outcome, requestID, actor, payload)
	}
	for _, leaked := range []string{"hello gateway", resp.Output, "mg-1", "prompts/demo.txt", fx.agentID, run, principalA, "[REDACTED]"} {
		if strings.Contains(payload, leaked) {
			t.Errorf("audit payload carries %q: %s", leaked, payload)
		}
	}
	if n := fx.count(t, `SELECT count(*) FROM agent_trail_events l JOIN audit_events e ON e.id = l.audit_event_id WHERE e.trace_id = $1 AND l.agent_id = $2
		AND l.agent_run_id = $3 AND l.agent_version_id = $4 AND l.action_id IS NULL`, trace, fx.agentID, run, v.id); n != 1 {
		t.Fatalf("trail links of the completion = %d", n)
	}
	if n := fx.count(t, `SELECT count(*) FROM agp_sre_cost_events WHERE tenant_id = $1 AND agent_id = $2 AND run_id = $3 AND micros = 12`, tenantA, fx.agentID, run); n != 1 {
		t.Fatalf("ledger entries = %d", n)
	}
	if n := fx.count(t, `SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND event_type LIKE 'agp.model%'`, tenantA); n != 0 {
		t.Fatalf("a completion emitted %d outbox events (none is required)", n)
	}
	rollup := fx.call(t, http.MethodGet, "/v1/sre/cost-rollups/"+run, "", sessionA, "", "")
	if rollup.code != http.StatusOK || !strings.Contains(rollup.body, `"micros":12`) || !strings.Contains(rollup.body, `"agent_id":"`+fx.agentID+`"`) {
		t.Fatalf("cost roll-up = %d %s", rollup.code, rollup.body)
	}
	timeline := fx.timeline(t, run)
	if len(timeline.Events) != 2 || timeline.Events[1].Kind != "model.complete" || timeline.Events[1].Model == nil || *timeline.Events[1].Model != "mock-echo" ||
		timeline.Events[1].CostMicros == nil || *timeline.Events[1].CostMicros != 12 || timeline.Events[1].TraceID == nil || *timeline.Events[1].TraceID != trace ||
		timeline.Events[1].RequestID == nil || *timeline.Events[1].RequestID != requestID || timeline.Totals.ModelCalls != 1 || timeline.Totals.CostMicros != 12 {
		t.Fatalf("timeline = %+v", timeline)
	}

	// The same idempotency key again is a second paid completion: a second row and ledger entry.
	if again := fx.call(t, http.MethodPost, path, body("mg-1", `,"agent_run_id":"`+run+`"`), sessionA, csrfA, ""); again.code != http.StatusOK {
		t.Fatalf("second completion = %d %s", again.code, again.body)
	}
	if n := fx.count(t, `SELECT coalesce(sum(micros),0) FROM agp_sre_cost_events WHERE run_id = $1`, run); n != 24 {
		t.Fatalf("ledger total = %d, want 24 (the run id alone resolves the agent)", n)
	}
	// Without ids: audited, not linked, nothing in the ledger.
	before, links, ledger := rows("true"), fx.count(t, `SELECT count(*) FROM agent_trail_events`), fx.count(t, `SELECT count(*) FROM agp_sre_cost_events`)
	if plain := fx.call(t, http.MethodPost, path, completionBody("mock-echo", "prompts/demo.txt", "mg-plain"), sessionA, csrfA, ""); plain.code != http.StatusOK {
		t.Fatalf("plain completion = %d %s", plain.code, plain.body)
	}
	if rows("true") != before+1 || fx.count(t, `SELECT count(*) FROM agent_trail_events`) != links || fx.count(t, `SELECT count(*) FROM agp_sre_cost_events`) != ledger {
		t.Fatal("a completion without ids must be audited once, unlinked, with no ledger entry")
	}
	// The agent alone: linked to the agent's trail, no run, no ledger entry.
	if agentOnly := fx.call(t, http.MethodPost, path, body("mg-agent", `,"agent_id":"`+fx.agentID+`"`), sessionA, csrfA, ""); agentOnly.code != http.StatusOK {
		t.Fatalf("agent-only completion = %d %s", agentOnly.code, agentOnly.body)
	}
	if n := fx.count(t, `SELECT count(*) FROM agent_trail_events WHERE agent_id = $1 AND agent_run_id IS NULL`, fx.agentID); n != 1 || fx.count(t, `SELECT count(*) FROM agp_sre_cost_events`) != ledger {
		t.Fatalf("agent-only links = %d", n)
	}

	// Refused before anything is spent or written: ids the tenant does not have, malformed
	// ids, unknown fields.
	before, budget := rows("true"), spent()
	unknownRun, unknownAgent := "01900000-0000-7000-8000-0000000fffe1", "01900000-0000-7000-8000-0000000fffa1"
	for name, extra := range map[string]string{
		"unknown run":             `,"agent_run_id":"` + unknownRun + `"`,
		"unknown agent":           `,"agent_id":"` + unknownAgent + `"`,
		"run of another agent":    `,"agent_id":"` + unknownAgent + `","agent_run_id":"` + run + `"`,
		"unknown run, real agent": `,"agent_id":"` + fx.agentID + `","agent_run_id":"` + unknownRun + `"`,
	} {
		if got := fx.call(t, http.MethodPost, path, body("mg-404", extra), sessionA, csrfA, ""); got.code != http.StatusNotFound {
			t.Errorf("%s = %d %s", name, got.code, got.body)
		}
	}
	for name, extra := range map[string]string{
		"malformed agent":    `,"agent_id":"agent-1"`,
		"malformed run":      `,"agent_run_id":"run-1"`,
		"uppercase run":      `,"agent_run_id":"` + strings.ToUpper(unknownRun) + `"`,
		"short trace":        `,"trace_id":"4bf92f3577b34da6a3ce929d0e0e473"`,
		"uppercase trace":    `,"trace_id":"4BF92F3577B34DA6A3CE929D0E0E4736"`,
		"zero trace":         `,"trace_id":"00000000000000000000000000000000"`,
		"numeric agent":      `,"agent_id":7`,
		"tenant_id field":    `,"tenant_id":"` + tenantA + `"`,
		"unknown field":      `,"agent_version_id":"` + v.id + `"`,
		"span_id is not one": `,"span_id":"00f067aa0ba902b7"`,
	} {
		if got := fx.call(t, http.MethodPost, path, body("mg-400", extra), sessionA, csrfA, ""); got.code != http.StatusBadRequest {
			t.Errorf("%s = %d %s", name, got.code, got.body)
		}
	}
	if rows("true") != before || spent() != budget {
		t.Fatalf("refused completions wrote %d audit rows or spent budget (%s -> %s)", rows("true")-before, budget, spent())
	}

	// A refused spend is still an attempt on the record: failed, with its reason, linked.
	// the spend is decided in the Postgres ledger, so an owner correction exhausts it.
	exhaust, err := fx.admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = exhaust.Rollback() }()
	if _, err := exhaust.Exec("SELECT set_config('app.tenant_id', $1, true)", tenantA); err != nil {
		t.Fatal(err)
	}
	if _, err := exhaust.Exec(`INSERT INTO model_spend_ledger (tenant_id, id, kind, micros)
		SELECT $1, $2, 'correction', 999500 - spent_micros FROM model_spend_balances WHERE tenant_id = $1`,
		tenantA, "01999999-0000-7000-8000-0000000c0fef"); err != nil {
		t.Fatal(err)
	}
	if err := exhaust.Commit(); err != nil {
		t.Fatal(err)
	}
	if got := fx.call(t, http.MethodPost, path, body("mg-429", `,"agent_run_id":"`+run+`"`), sessionA, csrfA, ""); got.code != http.StatusTooManyRequests {
		t.Fatalf("exhausted budget = %d %s", got.code, got.body)
	}
	if n := rows(`e.outcome = 'failed' AND e.payload_redacted->>'reason' = 'budget_exceeded' AND e.payload_redacted->>'cost_micros' = '0'
		AND EXISTS (SELECT 1 FROM agent_trail_events l WHERE l.audit_event_id = e.id AND l.agent_run_id = $1)`, run); n != 1 {
		t.Fatalf("failed completion rows = %d", n)
	}
	if n := fx.count(t, `SELECT coalesce(sum(micros),0) FROM agp_sre_cost_events WHERE run_id = $1`, run); n != 24 {
		t.Fatalf("a failed completion changed the ledger: %d", n)
	}
	if final := fx.timeline(t, run); final.Totals.ModelCalls != 3 || final.Totals.CostMicros != 24 {
		t.Fatalf("final totals = %+v", final.Totals)
	}
}

// TestModelGatewayAttributionNeedsARunningRunAndItsManager (review F1): through the mounted
// route a completion is linked to a run only when the run is a running run of the caller's
// tenant and the caller is the run's agent or holds agent.manage. A tenant principal without
// the capability, an ended run and another tenant's run are each the 404 of a missing run,
// with the same body, and each is refused before anything is spent or written: no budget
// debit, no audit row, no trail link, no ledger entry. A call that names no agent and no run
// is unchanged for every caller.
func TestModelGatewayAttributionNeedsARunningRunAndItsManager(t *testing.T) {
	fx := newRunTaintFx(t, true, withCompletion(t, func(c *completionConfig) { c.gatewayMock = true }))
	enablePacks(t, fx.admin, tenantB, modelgw.PackID)
	for _, tenant := range []string{tenantA, tenantB} {
		if err := fx.objects.Put(object.ObjectRef{TenantID: tenant, Key: "prompts/demo.txt"}, []byte("hello gateway")); err != nil {
			t.Fatal(err)
		}
	}
	v := fx.version(t, "attribution-run", nil)
	run := fx.startAttached(t, v.id, "attribution-start")
	ended := fx.startAttached(t, v.id, "attribution-ended-start")
	if got := fx.call(t, http.MethodPost, "/v1/agents/"+fx.agentID+"/runs/"+ended+"/end", `{"state":"succeeded"}`, sessionA, csrfA, "attribution-ended-end"); got.code != http.StatusOK {
		t.Fatalf("end = %d %s", got.code, got.body)
	}
	const path = "/api/v1/model-gateway/completions"
	body := func(idem, extra string) string {
		return `{"purpose":"evaluate","classification":["internal"],"model":"mock-echo","prompt_ref":"prompts/demo.txt","idempotency_key":"` + idem + `"` + extra + `}`
	}
	type written struct {
		budgetA, budgetB     string
		audit, links, ledger int
	}
	state := func() written {
		t.Helper()
		return written{
			budgetA: fmt.Sprint(valkeyCmd(t, fx.valkeyAddr, fx.valkeyPassword, "GET", modelgw.BudgetKey("", tenantA))),
			budgetB: fmt.Sprint(valkeyCmd(t, fx.valkeyAddr, fx.valkeyPassword, "GET", modelgw.BudgetKey("", tenantB))),
			audit:   fx.count(t, `SELECT count(*) FROM audit_events WHERE action = 'agp.model.complete'`),
			links:   fx.count(t, `SELECT count(*) FROM agent_trail_events`),
			ledger:  fx.count(t, `SELECT count(*) FROM agp_sre_cost_events`),
		}
	}
	runLinks := func() int {
		t.Helper()
		return fx.count(t, `SELECT count(*) FROM agent_trail_events l JOIN audit_events e ON e.id = l.audit_event_id AND e.action = 'agp.model.complete'
			WHERE l.tenant_id = $1 AND l.agent_id = $2 AND l.agent_run_id = $3 AND l.agent_version_id = $4`, tenantA, fx.agentID, run, v.id)
	}

	// The owner's session holds agent.manage and the run is running: linked, with its cost.
	if got := fx.call(t, http.MethodPost, path, body("attr-owner", `,"agent_id":"`+fx.agentID+`","agent_run_id":"`+run+`"`), sessionA, csrfA, ""); got.code != http.StatusOK {
		t.Fatalf("owner completion = %d %s", got.code, got.body)
	}
	if runLinks() != 1 || fx.count(t, `SELECT count(*) FROM agp_sre_cost_events WHERE tenant_id = $1 AND agent_id = $2 AND run_id = $3 AND micros = 12`, tenantA, fx.agentID, run) != 1 {
		t.Fatalf("owner completion: run links = %d, or no ledger entry", runLinks())
	}
	// Without ids the route is open to every tenant principal, as before: audited, unlinked.
	before := state()
	for name, got := range map[string]itResp{
		"reviewer, no ids":       fx.call(t, http.MethodPost, path, body("attr-plain-reviewer", ""), sessReviewer, csrfR, ""),
		"other tenant, no ids":   fx.call(t, http.MethodPost, path, body("attr-plain-b", ""), sessB, csrfB, ""),
		"reviewer, null ids":     fx.call(t, http.MethodPost, path, body("attr-null-reviewer", `,"agent_id":null,"agent_run_id":null`), sessReviewer, csrfR, ""),
		"reviewer, only a trace": fx.call(t, http.MethodPost, path, body("attr-trace-reviewer", `,"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736"`), sessReviewer, csrfR, ""),
	} {
		if got.code != http.StatusOK {
			t.Fatalf("%s = %d %s", name, got.code, got.body)
		}
	}
	if after := state(); after.audit != before.audit+4 || after.links != before.links || after.ledger != before.ledger || after.budgetA == before.budgetA || after.budgetB == before.budgetB {
		t.Fatalf("unattributed completions: %+v -> %+v, want 4 audit rows, the budgets debited, no link and no ledger entry", before, after)
	}

	// Refused: each is the 404 of a missing run and leaves nothing behind.
	missing := fx.call(t, http.MethodPost, path, body("attr-missing", `,"agent_run_id":"01900000-0000-7000-8000-0000000fffe1"`), sessionA, csrfA, "")
	if missing.code != http.StatusNotFound {
		t.Fatalf("missing run = %d %s", missing.code, missing.body)
	}
	before = state()
	for _, tc := range []struct{ name, extra, session, csrf string }{
		{"no capability, running run", `,"agent_run_id":"` + run + `"`, sessReviewer, csrfR},
		{"no capability, agent and running run", `,"agent_id":"` + fx.agentID + `","agent_run_id":"` + run + `"`, sessReviewer, csrfR},
		{"no capability, agent alone", `,"agent_id":"` + fx.agentID + `"`, sessReviewer, csrfR},
		{"ended run", `,"agent_run_id":"` + ended + `"`, sessionA, csrfA},
		{"ended run with its agent", `,"agent_id":"` + fx.agentID + `","agent_run_id":"` + ended + `"`, sessionA, csrfA},
		{"ended run, no capability", `,"agent_run_id":"` + ended + `"`, sessReviewer, csrfR},
		{"another tenant's run", `,"agent_run_id":"` + run + `"`, sessB, csrfB},
		{"another tenant's agent and run", `,"agent_id":"` + fx.agentID + `","agent_run_id":"` + run + `"`, sessB, csrfB},
		{"another tenant's agent", `,"agent_id":"` + fx.agentID + `"`, sessB, csrfB},
	} {
		got := fx.call(t, http.MethodPost, path, body("attr-refused", tc.extra), tc.session, tc.csrf, "")
		if got.code != http.StatusNotFound || stripID(got.body) != stripID(missing.body) {
			t.Errorf("%s = %d %s, want the 404 of a missing run %s", tc.name, got.code, got.body, missing.body)
		}
		if after := state(); after != before {
			t.Errorf("%s spent or wrote something: %+v -> %+v", tc.name, before, after)
		}
	}
	if runLinks() != 1 {
		t.Fatalf("run links after the refusals = %d, want 1", runLinks())
	}
	// The run is still open to its owner.
	if got := fx.call(t, http.MethodPost, path, body("attr-owner-2", `,"agent_run_id":"`+run+`"`), sessionA, csrfA, ""); got.code != http.StatusOK || runLinks() != 2 {
		t.Fatalf("owner completion after the refusals = %d %s (run links %d)", got.code, got.body, runLinks())
	}
	if timeline := fx.timeline(t, run); timeline.Totals.ModelCalls != 2 || timeline.Totals.CostMicros != 24 {
		t.Fatalf("timeline totals = %+v, want the owner's two calls only", timeline.Totals)
	}
	if timeline := fx.timeline(t, ended); timeline.Totals.ModelCalls != 0 || timeline.Totals.CostMicros != 0 || len(timeline.Events) != 2 {
		t.Fatalf("ended run's timeline = %+v, want no model call", timeline)
	}
}
