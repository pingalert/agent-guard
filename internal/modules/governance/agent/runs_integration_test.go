//go:build integration

package agent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/modules/governance/sre"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// attached runs, the run list and the run timeline against real Postgres. These
// tests use their own tenants so the shared fixture's other tests never see their rows.
const (
	tenantRuns     = "01999999-0000-7000-8000-000000000011"
	tenantRunList  = "01999999-0000-7000-8000-000000000012"
	tenantTimeline = "01999999-0000-7000-8000-000000000013"
	tenantCap      = "01999999-0000-7000-8000-000000000014"
	tenantOther    = "01999999-0000-7000-8000-000000000019"
	// Second tenants of the list and timeline tests (each test owns every run of its tenants).
	tenantRunListOther  = "01999999-0000-7000-8000-000000000015"
	tenantTimelineOther = "01999999-0000-7000-8000-000000000016"
	decider             = "01999999-0000-7000-8000-0000000000ab"
	// Each test below owns its tenant.
	tenantTotals       = "01999999-0000-7000-8000-00000000001a"
	tenantEndDeleted   = "01999999-0000-7000-8000-00000000001b"
	tenantModelLink    = "01999999-0000-7000-8000-00000000001c"
	tenantModelLinkOth = "01999999-0000-7000-8000-00000000001d"
	bystander          = "01999999-0000-7000-8000-0000000000ac"
	gatewayBundle      = "demo-authz-v1@sha256:612f7c5dcb24612f7c5dcb24612f7c5dcb24612f7c5dcb24612f7c5dcb24612f"
)

// runHandler is the agent handler over the real clock and real ids.
func runHandler(db *sql.DB) http.Handler {
	return NewHandler(NewService(db, WithPack(func(context.Context) bool { return true })))
}

func mustID(t *testing.T) string {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// decodeOK asserts the status and decodes the body.
func decodeOK[T any](t *testing.T, rec *httptest.ResponseRecorder, status int) T {
	t.Helper()
	var out T
	if rec.Code != status {
		t.Fatalf("status = %d, want %d: %s", rec.Code, status, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %s: %v", rec.Body.String(), err)
	}
	return out
}

type seededAgent struct{ agent, version string }

// seedAgent creates an agent with one version through the API.
func seedAgent(t *testing.T, handler http.Handler, tenant, name string) seededAgent {
	t.Helper()
	body := `{"name":"` + name + `","origin":"attached","attachment_mode":"attached","control_mode":"enforce","observation_traces":"required","sponsor_principal_id":"` + principal + `"}`
	agent := decodeOK[Agent](t, call(t, handler, http.MethodPost, "/v1/agents", tenant, "admin", "agent-"+name, "", bytes.NewBufferString(body)), http.StatusCreated)
	version := decodeOK[AgentVersion](t, call(t, handler, http.MethodPost, "/v1/agents/"+string(agent.ID)+"/versions", tenant, "admin", "version-"+name, "",
		bytes.NewBufferString(`{"artifact_digest":"`+digestArtifact+`","config_digest":"`+digestConfig+`"}`)), http.StatusCreated)
	return seededAgent{agent: string(agent.ID), version: string(version.ID)}
}

func startRun(t *testing.T, handler http.Handler, tenant string, a seededAgent, key, purpose string, attached bool) AgentRun {
	t.Helper()
	body := `{"agent_version_id":"` + a.version + `","purpose":"` + purpose + `","environment":"local"`
	if attached {
		body += `,"attached":true`
	}
	return decodeOK[AgentRun](t, call(t, handler, http.MethodPost, "/v1/agents/"+a.agent+"/runs", tenant, "operator", key, "", bytes.NewBufferString(body+"}")), http.StatusCreated)
}

func endRun(t *testing.T, handler http.Handler, tenant, role string, a seededAgent, run, key, state string) *httptest.ResponseRecorder {
	t.Helper()
	return call(t, handler, http.MethodPost, "/v1/agents/"+a.agent+"/runs/"+run+"/end", tenant, role, key, "", bytes.NewBufferString(`{"state":"`+state+`"}`))
}

func countRows(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestAttachedRunStartAndEnd: a run started with "attached": true stays running until it is
// ended; the end is atomic with its audit row and event, idempotent for the same state and a
// conflict for another; a run that is not attached is not ended through the API; and the
// default start is unchanged on the wire.
func TestAttachedRunStartAndEnd(t *testing.T) {
	fx := mustFixture(t)
	handler := runHandler(fx.app)
	a := seedAgent(t, handler, tenantRuns, "attached-agent")

	plainRaw := call(t, handler, http.MethodPost, "/v1/agents/"+a.agent+"/runs", tenantRuns, "operator", "plain-run", "",
		bytes.NewBufferString(`{"agent_version_id":"`+a.version+`","purpose":"support.agent","environment":"local"}`))
	plain := decodeOK[AgentRun](t, plainRaw, http.StatusCreated)
	if strings.Contains(plainRaw.Body.String(), "attached") || plain.Attached || plain.State != RunRunning {
		t.Fatalf("default start changed on the wire: %s", plainRaw.Body.String())
	}
	attachedRaw := call(t, handler, http.MethodPost, "/v1/agents/"+a.agent+"/runs", tenantRuns, "operator", "attached-run", "",
		bytes.NewBufferString(`{"agent_version_id":"`+a.version+`","purpose":"support.agent","environment":"local","attached":true}`))
	attached := decodeOK[AgentRun](t, attachedRaw, http.StatusCreated)
	if !attached.Attached || attached.State != RunRunning || attached.EndedAt != nil || !strings.Contains(attachedRaw.Body.String(), `"attached":true`) {
		t.Fatalf("attached start = %s", attachedRaw.Body.String())
	}
	run := string(attached.ID)
	if got := decodeOK[AgentRun](t, call(t, handler, http.MethodGet, "/v1/agents/"+a.agent+"/runs/"+run, tenantRuns, "agent-owner", "", "", nil), http.StatusOK); !got.Attached || got.State != RunRunning {
		t.Fatalf("attached run read back = %+v", got)
	}
	var payload string
	if err := fx.admin.QueryRow(`SELECT payload_redacted::text FROM audit_events WHERE tenant_id = $1 AND action = 'agp.agent.run.start' ORDER BY sequence DESC LIMIT 1`, tenantRuns).Scan(&payload); err != nil || !strings.Contains(payload, `"attached":"true"`) {
		t.Fatalf("attached start audit payload = %s (%v)", payload, err)
	}

	other := seedAgent(t, handler, tenantRuns, "other-agent")

	// Refusals write nothing: a bad body, a missing key, a wrong role, a run that is not attached.
	before := countRows(t, fx.admin, `SELECT count(*) FROM audit_events WHERE tenant_id = $1`, tenantRuns)
	for name, body := range map[string]string{"unknown state": `{"state":"done"}`, "running is not an end": `{"state":"running"}`, "empty": `{}`,
		"unknown field": `{"state":"succeeded","reason":"x"}`, "not json": `succeeded`, "trailing data": `{"state":"succeeded"}{}`} {
		rec := call(t, handler, http.MethodPost, "/v1/agents/"+a.agent+"/runs/"+run+"/end", tenantRuns, "operator", "end-bad", "", bytes.NewBufferString(body))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s = %d %s", name, rec.Code, rec.Body.String())
		}
	}
	assertError(t, endRun(t, handler, tenantRuns, "operator", a, run, "", "succeeded"), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
	for _, role := range []string{"auditor", "reviewer", "adjudicator", "security-lead"} {
		assertError(t, endRun(t, handler, tenantRuns, role, a, run, "end-role", "succeeded"), 403, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied")
	}
	assertError(t, endRun(t, handler, tenantRuns, "operator", a, string(plain.ID), "end-plain", "succeeded"), 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "run is not attached")
	// Unknown, malformed and other-tenant runs, and a run under another agent, are one 404.
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"unknown run":   endRun(t, handler, tenantRuns, "operator", a, missingID, "end-404", "succeeded"),
		"malformed run": endRun(t, handler, tenantRuns, "operator", a, "run-1", "end-404", "succeeded"),
		"other tenant":  endRun(t, handler, tenantOther, "operator", a, run, "end-404", "succeeded"),
		"other agent":   endRun(t, handler, tenantRuns, "operator", other, run, "end-404", "succeeded"),
	} {
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s = %d %s", name, rec.Code, rec.Body.String())
		}
	}
	// A key that already belongs to another mutation cannot end a running run.
	assertError(t, endRun(t, handler, tenantRuns, "operator", a, run, "attached-run", "succeeded"), 409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict")
	if after := countRows(t, fx.admin, `SELECT count(*) FROM audit_events WHERE tenant_id = $1`, tenantRuns); after != before {
		t.Fatalf("refused ends wrote %d audit rows", after-before)
	}
	if state := decodeOK[AgentRun](t, call(t, handler, http.MethodGet, "/v1/agents/"+a.agent+"/runs/"+run, tenantRuns, "operator", "", "", nil), http.StatusOK).State; state != RunRunning {
		t.Fatalf("run state after refused ends = %s", state)
	}

	endedRaw := endRun(t, handler, tenantRuns, "operator", a, run, "end-1", "succeeded")
	ended := decodeOK[Run](t, endedRaw, http.StatusOK)
	if ended.State != RunSucceeded || ended.EndedAt == nil || ended.EndedAt.Before(ended.StartedAt) || !ended.Attached || string(ended.AgentID) != a.agent ||
		ended.AgentName != "attached-agent" || string(ended.AgentVersionID) != a.version || ended.AgentVersionOrdinal != 1 || ended.Purpose != "support.agent" || ended.Environment != "local" {
		t.Fatalf("ended run = %s", endedRaw.Body.String())
	}
	assertAtomic(t, fx.app, tenantRuns, "agent_runs", run, "agp.agent.run.end", "end-1")
	if n := countRows(t, fx.admin, `SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND idempotency_key = 'end-1' AND event_type = 'agp.agent.run.succeeded' AND aggregate_id = $2`, tenantRuns, run); n != 1 {
		t.Fatalf("run.succeeded events = %d", n)
	}
	// Same state again, with the same key and with a new one: the stored run, nothing written.
	for _, key := range []string{"end-1", "end-2"} {
		again := endRun(t, handler, tenantRuns, "operator", a, run, key, "succeeded")
		if again.Code != http.StatusOK || canonicalJSON(t, again.Body.Bytes()) != canonicalJSON(t, endedRaw.Body.Bytes()) {
			t.Fatalf("replay with %s = %d %s, want %s", key, again.Code, again.Body.String(), endedRaw.Body.String())
		}
	}
	for _, state := range []string{"failed", "cancelled"} {
		assertError(t, endRun(t, handler, tenantRuns, "operator", a, run, "end-3", state), 409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict")
	}
	if n := countRows(t, fx.admin, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'agp.agent.run.end'`, tenantRuns); n != 1 {
		t.Fatalf("run end audit rows = %d, want 1", n)
	}
	// The other two terminal states, each with its own event type.
	for state, event := range map[string]string{"failed": "agp.agent.run.failed", "cancelled": "agp.agent.run.cancelled"} {
		r := startRun(t, handler, tenantRuns, a, "attached-"+state, "support.agent", true)
		got := decodeOK[Run](t, endRun(t, handler, tenantRuns, "agent-owner", a, string(r.ID), "end-"+state, state), http.StatusOK)
		if got.State != state || got.EndedAt == nil {
			t.Fatalf("end %s = %+v", state, got)
		}
		if n := countRows(t, fx.admin, `SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND event_type = $2 AND aggregate_id = $3`, tenantRuns, event, string(r.ID)); n != 1 {
			t.Fatalf("%s events = %d", event, n)
		}
	}
	// The flag is written once: the application role cannot flip it.
	ctx, _ := tenancy.WithTenant(context.Background(), tenantRuns)
	tx, err := fx.app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, `UPDATE agent_runs SET attached = true WHERE id = $1`, string(plain.ID)); err == nil {
		t.Fatal("application role changed agent_runs.attached")
	}
}

// TestRunListFiltersPagingIsolation: GET /v1/agent-runs is newest first, filters by agent and
// state, pages with a cursor, never shows another tenant's runs and needs agent.manage or
// audit.read.
func TestRunListFiltersPagingIsolation(t *testing.T) {
	fx := mustFixture(t)
	handler := runHandler(fx.app)
	first, second := seedAgent(t, handler, tenantRunList, "list-one"), seedAgent(t, handler, tenantRunList, "list-two")
	foreign := seedAgent(t, handler, tenantRunListOther, "list-foreign")
	var order []string // oldest first
	start := func(a seededAgent, key string, attached bool) string {
		id := string(startRun(t, handler, tenantRunList, a, key, "support.agent", attached).ID)
		order = append(order, id)
		time.Sleep(3 * time.Millisecond) // distinct started_at values
		return id
	}
	r1, r2, r3, r4, r5 := start(first, "l1", true), start(second, "l2", true), start(first, "l3", false), start(first, "l4", true), start(second, "l5", true)
	foreignRun := string(startRun(t, handler, tenantRunListOther, foreign, "lf", "support.agent", true).ID)
	decodeOK[Run](t, endRun(t, handler, tenantRunList, "operator", first, r1, "l1-end", "succeeded"), http.StatusOK)
	decodeOK[Run](t, endRun(t, handler, tenantRunList, "operator", second, r2, "l2-end", "failed"), http.StatusOK)

	list := func(tenant, role, query string) RunPage {
		t.Helper()
		rec := call(t, handler, http.MethodGet, "/v1/agent-runs"+query, tenant, role, "", "", nil)
		page := decodeOK[RunPage](t, rec, http.StatusOK)
		if page.Items == nil || !strings.Contains(rec.Body.String(), `"next_cursor":`) {
			t.Fatalf("items null or next_cursor absent: %s", rec.Body.String())
		}
		return page
	}
	ids := func(page RunPage) string {
		out := []string{}
		for _, item := range page.Items {
			out = append(out, string(item.ID))
		}
		return strings.Join(out, ",")
	}
	want := func(runs ...string) string { return strings.Join(runs, ",") }

	all := list(tenantRunList, "operator", "")
	if ids(all) != want(r5, r4, r3, r2, r1) || all.NextCursor != nil {
		t.Fatalf("all = %s next=%v, want newest first %v", ids(all), all.NextCursor, order)
	}
	newest := all.Items[0]
	if string(newest.AgentID) != second.agent || newest.AgentName != "list-two" || string(newest.AgentVersionID) != second.version || newest.AgentVersionOrdinal != 1 ||
		newest.State != RunRunning || newest.EndedAt != nil || !newest.Attached || newest.Purpose != "support.agent" || newest.Environment != "local" {
		t.Fatalf("run shape = %+v", newest)
	}
	if all.Items[2].Attached || all.Items[4].State != RunSucceeded || all.Items[4].EndedAt == nil {
		t.Fatalf("attached or ended fields wrong: %+v", all.Items)
	}
	for query, expected := range map[string]string{
		"?agent_id=" + first.agent:                    want(r4, r3, r1),
		"?agent_id=" + second.agent:                   want(r5, r2),
		"?state=running":                              want(r5, r4, r3),
		"?state=succeeded":                            want(r1),
		"?state=failed":                               want(r2),
		"?state=cancelled":                            "",
		"?agent_id=" + first.agent + "&state=running": want(r4, r3),
		"?agent_id=" + missingID:                      "",
		"?agent_id=" + foreign.agent:                  "",
	} {
		if got := ids(list(tenantRunList, "agent-owner", query)); got != expected {
			t.Errorf("%s = %s, want %s", query, got, expected)
		}
	}
	// Paging: two per page, the cursor is the last run of the page.
	page1 := list(tenantRunList, "auditor", "?limit=2")
	if ids(page1) != want(r5, r4) || page1.NextCursor == nil || *page1.NextCursor != r4 {
		t.Fatalf("page 1 = %s next=%v", ids(page1), page1.NextCursor)
	}
	page2 := list(tenantRunList, "auditor", "?limit=2&cursor="+*page1.NextCursor)
	if ids(page2) != want(r3, r2) || page2.NextCursor == nil {
		t.Fatalf("page 2 = %s next=%v", ids(page2), page2.NextCursor)
	}
	page3 := list(tenantRunList, "auditor", "?limit=2&cursor="+*page2.NextCursor)
	if ids(page3) != want(r1) || page3.NextCursor != nil {
		t.Fatalf("page 3 = %s next=%v", ids(page3), page3.NextCursor)
	}
	if got := ids(list(tenantRunList, "admin", "?agent_id="+first.agent+"&limit=1&cursor="+r4)); got != want(r3) {
		t.Fatalf("filtered page = %s", got)
	}
	// Isolation: the other tenant sees only its own run and cannot page from a foreign cursor.
	if got := ids(list(tenantRunListOther, "operator", "")); got != foreignRun {
		t.Fatalf("other tenant sees %s", got)
	}
	for _, query := range []string{"?limit=0", "?limit=101", "?limit=x", "?state=done", "?state=", "?agent_id=agent-1", "?cursor=run-1", "?cursor=" + missingID,
		"?cursor=" + foreignRun, "?tenant_id=" + tenantRunListOther, "?state=running&state=failed", "?agent_id=" + strings.ToUpper(first.agent)} {
		assertError(t, call(t, handler, http.MethodGet, "/v1/agent-runs"+query, tenantRunList, "operator", "", "", nil), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
	}
	for _, role := range []string{"reviewer", "adjudicator", "security-lead"} {
		assertError(t, call(t, handler, http.MethodGet, "/v1/agent-runs", tenantRunList, role, "", "", nil), 403, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied")
	}
	// A list read is not an audit read: it appends nothing.
	if n := countRows(t, fx.admin, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'audit.read'`, tenantRunList); n != 0 {
		t.Fatalf("list appended %d audit.read rows", n)
	}
	// The runs of a deleted agent stay listed: the history outlives the registry entry.
	deleted := call(t, handler, http.MethodDelete, "/v1/agents/"+second.agent, tenantRunList, "admin", "delete-list-two", "1", nil)
	if deleted.Code != http.StatusNoContent {
		t.Fatalf("delete = %d %s", deleted.Code, deleted.Body.String())
	}
	if got := ids(list(tenantRunList, "auditor", "?agent_id="+second.agent)); got != want(r5, r2) {
		t.Fatalf("runs of a deleted agent = %s", got)
	}
}

// gatewayCall writes one Tool Gateway decision with the gateway's own recorder, as tool-gw does.
func gatewayCall(t *testing.T, db *sql.DB, tenant string, rec toolgw.AuditRecord, executed bool) string {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	rec.RequestID, rec.ActionID = mustID(t), mustID(t)
	rec.TraceID, rec.SpanID, rec.Environment, rec.ToolVersion, rec.PolicyBundle = traceID, spanID, "local", 1, gatewayBundle
	rec.IdempotencyKey, rec.EnvelopeSHA256 = "call-"+rec.ActionID, strings.Repeat("a", 64)
	// The decision row of the same transaction: every caller here is an agent; a
	// call that names no stage was decided by the first gate.
	rec.Decision.PrincipalType = "agent"
	if rec.Decision.Stage == "" {
		rec.Decision.Stage = toolgw.StagePolicy
	}
	recorder := toolgw.PostgresRecorder{DB: db}
	if err = recorder.Record(ctx, rec); err != nil {
		t.Fatalf("record %s/%s: %v", rec.Capability, rec.Reason, err)
	}
	if executed {
		time.Sleep(2 * time.Millisecond)
		done := rec
		done.Outcome, done.Reason, done.OutputSHA256 = "success", "executed", strings.Repeat("b", 64)
		if err = recorder.RecordExecuted(ctx, done); err != nil {
			t.Fatalf("record executed: %v", err)
		}
	}
	time.Sleep(2 * time.Millisecond)
	return rec.ActionID
}

// modelCall writes one model completion with the model gateway's own recorder and the real
// cost ledger, as control-api composes them.
func modelCall(t *testing.T, db *sql.DB, tenant string, link modelgw.Link, cost int64) string {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	requestID := mustID(t)
	recorder := modelgw.PostgresRecorder{DB: db, Cost: sre.Store{DB: db}.RecordCost}
	if err = recorder.Record(ctx, modelgw.CompletionRecord{RequestID: requestID, TraceID: traceID, Model: "mock-echo", Purpose: "support.agent",
		Outcome: modelgw.OutcomeSuccess, Reason: "completed", Usage: modelgw.Usage{InputTokens: cost - 8, OutputTokens: 8}, CostMicros: cost,
		IdempotencyKey: "prompt-" + requestID, Link: link}); err != nil {
		t.Fatalf("record completion: %v", err)
	}
	time.Sleep(2 * time.Millisecond)
	return requestID
}

func insertApproval(t *testing.T, db *sql.DB, tenant, run, capability string, score int, created time.Time, decided, resumed *time.Time, state string) string {
	t.Helper()
	id := mustID(t)
	var deciderID, jti any
	token, resume := "none", "waiting"
	if state == "approved" || state == "denied" {
		deciderID = decider
	}
	if resumed != nil {
		token, resume, jti = "consumed", "resumed", mustID(t)
	}
	if _, err := db.Exec(`INSERT INTO hitl_approval_requests (id, tenant_id, agent_run_id, capability, tool_version, resource_type, resource_id, environment,
		args_ref, args_sha256, risk_score, state, requester_principal_id, decider_principal_id, created_at, expires_at, decided_at, token_state, token_jti,
		resume_state, resumed_at, idempotency_key, request_sha256)
		VALUES ($1,$2,$3,$4,1,'account',$5,'local',$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)`,
		id, tenant, run, capability, mustID(t), "tenants/"+tenant+"/hitl/approvals/"+id+"/invocation.json", strings.Repeat("c", 64), score, state,
		principal, deciderID, created, created.Add(24*time.Hour), decided, token, jti, resume, resumed, "approval-"+id, strings.Repeat("d", 64)); err != nil {
		t.Fatalf("insert approval: %v", err)
	}
	return id
}

func insertKill(t *testing.T, db *sql.DB, tenant, scope, scopeID string, engaged time.Time, reenabled *time.Time) string {
	t.Helper()
	id := mustID(t)
	if _, err := db.Exec(`INSERT INTO kill_records (id, tenant_id, scope, scope_id, reason, actor_principal_id, created_at, idempotency_key, request_sha256)
		VALUES ($1,$2,$3,$4,'operator note: customer escalation 4411',$5,$6,$7,$8)`, id, tenant, scope, scopeID, principal, engaged, "kill-"+id, strings.Repeat("e", 64)); err != nil {
		t.Fatalf("insert kill: %v", err)
	}
	if reenabled != nil {
		if _, err := db.Exec(`UPDATE kill_records SET ack_at = $2, ack_principal_id = $3, reenabled_at = $4, reenable_principal_id = $3,
			reenable_request_sha256 = $5, recovery_audit_event_id = $6 WHERE id = $1`, id, engaged, principal, *reenabled, strings.Repeat("f", 64), mustID(t)); err != nil {
			t.Fatalf("re-enable kill: %v", err)
		}
	}
	return id
}

// contractKeys are the timeline event fields the UI was built against: every one is present
// in every event, null when absent.
var contractKeys = []string{"id", "at", "kind", "outcome", "reason", "capability", "tool_version", "model", "policy_bundle", "cost_micros",
	"risk_score", "approval_id", "kill_id", "action_id", "request_id", "trace_id", "audit_event_id"}

// TestRunTimeline: a run with an allowed call, a denied call, a model call, a held call with
// its approval, a kill and its re-enable reads back as one ordered timeline with exact totals,
// built from the rows the two gateways' own recorders wrote; rows of another run, of another
// agent claiming this run, and kills out of scope or out of the window are not in it; another
// tenant's run is the same 404 as a missing one; and the read is itself audited.
func TestRunTimeline(t *testing.T) {
	fx := mustFixture(t)
	handler := runHandler(fx.app)
	a, other := seedAgent(t, handler, tenantTimeline, "support-copilot"), seedAgent(t, handler, tenantTimeline, "other-copilot")
	// A kill engaged before the run and re-enabled during it shows only its re-enable; one
	// engaged and re-enabled before the run shows nothing.
	early := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	earlyBack := early.Add(time.Minute)
	insertKill(t, fx.admin, tenantTimeline, "agent", a.agent, early.Add(-time.Hour), &earlyBack)

	run := startRun(t, handler, tenantTimeline, a, "timeline-run", "support.agent", true)
	second := startRun(t, handler, tenantTimeline, a, "timeline-run-2", "support.agent", true)
	time.Sleep(2 * time.Millisecond)
	link := func(runID string) toolgw.AuditRecord {
		return toolgw.AuditRecord{PrincipalID: a.agent, AgentID: a.agent, AgentRunID: runID, AgentVersionID: a.version}
	}
	call1 := link(string(run.ID))
	call1.Capability, call1.Outcome, call1.Reason = "kb.search", "allowed", "policy_allow"
	// The risk gate ran for this call and scored it 12 (allow band); the policy deny below was
	// decided before the risk gate, so its decision row has no score.
	allowScore := 12
	call1.Decision = toolgw.DecisionFacts{RiskScore: &allowScore, RiskDecision: "allow"}
	allowedAction := gatewayCall(t, fx.app, tenantTimeline, call1, true)
	call2 := link(string(run.ID))
	call2.Capability, call2.Outcome, call2.Reason = "crm.export", "denied", "policy_risk_high"
	deniedAction := gatewayCall(t, fx.app, tenantTimeline, call2, false)
	const cost = 31
	modelRequest := modelCall(t, fx.app, tenantTimeline, modelgw.Link{AgentID: a.agent, AgentRunID: string(run.ID), AgentVersionID: a.version}, cost)
	call3 := link(string(run.ID))
	call3.Capability, call3.Outcome, call3.Reason = "billing.lookup", "denied", "hitl_required"
	holdScore := 79
	call3.Decision = toolgw.DecisionFacts{Stage: toolgw.StageRisk, RiskScore: &holdScore, RiskDecision: "approve"}
	gatewayCall(t, fx.app, tenantTimeline, call3, false)

	requested := time.Now().UTC().Truncate(time.Microsecond)
	decided, resumed := requested.Add(2*time.Millisecond), requested.Add(4*time.Millisecond)
	approval := insertApproval(t, fx.admin, tenantTimeline, string(run.ID), "billing.lookup", 79, requested, &decided, &resumed, "approved")
	time.Sleep(8 * time.Millisecond)
	// The reused early kill: re-enabled now, inside the run.
	lateBack := time.Now().UTC().Truncate(time.Microsecond)
	reenabledOnly := insertKill(t, fx.admin, tenantTimeline, "purpose", "support.agent", early, &lateBack)
	time.Sleep(2 * time.Millisecond)
	engaged := time.Now().UTC().Truncate(time.Microsecond)
	back := engaged.Add(150 * time.Millisecond)
	kill := insertKill(t, fx.admin, tenantTimeline, "agent", a.agent, engaged, &back)
	time.Sleep(2 * time.Millisecond)
	call4 := link(string(run.ID))
	call4.Capability, call4.Outcome, call4.Reason = "kb.search", "denied", "kill_switch"
	gatewayCall(t, fx.app, tenantTimeline, call4, false)
	if wait := time.Until(back.Add(10 * time.Millisecond)); wait > 0 {
		time.Sleep(wait) // the run ends after the re-enable
	}

	// Not part of this run: the second run's call and approval, another agent naming this run,
	// a call with no run, a retry row of this run, and kills out of scope.
	foreignRun := link(string(second.ID))
	foreignRun.Capability, foreignRun.Outcome, foreignRun.Reason = "kb.search", "denied", "policy_unmatched"
	gatewayCall(t, fx.app, tenantTimeline, foreignRun, false)
	impostor := toolgw.AuditRecord{PrincipalID: other.agent, AgentID: other.agent, AgentRunID: string(run.ID), Capability: "kb.search", Outcome: "denied", Reason: "policy_unmatched"}
	gatewayCall(t, fx.app, tenantTimeline, impostor, false)
	unlinked := toolgw.AuditRecord{PrincipalID: a.agent, AgentID: a.agent, Capability: "kb.search", Outcome: "denied", Reason: "policy_unmatched"}
	gatewayCall(t, fx.app, tenantTimeline, unlinked, false)
	modelCall(t, fx.app, tenantTimeline, modelgw.Link{AgentID: a.agent, AgentRunID: string(second.ID), AgentVersionID: a.version}, 500)
	insertApproval(t, fx.admin, tenantTimeline, string(second.ID), "billing.lookup", 79, requested, nil, nil, "pending")
	insertKill(t, fx.admin, tenantTimeline, "agent", other.agent, engaged, nil)
	insertKill(t, fx.admin, tenantTimeline, "purpose", "billing.agent", engaged, nil)
	insertKill(t, fx.admin, tenantTimeline, "tool", "kb.search", engaged, nil)

	endedRun := decodeOK[Run](t, endRun(t, handler, tenantTimeline, "operator", a, string(run.ID), "timeline-end", "succeeded"), http.StatusOK)
	// After the end: a late call still belongs to the run; a kill after the end does not.
	late := link(string(run.ID))
	late.Capability, late.Outcome, late.Reason = "kb.search", "denied", "observe_gate"
	gatewayCall(t, fx.app, tenantTimeline, late, false)
	insertKill(t, fx.admin, tenantTimeline, "agent_version", a.version, time.Now().UTC().Add(time.Second), nil)

	auditBefore := countRows(t, fx.admin, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'audit.read' AND resource = 'agent_run_timeline'`, tenantTimeline)
	rec := call(t, handler, http.MethodGet, "/v1/agent-runs/"+string(run.ID)+"/timeline", tenantTimeline, "auditor", "", "", nil)
	timeline := decodeOK[Timeline](t, rec, http.StatusOK)

	type row struct{ kind, outcome, reason, capability string }
	var got []row
	deref := func(s *string) string {
		if s == nil {
			return "<null>"
		}
		return *s
	}
	for _, e := range timeline.Events {
		got = append(got, row{e.Kind, deref(e.Outcome), deref(e.Reason), deref(e.Capability)})
	}
	want := []row{
		{"run.started", "<null>", "<null>", "<null>"},
		{"tool.invoke", "allowed", "policy_allow", "kb.search"},
		{"tool.execute", "success", "executed", "kb.search"},
		{"tool.invoke", "denied", "policy_risk_high", "crm.export"},
		{"model.complete", "success", "completed", "<null>"},
		{"tool.invoke", "denied", "hitl_required", "billing.lookup"},
		{"approval.requested", "pending", "<null>", "billing.lookup"},
		{"approval.decided", "approved", "<null>", "billing.lookup"},
		{"approval.resumed", "resumed", "<null>", "billing.lookup"},
		{"kill.reenabled", "reenabled", "purpose", "<null>"},
		{"kill.engaged", "engaged", "agent", "<null>"},
		{"tool.invoke", "denied", "kill_switch", "kb.search"},
		{"kill.reenabled", "reenabled", "agent", "<null>"},
		{"run.ended", "<null>", "succeeded", "<null>"},
		{"tool.invoke", "denied", "observe_gate", "kb.search"},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("timeline =\n%v\nwant\n%v", got, want)
	}
	for i := 1; i < len(timeline.Events); i++ {
		if timeline.Events[i].At.Before(timeline.Events[i-1].At) {
			t.Fatalf("events out of order at %d: %v before %v", i, timeline.Events[i].At, timeline.Events[i-1].At)
		}
	}
	if timeline.Totals != (TimelineTotals{ToolCalls: 5, Allowed: 1, Denied: 4, Approvals: 1, ModelCalls: 1, CostMicros: cost}) || timeline.Truncated {
		t.Fatalf("totals = %+v truncated=%t", timeline.Totals, timeline.Truncated)
	}
	gotRun, _ := json.Marshal(timeline.Run)
	wantRun, _ := json.Marshal(endedRun)
	if string(gotRun) != string(wantRun) || timeline.Run.State != RunSucceeded || !timeline.Run.Attached || timeline.Run.AgentName != "support-copilot" {
		t.Fatalf("run = %s, want %s", gotRun, wantRun)
	}

	// Field by field: what each kind carries.
	seen := map[string]bool{}
	for _, e := range timeline.Events {
		if e.ID == "" || seen[e.ID] {
			t.Fatalf("event id %q is empty or repeated", e.ID)
		}
		seen[e.ID] = true
	}
	allowed, executed, denied, model := timeline.Events[1], timeline.Events[2], timeline.Events[3], timeline.Events[4]
	if deref(allowed.ActionID) != allowedAction || deref(executed.ActionID) != allowedAction || deref(denied.ActionID) != deniedAction {
		t.Fatalf("action ids = %s %s %s", deref(allowed.ActionID), deref(executed.ActionID), deref(denied.ActionID))
	}
	for _, e := range []TimelineEvent{allowed, executed, denied} {
		if deref(e.PolicyBundle) != gatewayBundle || e.ToolVersion == nil || *e.ToolVersion != 1 || deref(e.TraceID) != traceID || !types.Valid(types.AgentRunID(deref(e.RequestID))) ||
			deref(e.AuditEventID) != e.ID || e.Model != nil || e.CostMicros != nil || e.ApprovalID != nil || e.KillID != nil {
			t.Fatalf("tool event = %+v", e)
		}
	}
	// a tool.invoke event carries the score the risk gate computed for that decision,
	// read from its decision row; a decision taken before the risk gate, the tool.execute row
	// (it has no decision row) and a model call carry none.
	held := timeline.Events[5]
	if allowed.RiskScore == nil || *allowed.RiskScore != allowScore || held.RiskScore == nil || *held.RiskScore != holdScore ||
		denied.RiskScore != nil || executed.RiskScore != nil || model.RiskScore != nil || timeline.Events[11].RiskScore != nil {
		t.Fatalf("risk scores: allowed %v, held %v, denied %v, executed %v, model %v, killed %v", allowed.RiskScore, held.RiskScore, denied.RiskScore,
			executed.RiskScore, model.RiskScore, timeline.Events[11].RiskScore)
	}
	if deref(model.Model) != "mock-echo" || model.CostMicros == nil || *model.CostMicros != cost || deref(model.RequestID) != modelRequest || deref(model.TraceID) != traceID ||
		deref(model.AuditEventID) != model.ID || model.Capability != nil || model.ToolVersion != nil || model.PolicyBundle != nil || model.ActionID != nil {
		t.Fatalf("model event = %+v", model)
	}
	for _, e := range timeline.Events[6:9] {
		if deref(e.ApprovalID) != approval || e.RiskScore == nil || *e.RiskScore != 79 || e.ToolVersion == nil || *e.ToolVersion != 1 || e.AuditEventID != nil || e.ActionID != nil ||
			e.ID != e.Kind+":"+approval {
			t.Fatalf("approval event = %+v", e)
		}
	}
	if !timeline.Events[6].At.Equal(requested) || !timeline.Events[7].At.Equal(decided) || !timeline.Events[8].At.Equal(resumed) {
		t.Fatalf("approval times = %v %v %v", timeline.Events[6].At, timeline.Events[7].At, timeline.Events[8].At)
	}
	if deref(timeline.Events[9].KillID) != reenabledOnly || deref(timeline.Events[10].KillID) != kill || deref(timeline.Events[12].KillID) != kill ||
		!timeline.Events[10].At.Equal(engaged) || !timeline.Events[12].At.Equal(back) || timeline.Events[10].ID != "kill.engaged:"+kill {
		t.Fatalf("kill events = %+v %+v %+v", timeline.Events[9], timeline.Events[10], timeline.Events[12])
	}
	if timeline.Events[0].ID != "run.started:"+string(run.ID) || !timeline.Events[0].At.Equal(endedRun.StartedAt) || !timeline.Events[13].At.Equal(*endedRun.EndedAt) {
		t.Fatalf("run events = %+v %+v", timeline.Events[0], timeline.Events[13])
	}

	// The wire contract: every field of every event is present (null when absent), arrays are
	// arrays, times are RFC 3339 UTC, and nothing an operator typed or any principal leaks.
	var wire struct {
		Run       map[string]any   `json:"run"`
		Events    []map[string]any `json:"events"`
		Totals    map[string]any   `json:"totals"`
		Truncated *bool            `json:"truncated"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &wire); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"id", "agent_id", "agent_name", "agent_version_id", "agent_version_ordinal", "purpose", "environment", "state", "started_at", "ended_at", "attached"} {
		if _, ok := wire.Run[key]; !ok {
			t.Errorf("run lacks %q", key)
		}
	}
	for _, key := range []string{"tool_calls", "allowed", "denied", "approvals", "model_calls", "cost_micros"} {
		if _, ok := wire.Totals[key]; !ok {
			t.Errorf("totals lack %q", key)
		}
	}
	if wire.Truncated == nil {
		t.Error("truncated absent")
	}
	for i, e := range wire.Events {
		for _, key := range contractKeys {
			if _, ok := e[key]; !ok {
				t.Errorf("event %d (%v) lacks %q", i, e["kind"], key)
			}
		}
		at, _ := e["at"].(string)
		if parsed, err := time.Parse(time.RFC3339Nano, at); err != nil || !strings.HasSuffix(at, "Z") || parsed.Location() != time.UTC {
			t.Errorf("event %d at = %q", i, at)
		}
	}
	for _, leaked := range []string{"operator note", principal, decider, tenantTimeline} {
		if strings.Contains(rec.Body.String(), leaked) {
			t.Errorf("timeline leaks %q", leaked)
		}
	}
	// The ledger holds the same cost, keyed by the run.
	if total, err := (sre.Store{DB: fx.app}).TotalByRunID(context.Background(), fx.app, tenantTimeline, string(run.ID)); err != nil || total != cost {
		t.Fatalf("ledger total = %d (%v), want %d", total, err, cost)
	}

	// The read is audited once per read, in the caller's tenant.
	if n := countRows(t, fx.admin, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'audit.read' AND resource = 'agent_run_timeline' AND outcome = 'allowed'`, tenantTimeline); n != auditBefore+1 {
		t.Fatalf("audit.read rows = %d, want %d", n, auditBefore+1)
	}

	// A running run: no run.ended, kills are in the window up to now, events is never null.
	runningRaw := call(t, handler, http.MethodGet, "/v1/agent-runs/"+string(second.ID)+"/timeline", tenantTimeline, "operator", "", "", nil)
	running := decodeOK[Timeline](t, runningRaw, http.StatusOK)
	kinds := []string{}
	for _, e := range running.Events {
		kinds = append(kinds, e.Kind)
	}
	if running.Run.State != RunRunning || running.Run.EndedAt != nil || kinds[0] != KindRunStarted || strings.Contains(strings.Join(kinds, ","), KindRunEnded) ||
		running.Totals.ToolCalls != 1 || running.Totals.ModelCalls != 1 || running.Totals.CostMicros != 500 || running.Totals.Approvals != 1 {
		t.Fatalf("running timeline = %v totals %+v", kinds, running.Totals)
	}
	// Another tenant's own run: nothing recorded, and its tenant-wide kill is in scope.
	empty := startRun(t, handler, tenantTimelineOther, seedAgent(t, handler, tenantTimelineOther, "timeline-foreign"), "timeline-empty", "support.agent", true)
	emptyRaw := call(t, handler, http.MethodGet, "/v1/agent-runs/"+string(empty.ID)+"/timeline", tenantTimelineOther, "admin", "", "", nil)
	if got := decodeOK[Timeline](t, emptyRaw, http.StatusOK); len(got.Events) != 1 || got.Events[0].Kind != KindRunStarted || got.Totals != (TimelineTotals{}) ||
		!strings.Contains(emptyRaw.Body.String(), `"events":[{`) {
		t.Fatalf("empty run = %s", emptyRaw.Body.String())
	}
	time.Sleep(2 * time.Millisecond)
	tenantKill := insertKill(t, fx.admin, tenantTimelineOther, "tenant", tenantTimelineOther, time.Now().UTC().Truncate(time.Microsecond), nil)
	time.Sleep(2 * time.Millisecond)
	emptyRaw = call(t, handler, http.MethodGet, "/v1/agent-runs/"+string(empty.ID)+"/timeline", tenantTimelineOther, "admin", "", "", nil)
	if got := decodeOK[Timeline](t, emptyRaw, http.StatusOK); len(got.Events) != 2 || got.Events[1].Kind != KindKillEngaged || deref(got.Events[1].Reason) != "tenant" ||
		deref(got.Events[1].KillID) != tenantKill {
		t.Fatalf("tenant kill in the other tenant's run = %s", emptyRaw.Body.String())
	}

	// Isolation and refusals: another tenant's run is the 404 of a missing one; nothing is appended.
	refusedBefore := countRows(t, fx.admin, `SELECT count(*) FROM audit_events WHERE action = 'audit.read' AND resource = 'agent_run_timeline'`)
	foreign := call(t, handler, http.MethodGet, "/v1/agent-runs/"+string(run.ID)+"/timeline", tenantTimelineOther, "admin", "", "", nil)
	missing := call(t, handler, http.MethodGet, "/v1/agent-runs/"+missingID+"/timeline", tenantTimeline, "admin", "", "", nil)
	assertError(t, foreign, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	assertError(t, missing, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	if foreign.Body.String() != missing.Body.String() || strings.Contains(foreign.Body.String(), "support-copilot") {
		t.Fatalf("foreign and missing differ or disclose: %s vs %s", foreign.Body.String(), missing.Body.String())
	}
	assertError(t, call(t, handler, http.MethodGet, "/v1/agent-runs/run-1/timeline", tenantTimeline, "admin", "", "", nil), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	assertError(t, call(t, handler, http.MethodGet, "/v1/agent-runs/"+string(run.ID)+"/timeline?limit=5", tenantTimeline, "admin", "", "", nil), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
	for _, role := range []string{"reviewer", "adjudicator", "security-lead"} {
		assertError(t, call(t, handler, http.MethodGet, "/v1/agent-runs/"+string(run.ID)+"/timeline", tenantTimeline, role, "", "", nil), 403, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied")
	}
	if n := countRows(t, fx.admin, `SELECT count(*) FROM audit_events WHERE action = 'audit.read' AND resource = 'agent_run_timeline'`); n != refusedBefore {
		t.Fatalf("refused reads appended %d audit rows", n-refusedBefore)
	}
}

// TestRunTimelineTruncates: more events than MaxTimelineEvents are cut to the earliest
// MaxTimelineEvents and flagged, while the totals still count every recorded call.
func TestRunTimelineTruncates(t *testing.T) {
	fx := mustFixture(t)
	handler := runHandler(fx.app)
	a := seedAgent(t, handler, tenantCap, "busy-agent")
	run := startRun(t, handler, tenantCap, a, "cap-run", "support.agent", true)
	ctx, err := tenancy.WithTenant(context.Background(), tenantCap)
	if err != nil {
		t.Fatal(err)
	}
	recorder := toolgw.PostgresRecorder{DB: fx.app}
	const calls = MaxTimelineEvents + 5
	for i := 0; i < calls; i++ {
		if err = recorder.Record(ctx, toolgw.AuditRecord{RequestID: mustID(t), ActionID: mustID(t), PrincipalID: a.agent, TraceID: traceID, SpanID: spanID,
			IdempotencyKey: fmt.Sprintf("cap-%d", i), Capability: "kb.search", ToolVersion: 1, Environment: "local", DryRun: true, Outcome: "denied",
			Reason: "policy_unmatched", PolicyBundle: gatewayBundle, EnvelopeSHA256: strings.Repeat("a", 64), AgentID: a.agent, AgentRunID: string(run.ID),
			Decision: toolgw.DecisionFacts{Stage: toolgw.StagePolicy, PrincipalType: "agent"}}); err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
	}
	timeline := decodeOK[Timeline](t, call(t, handler, http.MethodGet, "/v1/agent-runs/"+string(run.ID)+"/timeline", tenantCap, "operator", "", "", nil), http.StatusOK)
	if !timeline.Truncated || len(timeline.Events) != MaxTimelineEvents || timeline.Events[0].Kind != KindRunStarted ||
		timeline.Totals.ToolCalls != calls || timeline.Totals.Denied != calls || timeline.Totals.Allowed != 0 {
		t.Fatalf("truncated=%t events=%d first=%s totals=%+v", timeline.Truncated, len(timeline.Events), timeline.Events[0].Kind, timeline.Totals)
	}
}

// TestRunTimelineCountsCallsNotRows (review F2): totals.tool_calls is the number of calls the
// gateway decided, not the number of agp.tool.invoke rows. An allowed call whose executor
// failed has two invoke rows (allowed, then failed) and a flagged call has two (flagged, then
// its decision); each is one call. Every row is still an event of the timeline.
func TestRunTimelineCountsCallsNotRows(t *testing.T) {
	fx := mustFixture(t)
	handler := runHandler(fx.app)
	a := seedAgent(t, handler, tenantTotals, "counted-agent")
	run := startRun(t, handler, tenantTotals, a, "totals-run", "support.agent", true)
	ctx, err := tenancy.WithTenant(context.Background(), tenantTotals)
	if err != nil {
		t.Fatal(err)
	}
	recorder := toolgw.PostgresRecorder{DB: fx.app}
	// newCall is one tool call of the run; row writes one invoke row of it, as the gateway does.
	newCall := func(capability string) toolgw.AuditRecord {
		action := mustID(t)
		return toolgw.AuditRecord{RequestID: mustID(t), ActionID: action, PrincipalID: a.agent, TraceID: traceID, SpanID: spanID, IdempotencyKey: "call-" + action,
			Capability: capability, ToolVersion: 1, Environment: "local", PolicyBundle: gatewayBundle, EnvelopeSHA256: strings.Repeat("a", 64),
			AgentID: a.agent, AgentRunID: string(run.ID), AgentVersionID: a.version,
			Decision: toolgw.DecisionFacts{Stage: toolgw.StagePolicy, PrincipalType: "agent"}}
	}
	row := func(rec toolgw.AuditRecord, outcome, reason string) {
		t.Helper()
		rec.Outcome, rec.Reason = outcome, reason
		if err := recorder.Record(ctx, rec); err != nil {
			t.Fatalf("record %s/%s: %v", outcome, reason, err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	// 1. Allowed and executed: an invoke row and an execute row.
	executed := newCall("kb.search")
	row(executed, "allowed", "policy_allow")
	done := executed
	done.Outcome, done.Reason, done.OutputSHA256 = "success", "executed", strings.Repeat("b", 64)
	if err = recorder.RecordExecuted(ctx, done); err != nil {
		t.Fatalf("record executed: %v", err)
	}
	time.Sleep(2 * time.Millisecond)
	// 2. Allowed, then its executor failed: two invoke rows, no execute row.
	broken := newCall("billing.lookup")
	row(broken, "allowed", "policy_allow")
	row(broken, "failed", "executor_error")
	// 3. Flagged before its decision, then denied: two invoke rows.
	refused := newCall("crm.export")
	row(refused, "flagged", "orphan_sponsor")
	row(refused, "denied", "policy_risk_high")

	if n := countRows(t, fx.admin, `SELECT count(*) FROM agent_trail_events t JOIN audit_events e ON e.id = t.audit_event_id
		WHERE t.tenant_id = $1 AND t.agent_run_id = $2 AND e.action = 'agp.tool.invoke'`, tenantTotals, string(run.ID)); n != 5 {
		t.Fatalf("linked invoke rows = %d, want 5 (the fixture must have more rows than calls)", n)
	}
	timeline := decodeOK[Timeline](t, call(t, handler, http.MethodGet, "/v1/agent-runs/"+string(run.ID)+"/timeline", tenantTotals, "operator", "", "", nil), http.StatusOK)
	if timeline.Totals != (TimelineTotals{ToolCalls: 3, Allowed: 2, Denied: 1}) {
		t.Fatalf("totals = %+v, want 3 calls (2 allowed, 1 denied)", timeline.Totals)
	}
	var got []string
	for _, e := range timeline.Events {
		outcome := "<null>"
		if e.Outcome != nil {
			outcome = *e.Outcome
		}
		got = append(got, e.Kind+"/"+outcome)
	}
	want := []string{"run.started/<null>", "tool.invoke/allowed", "tool.execute/success", "tool.invoke/allowed", "tool.invoke/failed", "tool.invoke/flagged", "tool.invoke/denied"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
}

// TestEndRunOfDeletedAgent (review F4): an attached run is ended by the API or never, so the
// end works after its agent was soft-deleted. The capability, the idempotency key, the tenant
// and the agent of the path are still checked.
func TestEndRunOfDeletedAgent(t *testing.T) {
	fx := mustFixture(t)
	handler := runHandler(fx.app)
	a, other := seedAgent(t, handler, tenantEndDeleted, "retired-agent"), seedAgent(t, handler, tenantEndDeleted, "live-agent")
	run := string(startRun(t, handler, tenantEndDeleted, a, "retired-run", "support.agent", true).ID)
	plain := string(startRun(t, handler, tenantEndDeleted, a, "retired-plain", "support.agent", false).ID)
	if deleted := call(t, handler, http.MethodDelete, "/v1/agents/"+a.agent, tenantEndDeleted, "admin", "delete-retired", "1", nil); deleted.Code != http.StatusNoContent {
		t.Fatalf("delete = %d %s", deleted.Code, deleted.Body.String())
	}
	// The agent is gone from the registry: its own run read is the 404 it always was.
	assertError(t, call(t, handler, http.MethodGet, "/v1/agents/"+a.agent+"/runs/"+run, tenantEndDeleted, "operator", "", "", nil), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")

	before := countRows(t, fx.admin, `SELECT count(*) FROM audit_events WHERE tenant_id = $1`, tenantEndDeleted)
	for _, role := range []string{"auditor", "reviewer", "adjudicator", "security-lead"} {
		assertError(t, endRun(t, handler, tenantEndDeleted, role, a, run, "retired-end-role", "succeeded"), 403, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied")
	}
	assertError(t, endRun(t, handler, tenantEndDeleted, "operator", a, run, "", "succeeded"), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"other tenant":    endRun(t, handler, tenantOther, "operator", a, run, "retired-end-404", "succeeded"),
		"other agent":     endRun(t, handler, tenantEndDeleted, "operator", other, run, "retired-end-404", "succeeded"),
		"unknown agent":   endRun(t, handler, tenantEndDeleted, "operator", seededAgent{agent: missingID}, run, "retired-end-404", "succeeded"),
		"malformed agent": endRun(t, handler, tenantEndDeleted, "operator", seededAgent{agent: "agent-1"}, run, "retired-end-404", "succeeded"),
		"unknown run":     endRun(t, handler, tenantEndDeleted, "operator", a, missingID, "retired-end-404", "succeeded"),
	} {
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s = %d %s", name, rec.Code, rec.Body.String())
		}
	}
	// A run that is not attached is still not ended through the API.
	assertError(t, endRun(t, handler, tenantEndDeleted, "operator", a, plain, "retired-end-plain", "succeeded"), 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "run is not attached")
	if after := countRows(t, fx.admin, `SELECT count(*) FROM audit_events WHERE tenant_id = $1`, tenantEndDeleted); after != before {
		t.Fatalf("refused ends wrote %d audit rows", after-before)
	}

	endedRaw := endRun(t, handler, tenantEndDeleted, "operator", a, run, "retired-end", "cancelled")
	ended := decodeOK[Run](t, endedRaw, http.StatusOK)
	if ended.State != RunCancelled || ended.EndedAt == nil || !ended.Attached || string(ended.AgentID) != a.agent || ended.AgentName != "retired-agent" {
		t.Fatalf("ended run of a deleted agent = %s", endedRaw.Body.String())
	}
	assertAtomic(t, fx.app, tenantEndDeleted, "agent_runs", run, "agp.agent.run.end", "retired-end")
	if n := countRows(t, fx.admin, `SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND event_type = 'agp.agent.run.cancelled' AND aggregate_id = $2`, tenantEndDeleted, run); n != 1 {
		t.Fatalf("run.cancelled events = %d", n)
	}
	if again := endRun(t, handler, tenantEndDeleted, "operator", a, run, "retired-end-again", "cancelled"); again.Code != http.StatusOK ||
		canonicalJSON(t, again.Body.Bytes()) != canonicalJSON(t, endedRaw.Body.Bytes()) {
		t.Fatalf("replayed end = %d %s", again.Code, again.Body.String())
	}
	assertError(t, endRun(t, handler, tenantEndDeleted, "operator", a, run, "retired-end-other", "succeeded"), 409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict")
	// It left the running list and reads back ended.
	running := decodeOK[RunPage](t, call(t, handler, http.MethodGet, "/v1/agent-runs?state=running&agent_id="+a.agent, tenantEndDeleted, "auditor", "", "", nil), http.StatusOK)
	if len(running.Items) != 1 || string(running.Items[0].ID) != plain {
		t.Fatalf("running runs of the deleted agent = %+v, want only the run that is not attached", running.Items)
	}
	timeline := decodeOK[Timeline](t, call(t, handler, http.MethodGet, "/v1/agent-runs/"+run+"/timeline", tenantEndDeleted, "auditor", "", "", nil), http.StatusOK)
	if timeline.Run.State != RunCancelled || len(timeline.Events) != 2 || timeline.Events[1].Kind != KindRunEnded {
		t.Fatalf("timeline of the ended run = %+v", timeline)
	}
}

// TestModelCallAttribution (review F1): the model gateway's recorder attributes a completion
// to a run only when the run is a running run of the caller's tenant and the verified caller
// is the run's agent or holds agent.manage; an agent named without a run needs the same
// caller. Every refusal is the one ErrNotFound of a missing run.
func TestModelCallAttribution(t *testing.T) {
	fx := mustFixture(t)
	handler := runHandler(fx.app)
	a, other := seedAgent(t, handler, tenantModelLink, "linked-agent"), seedAgent(t, handler, tenantModelLink, "other-agent")
	foreign := seedAgent(t, handler, tenantModelLinkOth, "foreign-agent")
	run := string(startRun(t, handler, tenantModelLink, a, "link-run", "support.agent", true).ID)
	ended := string(startRun(t, handler, tenantModelLink, a, "link-ended", "support.agent", true).ID)
	decodeOK[Run](t, endRun(t, handler, tenantModelLink, "operator", a, ended, "link-ended-end", "succeeded"), http.StatusOK)
	foreignRun := string(startRun(t, handler, tenantModelLinkOth, foreign, "link-foreign", "support.agent", true).ID)

	recorder := modelgw.PostgresRecorder{DB: fx.app}
	as := func(tenant, role, who string) context.Context {
		ctx, err := tenancy.WithTenant(context.Background(), tenant)
		if err != nil {
			t.Fatal(err)
		}
		if role == "" {
			return ctx
		}
		return audit.WithVerifiedIdentity(ctx, role, who)
	}
	linked := modelgw.Link{AgentID: a.agent, AgentRunID: run, AgentVersionID: a.version}
	for _, tc := range []struct {
		name       string
		ctx        context.Context
		agent, run string
		want       modelgw.Link
	}{
		{"operator, run", as(tenantModelLink, "operator", bystander), "", run, linked},
		{"agent-owner, agent and run", as(tenantModelLink, "agent-owner", bystander), a.agent, run, linked},
		{"admin, agent", as(tenantModelLink, "admin", bystander), a.agent, "", modelgw.Link{AgentID: a.agent}},
		{"the agent itself without the capability, run", as(tenantModelLink, "reviewer", a.agent), "", run, linked},
		{"the agent itself without the capability, agent and run", as(tenantModelLink, "auditor", a.agent), a.agent, run, linked},
		{"the agent itself without the capability, agent", as(tenantModelLink, "reviewer", a.agent), a.agent, "", modelgw.Link{AgentID: a.agent}},
		{"no ids, no identity", as(tenantModelLink, "", ""), "", "", modelgw.Link{}},
		{"no ids, reviewer", as(tenantModelLink, "reviewer", bystander), "", "", modelgw.Link{}},
	} {
		if got, err := recorder.Resolve(tc.ctx, tc.agent, tc.run); err != nil || got != tc.want {
			t.Errorf("%s = %+v %v, want %+v", tc.name, got, err, tc.want)
		}
	}
	for _, tc := range []struct {
		name       string
		ctx        context.Context
		agent, run string
	}{
		{"reviewer, run", as(tenantModelLink, "reviewer", bystander), "", run},
		{"auditor, agent and run", as(tenantModelLink, "auditor", bystander), a.agent, run},
		{"reviewer, agent", as(tenantModelLink, "reviewer", bystander), a.agent, ""},
		{"security-lead, run", as(tenantModelLink, "security-lead", bystander), "", run},
		{"another agent, run", as(tenantModelLink, "reviewer", other.agent), "", run},
		{"another agent naming itself, run", as(tenantModelLink, "reviewer", other.agent), other.agent, run},
		{"another agent, agent", as(tenantModelLink, "reviewer", other.agent), a.agent, ""},
		{"no identity, run", as(tenantModelLink, "", ""), "", run},
		{"no identity, agent", as(tenantModelLink, "", ""), a.agent, ""},
		{"operator, ended run", as(tenantModelLink, "operator", bystander), "", ended},
		{"operator, agent and ended run", as(tenantModelLink, "operator", bystander), a.agent, ended},
		{"the agent itself, ended run", as(tenantModelLink, "reviewer", a.agent), "", ended},
		{"operator, run of another agent", as(tenantModelLink, "operator", bystander), other.agent, run},
		{"operator, missing run", as(tenantModelLink, "operator", bystander), "", missingID},
		{"operator, missing agent", as(tenantModelLink, "operator", bystander), missingID, ""},
		{"operator, another tenant's run", as(tenantModelLink, "operator", bystander), "", foreignRun},
		{"operator, another tenant's agent", as(tenantModelLink, "operator", bystander), foreign.agent, ""},
		{"operator of another tenant, run", as(tenantModelLinkOth, "operator", bystander), "", run},
		{"admin of another tenant, agent and run", as(tenantModelLinkOth, "admin", bystander), a.agent, run},
		{"the agent's id as a principal of another tenant, run", as(tenantModelLinkOth, "reviewer", a.agent), "", run},
	} {
		if got, err := recorder.Resolve(tc.ctx, tc.agent, tc.run); err != modelgw.ErrNotFound || got != (modelgw.Link{}) {
			t.Errorf("%s = %+v %v, want ErrNotFound", tc.name, got, err)
		}
	}
	if n := countRows(t, fx.admin, `SELECT count(*) FROM audit_events WHERE tenant_id IN ($1, $2) AND action = 'agp.model.complete'`, tenantModelLink, tenantModelLinkOth); n != 0 {
		t.Fatalf("resolving wrote %d audit rows", n)
	}
	// a classify completion's row keeps the request id, the segment's sha256 and the
	// model's score, never the text, and passes the audit payload checks.
	segment, classifyRequest := strings.Repeat("ab", 32), mustID(t)
	if err := recorder.Record(as(tenantModelLink, "auditor", bystander), modelgw.CompletionRecord{RequestID: classifyRequest, Model: "mock-echo",
		Purpose: modelgw.InjectionPurpose, Outcome: modelgw.OutcomeSuccess, Reason: "completed", IdempotencyKey: "injection-classify-0",
		SegmentSHA256: segment, InjectionScore: "88"}); err != nil {
		t.Fatalf("record classify completion: %v", err)
	}
	var payload string
	if err := fx.admin.QueryRow(`SELECT payload_redacted::text FROM audit_events WHERE tenant_id = $1 AND request_id = $2 AND action = 'agp.model.complete'`,
		tenantModelLink, classifyRequest).Scan(&payload); err != nil || !strings.Contains(payload, `"segment_sha256":"`+segment+`"`) ||
		!strings.Contains(payload, `"injection_score":"88"`) {
		t.Fatalf("classify row %q %v", payload, err)
	}
}
