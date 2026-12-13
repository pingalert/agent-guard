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
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// against real Postgres: an agent principal starts and ends only its own attached
// run, every run-start check still applies, and RLS keeps another tenant's token away from it.
// Each test owns fresh tenants (mustID), so the shared fixture's other tests never see its rows.

// agentCall is call with the verified agent principal agent of tenant as the actor.
func agentCall(t *testing.T, handler http.Handler, method, path, tenant, agent, key, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	ctx, err := tenancy.WithTenant(req.Context(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	ctx = WithActor(ctx, Actor{PrincipalID: agent, Role: "agent", RequestID: requestID, TraceID: traceID, SpanID: spanID, IdempotencyKey: key,
		Environment: "local", PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req.WithContext(ctx))
	return rec
}

func runBody(version string, attached string) string {
	body := `{"agent_version_id":"` + version + `","purpose":"coding.agent","environment":"local"`
	if attached != "" {
		body += `,"attached":` + attached
	}
	return body + "}"
}

// tenantWrites counts the tenant's run rows, audit rows and outbox events.
func tenantWrites(t *testing.T, fx *pgFixture, tenant string) [3]int {
	t.Helper()
	return [3]int{
		countRows(t, fx.admin, `SELECT count(*) FROM agent_runs WHERE tenant_id = $1`, tenant),
		countRows(t, fx.admin, `SELECT count(*) FROM audit_events WHERE tenant_id = $1`, tenant),
		countRows(t, fx.admin, `SELECT count(*) FROM outbox_events WHERE tenant_id = $1`, tenant),
	}
}

// keyWrites counts the run rows and outbox events of an idempotency key, in every tenant.
func keyWrites(t *testing.T, fx *pgFixture, key string) [2]int {
	t.Helper()
	return [2]int{
		countRows(t, fx.admin, `SELECT count(*) FROM agent_runs WHERE idempotency_key = $1`, key),
		countRows(t, fx.admin, `SELECT count(*) FROM outbox_events WHERE idempotency_key = $1`, key),
	}
}

// auditData is the latest audit payload of action in tenant.
func auditData(t *testing.T, fx *pgFixture, tenant, action string) map[string]string {
	t.Helper()
	var raw string
	if err := fx.admin.QueryRow(`SELECT payload_redacted::text FROM audit_events WHERE tenant_id = $1 AND action = $2 ORDER BY sequence DESC LIMIT 1`,
		tenant, action).Scan(&raw); err != nil {
		t.Fatalf("%s audit row: %v", action, err)
	}
	out := map[string]string{}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("%s audit payload %s: %v", action, raw, err)
	}
	return out
}

// eventData is the data of the outbox event of key.
func eventData(t *testing.T, fx *pgFixture, key string) map[string]string {
	t.Helper()
	var raw string
	if err := fx.admin.QueryRow(`SELECT (payload->'data')::text FROM outbox_events WHERE idempotency_key = $1`, key).Scan(&raw); err != nil {
		t.Fatalf("event of %s: %v", key, err)
	}
	out := map[string]string{}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("event data %s: %v", raw, err)
	}
	return out
}

func noRunFields(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	for _, field := range []string{`"id"`, `"agent_version_id"`, `"started_at"`, `"state"`, `"attached"`, `"lease_until"`} {
		if strings.Contains(rec.Body.String(), field) {
			t.Fatalf("refusal carries run field %s: %s", field, rec.Body.String())
		}
	}
}

// suspend makes the agent suspended_pending_sponsor directly (the cascade's columns, as the
// sponsorship constraint needs them together).
func suspend(t *testing.T, fx *pgFixture, agentID string) {
	t.Helper()
	if _, err := fx.admin.Exec(`UPDATE agents SET state = 'suspended_pending_sponsor', suspended_at = now(), sponsor_grace_until = now() + interval '1 day',
		suspension_cascade_id = $2 WHERE id = $1`, agentID, mustID(t)); err != nil {
		t.Fatal(err)
	}
}

// TestAgentStartsItsOwnAttachedRun (F6-F8, F10, F11, F29).
func TestAgentStartsItsOwnAttachedRun(t *testing.T) {
	fx := mustFixture(t)
	tenant, other := mustID(t), mustID(t)
	handler := NewHandler(NewService(fx.app, WithPack(func(context.Context) bool { return true }), WithAttachedRunLease(30*time.Minute)))
	a, b := seedAgent(t, handler, tenant, "self-a"), seedAgent(t, handler, tenant, "self-b")
	runs := "/v1/agents/" + a.agent + "/runs"

	// 1. Its own run, the body silent on attached: attached, running, with its lease.
	startRaw := agentCall(t, handler, http.MethodPost, runs, tenant, a.agent, "agent-guard-hook.run.1", runBody(a.version, ""))
	started := decodeOK[AgentRun](t, startRaw, http.StatusCreated)
	if !started.Attached || started.State != RunRunning || started.LeaseUntil == nil || !started.LeaseUntil.Equal(started.StartedAt.Add(30*time.Minute)) {
		t.Fatalf("agent start = %s", startRaw.Body.String())
	}
	if n := countRows(t, fx.admin, `SELECT count(*) FROM agent_runs WHERE id = $1 AND attached`, string(started.ID)); n != 1 {
		t.Fatalf("the started run's row is not attached (%d)", n)
	}
	if got := auditData(t, fx, tenant, "agp.agent.run.start"); got["started_by"] != "agent" || got["attached"] != "true" {
		t.Fatalf("start audit payload = %v", got)
	}
	if got := eventData(t, fx, "agent-guard-hook.run.1"); got["started_by"] != "agent" || got["attached"] != "true" {
		t.Fatalf("start event data = %v", got)
	}

	// 2. "attached": false is overridden.
	forced := decodeOK[AgentRun](t, agentCall(t, handler, http.MethodPost, runs, tenant, a.agent, "agent-guard-hook.run.2", runBody(a.version, "false")), http.StatusCreated)
	if !forced.Attached {
		t.Fatalf("attached false was honoured: %+v", forced)
	}

	// 3. Its own path with another agent's version: 404, nothing written.
	before := tenantWrites(t, fx, tenant)
	assertError(t, agentCall(t, handler, http.MethodPost, runs, tenant, a.agent, "agent-guard-hook.run.3", runBody(b.version, "")), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	// 4. Another agent's token on its path: 404, nothing written.
	assertError(t, agentCall(t, handler, http.MethodPost, runs, tenant, b.agent, "agent-guard-hook.run.4", runBody(a.version, "")), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	if after := tenantWrites(t, fx, tenant); after != before {
		t.Fatalf("refused starts wrote %v -> %v", before, after)
	}
	for _, key := range []string{"agent-guard-hook.run.3", "agent-guard-hook.run.4"} {
		if got := keyWrites(t, fx, key); got != [2]int{} {
			t.Fatalf("%s wrote %v", key, got)
		}
	}

	// 5. The same key again: the same run with the same lease.
	replayRaw := agentCall(t, handler, http.MethodPost, runs, tenant, a.agent, "agent-guard-hook.run.1", runBody(a.version, ""))
	replay := decodeOK[AgentRun](t, replayRaw, http.StatusCreated)
	if replay.ID != started.ID || replay.LeaseUntil == nil || !replay.LeaseUntil.Equal(*started.LeaseUntil) {
		t.Fatalf("replay = %s, want %s", replayRaw.Body.String(), startRaw.Body.String())
	}

	// 6. A person's plain run: the agent cannot replay its key.
	plain := decodeOK[AgentRun](t, call(t, handler, http.MethodPost, runs, tenant, "operator", "plain-k", "", bytes.NewBufferString(runBody(a.version, ""))), http.StatusCreated)
	if plain.Attached {
		t.Fatalf("the person's plain run is attached: %+v", plain)
	}
	before = tenantWrites(t, fx, tenant)
	rec := agentCall(t, handler, http.MethodPost, runs, tenant, a.agent, "plain-k", runBody(a.version, ""))
	assertError(t, rec, 409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict")
	noRunFields(t, rec)

	// 7. Agent B, on its own path, replays agent A's start key.
	rec = agentCall(t, handler, http.MethodPost, "/v1/agents/"+b.agent+"/runs", tenant, b.agent, "agent-guard-hook.run.1", runBody(b.version, ""))
	assertError(t, rec, 409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict")
	noRunFields(t, rec)
	if after := tenantWrites(t, fx, tenant); after != before {
		t.Fatalf("refused replays wrote %v -> %v", before, after)
	}

	// 8 and 9. A token of another tenant naming agent A (the local issuer mints any pair): 404, with a
	// new key and with A's own start key, and nothing written in either tenant.
	assertError(t, agentCall(t, handler, http.MethodPost, runs, other, a.agent, "agent-guard-hook.run.t2", runBody(a.version, "")), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	rec = agentCall(t, handler, http.MethodPost, runs, other, a.agent, "agent-guard-hook.run.1", runBody(a.version, ""))
	assertError(t, rec, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	noRunFields(t, rec)
	if after := tenantWrites(t, fx, tenant); after != before {
		t.Fatalf("another tenant's starts wrote in this tenant %v -> %v", before, after)
	}
	if got := tenantWrites(t, fx, other); got != [3]int{} {
		t.Fatalf("another tenant's starts wrote in that tenant: %v", got)
	}
	if got := keyWrites(t, fx, "agent-guard-hook.run.t2"); got != [2]int{} {
		t.Fatalf("the other tenant's key wrote %v", got)
	}
	if got := keyWrites(t, fx, "agent-guard-hook.run.1"); got != [2]int{1, 1} {
		t.Fatalf("agent A's key has %v rows and events, want its one run", got)
	}
	if n := countRows(t, fx.admin, `SELECT count(*) FROM agent_runs WHERE id = $1 AND tenant_id = $2 AND state = 'running' AND attached`,
		string(started.ID), tenant); n != 1 {
		t.Fatalf("agent A's run changed")
	}
}

// TestAgentEndsOnlyItsOwnRun (F1, F11, F29, F34).
func TestAgentEndsOnlyItsOwnRun(t *testing.T) {
	fx := mustFixture(t)
	tenant, other := mustID(t), mustID(t)
	handler := runHandler(fx.app)
	a, b := seedAgent(t, handler, tenant, "end-a"), seedAgent(t, handler, tenant, "end-b")
	startOwn := func(who seededAgent, key string) string {
		t.Helper()
		return string(decodeOK[AgentRun](t, agentCall(t, handler, http.MethodPost, "/v1/agents/"+who.agent+"/runs", tenant, who.agent, key,
			runBody(who.version, "")), http.StatusCreated).ID)
	}
	end := func(path seededAgent, run, tenantID, agentID, key string) *httptest.ResponseRecorder {
		t.Helper()
		return agentCall(t, handler, http.MethodPost, "/v1/agents/"+path.agent+"/runs/"+run+"/end", tenantID, agentID, key, `{"state":"succeeded"}`)
	}
	runA, runB := startOwn(a, "agent-guard-hook.run.a"), startOwn(b, "agent-guard-hook.run.b")

	// Refusals first, while both runs are running: nothing is written.
	plainA := string(startRun(t, handler, tenant, a, "end-plain", "coding.agent", false).ID)
	before := tenantWrites(t, fx, tenant)
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"B on its own path":          end(b, runA, tenant, b.agent, "agent-guard-hook.end.1"),
		"B on A's path":              end(a, runA, tenant, b.agent, "agent-guard-hook.end.2"),
		"A ends B's run on A's path": end(a, runB, tenant, a.agent, "agent-guard-hook.end.3"),
	} {
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s = %d %s", name, rec.Code, rec.Body.String())
		}
		assertError(t, rec, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	}
	assertError(t, end(a, plainA, tenant, a.agent, "agent-guard-hook.end.4"), 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "run is not attached")
	// A token of another tenant naming agent A.
	assertError(t, end(a, runA, other, a.agent, "agent-guard-hook.end.5"), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	if after := tenantWrites(t, fx, tenant); after != before {
		t.Fatalf("refused ends wrote %v -> %v", before, after)
	}
	if got := tenantWrites(t, fx, other); got != [3]int{} {
		t.Fatalf("another tenant's end wrote in that tenant: %v", got)
	}
	if n := countRows(t, fx.admin, `SELECT count(*) FROM agent_runs WHERE id = $1 AND state = 'running'`, runA); n != 1 {
		t.Fatal("agent A's run is no longer running after the refusals")
	}

	// Its own run: ended, and the rows say the agent did it.
	ended := decodeOK[Run](t, end(a, runA, tenant, a.agent, "agent-guard-hook.end.6"), http.StatusOK)
	if ended.State != RunSucceeded || string(ended.ID) != runA {
		t.Fatalf("agent end = %+v", ended)
	}
	if got := auditData(t, fx, tenant, "agp.agent.run.end"); got["ended_by"] != "agent" || got["state"] != RunSucceeded {
		t.Fatalf("end audit payload = %v", got)
	}
	if got := eventData(t, fx, "agent-guard-hook.end.6"); got["ended_by"] != "agent" {
		t.Fatalf("end event data = %v", got)
	}

	// A person's end carries no ended_by.
	personRun := string(startRun(t, handler, tenant, b, "end-person-run", "coding.agent", true).ID)
	decodeOK[Run](t, endRun(t, handler, tenant, "operator", b, personRun, "end-person", "succeeded"), http.StatusOK)
	if got := auditData(t, fx, tenant, "agp.agent.run.end"); got["ended_by"] != "" {
		t.Fatalf("a person's end payload = %v", got)
	}
	if got := eventData(t, fx, "end-person"); got["ended_by"] != "" {
		t.Fatalf("a person's end event = %v", got)
	}

	// an attached run of agent A that a person started.
	operatorRun := string(startRun(t, handler, tenant, a, "end-operator-run", "coding.agent", true).ID)
	if got := decodeOK[Run](t, end(a, operatorRun, tenant, a.agent, "agent-guard-hook.end.7"), http.StatusOK); got.State != RunSucceeded {
		t.Fatalf("agent end of a person-started run = %+v", got)
	}
	if got := eventData(t, fx, "agent-guard-hook.end.7"); got["ended_by"] != "agent" {
		t.Fatalf("end event data = %v", got)
	}

	// F34: a suspended agent still ends its own running attached run.
	runLate := startOwn(a, "agent-guard-hook.run.late")
	suspend(t, fx, a.agent)
	if got := decodeOK[Run](t, end(a, runLate, tenant, a.agent, "agent-guard-hook.end.8"), http.StatusOK); got.State != RunSucceeded {
		t.Fatalf("suspended agent's end = %+v", got)
	}
}

type startRecorder struct {
	mu   sync.Mutex
	runs []AgentRun
	err  error
}

func (r *startRecorder) hook(_ context.Context, run AgentRun) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.runs = append(r.runs, run)
	return r.err
}

// TestAgentRunStartKeepsEveryGuard (F9, F32): the run-start guards, the state check, the
// soft delete and the run-start hooks all apply to the agent's own start.
func TestAgentRunStartKeepsEveryGuard(t *testing.T) {
	fx := mustFixture(t)
	tenant := mustID(t)
	on := WithPack(func(context.Context) bool { return true })
	seed := runHandler(fx.app)
	a := seedAgent(t, seed, tenant, "guarded-a")
	runs := "/v1/agents/" + a.agent + "/runs"
	nothing := func(name string, key string, fn func()) {
		t.Helper()
		before := tenantWrites(t, fx, tenant)
		fn()
		if after := tenantWrites(t, fx, tenant); after != before {
			t.Fatalf("%s wrote %v -> %v", name, before, after)
		}
		if got := keyWrites(t, fx, key); got != [2]int{} {
			t.Fatalf("%s: key %s wrote %v", name, key, got)
		}
	}

	// 1. A denying run-start guard.
	guarded := NewHandler(NewService(fx.app, on, WithStartGuard(func(context.Context, *sql.Tx, StartGuardInput) error {
		return fmt.Errorf("denied: %w", ErrPrecondition)
	})))
	nothing("guard", "agent-guard-hook.guard", func() {
		assertError(t, agentCall(t, guarded, http.MethodPost, runs, tenant, a.agent, "agent-guard-hook.guard", runBody(a.version, "")), 412,
			"ERROR_CODE_V1_FAILED_PRECONDITION", "failed precondition")
	})

	// 2. A run-start hook sees each agent start, attached.
	recorder := &startRecorder{}
	hooked := NewHandler(NewService(fx.app, on, WithRunStartHook(recorder.hook)))
	for _, key := range []string{"agent-guard-hook.hook.1", "agent-guard-hook.hook.2"} {
		decodeOK[AgentRun](t, agentCall(t, hooked, http.MethodPost, runs, tenant, a.agent, key, runBody(a.version, "false")), http.StatusCreated)
	}
	if len(recorder.runs) != 2 || !recorder.runs[0].Attached || !recorder.runs[1].Attached {
		t.Fatalf("run-start hook records = %+v", recorder.runs)
	}

	// 5. The run-taint store down (the hook fails): 503, and nothing is committed.
	down := NewHandler(NewService(fx.app, on, WithRunStartHook((&startRecorder{err: fmt.Errorf("store: %w", ErrUnavailable)}).hook)))
	nothing("hook failure", "agent-guard-hook.down", func() {
		rec := agentCall(t, down, http.MethodPost, runs, tenant, a.agent, "agent-guard-hook.down", runBody(a.version, ""))
		assertError(t, rec, 503, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
		noRunFields(t, rec)
	})

	// 3. A suspended agent starts no run of its own either.
	plainHandler := NewHandler(NewService(fx.app, on))
	suspend(t, fx, a.agent)
	nothing("suspended", "agent-guard-hook.suspended", func() {
		assertError(t, agentCall(t, plainHandler, http.MethodPost, runs, tenant, a.agent, "agent-guard-hook.suspended", runBody(a.version, "")), 412,
			"ERROR_CODE_V1_FAILED_PRECONDITION", "agent is suspended pending a sponsor")
	})

	// 4. A soft-deleted agent: 404.
	d := seedAgent(t, seed, tenant, "guarded-deleted")
	if _, err := fx.admin.Exec(`UPDATE agents SET deleted_at = now() WHERE id = $1`, d.agent); err != nil {
		t.Fatal(err)
	}
	nothing("deleted", "agent-guard-hook.deleted", func() {
		assertError(t, agentCall(t, plainHandler, http.MethodPost, "/v1/agents/"+d.agent+"/runs", tenant, d.agent, "agent-guard-hook.deleted", runBody(d.version, "")), 404,
			"ERROR_CODE_V1_NOT_FOUND", "not found")
	})
}
