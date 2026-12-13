package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

// an agent's control-api bearer starts its own attached run through the composed
// control-api, over the SQL spy of attestation_wiring_test.go (no Postgres): the route is admitted,
// the module actor is the agent, the answer carries lease_until, and the run-taint start hook runs.

func agentRunBody() string {
	return `{"agent_version_id":"` + spyVersion + `","purpose":"evaluate","environment":"local"}`
}

func agentRunRequest(method, path, token, key string) *http.Request {
	r := bearerRequest(method, path, agentRunBody(), token)
	r.Header.Set("Content-Type", "application/json")
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	return r
}

func wantErrorV1(t *testing.T, name string, code int, body map[string]string, status int, wantCode, message string) {
	t.Helper()
	if code != status || body["code"] != wantCode || body["message"] != message {
		t.Fatalf("%s = %d %v, want %d %s %q", name, code, body, status, wantCode, message)
	}
	for _, field := range []string{"id", "agent_version_id", "started_at", "state", "lease_until"} {
		if _, ok := body[field]; ok {
			t.Fatalf("%s refusal carries run field %s: %v", name, field, body)
		}
	}
}

// TestAgentBearerStartsItsOwnRun (F10, F12, F32).
func TestAgentBearerStartsItsOwnRun(t *testing.T) {
	k := newAgentKeys(t)
	store := &fakeRunStore{}
	comp, _ := agentComposition(t, k, func(d *deps) { d.db = runSpyDB(t); enableRunTaint(d, store) })
	token := k.mint(t, "control-api", tenantA, spyAgent, 5*time.Minute)
	runs := "/v1/agents/" + spyAgent + "/runs"

	// 1. Its own run, the body silent on attached: 201, attached, lease_until = started_at + the 1 h lease.
	w := do(comp.handler, agentRunRequest(http.MethodPost, runs, token, "agent-guard-hook.run.1"))
	var run struct {
		ID         string     `json:"id"`
		Attached   bool       `json:"attached"`
		StartedAt  time.Time  `json:"started_at"`
		LeaseUntil *time.Time `json:"lease_until"`
	}
	if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &run) != nil || !run.Attached || run.LeaseUntil == nil ||
		!run.LeaseUntil.Equal(run.StartedAt.Add(time.Hour)) {
		t.Fatalf("agent start = %d %s", w.Code, w.Body.String())
	}
	starts := store.started()
	if len(starts) != 1 || starts[0].tenant != tenantA || starts[0].run.ID != run.ID || !starts[0].run.LeaseUntil.Equal(*run.LeaseUntil) {
		t.Fatalf("run-taint starts = %+v, want one for %s until %s", starts, run.ID, run.LeaseUntil)
	}

	// 2. Another agent's path: the agent module's 404, and no run-taint start.
	w = do(comp.handler, agentRunRequest(http.MethodPost, "/v1/agents/"+agentA+"/runs", token, "agent-guard-hook.run.2"))
	wantErrorV1(t, "another agent's path", w.Code, errorBody(t, w), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	// 3. No Idempotency-Key.
	w = do(comp.handler, agentRunRequest(http.MethodPost, runs, token, ""))
	wantErrorV1(t, "no key", w.Code, errorBody(t, w), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
	// 4. A token for the Tool Gateway audience.
	w = do(comp.handler, agentRunRequest(http.MethodPost, runs, k.mint(t, "tool-gw", tenantA, spyAgent, 5*time.Minute), "agent-guard-hook.run.4"))
	wantErrorV1(t, "tool-gw token", w.Code, errorBody(t, w), 401, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required")
	// 5. Other agent registry routes stay closed to it (agentGuard).
	for _, probe := range [][2]string{{http.MethodGet, runs + "/" + spyRun}, {http.MethodPost, "/v1/agents/" + spyAgent + "/versions"}} {
		w = do(comp.handler, agentRunRequest(probe[0], probe[1], token, "agent-guard-hook.run.5"))
		wantErrorV1(t, probe[0]+" "+probe[1], w.Code, errorBody(t, w), 403, "ERROR_CODE_V1_PERMISSION_DENIED", "forbidden")
	}
	if got := len(store.started()); got != 1 {
		t.Fatalf("refused requests started %d more run taints", got-1)
	}

	// 7. The run-taint store down: 503 unavailable, no run in the answer; the one failed attempt is recorded.
	store.mu.Lock()
	store.err = errors.New("valkey down")
	store.mu.Unlock()
	w = do(comp.handler, agentRunRequest(http.MethodPost, runs, token, "agent-guard-hook.run.7"))
	wantErrorV1(t, "run-taint store down", w.Code, errorBody(t, w), 503, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
	if got := len(store.started()); got != 2 {
		t.Fatalf("run-taint start attempts = %d, want 2 (the failed one recorded)", got)
	}

	// 6. Without run taint: 201 and no lease_until.
	plain, _ := agentComposition(t, k, func(d *deps) { d.db = runSpyDB(t) })
	w = do(plain.handler, agentRunRequest(http.MethodPost, runs, token, "agent-guard-hook.run.6"))
	if w.Code != http.StatusCreated || strings.Contains(w.Body.String(), "lease_until") || !strings.Contains(w.Body.String(), `"attached":true`) {
		t.Fatalf("agent start without run taint = %d %s", w.Code, w.Body.String())
	}
}
