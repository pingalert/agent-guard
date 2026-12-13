package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/rbac"
)

const (
	unitAgent = "01999999-0000-7000-8000-0000000000a1"
	unitRun   = "01999999-0000-7000-8000-0000000000e1"
)

// TestRunRoutesDenyBeforeSideEffect: the three new routes check the pack, the
// identity, the capability and the input before the database is reached. Ending a run needs
// agent.manage; the run list and the timeline need agent.manage or audit.read.
func TestRunRoutesDenyBeforeSideEffect(t *testing.T) {
	before := touchedDB.Load()
	disabled, enabled := unitService(t, false), unitService(t, true)
	admin := unitContext(t, "admin")

	if _, err := disabled.EndRun(admin, unitAgent, unitRun, RunEndInput{State: RunSucceeded}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("pack-off end = %v", err)
	}
	if _, err := disabled.ListRuns(admin, RunListFilter{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("pack-off list = %v", err)
	}
	if _, err := disabled.RunTimeline(admin, unitRun); !errors.Is(err, ErrNotFound) {
		t.Fatalf("pack-off timeline = %v", err)
	}
	if _, err := enabled.EndRun(context.Background(), unitAgent, unitRun, RunEndInput{State: RunSucceeded}); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("anonymous end = %v", err)
	}
	if _, err := enabled.ListRuns(context.Background(), RunListFilter{}); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("anonymous list = %v", err)
	}
	if _, err := enabled.RunTimeline(context.Background(), unitRun); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("anonymous timeline = %v", err)
	}
	// The capability table of the new routes, role by role (the reviewed matrix decides).
	readers := int64(0)
	for _, role := range []string{"admin", "operator", "agent-owner", "auditor", "reviewer", "adjudicator", "security-lead", "unknown"} {
		manage, read := rbac.Allowed(role, "agent.manage"), rbac.Allowed(role, "agent.manage") || rbac.Allowed(role, "audit.read")
		if read {
			readers++
		}
		ctx := unitContext(t, role)
		// An invalid state is refused before the database, so an allowed role stops at ErrInvalid.
		_, err := enabled.EndRun(ctx, unitAgent, unitRun, RunEndInput{State: "done"})
		if manage != errors.Is(err, ErrInvalid) || manage == errors.Is(err, ErrForbidden) {
			t.Errorf("end as %s = %v (agent.manage=%t)", role, err, manage)
		}
		_, err = enabled.ListRuns(ctx, RunListFilter{State: "done"})
		if read != errors.Is(err, ErrInvalid) || read == errors.Is(err, ErrForbidden) {
			t.Errorf("list as %s = %v (may read=%t)", role, err, read)
		}
		if _, err = enabled.RunTimeline(ctx, unitRun); read == errors.Is(err, ErrForbidden) {
			t.Errorf("timeline as %s = %v (may read=%t)", role, err, read)
		}
	}
	if readers != 4 || touchedDB.Load() != before+readers {
		// Only the roles that may read the timeline (admin, operator, agent-owner, auditor)
		// reached the database, once each; every denied call stopped before it.
		t.Fatalf("database reached %d times, want %d (the allowed timeline reads)", touchedDB.Load()-before, readers)
	}
	for _, in := range []RunEndInput{{}, {State: RunRunning}, {State: "done"}, {State: "SUCCEEDED"}, {State: " succeeded"}} {
		if _, err := enabled.EndRun(admin, unitAgent, unitRun, in); !errors.Is(err, ErrInvalid) {
			t.Errorf("end state %q = %v", in.State, err)
		}
	}
	for _, filter := range []RunListFilter{{AgentID: "agent-1"}, {State: "done"}, {Cursor: "run-1"}, {Limit: -1}, {Limit: MaxRunPage + 1}} {
		if _, err := enabled.ListRuns(admin, filter); !errors.Is(err, ErrInvalid) {
			t.Errorf("list filter %+v = %v", filter, err)
		}
	}
	// A write without a usable idempotency key is refused.
	noKey := WithActor(admin, Actor{PrincipalID: unitPrincipal, Role: "admin", RequestID: "01999999-0000-7000-8000-0000000000b1",
		TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", Environment: "local"})
	if _, err := enabled.EndRun(noKey, unitAgent, unitRun, RunEndInput{State: RunSucceeded}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("end without a key = %v", err)
	}

	// Pack off, the new paths are the same 404 as any other.
	handler := NewHandler(disabled)
	for _, target := range []struct{ method, path string }{{http.MethodGet, "/v1/agent-runs"}, {http.MethodGet, "/v1/agent-runs/" + unitRun + "/timeline"},
		{http.MethodPost, "/v1/agents/" + unitAgent + "/runs/" + unitRun + "/end"}} {
		req := httptest.NewRequest(target.method, target.path, bytes.NewBufferString(`{"state":"succeeded"}`)).WithContext(admin)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), `"ERROR_CODE_V1_NOT_FOUND"`) {
			t.Fatalf("pack-off %s %s = %d %s", target.method, target.path, rec.Code, rec.Body.String())
		}
	}
	if status, code := StatusOf(ErrRunNotAttached); status != 412 || code != "ERROR_CODE_V1_FAILED_PRECONDITION" || publicMessage(ErrRunNotAttached) != "run is not attached" {
		t.Fatalf("not-attached mapping = %d %s %q", status, code, publicMessage(ErrRunNotAttached))
	}
}

// TestRunListFilterParsing: only the four known parameters, each once and well formed.
func TestRunListFilterParsing(t *testing.T) {
	parse := func(query string) (RunListFilter, error) {
		return runListFilter(httptest.NewRequest(http.MethodGet, "/v1/agent-runs"+query, nil))
	}
	got, err := parse("?agent_id=" + unitAgent + "&state=failed&limit=7&cursor=" + unitRun)
	if err != nil || got != (RunListFilter{AgentID: unitAgent, State: RunFailed, Limit: 7, Cursor: unitRun}) {
		t.Fatalf("filter = %+v %v", got, err)
	}
	if got, err = parse(""); err != nil || got != (RunListFilter{}) {
		t.Fatalf("empty filter = %+v %v", got, err)
	}
	for _, query := range []string{"?limit=0", "?limit=101", "?limit=1.5", "?limit=", "?state=RUNNING", "?state=running&state=failed", "?agent_id=x",
		"?cursor=x", "?cursor=", "?tenant_id=" + unitTenant, "?offset=3"} {
		if _, err := parse(query); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s accepted: %v", query, err)
		}
	}
}

// TestRunWireShapes pins the contract with the run pages: the Run fields, a null ended_at and
// next_cursor, the timeline's field names, null for every absent event value and arrays that
// are never null. The default AgentRun body keeps its shape: "attached" appears only when true.
func TestRunWireShapes(t *testing.T) {
	keys := func(raw []byte) []string {
		var doc map[string]json.RawMessage
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		out := make([]string, 0, len(doc))
		for key := range doc {
			out = append(out, key)
		}
		sort.Strings(out)
		return out
	}
	started := time.Date(2026, 10, 11, 9, 30, 0, 123456000, time.UTC)
	run := Run{ID: unitRun, AgentID: unitAgent, AgentName: "support-copilot", AgentVersionID: "01999999-0000-7000-8000-0000000000c1", AgentVersionOrdinal: 2,
		Purpose: "support.agent", Environment: "local", State: RunRunning, StartedAt: started}
	raw, _ := json.Marshal(run)
	if want := `{"id":"` + unitRun + `","agent_id":"` + unitAgent + `","agent_name":"support-copilot","agent_version_id":"01999999-0000-7000-8000-0000000000c1",` +
		`"agent_version_ordinal":2,"purpose":"support.agent","environment":"local","state":"running","started_at":"2026-10-11T09:30:00.123456Z","ended_at":null,"attached":false}`; string(raw) != want {
		t.Fatalf("Run = %s\nwant  %s", raw, want)
	}
	page, _ := json.Marshal(RunPage{Items: []Run{}})
	if string(page) != `{"items":[],"next_cursor":null}` {
		t.Fatalf("empty page = %s", page)
	}
	event, _ := json.Marshal(TimelineEvent{ID: "run.started:" + unitRun, At: started, Kind: KindRunStarted})
	if want := `{"id":"run.started:` + unitRun + `","at":"2026-10-11T09:30:00.123456Z","kind":"run.started","outcome":null,"reason":null,"capability":null,` +
		`"tool_version":null,"model":null,"policy_bundle":null,"cost_micros":null,"risk_score":null,"approval_id":null,"kill_id":null,"action_id":null,` +
		`"request_id":null,"trace_id":null,"audit_event_id":null}`; string(event) != want {
		t.Fatalf("event = %s\nwant    %s", event, want)
	}
	timeline, _ := json.Marshal(Timeline{Run: run, Events: []TimelineEvent{}})
	if got := strings.Join(keys(timeline), ","); got != "events,run,totals,truncated" || !strings.Contains(string(timeline), `"events":[]`) ||
		!strings.Contains(string(timeline), `"totals":{"tool_calls":0,"allowed":0,"denied":0,"approvals":0,"model_calls":0,"cost_micros":0}`) ||
		!strings.Contains(string(timeline), `"truncated":false`) {
		t.Fatalf("timeline = %s", timeline)
	}
	plain, _ := json.Marshal(AgentRun{ID: unitRun, TenantID: unitTenant, AgentVersionID: "01999999-0000-7000-8000-0000000000c1", Purpose: "evaluate",
		Environment: "local", State: RunRunning, StartedAt: started})
	if got := strings.Join(keys(plain), ","); got != "agent_version_id,ended_at,environment,id,purpose,started_at,state,tenant_id" {
		t.Fatalf("default AgentRun keys = %s", got)
	}
	var in RunInput
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(`{"agent_version_id":"01999999-0000-7000-8000-0000000000c1","purpose":"evaluate","environment":"local","attached":true}`))
	if err := decode(req, &in); err != nil || !in.Attached {
		t.Fatalf("attached not decoded: %+v %v", in, err)
	}
	req = httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(`{"agent_version_id":"01999999-0000-7000-8000-0000000000c1","purpose":"evaluate","environment":"local","runtime":"noop"}`))
	if err := decode(req, &in); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown run field accepted: %v", err)
	}
	// The kinds the timeline can emit are the contract's closed set.
	if len(auditKinds) != 3 || auditKinds["agp.tool.invoke"] != "tool.invoke" || auditKinds["agp.tool.execute"] != "tool.execute" || auditKinds["agp.model.complete"] != "model.complete" {
		t.Fatalf("audit kinds = %v", auditKinds)
	}
	if n, ok := payloadInt(map[string]string{"cost_micros": "31"}, "cost_micros"); !ok || n != 31 {
		t.Fatalf("payloadInt = %d %t", n, ok)
	}
	for _, bad := range []string{"", "-1", "1.5", "[REDACTED]", "9999999999999999999"} {
		if _, ok := payloadInt(map[string]string{"cost_micros": bad}, "cost_micros"); ok {
			t.Errorf("payloadInt accepted %q", bad)
		}
	}
}
