//go:build integration

package agent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
)

// against real Postgres: child runs started through POST /v1/agents/{id}/runs,
// the start rules in the order, the PeerCall hop, replay, ordering against the parent's end and
// the lineage row rules of governance 0040. Each test owns fresh tenants (mustID).

// insertPeerCall inserts a PeerCall as the migration owner, with revoked_at or suspended_at matching
// state, created an hour before it expires, and returns its id.
func insertPeerCall(t *testing.T, fx *pgFixture, tenant, caller, callee, environment, state string, expires time.Time) string {
	t.Helper()
	id := mustID(t)
	var revoked, suspended any
	switch state {
	case "revoked":
		revoked = expires.Add(-30 * time.Minute)
	case "suspended":
		suspended = expires.Add(-30 * time.Minute)
	}
	if _, err := fx.admin.Exec(`INSERT INTO a2a_peer_calls (id, tenant_id, caller_agent_id, callee_agent_id, root_principal_id, capability, environment,
		trust_tier, chain_depth, state, created_at, expires_at, revoked_at, suspended_at, idempotency_key, source_kind, source_id)
		VALUES ($1,$2,$3,$4,$5,'support.lookup',$6,'internal',2,$7,$8,$9,$10,$11,$12,'delegation',$13)`,
		id, tenant, caller, callee, principal, environment, state, expires.Add(-time.Hour), expires, revoked, suspended, "peer-"+id, mustID(t)); err != nil {
		t.Fatalf("insert peer call: %v", err)
	}
	return id
}

// startChild starts a run of a (not attached) as role; parent and peerCall are omitted when empty,
// so it also starts a root run.
func startChild(t *testing.T, handler http.Handler, tenant, role string, a seededAgent, key, parent, peerCall, environment string) *httptest.ResponseRecorder {
	t.Helper()
	return call(t, handler, http.MethodPost, "/v1/agents/"+a.agent+"/runs", tenant, role, key, "", bytes.NewBufferString(lineageBody(a.version, parent, peerCall, environment, "")))
}

func lineageBody(version, parent, peerCall, environment, extra string) string {
	body := `{"agent_version_id":"` + version + `","purpose":"coding.agent","environment":"` + environment + `"`
	if parent != "" {
		body += `,"parent_run_id":"` + parent + `"`
	}
	if peerCall != "" {
		body += `,"peer_call_id":"` + peerCall + `"`
	}
	return body + extra + "}"
}

// lineageKey is a key unique to its test's tenant (outbox keys are read across tenants).
func lineageKey(tenant, name string) string { return "ah0121." + name + "." + tenant[len(tenant)-12:] }

// withoutRequestID is an error body without its request_id, for byte-identity checks.
func withoutRequestID(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode %s: %v", rec.Body.String(), err)
	}
	if _, ok := body["request_id"]; !ok {
		t.Fatalf("error body has no request_id: %s", rec.Body.String())
	}
	delete(body, "request_id")
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// storedLineage reads a run's lineage columns as the migration owner.
func storedLineage(t *testing.T, fx *pgFixture, run string) [4]sql.NullString {
	t.Helper()
	var out [4]sql.NullString
	if err := fx.admin.QueryRow(`SELECT parent_run_id::text, root_run_id::text, peer_call_id::text, hop_token_id::text FROM agent_runs WHERE id = $1`, run).
		Scan(&out[0], &out[1], &out[2], &out[3]); err != nil {
		t.Fatal(err)
	}
	return out
}

func strPtr[T ~string](p *T) string {
	if p == nil {
		return ""
	}
	return string(*p)
}

// unchanged runs fn and fails when it wrote a run, an audit row or an event of tenant.
func unchanged(t *testing.T, fx *pgFixture, tenant, name string, fn func()) {
	t.Helper()
	before := tenantWrites(t, fx, tenant)
	fn()
	if after := tenantWrites(t, fx, tenant); after != before {
		t.Fatalf("%s wrote %v -> %v", name, before, after)
	}
}

// TestChildRunOfSameAgent (F1, F20, F21): root, child and grandchild of one agent.
func TestChildRunOfSameAgent(t *testing.T) {
	fx := mustFixture(t)
	tenant := mustID(t)
	handler := runHandler(fx.app)
	a := seedAgent(t, handler, tenant, "lineage-same")

	rootRaw := startChild(t, handler, tenant, "operator", a, lineageKey(tenant, "root"), "", "", "local")
	root := decodeOK[AgentRun](t, rootRaw, http.StatusCreated)
	for _, key := range []string{"parent_run_id", "root_run_id", "peer_call_id", "hop_token_id"} {
		if strings.Contains(rootRaw.Body.String(), `"`+key+`"`) {
			t.Fatalf("root start answer carries %s: %s", key, rootRaw.Body.String())
		}
	}
	if got := storedLineage(t, fx, string(root.ID)); got[0].Valid || got[1].Valid || got[2].Valid || got[3].Valid {
		t.Fatalf("root row lineage = %v", got)
	}

	parent := string(root.ID)
	for _, name := range []string{"child", "grandchild"} {
		key := lineageKey(tenant, name)
		rec := startChild(t, handler, tenant, "operator", a, key, parent, "", "local")
		run := decodeOK[AgentRun](t, rec, http.StatusCreated)
		if strPtr(run.ParentRunID) != parent || strPtr(run.RootRunID) != string(root.ID) || run.PeerCallID != nil || strings.Contains(rec.Body.String(), "peer_call_id") {
			t.Fatalf("%s answer = %s, want parent %s and root %s", name, rec.Body.String(), parent, root.ID)
		}
		stored := storedLineage(t, fx, string(run.ID))
		if stored[0].String != parent || stored[1].String != string(root.ID) || stored[2].Valid || stored[3].Valid {
			t.Fatalf("%s row lineage = %v", name, stored)
		}
		if got := auditData(t, fx, tenant, "agp.agent.run.start"); got["lineage"] != "child" || got["hop"] != "" {
			t.Fatalf("%s audit data = %v", name, got)
		}
		if got := eventData(t, fx, key); got["lineage"] != "child" || got["hop"] != "" {
			t.Fatalf("%s event data = %v", name, got)
		}
		parent = string(run.ID)
	}
}

// TestChildRunAcrossAgents (F8 to F11, F13, F14, F20): a child of another agent's run needs a live
// PeerCall of the right parties and environment.
func TestChildRunAcrossAgents(t *testing.T) {
	fx := mustFixture(t)
	tenant, other := mustID(t), mustID(t)
	handler := runHandler(fx.app)
	a, b, c := seedAgent(t, handler, tenant, "hop-a"), seedAgent(t, handler, tenant, "hop-b"), seedAgent(t, handler, tenant, "hop-c")
	root := decodeOK[AgentRun](t, startChild(t, handler, tenant, "operator", a, lineageKey(tenant, "root"), "", "", "local"), http.StatusCreated)
	r := string(root.ID)
	later := time.Now().UTC().Add(time.Hour)

	unchanged(t, fx, tenant, "no peer call", func() {
		assertError(t, startChild(t, handler, tenant, "operator", b, lineageKey(tenant, "none"), r, "", "local"), 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "peer call required")
	})

	ab := insertPeerCall(t, fx, tenant, a.agent, b.agent, "local", "active", later)
	key := lineageKey(tenant, "hop")
	rec := startChild(t, handler, tenant, "operator", b, key, r, ab, "local")
	child := decodeOK[AgentRun](t, rec, http.StatusCreated)
	if child.PeerCallID == nil || *child.PeerCallID != ab || strPtr(child.ParentRunID) != r || strPtr(child.RootRunID) != r {
		t.Fatalf("hop answer = %s", rec.Body.String())
	}
	if stored := storedLineage(t, fx, string(child.ID)); stored[2].String != ab || stored[3].Valid {
		t.Fatalf("hop row lineage = %v", stored)
	}
	if got := auditData(t, fx, tenant, "agp.agent.run.start"); got["lineage"] != "child" || got["hop"] != "peer_call" {
		t.Fatalf("hop audit data = %v", got)
	}
	if got := eventData(t, fx, key); got["lineage"] != "child" || got["hop"] != "peer_call" {
		t.Fatalf("hop event data = %v", got)
	}

	refused := func(name, agentPeerCall string, path seededAgent) *httptest.ResponseRecorder {
		t.Helper()
		var rec *httptest.ResponseRecorder
		unchanged(t, fx, tenant, name, func() {
			rec = startChild(t, handler, tenant, "operator", path, lineageKey(tenant, name), r, agentPeerCall, "local")
			assertError(t, rec, 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "peer call does not authorize this run")
		})
		return rec
	}
	refused("suspended", insertPeerCall(t, fx, tenant, a.agent, b.agent, "local", "suspended", later), b)
	refused("revoked", insertPeerCall(t, fx, tenant, a.agent, b.agent, "local", "revoked", later), b)
	refused("expired", insertPeerCall(t, fx, tenant, a.agent, b.agent, "local", "active", time.Now().UTC().Add(-time.Minute)), b)
	refused("wrong-caller", insertPeerCall(t, fx, tenant, c.agent, b.agent, "local", "active", later), b)
	refused("wrong-callee", insertPeerCall(t, fx, tenant, a.agent, c.agent, "local", "active", later), b)
	refused("wrong-environment", insertPeerCall(t, fx, tenant, a.agent, b.agent, "ci", "active", later), b)
	random := refused("random", mustID(t), b)
	foreign := refused("foreign", insertPeerCall(t, fx, other, a.agent, b.agent, "local", "active", later), b)
	if withoutRequestID(t, random) != withoutRequestID(t, foreign) {
		t.Fatalf("other tenant's peer call %s differs from a random id's %s", foreign.Body.String(), random.Body.String())
	}

	unchanged(t, fx, tenant, "same agent with peer call", func() {
		assertError(t, startChild(t, handler, tenant, "operator", a, lineageKey(tenant, "same-peer"), r, ab, "local"), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
	})
}

// TestChildRunParentRules (F3, F5 to F7): the parent is visible, running, of an active agent and in
// the run's environment; each state case has a relation that passes (order).
func TestChildRunParentRules(t *testing.T) {
	fx := mustFixture(t)
	tenant, tenantB := mustID(t), mustID(t)
	handler := runHandler(fx.app)
	a := seedAgent(t, handler, tenant, "parent-a")
	bAgent := seedAgent(t, handler, tenantB, "parent-b")
	later := time.Now().UTC().Add(time.Hour)
	running := decodeOK[AgentRun](t, startChild(t, handler, tenant, "operator", a, lineageKey(tenant, "running"), "", "", "local"), http.StatusCreated)

	// Visible: a random id and another tenant's run are the same 404, and B writes nothing.
	var random, foreign *httptest.ResponseRecorder
	unchanged(t, fx, tenantB, "random parent", func() {
		random = startChild(t, handler, tenantB, "operator", bAgent, lineageKey(tenantB, "random"), mustID(t), "", "local")
		assertError(t, random, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	})
	unchanged(t, fx, tenantB, "other tenant's parent", func() {
		foreign = startChild(t, handler, tenantB, "operator", bAgent, lineageKey(tenantB, "foreign"), string(running.ID), "", "local")
		assertError(t, foreign, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	})
	if withoutRequestID(t, random) != withoutRequestID(t, foreign) {
		t.Fatalf("other tenant's parent %s differs from a random id's %s", foreign.Body.String(), random.Body.String())
	}

	// Running: a same-agent parent ended through its end route.
	ended := startRun(t, handler, tenant, a, lineageKey(tenant, "ended"), "coding.agent", true)
	if rec := endRun(t, handler, tenant, "operator", a, string(ended.ID), lineageKey(tenant, "ended-end"), RunSucceeded); rec.Code != http.StatusOK {
		t.Fatalf("end = %d %s", rec.Code, rec.Body.String())
	}
	unchanged(t, fx, tenant, "ended parent", func() {
		assertError(t, startChild(t, handler, tenant, "operator", a, lineageKey(tenant, "of-ended"), string(ended.ID), "", "local"), 412,
			"ERROR_CODE_V1_FAILED_PRECONDITION", "parent run is not running")
	})

	// Agent active: a suspended and a soft-deleted parent agent, each the parent of Y's child
	// through an active PeerCall.
	y := seedAgent(t, handler, tenant, "parent-y")
	x := seedAgent(t, handler, tenant, "parent-x")
	xRun := decodeOK[AgentRun](t, startChild(t, handler, tenant, "operator", x, lineageKey(tenant, "x-run"), "", "", "local"), http.StatusCreated)
	xy := insertPeerCall(t, fx, tenant, x.agent, y.agent, "local", "active", later)
	suspend(t, fx, x.agent)
	unchanged(t, fx, tenant, "suspended parent agent", func() {
		assertError(t, startChild(t, handler, tenant, "operator", y, lineageKey(tenant, "of-suspended"), string(xRun.ID), xy, "local"), 412,
			"ERROR_CODE_V1_FAILED_PRECONDITION", "parent agent is not active")
	})
	xd := seedAgent(t, handler, tenant, "parent-x-deleted")
	xdRun := decodeOK[AgentRun](t, startChild(t, handler, tenant, "operator", xd, lineageKey(tenant, "xd-run"), "", "", "local"), http.StatusCreated)
	xdy := insertPeerCall(t, fx, tenant, xd.agent, y.agent, "local", "active", later)
	if rec := call(t, handler, http.MethodDelete, "/v1/agents/"+xd.agent, tenant, "admin", lineageKey(tenant, "delete"), "1", nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete = %d %s", rec.Code, rec.Body.String())
	}
	unchanged(t, fx, tenant, "deleted parent agent", func() {
		assertError(t, startChild(t, handler, tenant, "operator", y, lineageKey(tenant, "of-deleted"), string(xdRun.ID), xdy, "local"), 412,
			"ERROR_CODE_V1_FAILED_PRECONDITION", "parent agent is not active")
	})

	// Environment: a same-agent parent in ci, a local child.
	ci := decodeOK[AgentRun](t, startChild(t, handler, tenant, "operator", a, lineageKey(tenant, "ci"), "", "", "ci"), http.StatusCreated)
	unchanged(t, fx, tenant, "other environment", func() {
		assertError(t, startChild(t, handler, tenant, "operator", a, lineageKey(tenant, "of-ci"), string(ci.ID), "", "local"), 412,
			"ERROR_CODE_V1_FAILED_PRECONDITION", "parent run is in another environment")
	})

	// An attached parent is a parent like any other.
	attached := startRun(t, handler, tenant, a, lineageKey(tenant, "attached"), "coding.agent", true)
	decodeOK[AgentRun](t, startChild(t, handler, tenant, "operator", a, lineageKey(tenant, "of-attached"), string(attached.ID), "", "local"), http.StatusCreated)

	// The path agent's own suspension is refused first.
	unchanged(t, fx, tenant, "suspended path agent", func() {
		assertError(t, startChild(t, handler, tenant, "operator", x, lineageKey(tenant, "x-child"), string(xRun.ID), "", "local"), 412,
			"ERROR_CODE_V1_FAILED_PRECONDITION", "agent is suspended pending a sponsor")
	})
}

// TestChildRunInputRefused (F15): malformed or platform-owned lineage input is 400 and writes nothing.
func TestChildRunInputRefused(t *testing.T) {
	fx := mustFixture(t)
	tenant := mustID(t)
	handler := runHandler(fx.app)
	a := seedAgent(t, handler, tenant, "input-a")
	root := decodeOK[AgentRun](t, startChild(t, handler, tenant, "operator", a, lineageKey(tenant, "root"), "", "", "local"), http.StatusCreated)
	r := string(root.ID)
	bodies := map[string]string{
		"malformed parent":       lineageBody(a.version, "run-1", "", "local", ""),
		"peer call, no parent":   lineageBody(a.version, "", mustID(t), "local", ""),
		"root_run_id in body":    lineageBody(a.version, r, "", "local", `,"root_run_id":"`+r+`"`),
		"hop_token_id in body":   lineageBody(a.version, r, "", "local", `,"hop_token_id":"`+mustID(t)+`"`),
		"root_run_id, no parent": lineageBody(a.version, "", "", "local", `,"root_run_id":"`+r+`"`),
	}
	for name, body := range bodies {
		unchanged(t, fx, tenant, name, func() {
			rec := call(t, handler, http.MethodPost, "/v1/agents/"+a.agent+"/runs", tenant, "operator", lineageKey(tenant, strings.ReplaceAll(name, " ", "-")), "", bytes.NewBufferString(body))
			assertError(t, rec, 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
		})
	}
}

// TestChildRunReplay (F16): a key replays only the same lineage, also after the parent ended.
func TestChildRunReplay(t *testing.T) {
	fx := mustFixture(t)
	tenant := mustID(t)
	handler := runHandler(fx.app)
	a, b := seedAgent(t, handler, tenant, "replay-a"), seedAgent(t, handler, tenant, "replay-b")
	p1 := startRun(t, handler, tenant, a, lineageKey(tenant, "p1"), "coding.agent", true)
	p2 := startRun(t, handler, tenant, a, lineageKey(tenant, "p2"), "coding.agent", true)
	k := lineageKey(tenant, "k")
	first := decodeOK[AgentRun](t, startChild(t, handler, tenant, "operator", a, k, string(p1.ID), "", "local"), http.StatusCreated)

	runs := func() int {
		return countRows(t, fx.admin, `SELECT count(*) FROM agent_runs WHERE tenant_id = $1`, tenant)
	}
	before := runs()
	again := decodeOK[AgentRun](t, startChild(t, handler, tenant, "operator", a, k, string(p1.ID), "", "local"), http.StatusCreated)
	if again.ID != first.ID || strPtr(again.ParentRunID) != string(p1.ID) || runs() != before {
		t.Fatalf("replay = %+v, want %s", again, first.ID)
	}
	assertError(t, startChild(t, handler, tenant, "operator", a, k, string(p2.ID), "", "local"), 409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict")
	assertError(t, startChild(t, handler, tenant, "operator", a, k, "", "", "local"), 409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict")

	later := time.Now().UTC().Add(time.Hour)
	pc1 := insertPeerCall(t, fx, tenant, a.agent, b.agent, "local", "active", later)
	pc2 := insertPeerCall(t, fx, tenant, a.agent, b.agent, "local", "active", later)
	k2 := lineageKey(tenant, "k2")
	decodeOK[AgentRun](t, startChild(t, handler, tenant, "operator", b, k2, string(p1.ID), pc1, "local"), http.StatusCreated)
	assertError(t, startChild(t, handler, tenant, "operator", b, k2, string(p1.ID), pc2, "local"), 409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict")

	if rec := endRun(t, handler, tenant, "operator", a, string(p1.ID), lineageKey(tenant, "p1-end"), RunSucceeded); rec.Code != http.StatusOK {
		t.Fatalf("end = %d %s", rec.Code, rec.Body.String())
	}
	before = runs()
	afterEnd := decodeOK[AgentRun](t, startChild(t, handler, tenant, "operator", a, k, string(p1.ID), "", "local"), http.StatusCreated)
	if afterEnd.ID != first.ID || runs() != before {
		t.Fatalf("replay after the parent ended = %+v, want %s", afterEnd, first.ID)
	}
}

// startResult is a start answer sent from a goroutine.
type startResult struct {
	rec *httptest.ResponseRecorder
}

// TestChildStartWaitsForParentEnd (F17): a child start waits for the parent's row lock, and is
// refused once the end that held it commits.
func TestChildStartWaitsForParentEnd(t *testing.T) {
	fx := mustFixture(t)
	tenant := mustID(t)
	handler := runHandler(fx.app)
	a := seedAgent(t, handler, tenant, "wait-a")
	parent := startRun(t, handler, tenant, a, lineageKey(tenant, "parent"), "coding.agent", true)

	tx, err := fx.admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`SELECT 1 FROM agent_runs WHERE id = $1 FOR UPDATE`, string(parent.ID)); err != nil {
		t.Fatal(err)
	}
	done := make(chan startResult, 1)
	go func() {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/agents/"+a.agent+"/runs", bytes.NewBufferString(lineageBody(a.version, string(parent.ID), "", "local", "")))
		ctx, cerr := tenancy.WithTenant(req.Context(), tenant)
		if cerr != nil {
			done <- startResult{}
			return
		}
		ctx = WithActor(ctx, Actor{PrincipalID: principal, Role: "operator", RequestID: requestID, TraceID: traceID, SpanID: spanID,
			IdempotencyKey: lineageKey(tenant, "child"), Environment: "local"})
		handler.ServeHTTP(rec, req.WithContext(ctx))
		done <- startResult{rec: rec}
	}()
	select {
	case got := <-done:
		if got.rec == nil {
			t.Fatal("tenant context")
		}
		t.Fatalf("child start answered while the parent was locked: %d %s", got.rec.Code, got.rec.Body.String())
	case <-time.After(500 * time.Millisecond):
	}
	if _, err = tx.Exec(`UPDATE agent_runs SET state = 'succeeded', ended_at = started_at WHERE id = $1`, string(parent.ID)); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-done:
		if got.rec == nil {
			t.Fatal("tenant context")
		}
		assertError(t, got.rec, 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "parent run is not running")
	case <-time.After(10 * time.Second):
		t.Fatal("child start did not answer within 10 s of the parent's end")
	}
}

// ownerStatement runs stmt in its own migration-owner transaction with a 1 s lock timeout and
// returns how long it took.
func ownerStatement(t *testing.T, fx *pgFixture, stmt string, args ...any) (time.Duration, error) {
	t.Helper()
	began := time.Now()
	tx, err := fx.admin.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`SET LOCAL lock_timeout = '1s'`); err != nil {
		return 0, err
	}
	if _, err = tx.Exec(stmt, args...); err != nil {
		return time.Since(began), err
	}
	err = tx.Commit()
	return time.Since(began), err
}

// TestChildStartBlocksNoRenewalOrKill (F18): a child start held open in its run-start hook blocks
// neither the parent's lease renewal nor the suspension of its PeerCall.
func TestChildStartBlocksNoRenewalOrKill(t *testing.T) {
	fx := mustFixture(t)
	tenant := mustID(t)
	handler := runHandler(fx.app)
	a, b := seedAgent(t, handler, tenant, "hold-a"), seedAgent(t, handler, tenant, "hold-b")
	root := decodeOK[AgentRun](t, startChild(t, handler, tenant, "operator", a, lineageKey(tenant, "root"), "", "", "local"), http.StatusCreated)
	if n := countRows(t, fx.admin, `SELECT count(*) FROM agent_runs WHERE id = $1 AND NOT attached AND lease_expires_at IS NOT NULL`, string(root.ID)); n != 1 {
		t.Fatal("parent has no lease deadline")
	}
	p := insertPeerCall(t, fx, tenant, a.agent, b.agent, "local", "active", time.Now().UTC().Add(time.Hour))

	entered, release := make(chan struct{}, 1), make(chan struct{})
	hooked := NewHandler(NewService(fx.app, WithPack(func(context.Context) bool { return true }), WithRunStartHook(func(context.Context, AgentRun) error {
		entered <- struct{}{}
		select {
		case <-release:
		case <-time.After(10 * time.Second):
		}
		return nil
	})))
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/agents/"+b.agent+"/runs", bytes.NewBufferString(lineageBody(b.version, string(root.ID), p, "local", "")))
		ctx, err := tenancy.WithTenant(req.Context(), tenant)
		if err != nil {
			done <- nil
			return
		}
		ctx = WithActor(ctx, Actor{PrincipalID: principal, Role: "operator", RequestID: requestID, TraceID: traceID, SpanID: spanID,
			IdempotencyKey: lineageKey(tenant, "child"), Environment: "local"})
		hooked.ServeHTTP(rec, req.WithContext(ctx))
		done <- rec
	}()
	select {
	case <-entered:
	case rec := <-done:
		close(release)
		if rec == nil {
			t.Fatal("tenant context")
		}
		t.Fatalf("child start answered before its hook: %d %s", rec.Code, rec.Body.String())
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("child start never reached its hook")
	}

	renewal, renewErr := ownerStatement(t, fx, `UPDATE agent_runs SET lease_expires_at = lease_expires_at WHERE id = $1`, string(root.ID))
	suspension, suspendErr := ownerStatement(t, fx, `UPDATE a2a_peer_calls SET state = 'suspended', suspended_at = now() WHERE id = $1`, p)
	close(release)
	var rec *httptest.ResponseRecorder
	select {
	case rec = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("child start did not answer within 10 s of its release")
	}
	if renewErr != nil || renewal > time.Second {
		t.Fatalf("parent renewal while a child start was held: %v after %s", renewErr, renewal)
	}
	if suspendErr != nil || suspension > time.Second {
		t.Fatalf("peer call suspension while a child start was held: %v after %s", suspendErr, suspension)
	}
	if rec == nil {
		t.Fatal("tenant context")
	}
	if child := decodeOK[AgentRun](t, rec, http.StatusCreated); child.PeerCallID == nil || *child.PeerCallID != p {
		t.Fatalf("held child = %s", rec.Body.String())
	}
}

// TestAgentStartsChildRun (F12): an agent principal names only runs it may name; any other run is
// the 404 of a random id, whatever its state.
func TestAgentStartsChildRun(t *testing.T) {
	fx := mustFixture(t)
	tenant := mustID(t)
	handler := runHandler(fx.app)
	a, b, c := seedAgent(t, handler, tenant, "self-hop-a"), seedAgent(t, handler, tenant, "self-hop-b"), seedAgent(t, handler, tenant, "self-hop-c")
	root := decodeOK[AgentRun](t, startChild(t, handler, tenant, "operator", a, lineageKey(tenant, "root"), "", "", "local"), http.StatusCreated)
	r := string(root.ID)
	ab := insertPeerCall(t, fx, tenant, a.agent, b.agent, "local", "active", time.Now().UTC().Add(time.Hour))
	ended := startRun(t, handler, tenant, a, lineageKey(tenant, "ended"), "coding.agent", true)
	if rec := endRun(t, handler, tenant, "operator", a, string(ended.ID), lineageKey(tenant, "ended-end"), RunSucceeded); rec.Code != http.StatusOK {
		t.Fatalf("end = %d %s", rec.Code, rec.Body.String())
	}
	runsOf := func(x seededAgent) string { return "/v1/agents/" + x.agent + "/runs" }

	// B's own child of R through the PeerCall A->B: attached whatever the body says.
	key := lineageKey(tenant, "b-child")
	rec := agentCall(t, handler, http.MethodPost, runsOf(b), tenant, b.agent, key, lineageBody(b.version, r, ab, "local", `,"attached":false`))
	child := decodeOK[AgentRun](t, rec, http.StatusCreated)
	if !child.Attached || child.PeerCallID == nil || *child.PeerCallID != ab || strPtr(child.RootRunID) != r {
		t.Fatalf("agent child = %s", rec.Body.String())
	}
	if got := auditData(t, fx, tenant, "agp.agent.run.start"); got["started_by"] != "agent" || got["lineage"] != "child" || got["hop"] != "peer_call" {
		t.Fatalf("agent child audit data = %v", got)
	}

	reference := agentCall(t, handler, http.MethodPost, runsOf(c), tenant, c.agent, lineageKey(tenant, "c-random"), lineageBody(c.version, mustID(t), "", "local", ""))
	assertError(t, reference, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	want := withoutRequestID(t, reference)
	for name, body := range map[string]string{
		"running run of another agent": lineageBody(c.version, r, "", "local", ""),
		"ended run of another agent":   lineageBody(c.version, string(ended.ID), "", "local", ""),
		"peer call of another callee":  lineageBody(c.version, r, ab, "local", ""),
	} {
		unchanged(t, fx, tenant, name, func() {
			got := agentCall(t, handler, http.MethodPost, runsOf(c), tenant, c.agent, lineageKey(tenant, strings.ReplaceAll(name, " ", "-")), body)
			if got.Code != http.StatusNotFound || withoutRequestID(t, got) != want {
				t.Fatalf("%s = %d %s, want the random id's 404 %s", name, got.Code, got.Body.String(), reference.Body.String())
			}
		})
	}

	// A's own child of its own run needs no PeerCall.
	decodeOK[AgentRun](t, agentCall(t, handler, http.MethodPost, runsOf(a), tenant, a.agent, lineageKey(tenant, "a-child"), lineageBody(a.version, r, "", "local", "")), http.StatusCreated)

	// A person keeps the relation's own message.
	assertError(t, startChild(t, handler, tenant, "operator", c, lineageKey(tenant, "person-c"), r, "", "local"), 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "peer call required")
}

// TestChildRunStoreFault (F40): a parent read that fails (here a deadline while the parent is
// locked) is 503 and writes nothing.
func TestChildRunStoreFault(t *testing.T) {
	fx := mustFixture(t)
	tenant := mustID(t)
	handler := runHandler(fx.app)
	a := seedAgent(t, handler, tenant, "fault-a")
	root := decodeOK[AgentRun](t, startChild(t, handler, tenant, "operator", a, lineageKey(tenant, "root"), "", "", "local"), http.StatusCreated)

	tx, err := fx.admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`SELECT 1 FROM agent_runs WHERE id = $1 FOR UPDATE`, string(root.ID)); err != nil {
		t.Fatal(err)
	}
	unchanged(t, fx, tenant, "parent read fault", func() {
		req := httptest.NewRequest(http.MethodPost, "/v1/agents/"+a.agent+"/runs", bytes.NewBufferString(lineageBody(a.version, string(root.ID), "", "local", "")))
		ctx, cancel := context.WithTimeout(req.Context(), 300*time.Millisecond)
		defer cancel()
		ctx, err := tenancy.WithTenant(ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		ctx = WithActor(ctx, Actor{PrincipalID: principal, Role: "operator", RequestID: requestID, TraceID: traceID, SpanID: spanID,
			IdempotencyKey: lineageKey(tenant, "child"), Environment: "local"})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req.WithContext(ctx))
		assertError(t, rec, 503, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
	})
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
}

// appInsert inserts an agent_runs row as tenancy_app bound to tenant and scans its RETURNING list.
func appInsert(fx *pgFixture, tenant, stmt string, args []any, dest ...any) error {
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		return err
	}
	tx, err := fx.app.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return err
	}
	if len(dest) > 0 {
		err = tx.QueryRowContext(ctx, stmt, args...).Scan(dest...)
	} else {
		_, err = tx.ExecContext(ctx, stmt, args...)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

// pqRefusal asserts err is the Postgres error code (and message or constraint, when given).
func pqRefusal(t *testing.T, name string, err error, code, message, constraint string) {
	t.Helper()
	var pqErr *pq.Error
	if !errors.As(err, &pqErr) {
		t.Fatalf("%s: err = %v, want %s", name, err, code)
	}
	if string(pqErr.Code) != code || (message != "" && pqErr.Message != message) || (constraint != "" && pqErr.Constraint != constraint) {
		t.Fatalf("%s: %s %q constraint %q, want %s %q %q", name, pqErr.Code, pqErr.Message, pqErr.Constraint, code, message, constraint)
	}
}

const rawRunInsert = `INSERT INTO agent_runs (id, tenant_id, agent_version_id, purpose, environment, state, started_at, idempotency_key, attached,
	parent_run_id, root_run_id, peer_call_id, hop_token_id)
	VALUES ($1, $2, $3, 'coding.agent', 'local', 'running', now(), $4, $5, $6::uuid, $7::uuid, $8::uuid, $9::uuid)`

// TestLineageRowRules (F2, F4, F11, F15, F39): governance 0040's trigger, CHECK and grants.
func TestLineageRowRules(t *testing.T) {
	fx := mustFixture(t)
	tenant, tenantB := mustID(t), mustID(t)
	handler := runHandler(fx.app)
	a, b := seedAgent(t, handler, tenant, "rows-a"), seedAgent(t, handler, tenant, "rows-b")
	bb := seedAgent(t, handler, tenantB, "rows-other")
	root := decodeOK[AgentRun](t, startChild(t, handler, tenant, "operator", a, lineageKey(tenant, "root"), "", "", "local"), http.StatusCreated)
	r := string(root.ID)
	p := insertPeerCall(t, fx, tenant, a.agent, b.agent, "local", "active", time.Now().UTC().Add(time.Hour))
	var none any

	// A not-attached cross-agent child naming a root and a hop token: the trigger owns both, and
	// 0037's trigger still gives the adoption deadline.
	child := mustID(t)
	var storedRoot, hop, supervisor sql.NullString
	var deadline float64
	err := appInsert(fx, tenant, rawRunInsert+` RETURNING root_run_id::text, hop_token_id::text, supervisor_id::text, extract(epoch FROM lease_expires_at - now())::float8`,
		[]any{child, tenant, b.version, lineageKey(tenant, "raw-child"), false, r, mustID(t), p, mustID(t)}, &storedRoot, &hop, &supervisor, &deadline)
	if err != nil {
		t.Fatalf("child insert: %v", err)
	}
	if storedRoot.String != r || hop.Valid || supervisor.Valid || deadline < 119 || deadline > 121 {
		t.Fatalf("child row: root %v hop %v supervisor %v deadline %.1f s", storedRoot, hop, supervisor, deadline)
	}
	stored := storedLineage(t, fx, child)
	if stored[0].String != r || stored[1].String != r || stored[2].String != p || stored[3].Valid {
		t.Fatalf("child lineage = %v", stored)
	}

	// An attached child: no lease, its lineage.
	attached := mustID(t)
	var leaseExpires sql.NullTime
	var epoch int64
	if err = appInsert(fx, tenant, rawRunInsert+` RETURNING root_run_id::text, supervisor_id::text, lease_expires_at, lease_epoch`,
		[]any{attached, tenant, a.version, lineageKey(tenant, "raw-attached"), true, r, none, none, none}, &storedRoot, &supervisor, &leaseExpires, &epoch); err != nil {
		t.Fatalf("attached child insert: %v", err)
	}
	if storedRoot.String != r || supervisor.Valid || leaseExpires.Valid || epoch != 0 {
		t.Fatalf("attached child: root %v supervisor %v lease %v epoch %d", storedRoot, supervisor, leaseExpires, epoch)
	}

	// A root naming a root: NULL lineage.
	rootRow := mustID(t)
	if err = appInsert(fx, tenant, rawRunInsert, []any{rootRow, tenant, a.version, lineageKey(tenant, "raw-root"), true, none, mustID(t), none, none}); err != nil {
		t.Fatalf("root insert: %v", err)
	}
	if stored = storedLineage(t, fx, rootRow); stored[0].Valid || stored[1].Valid || stored[2].Valid || stored[3].Valid {
		t.Fatalf("root lineage = %v", stored)
	}

	// A PeerCall without a parent: the CHECK.
	err = appInsert(fx, tenant, rawRunInsert, []any{mustID(t), tenant, a.version, lineageKey(tenant, "raw-orphan-peer"), true, none, none, p, none})
	pqRefusal(t, "peer call without parent", err, "23514", "", "agent_runs_lineage")

	// The lineage is never updated by tenancy_app.
	err = appInsert(fx, tenant, `UPDATE agent_runs SET parent_run_id = NULL WHERE id = $1`, []any{child})
	pqRefusal(t, "update parent_run_id", err, "42501", "", "")
	err = appInsert(fx, tenant, `UPDATE agent_runs SET root_run_id = $2 WHERE id = $1`, []any{child, mustID(t)})
	pqRefusal(t, "update root_run_id", err, "42501", "", "")

	// Another tenant's parent, as tenancy_app bound to B (RLS hides it) and as the migration owner.
	err = appInsert(fx, tenantB, rawRunInsert, []any{mustID(t), tenantB, bb.version, lineageKey(tenantB, "raw-foreign-app"), true, r, none, none, none})
	pqRefusal(t, "app: other tenant's parent", err, "23514", "invalid agent run parent", "")
	_, err = fx.admin.Exec(rawRunInsert, mustID(t), tenantB, bb.version, lineageKey(tenantB, "raw-foreign-owner"), true, r, none, none, none)
	pqRefusal(t, "owner: other tenant's parent", err, "23514", "invalid agent run parent", "")

	// Another tenant's PeerCall on a child of a B run, as the migration owner.
	bRoot := decodeOK[AgentRun](t, startChild(t, handler, tenantB, "operator", bb, lineageKey(tenantB, "root"), "", "", "local"), http.StatusCreated)
	_, err = fx.admin.Exec(rawRunInsert, mustID(t), tenantB, bb.version, lineageKey(tenantB, "raw-foreign-peer"), true, string(bRoot.ID), none, p, none)
	pqRefusal(t, "owner: other tenant's peer call", err, "23514", "invalid agent run peer call", "")
}
