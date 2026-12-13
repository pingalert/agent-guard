//go:build integration

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
)

// against real Postgres: GET /v1/agent-runs/{root}/tree.

func treePath(root string) string { return "/v1/agent-runs/" + root + "/tree" }

func readTree(t *testing.T, handler http.Handler, tenant, role, root string) *httptest.ResponseRecorder {
	t.Helper()
	return call(t, handler, http.MethodGet, treePath(root), tenant, role, "", "", nil)
}

func treeAudits(t *testing.T, fx *pgFixture, tenant string) int {
	t.Helper()
	return countRows(t, fx.admin, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'audit.read' AND resource = 'agent_run_tree' AND outcome = 'allowed'`, tenant)
}

// agentLink is a Tool Gateway call of agent a naming run.
func agentLink(a seededAgent, run, outcome string, taint ...string) toolgw.AuditRecord {
	rec := toolgw.AuditRecord{PrincipalID: a.agent, AgentID: a.agent, AgentRunID: run, AgentVersionID: a.version, Capability: "kb.search",
		Outcome: outcome, Reason: "policy_allow", TaintLabels: taint}
	if outcome == "denied" {
		rec.Capability, rec.Reason = "crm.export", "policy_deny"
	}
	return rec
}

var treeNodeKeys = []string{"id", "agent_id", "agent_name", "agent_version_id", "agent_version_ordinal", "purpose", "environment", "state", "started_at",
	"ended_at", "attached", "parent_run_id", "root_run_id", "peer_call_id", "peer_call_state", "hop_token_id", "depth", "totals", "taint_labels"}

// TestRunTreeReadsLineageAndTotals (F24, F25, F27, F29, F30, F32 to F35, F40).
func TestRunTreeReadsLineageAndTotals(t *testing.T) {
	fx := mustFixture(t)
	tenant, tenantB := mustID(t), mustID(t)
	handler := runHandler(fx.app)
	a, b, c := seedAgent(t, handler, tenant, "tree-a"), seedAgent(t, handler, tenant, "tree-b"), seedAgent(t, handler, tenant, "tree-c")
	later := time.Now().UTC().Add(time.Hour)
	start := func(x seededAgent, name, parent, peerCall string) string {
		t.Helper()
		run := decodeOK[AgentRun](t, startChild(t, handler, tenant, "operator", x, lineageKey(tenant, name), parent, peerCall, "local"), http.StatusCreated)
		time.Sleep(2 * time.Millisecond)
		return string(run.ID)
	}
	p := insertPeerCall(t, fx, tenant, a.agent, b.agent, "local", "active", later)
	r := start(a, "r", "", "")
	c1 := start(a, "c1", r, "")
	c2 := start(b, "c2", r, p)
	g := start(b, "g", c2, "")

	gatewayCall(t, fx.app, tenant, agentLink(b, c2, "allowed", "pii", "secret"), false)
	gatewayCall(t, fx.app, tenant, agentLink(b, c2, "denied", "secret"), false)
	gatewayCall(t, fx.app, tenant, agentLink(c, c2, "allowed", "web"), false) // another agent claiming C2's run
	modelCall(t, fx.app, tenant, modelgw.Link{AgentID: a.agent, AgentRunID: r, AgentVersionID: a.version}, 100)
	modelCall(t, fx.app, tenant, modelgw.Link{AgentID: b.agent, AgentRunID: g, AgentVersionID: b.version}, 50)
	now := time.Now().UTC().Truncate(time.Microsecond)
	insertApproval(t, fx.admin, tenant, c1, "billing.lookup", 40, now, nil, nil, "pending")
	// Tenant B's rows naming C2's id: RLS keeps them out.
	gatewayCall(t, fx.app, tenantB, agentLink(b, c2, "allowed", "xb"), false)
	modelCall(t, fx.app, tenantB, modelgw.Link{AgentID: b.agent, AgentRunID: c2, AgentVersionID: b.version}, 7)
	insertApproval(t, fx.admin, tenantB, c2, "billing.lookup", 40, now, nil, nil, "pending")

	audits := treeAudits(t, fx, tenant)
	rec := readTree(t, handler, tenant, "auditor", r)
	tree := decodeOK[RunTree](t, rec, http.StatusOK)
	if treeAudits(t, fx, tenant) != audits+1 {
		t.Fatal("a tree read appended no agent_run_tree audit row")
	}
	var raw struct {
		Nodes []map[string]any `json:"nodes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	if string(tree.RootRunID) != r || len(tree.Nodes) != 4 || len(raw.Nodes) != 4 || tree.Truncated {
		t.Fatalf("tree = %s", rec.Body.String())
	}
	for i, want := range []struct {
		id    string
		depth int
	}{{r, 0}, {c1, 1}, {c2, 1}, {g, 2}} {
		node := tree.Nodes[i]
		if string(node.ID) != want.id || node.Depth == nil || *node.Depth != want.depth {
			t.Fatalf("node %d = %s depth %v, want %s depth %d", i, node.ID, node.Depth, want.id, want.depth)
		}
		for _, key := range treeNodeKeys {
			if _, ok := raw.Nodes[i][key]; !ok {
				t.Fatalf("node %d has no %s: %v", i, key, raw.Nodes[i])
			}
		}
		if raw.Nodes[i]["hop_token_id"] != nil {
			t.Fatalf("node %d hop_token_id = %v", i, raw.Nodes[i]["hop_token_id"])
		}
		if i > 0 && strPtr(node.RootRunID) != r {
			t.Fatalf("node %d root = %v", i, node.RootRunID)
		}
	}
	root, child1, child2, grand := tree.Nodes[0], tree.Nodes[1], tree.Nodes[2], tree.Nodes[3]
	if root.ParentRunID != nil || root.RootRunID != nil || strPtr(child1.ParentRunID) != r || strPtr(child2.ParentRunID) != r || strPtr(grand.ParentRunID) != c2 {
		t.Fatalf("parents: %v %v %v %v", root.ParentRunID, child1.ParentRunID, child2.ParentRunID, grand.ParentRunID)
	}
	if strPtr(child2.PeerCallID) != p || strPtr(child2.PeerCallState) != "active" || child1.PeerCallID != nil || child1.PeerCallState != nil {
		t.Fatalf("peer calls: c1 %v %v, c2 %v %v", child1.PeerCallID, child1.PeerCallState, child2.PeerCallID, child2.PeerCallState)
	}
	if got := child2.Totals; got != (TimelineTotals{ToolCalls: 2, Allowed: 1, Denied: 1}) {
		t.Fatalf("c2 totals = %+v", got)
	}
	if !reflect.DeepEqual(child2.TaintLabels, []string{"pii", "secret"}) || len(child1.TaintLabels) != 0 || raw.Nodes[1]["taint_labels"] == nil {
		t.Fatalf("taint: c1 %v, c2 %v", child1.TaintLabels, child2.TaintLabels)
	}
	if child1.Totals.Approvals != 1 || child2.Totals.Approvals != 0 {
		t.Fatalf("approvals: c1 %d, c2 %d", child1.Totals.Approvals, child2.Totals.Approvals)
	}
	if root.Totals.ModelCalls != 1 || root.Totals.CostMicros != 100 || grand.Totals.CostMicros != 50 || grand.Totals.ModelCalls != 1 {
		t.Fatalf("model totals: r %+v, g %+v", root.Totals, grand.Totals)
	}
	if want := (TimelineTotals{ToolCalls: 2, Allowed: 1, Denied: 1, Approvals: 1, ModelCalls: 2, CostMicros: 150}); tree.Totals != want {
		t.Fatalf("tree totals = %+v, want %+v", tree.Totals, want)
	}

	// PeerCall states: suspended, then revoked; an active PeerCall past its expiry reads expired.
	if _, err := fx.admin.Exec(`UPDATE a2a_peer_calls SET state = 'suspended', suspended_at = now() WHERE id = $1`, p); err != nil {
		t.Fatal(err)
	}
	if got := decodeOK[RunTree](t, readTree(t, handler, tenant, "auditor", r), http.StatusOK); strPtr(got.Nodes[2].PeerCallState) != "suspended" {
		t.Fatalf("suspended peer call reads %v", got.Nodes[2].PeerCallState)
	}
	if _, err := fx.admin.Exec(`UPDATE a2a_peer_calls SET state = 'revoked', revoked_at = now(), suspended_at = NULL WHERE id = $1`, p); err != nil {
		t.Fatal(err)
	}
	if got := decodeOK[RunTree](t, readTree(t, handler, tenant, "auditor", r), http.StatusOK); strPtr(got.Nodes[2].PeerCallState) != "revoked" {
		t.Fatalf("revoked peer call reads %v", got.Nodes[2].PeerCallState)
	}
	fresh := insertPeerCall(t, fx, tenant, a.agent, b.agent, "local", "active", time.Now().UTC().Add(time.Hour))
	c3 := start(b, "c3", r, fresh)
	ahead := NewHandler(NewService(fx.app, WithPack(func(context.Context) bool { return true }), WithClock(func() time.Time { return time.Now().Add(2 * time.Hour) })))
	expiredTree := decodeOK[RunTree](t, readTree(t, ahead, tenant, "auditor", r), http.StatusOK)
	if last := expiredTree.Nodes[len(expiredTree.Nodes)-1]; string(last.ID) != c3 || strPtr(last.PeerCallState) != "expired" {
		t.Fatalf("expired peer call: node %s reads %v", last.ID, last.PeerCallState)
	}
	if now := decodeOK[RunTree](t, readTree(t, handler, tenant, "auditor", r), http.StatusOK); strPtr(now.Nodes[len(now.Nodes)-1].PeerCallState) != "active" {
		t.Fatal("an unexpired peer call reads other than active")
	}

	// Refusals.
	decodeOK[RunTree](t, readTree(t, handler, tenant, "operator", r), http.StatusOK)
	audits = treeAudits(t, fx, tenant)
	for _, role := range []string{"reviewer", "adjudicator", "security-lead"} {
		assertError(t, readTree(t, handler, tenant, role, r), 403, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied")
	}
	assertError(t, agentCall(t, handler, http.MethodGet, treePath(r), tenant, a.agent, "", ""), 403, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied")
	cancelled := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, treePath(r), nil)
		ctx, cancel := context.WithCancel(req.Context())
		cancel()
		ctx, err := tenancy.WithTenant(ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		ctx = WithActor(ctx, Actor{PrincipalID: principal, Role: "auditor", RequestID: requestID, TraceID: traceID, SpanID: spanID, Environment: "local"})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req.WithContext(ctx))
		return rec
	}()
	assertError(t, cancelled, 503, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
	assertError(t, call(t, handler, http.MethodGet, treePath(r)+"?limit=5", tenant, "auditor", "", "", nil), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
	assertError(t, readTree(t, handler, tenant, "auditor", c1), 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "run is not a root run")
	random := readTree(t, handler, tenant, "auditor", mustID(t))
	assertError(t, random, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	foreign := readTree(t, handler, tenantB, "auditor", r)
	assertError(t, foreign, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	if withoutRequestID(t, random) != withoutRequestID(t, foreign) {
		t.Fatalf("other tenant's root %s differs from a random id's %s", foreign.Body.String(), random.Body.String())
	}
	if n := treeAudits(t, fx, tenant); n != audits {
		t.Fatalf("refused reads appended %d agent_run_tree audit rows", n-audits)
	}
	if n := treeAudits(t, fx, tenantB); n != 0 {
		t.Fatalf("tenant B's refused read appended %d audit rows", n)
	}
}

// insertDescendants inserts n children of root, as the migration owner in one statement, one
// microsecond apart after the root's start, and returns their ids in start order.
func insertDescendants(t *testing.T, fx *pgFixture, tenant, version, root string, n int) []string {
	t.Helper()
	ids := make([]string, n)
	for i := range ids {
		ids[i] = mustID(t)
	}
	if _, err := fx.admin.Exec(`INSERT INTO agent_runs (id, tenant_id, agent_version_id, purpose, environment, state, started_at, idempotency_key, attached, parent_run_id)
		SELECT d.id, $2, $3, 'coding.agent', 'local', 'running', r.started_at + d.n * interval '1 microsecond', 'tree-' || d.id::text, true, r.id
		FROM unnest($1::uuid[]) WITH ORDINALITY AS d(id, n) JOIN agent_runs r ON r.id = $4::uuid`, pq.Array(ids), tenant, version, root); err != nil {
		t.Fatalf("insert %d descendants: %v", n, err)
	}
	return ids
}

// TestRunTreeTruncates (F26): at most 500 nodes, the root first, the rest in start order.
func TestRunTreeTruncates(t *testing.T) {
	fx := mustFixture(t)
	tenant := mustID(t)
	handler := runHandler(fx.app)
	a := seedAgent(t, handler, tenant, "wide-a")
	for _, c := range []struct {
		descendants int
		truncated   bool
	}{{520, true}, {499, false}, {500, true}} {
		root := decodeOK[AgentRun](t, startChild(t, handler, tenant, "operator", a, lineageKey(tenant, fmt.Sprintf("root-%d", c.descendants)), "", "", "local"), http.StatusCreated)
		ids := insertDescendants(t, fx, tenant, a.version, string(root.ID), c.descendants)
		tree := decodeOK[RunTree](t, readTree(t, handler, tenant, "auditor", string(root.ID)), http.StatusOK)
		if len(tree.Nodes) != MaxTreeNodes || tree.Truncated != c.truncated || tree.Nodes[0].ID != root.ID {
			t.Fatalf("%d descendants: %d nodes, truncated %v, first %s", c.descendants, len(tree.Nodes), tree.Truncated, tree.Nodes[0].ID)
		}
		for i, node := range tree.Nodes[1:] {
			if string(node.ID) != ids[i] || node.Depth == nil || *node.Depth != 1 {
				t.Fatalf("%d descendants: node %d = %s, want %s at depth 1", c.descendants, i+1, node.ID, ids[i])
			}
		}
	}
}

// TestRunTreeTaintLabelsCapped (F28): a node's taint labels are distinct, sorted and at most 32.
func TestRunTreeTaintLabelsCapped(t *testing.T) {
	fx := mustFixture(t)
	tenant := mustID(t)
	handler := runHandler(fx.app)
	a := seedAgent(t, handler, tenant, "taint-a")
	root := decodeOK[AgentRun](t, startChild(t, handler, tenant, "operator", a, lineageKey(tenant, "root"), "", "", "local"), http.StatusCreated)
	child := decodeOK[AgentRun](t, startChild(t, handler, tenant, "operator", a, lineageKey(tenant, "child"), string(root.ID), "", "local"), http.StatusCreated)
	labels := func(from, to int) []string {
		var out []string
		for i := from; i < to; i++ {
			out = append(out, fmt.Sprintf("l%02d", i))
		}
		return out
	}
	gatewayCall(t, fx.app, tenant, agentLink(a, string(child.ID), "allowed", labels(0, 20)...), false)
	gatewayCall(t, fx.app, tenant, agentLink(a, string(child.ID), "allowed", labels(20, 40)...), false)
	tree := decodeOK[RunTree](t, readTree(t, handler, tenant, "auditor", string(root.ID)), http.StatusOK)
	if len(tree.Nodes) != 2 || !reflect.DeepEqual(tree.Nodes[1].TaintLabels, labels(0, 32)) {
		t.Fatalf("taint labels = %v, want l00..l31", tree.Nodes[1].TaintLabels)
	}
}
