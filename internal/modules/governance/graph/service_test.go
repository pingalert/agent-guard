package graph

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// --- buildGraph / Validate: pure, no database (named unit tests) ---

func nodeIDs(g CapabilityGraphV1, kind NodeKind) map[string]bool {
	out := map[string]bool{}
	for _, n := range g.Nodes {
		if n.Kind == kind {
			out[n.RegistryRef] = true
		}
	}
	return out
}

func edgeExists(g CapabilityGraphV1, from, to string) bool {
	for _, e := range g.Edges {
		if e.From == from && e.To == to {
			return true
		}
	}
	return false
}

// TestUnregisteredNodeRejected: a delegation whose grantee is not present in the registered
// agent set at all (never a row in the agent registry) must contribute no delegation node and
// no edge -- the whole row is rejected, not partially included.
func TestUnregisteredNodeRejected(t *testing.T) {
	agents := []AgentRef{{ID: "a1", Origin: "hosted", AttachmentMode: "hosted"}}
	tools := []ToolRef{{Name: "github.pr.merge"}}
	delegations := []DelegationRef{
		{ID: "d1", GranteePrincipalID: "a1", Capabilities: []string{"github.pr.merge"}, Live: true},
		{ID: "d2", GranteePrincipalID: "unregistered-agent-id", Capabilities: []string{"github.pr.merge"}, Live: true},
	}
	g := buildGraph(agents, tools, delegations)
	if err := Validate(g); err != nil {
		t.Fatalf("valid graph rejected: %v", err)
	}
	delegationRefs := nodeIDs(g, NodeDelegation)
	if delegationRefs["d2"] {
		t.Fatalf("delegation d2 (unregistered grantee) must not become a node: %+v", g.Nodes)
	}
	if !delegationRefs["d1"] {
		t.Fatalf("delegation d1 (registered grantee) must become a node: %+v", g.Nodes)
	}
	for _, e := range g.Edges {
		if e.From == "delegation:d2" || e.To == "delegation:d2" {
			t.Fatalf("no edge may reference the rejected delegation d2: %+v", e)
		}
	}
}

// TestDiscoveredHasNoQualifiedInvokeEdge: a discovered-origin agent (a legitimate agent
// registry origin, but never a registered node for this graph) that has been granted a
// delegation must never gain a can-invoke edge, and must never appear as an agent node.
func TestDiscoveredHasNoQualifiedInvokeEdge(t *testing.T) {
	agents := []AgentRef{
		{ID: "a-discovered", Origin: "discovered", AttachmentMode: "discovered"},
		{ID: "a-hosted", Origin: "hosted", AttachmentMode: "hosted"},
	}
	tools := []ToolRef{{Name: "github.pr.merge"}}
	delegations := []DelegationRef{
		{ID: "d1", GranteePrincipalID: "a-discovered", Capabilities: []string{"github.pr.merge"}, Live: true},
	}
	g := buildGraph(agents, tools, delegations)
	if err := Validate(g); err != nil {
		t.Fatalf("valid graph rejected: %v", err)
	}
	if nodeIDs(g, NodeAgent)["a-discovered"] {
		t.Fatalf("discovered agent must never become a node: %+v", g.Nodes)
	}
	if len(g.Edges) != 0 {
		t.Fatalf("a discovered grantee must never gain a can-invoke edge, got %+v", g.Edges)
	}
	if nodeIDs(g, NodeDelegation)["d1"] {
		t.Fatalf("a delegation whose sole grantee is discovered must not become a node either: %+v", g.Nodes)
	}
}

// Origin and attachment_mode are independent, mutable columns in the
// agent registry (nothing ties them together, and attachment_mode is PATCHable after
// creation), and the registry itself decides "discovered" by attachment_mode alone
// (agent.RequireQualifyEligible: "the attachment mode wins over a stored flag"). An agent
// with a registered origin but attachment_mode=discovered (created directly that way, or
// updated to it later) must be excluded exactly like a fully-discovered agent -- Origin alone
// was not a sufficient admission check. These three cases cover both mixed combinations plus
// a positive control that both-fields-registered still gets in (guards against a fix that
// over-excludes).

// TestDiscoveredAttachmentModeExcludedEvenWhenOriginRegistered: {origin: hosted,
// attachment_mode: discovered} must be excluded, same as a fully discovered agent.
func TestDiscoveredAttachmentModeExcludedEvenWhenOriginRegistered(t *testing.T) {
	agents := []AgentRef{{ID: "a1", Origin: "hosted", AttachmentMode: "discovered"}}
	tools := []ToolRef{{Name: "github.pr.merge"}}
	delegations := []DelegationRef{
		{ID: "d1", GranteePrincipalID: "a1", Capabilities: []string{"github.pr.merge"}, Live: true},
	}
	g := buildGraph(agents, tools, delegations)
	if err := Validate(g); err != nil {
		t.Fatalf("valid graph rejected: %v", err)
	}
	if nodeIDs(g, NodeAgent)["a1"] {
		t.Fatalf("origin=hosted but attachment_mode=discovered must still be excluded: %+v", g.Nodes)
	}
	if len(g.Edges) != 0 || nodeIDs(g, NodeDelegation)["d1"] {
		t.Fatalf("no edge or delegation node for a discovered-attachment-mode grantee: nodes=%+v edges=%+v", g.Nodes, g.Edges)
	}
}

// TestDiscoveredOriginExcludedEvenWhenAttachmentModeRegistered: {origin: discovered,
// attachment_mode: hosted} must also be excluded -- the reverse mismatch.
func TestDiscoveredOriginExcludedEvenWhenAttachmentModeRegistered(t *testing.T) {
	agents := []AgentRef{{ID: "a1", Origin: "discovered", AttachmentMode: "hosted"}}
	tools := []ToolRef{{Name: "github.pr.merge"}}
	delegations := []DelegationRef{
		{ID: "d1", GranteePrincipalID: "a1", Capabilities: []string{"github.pr.merge"}, Live: true},
	}
	g := buildGraph(agents, tools, delegations)
	if err := Validate(g); err != nil {
		t.Fatalf("valid graph rejected: %v", err)
	}
	if nodeIDs(g, NodeAgent)["a1"] {
		t.Fatalf("origin=discovered but attachment_mode=hosted must still be excluded: %+v", g.Nodes)
	}
	if len(g.Edges) != 0 || nodeIDs(g, NodeDelegation)["d1"] {
		t.Fatalf("no edge or delegation node for a discovered-origin grantee: nodes=%+v edges=%+v", g.Nodes, g.Edges)
	}
}

// TestRegisteredAgentBothFieldsNonDiscoveredIncluded: positive control -- an agent with both
// origin and attachment_mode registered (non-discovered) is still admitted with its edge,
// proving the stricter (both-fields) check does not over-exclude legitimate agents.
func TestRegisteredAgentBothFieldsNonDiscoveredIncluded(t *testing.T) {
	agents := []AgentRef{{ID: "a1", Origin: "hosted", AttachmentMode: "hosted"}}
	tools := []ToolRef{{Name: "github.pr.merge"}}
	delegations := []DelegationRef{
		{ID: "d1", GranteePrincipalID: "a1", Capabilities: []string{"github.pr.merge"}, Live: true},
	}
	g := buildGraph(agents, tools, delegations)
	if err := Validate(g); err != nil {
		t.Fatalf("valid graph rejected: %v", err)
	}
	if !nodeIDs(g, NodeAgent)["a1"] || !nodeIDs(g, NodeDelegation)["d1"] || !nodeIDs(g, NodeTool)["github.pr.merge"] {
		t.Fatalf("a fully-registered agent must still be admitted: %+v", g.Nodes)
	}
	if !edgeExists(g, "agent:a1", "delegation:d1") || !edgeExists(g, "delegation:d1", "tool:github.pr.merge") {
		t.Fatalf("a fully-registered agent must still gain its edges: %+v", g.Edges)
	}
}

// TestUnknownOrEmptyAttachmentModeExcluded: the admission check must
// be an allowlist on BOTH Origin and AttachmentMode, never a denylist on one. The round-1 fix
// checked only `a.AttachmentMode == agent.AttachmentDiscovered`, which fails OPEN on any
// value that is not the literal string "discovered" -- an empty field (every fixture that
// never set AttachmentMode), an unrecognised value (a future enum addition, or a shadow/SaaS
// value that should never reach this far), or a differently-cased value. Each subtest first
// proves the round-1 predicate really would have wrongly admitted the value (oldFailOpenPredicate,
// reproduced verbatim from before this fix), then proves the current isDiscoveredAgent -- and
// buildGraph end to end -- correctly excludes it.
func TestUnknownOrEmptyAttachmentModeExcluded(t *testing.T) {
	// oldFailOpenPredicate is round 1's exact isDiscoveredAgent body (a denylist: reject only
	// the literal "discovered"), kept here solely to demonstrate the regression this test
	// guards against; production code no longer contains this logic.
	oldFailOpenPredicate := func(a AgentRef) bool {
		return !registeredAttachmentValues[a.Origin] || a.AttachmentMode == agent.AttachmentDiscovered
	}
	cases := []struct {
		name           string
		attachmentMode string
	}{
		{"empty", ""},
		{"unknown_value", "shadow"},
		{"different_case", "Discovered"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := AgentRef{ID: "a1", Origin: "hosted", AttachmentMode: tc.attachmentMode}
			if oldFailOpenPredicate(a) {
				t.Fatalf("test does not reproduce R1-1: the round-1 predicate already rejected attachment_mode=%q", tc.attachmentMode)
			}
			if !isDiscoveredAgent(a) {
				t.Fatalf("attachment_mode=%q must be excluded (fail closed, allowlist), got admitted", tc.attachmentMode)
			}
			tools := []ToolRef{{Name: "github.pr.merge"}}
			delegations := []DelegationRef{{ID: "d1", GranteePrincipalID: "a1", Capabilities: []string{"github.pr.merge"}, Live: true}}
			g := buildGraph([]AgentRef{a}, tools, delegations)
			if err := Validate(g); err != nil {
				t.Fatalf("valid graph rejected: %v", err)
			}
			// The registered tool node itself is unaffected (TestRegisteredToolAlwaysANode);
			// only the excluded agent's own node, its delegation's node, and every edge must
			// be absent.
			if nodeIDs(g, NodeAgent)["a1"] || nodeIDs(g, NodeDelegation)["d1"] {
				t.Fatalf("attachment_mode=%q must exclude the agent and its delegation, got nodes=%+v", tc.attachmentMode, g.Nodes)
			}
			if len(g.Edges) != 0 {
				t.Fatalf("attachment_mode=%q must produce no edge, got edges=%+v", tc.attachmentMode, g.Edges)
			}
		})
	}
}

// TestCopilotToolNotMediated: a delegation capability naming a vendor SaaS/Copilot declared
// tool (never a row in the tool registry) must never produce a tool node or a mediated edge;
// the delegation's own node/edge to its registered grantee is unaffected.
func TestCopilotToolNotMediated(t *testing.T) {
	agents := []AgentRef{{ID: "a1", Origin: "hosted", AttachmentMode: "hosted"}}
	tools := []ToolRef{{Name: "github.pr.merge"}} // the registered tool set never includes vendor SaaS tools
	delegations := []DelegationRef{
		{ID: "d1", GranteePrincipalID: "a1", Capabilities: []string{"send_email"}, Live: true}, // Copilot-declared, never registered
	}
	g := buildGraph(agents, tools, delegations)
	if err := Validate(g); err != nil {
		t.Fatalf("valid graph rejected: %v", err)
	}
	if nodeIDs(g, NodeTool)["send_email"] {
		t.Fatalf("an unregistered Copilot tool must never become a tool node: %+v", g.Nodes)
	}
	for _, e := range g.Edges {
		if e.From == "tool:send_email" || e.To == "tool:send_email" {
			t.Fatalf("an unregistered Copilot tool must never be mediated by a can-invoke edge: %+v", e)
		}
	}
	if !nodeIDs(g, NodeDelegation)["d1"] {
		t.Fatalf("d1's grantee is registered, so d1 must still become a node: %+v", g.Nodes)
	}
	if !edgeExists(g, "agent:a1", "delegation:d1") {
		t.Fatalf("d1 must still gain its grantee edge even though none of its capabilities mediated: %+v", g.Edges)
	}
	for _, e := range g.Edges {
		if e.From == "delegation:d1" {
			t.Fatalf("d1 must gain no tool edge for an unregistered capability: %+v", e)
		}
	}
}

// TestRegisteredToolAlwaysANode: every registered tool is a node, mediated or not, so the
// graph is a picture of the registered capability landscape, not only its currently-granted
// slice.
func TestRegisteredToolAlwaysANode(t *testing.T) {
	g := buildGraph(nil, []ToolRef{{Name: "github.pr.merge"}}, nil)
	if err := Validate(g); err != nil {
		t.Fatalf("valid graph rejected: %v", err)
	}
	if !nodeIDs(g, NodeTool)["github.pr.merge"] {
		t.Fatalf("registered tool with no delegation must still be a node: %+v", g.Nodes)
	}
}

// TestRevokedOrExpiredDelegationExcluded: a delegation that resolved Live=false (revoked,
// not-yet-valid, or expired, per shared.Delegation.ActiveAt) is dropped like an unregistered
// grantee -- can-invoke means currently invocable, not merely once-granted.
func TestRevokedOrExpiredDelegationExcluded(t *testing.T) {
	agents := []AgentRef{{ID: "a1", Origin: "hosted", AttachmentMode: "hosted"}}
	tools := []ToolRef{{Name: "github.pr.merge"}}
	delegations := []DelegationRef{
		{ID: "d1", GranteePrincipalID: "a1", Capabilities: []string{"github.pr.merge"}, Live: false},
	}
	g := buildGraph(agents, tools, delegations)
	if err := Validate(g); err != nil {
		t.Fatalf("valid graph rejected: %v", err)
	}
	if nodeIDs(g, NodeDelegation)["d1"] {
		t.Fatalf("a non-live delegation must not become a node: %+v", g.Nodes)
	}
	if len(g.Edges) != 0 {
		t.Fatalf("a non-live delegation must gain no edge: %+v", g.Edges)
	}
}

// --- Validate: schema-level guard (dangling edges, non-can-invoke relation, unknown kind) ---

func TestValidateRejectsDanglingEdge(t *testing.T) {
	g := CapabilityGraphV1{
		Nodes: []CapabilityNodeV1{{ID: "agent:a1", Kind: NodeAgent, RegistryRef: "a1"}},
		Edges: []CapabilityEdgeV1{{From: "agent:a1", To: "delegation:missing", Relation: RelationCanInvoke}},
	}
	if err := Validate(g); err == nil {
		t.Fatal("a dangling edge (To names no node) must be rejected")
	}
}

func TestValidateRejectsNonCanInvokeRelation(t *testing.T) {
	g := CapabilityGraphV1{
		Nodes: []CapabilityNodeV1{
			{ID: "agent:a1", Kind: NodeAgent, RegistryRef: "a1"},
			{ID: "tool:t1", Kind: NodeTool, RegistryRef: "t1"},
		},
		Edges: []CapabilityEdgeV1{{From: "agent:a1", To: "tool:t1", Relation: "owns"}},
	}
	if err := Validate(g); err == nil {
		t.Fatal("a relation other than can-invoke must be rejected")
	}
}

func TestValidateRejectsUnknownNodeKind(t *testing.T) {
	g := CapabilityGraphV1{Nodes: []CapabilityNodeV1{{ID: "x:1", Kind: NodeKind("discovered_agent"), RegistryRef: "1"}}}
	if err := Validate(g); err == nil {
		t.Fatal("an unregistered/unknown node kind must be rejected")
	}
}

func TestValidateRejectsDuplicateNodeID(t *testing.T) {
	g := CapabilityGraphV1{Nodes: []CapabilityNodeV1{
		{ID: "agent:a1", Kind: NodeAgent, RegistryRef: "a1"},
		{ID: "agent:a1", Kind: NodeAgent, RegistryRef: "a1"},
	}}
	if err := Validate(g); err == nil {
		t.Fatal("a duplicate node id must be rejected")
	}
}

func TestValidateAcceptsWellFormedGraph(t *testing.T) {
	g := CapabilityGraphV1{
		Nodes: []CapabilityNodeV1{
			{ID: "agent:a1", Kind: NodeAgent, RegistryRef: "a1"},
			{ID: "delegation:d1", Kind: NodeDelegation, RegistryRef: "d1"},
			{ID: "tool:t1", Kind: NodeTool, RegistryRef: "t1"},
		},
		Edges: []CapabilityEdgeV1{
			{From: "agent:a1", To: "delegation:d1", Relation: RelationCanInvoke},
			{From: "delegation:d1", To: "tool:t1", Relation: RelationCanInvoke},
		},
	}
	if err := Validate(g); err != nil {
		t.Fatalf("well-formed graph rejected: %v", err)
	}
}

// --- Service.Graph: pack-off and auth gating (no database needed: agents/tools/delegations
// are never reached once authorize fails) ---

func fixedActorCtx(t *testing.T, tenant string, role string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{
		PrincipalID: "01999999-0000-7000-8000-0000000000a0",
		Role:        role,
		RequestID:   "01999999-0000-7000-8000-0000000000b1",
		TraceID:     "0123456789abcdef0123456789abcdef",
		SpanID:      "0123456789abcdef",
		Environment: "local",
	})
}

func TestGraphPackOffIsNotFound(t *testing.T) {
	svc := NewService(WithPack(func(context.Context) bool { return false }))
	ctx := fixedActorCtx(t, "01999999-0000-7000-8000-000000000001", "admin")
	if _, err := svc.Graph(ctx); err != ErrNotFound {
		t.Fatalf("pack off: got %v, want ErrNotFound", err)
	}
}

func TestGraphUnauthenticatedWithoutTenant(t *testing.T) {
	svc := NewService(WithPack(func(context.Context) bool { return true }))
	if _, err := svc.Graph(context.Background()); err != ErrUnauthenticated {
		t.Fatalf("no tenant: got %v, want ErrUnauthenticated", err)
	}
}

func TestGraphForbiddenRole(t *testing.T) {
	svc := NewService(WithPack(func(context.Context) bool { return true }))
	ctx := fixedActorCtx(t, "01999999-0000-7000-8000-000000000001", "reviewer") // no agent.manage
	if _, err := svc.Graph(ctx); err != ErrForbidden {
		t.Fatalf("wrong role: got %v, want ErrForbidden", err)
	}
}

func TestGraphUnavailableWithoutUpstreams(t *testing.T) {
	svc := NewService(WithPack(func(context.Context) bool { return true }))
	ctx := fixedActorCtx(t, "01999999-0000-7000-8000-000000000001", "admin")
	if _, err := svc.Graph(ctx); err != ErrUnavailable {
		t.Fatalf("no upstreams wired: got %v, want ErrUnavailable", err)
	}
}

// fakeAgents/fakeTools/fakeDelegations let Service.Graph be exercised end-to-end (composition
// + Validate) without a database.
type fakeAgents []AgentRef

func (f fakeAgents) ListAgents(context.Context) ([]AgentRef, error) { return f, nil }

type fakeTools []ToolRef

func (f fakeTools) ListTools(context.Context) ([]ToolRef, error) { return f, nil }

type fakeDelegations []DelegationRef

func (f fakeDelegations) ListDelegations(context.Context) ([]DelegationRef, error) { return f, nil }

func TestGraphComposesFromUpstreams(t *testing.T) {
	svc := NewService(
		WithPack(func(context.Context) bool { return true }),
		WithAgents(fakeAgents{{ID: "a1", Origin: "hosted", AttachmentMode: "hosted"}, {ID: "a2", Origin: "discovered", AttachmentMode: "discovered"}}),
		WithTools(fakeTools{{Name: "github.pr.merge"}}),
		WithDelegations(fakeDelegations{
			{ID: "d1", GranteePrincipalID: "a1", Capabilities: []string{"github.pr.merge"}, Live: true},
			{ID: "d2", GranteePrincipalID: "a2", Capabilities: []string{"github.pr.merge"}, Live: true},
		}),
	)
	ctx := fixedActorCtx(t, "01999999-0000-7000-8000-000000000001", "admin")
	g, err := svc.Graph(ctx)
	if err != nil {
		t.Fatalf("Graph: %v", err)
	}
	if err := Validate(g); err != nil {
		t.Fatalf("Graph produced an invalid graph: %v", err)
	}
	if nodeIDs(g, NodeAgent)["a2"] || nodeIDs(g, NodeDelegation)["d2"] {
		t.Fatalf("discovered agent a2 (and its delegation d2) must be absent: %+v", g.Nodes)
	}
	if !nodeIDs(g, NodeAgent)["a1"] || !nodeIDs(g, NodeDelegation)["d1"] || !nodeIDs(g, NodeTool)["github.pr.merge"] {
		t.Fatalf("registered agent/delegation/tool must be present: %+v", g.Nodes)
	}
}

func TestGraphUpstreamFailureIsUnavailable(t *testing.T) {
	svc := NewService(
		WithPack(func(context.Context) bool { return true }),
		WithAgents(failingAgents{}),
		WithTools(fakeTools{}),
		WithDelegations(fakeDelegations{}),
	)
	ctx := fixedActorCtx(t, "01999999-0000-7000-8000-000000000001", "admin")
	if _, err := svc.Graph(ctx); err != ErrUnavailable {
		t.Fatalf("upstream failure: got %v, want ErrUnavailable", err)
	}
}

// TestGraphValidateFailureIsUnavailable: exercises Graph's
// defense-in-depth Validate branch directly via the validateGraph seam, since buildGraph
// itself never produces an invalid graph for Validate to actually reject.
func TestGraphValidateFailureIsUnavailable(t *testing.T) {
	original := validateGraph
	validateGraph = func(CapabilityGraphV1) error { return ErrMalformedGraph }
	defer func() { validateGraph = original }()

	svc := NewService(
		WithPack(func(context.Context) bool { return true }),
		WithAgents(fakeAgents{{ID: "a1", Origin: "hosted", AttachmentMode: "hosted"}}),
		WithTools(fakeTools{{Name: "github.pr.merge"}}),
		WithDelegations(fakeDelegations{{ID: "d1", GranteePrincipalID: "a1", Capabilities: []string{"github.pr.merge"}, Live: true}}),
	)
	ctx := fixedActorCtx(t, "01999999-0000-7000-8000-000000000001", "admin")
	if _, err := svc.Graph(ctx); err != ErrUnavailable {
		t.Fatalf("forced Validate failure: got %v, want ErrUnavailable", err)
	}
}

type failingAgents struct{}

func (failingAgents) ListAgents(context.Context) ([]AgentRef, error) { return nil, ErrUnavailable }

// --- HTTP layer: pure (fakes only, no database) ---

func newFakeGraphHandler() http.Handler {
	svc := NewService(
		WithPack(func(context.Context) bool { return true }),
		WithAgents(fakeAgents{{ID: "a1", Origin: "hosted", AttachmentMode: "hosted"}}),
		WithTools(fakeTools{{Name: "github.pr.merge"}}),
		WithDelegations(fakeDelegations{{ID: "d1", GranteePrincipalID: "a1", Capabilities: []string{"github.pr.merge"}, Live: true}}),
	)
	return NewHandler(svc)
}

// TestHandlerRejectsQueryParams: presence-checked query params fail closed as 400 -- this
// route defines none, so any given is rejected rather than silently ignored.
func TestHandlerRejectsQueryParams(t *testing.T) {
	ctx := fixedActorCtx(t, "01999999-0000-7000-8000-000000000001", "admin")
	req := httptest.NewRequest(http.MethodGet, "/v1/agents/capability-graph?unexpected=1", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	newFakeGraphHandler().ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Fatalf("query param present: got %d, want 400: %s", rec.Code, rec.Body.String())
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["code"] != "ERROR_CODE_V1_INVALID_ARGUMENT" {
		t.Fatalf("code = %v", body)
	}
}

func TestHandlerUnknownPathIsNotFound(t *testing.T) {
	ctx := fixedActorCtx(t, "01999999-0000-7000-8000-000000000001", "admin")
	req := httptest.NewRequest(http.MethodGet, "/v1/agents/capability-graph/nested", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	newFakeGraphHandler().ServeHTTP(rec, req)
	if rec.Code != 404 {
		t.Fatalf("unknown path: got %d, want 404", rec.Code)
	}
}

func TestHandlerServesGraphJSON(t *testing.T) {
	ctx := fixedActorCtx(t, "01999999-0000-7000-8000-000000000001", "admin")
	req := httptest.NewRequest(http.MethodGet, "/v1/agents/capability-graph", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	newFakeGraphHandler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("got %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	var g CapabilityGraphV1
	if err := json.Unmarshal(rec.Body.Bytes(), &g); err != nil {
		t.Fatalf("decode: %v: %s", err, rec.Body.String())
	}
	if err := Validate(g); err != nil {
		t.Fatalf("served graph invalid: %v", err)
	}
	if !nodeIDs(g, NodeAgent)["a1"] || !nodeIDs(g, NodeTool)["github.pr.merge"] || !nodeIDs(g, NodeDelegation)["d1"] {
		t.Fatalf("expected nodes missing: %+v", g.Nodes)
	}
}

// TestHandlerPackOffIsIndistinguishable404: pack off and an unknown path resolve to the same
// status and error code (P0 pack contract: no route existence signal leaks).
func TestHandlerPackOffIsIndistinguishable404(t *testing.T) {
	svc := NewService(WithPack(func(context.Context) bool { return false }))
	handler := NewHandler(svc)
	ctx := fixedActorCtx(t, "01999999-0000-7000-8000-000000000001", "admin")

	known := httptest.NewRecorder()
	handler.ServeHTTP(known, httptest.NewRequest(http.MethodGet, "/v1/agents/capability-graph", nil).WithContext(ctx))
	unknown := httptest.NewRecorder()
	handler.ServeHTTP(unknown, httptest.NewRequest(http.MethodGet, "/v1/does-not-exist", nil).WithContext(ctx))

	if known.Code != 404 || unknown.Code != 404 {
		t.Fatalf("pack-off known=%d unknown=%d", known.Code, unknown.Code)
	}
	var knownBody, unknownBody map[string]string
	if err := json.Unmarshal(known.Body.Bytes(), &knownBody); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(unknown.Body.Bytes(), &unknownBody); err != nil {
		t.Fatal(err)
	}
	if knownBody["code"] != unknownBody["code"] || knownBody["message"] != unknownBody["message"] {
		t.Fatalf("pack-off route must be indistinguishable from an unknown route: %v vs %v", knownBody, unknownBody)
	}
}

func TestStatusOfMapping(t *testing.T) {
	cases := []struct {
		err  error
		want int
	}{
		{ErrInvalid, 400},
		{ErrUnauthenticated, 401},
		{ErrForbidden, 403},
		{ErrNotFound, 404},
		{ErrUnavailable, 503},
		{ErrMalformedGraph, 503},
	}
	for _, tc := range cases {
		if status, _ := StatusOf(tc.err); status != tc.want {
			t.Errorf("StatusOf(%v) = %d, want %d", tc.err, status, tc.want)
		}
	}
}
