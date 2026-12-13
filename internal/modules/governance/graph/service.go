// Package graph is the AGP registered-only capability graph: a read-only
// view over already-registered agents (internal/modules/governance/agent),
// registered tools (internal/modules/governance/tool) and active delegations
// (internal/modules/governance/delegation). It writes nothing to any of those
// registries and emits no audit/outbox rows of its own -- it is a pure, read-only aggregation
// gated by its own agp.graph pack (bundled with agp.core; see
// deploy/helm/platform/values-fragments/agp-graph.yaml).
//
// Nodes are agent | tool | delegation, each carrying a registry_ref that names the exact row
// it resolves to. Edges are always relation "can-invoke", derived only from live delegation
// grants:
//
//   - (grantee agent) --can-invoke--> (delegation), for every delegation whose grantee
//     resolves to a registered (non-discovered, non-shadow) agent and is currently live
//     (shared.Delegation.ActiveAt: active state, within its [not_before, expires_at) window).
//   - (delegation) --can-invoke--> (tool), for every one of that delegation's capabilities
//     that names a tool already registered in the tool registry.
//
// A delegation whose grantee does not resolve to a registered, live agent (missing, deleted,
// discovered/shadow origin or attachment_mode, revoked, expired, or not yet valid) contributes
// no node and no edge at all: the whole row is rejected (spec "Domain Objects": "a missing
// registry reference rejects the graph row"). A capability that does not name a registered tool (for
// example a vendor SaaS/Copilot declared tool such as "send_email", which is never a row in
// the tool registry -- see internal/modules/governance/shadow) is silently skipped: it can
// never mediate a can-invoke edge into this graph, by construction, not by a per-vendor
// denylist. This is the structural reason Copilot/Agentforce tool mediation never appears
// here (spec claim boundary).
package graph

import (
	"context"
	"errors"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/modules/governance/delegation"
	"github.com/pingalert/agent-guard/internal/modules/governance/tool"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Pack gates the capability graph API. Entitled by default alongside agp.core (see the helm
// fragment doc); with it off, every path is an indistinguishable 404, same as every other AGP
// registry route.
const Pack kernel.PackID = "agp.graph"

// RelationCanInvoke is the only edge relation this graph ever emits.
const RelationCanInvoke = "can-invoke"

// capability is the reviewed RBAC capability for reading the graph (the RBAC matrix is
// P0-owned; every other AGP module reuses agent.manage for its own reads rather than forking
// a new capability, and this module follows that precedent).
const capability = "agent.manage"

type NodeKind string

const (
	NodeAgent      NodeKind = "agent"
	NodeTool       NodeKind = "tool"
	NodeDelegation NodeKind = "delegation"
)

var nodeKinds = []NodeKind{NodeAgent, NodeTool, NodeDelegation}

// registeredAttachmentValues is the closed allowlist of values that may ever admit a graph
// node, for BOTH the agent registry's Origin and AttachmentMode fields. "discovered" is
// excluded structurally: it is a legitimate agent-registry value but not a
// registered node for this graph (spec DoD: "no discovered node"). Shadow/SaaS-discovery rows
// (P6) are a wholly separate estate that never reaches the agent registry's own vocabulary at
// all, so they are excluded by never appearing in the input in the first place; this set never
// widens to admit them either.
//
// origin and attachment_mode are independent, mutable columns in the agent registry:
// nothing ties them together, and the registry itself decides "discovered" by
// attachment_mode alone -- see agent.RequireQualifyEligible ("the attachment mode wins over a
// stored flag") and agent.ResolveQualifyEligible. Both fields are validated at write time
// against the exact same closed vocabulary (agent/service.go validateAgentInput: `oneOf(in.
// Origin, attachmentModes)` and validateAgentFields's identical check on AttachmentMode), so
// reusing one allowlist for both -- rather than a second, hand-derived set -- cannot drift
// from what the registry itself enforces.
//
// This MUST be an allowlist, checked with the same logic on both
// fields. A denylist that only rejects the literal "discovered" fails OPEN on an empty,
// unrecognised, or differently-cased value (for example a future enum addition, or any
// AgentRef built without AttachmentMode set) -- exactly the defect this replaces.
var registeredAttachmentValues = map[string]bool{
	agent.AttachmentHosted:   true,
	agent.AttachmentAttached: true,
	agent.AttachmentProtocol: true,
	agent.AttachmentExternal: true,
}

// isDiscoveredAgent admits an agent only when BOTH Origin and AttachmentMode are in
// registeredAttachmentValues (an allowlist on both fields, never a
// denylist on one). An operator can create {origin: hosted, attachment_mode: discovered}
// directly, or attach-mode-update a previously registered agent to discovered later, and the
// registry still stores it under whatever origin it was created with -- either field outside
// the allowlist makes the agent unregistered for this graph, fail closed.
func isDiscoveredAgent(a AgentRef) bool {
	return !registeredAttachmentValues[a.Origin] || !registeredAttachmentValues[a.AttachmentMode]
}

// CapabilityNodeV1 is one node: a registered agent, tool, or delegation. RegistryRef is the
// exact row identity in that registry (agent id, tool name, or delegation id) -- never a
// display label.
type CapabilityNodeV1 struct {
	ID          string   `json:"id"`
	Kind        NodeKind `json:"kind"`
	RegistryRef string   `json:"registry_ref"`
}

// CapabilityEdgeV1 is one can-invoke edge between two node ids already present in the same
// graph.
type CapabilityEdgeV1 struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Relation string `json:"relation"`
}

// CapabilityGraphV1 is the public wire shape of GET /v1/agents/capability-graph.
type CapabilityGraphV1 struct {
	Nodes []CapabilityNodeV1 `json:"nodes"`
	Edges []CapabilityEdgeV1 `json:"edges"`
}

var (
	ErrNotFound        = errors.New("not found")
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrForbidden       = errors.New("forbidden")
	ErrUnavailable     = errors.New("unavailable")
	ErrInvalid         = errors.New("invalid request")

	// ErrMalformedGraph is a defensive, never-expected-to-fire schema violation: an
	// unregistered/unknown node kind, a duplicate node id, a dangling edge, or a relation
	// other than can-invoke. buildGraph never produces one; Validate exists so a unit test can
	// assert the guard directly, and Graph treats a violation as a dependency fault (503)
	// rather than ever serving a graph that could break the registered-only contract.
	ErrMalformedGraph = errors.New("malformed capability graph")
)

// StatusOf maps a domain error to its HTTP status and ErrorV1 code.
func StatusOf(err error) (int, string) {
	switch {
	case errors.Is(err, ErrInvalid):
		return 400, "ERROR_CODE_V1_INVALID_ARGUMENT"
	case errors.Is(err, ErrUnauthenticated):
		return 401, "ERROR_CODE_V1_UNAUTHENTICATED"
	case errors.Is(err, ErrForbidden):
		return 403, "ERROR_CODE_V1_PERMISSION_DENIED"
	case errors.Is(err, ErrNotFound):
		return 404, "ERROR_CODE_V1_NOT_FOUND"
	default:
		return 503, "ERROR_CODE_V1_UNAVAILABLE"
	}
}

func validKind(k NodeKind) bool {
	for _, kind := range nodeKinds {
		if kind == k {
			return true
		}
	}
	return false
}

// Validate rejects a CapabilityGraphV1 that is not registered-only and closed under
// can-invoke: an empty or unknown node kind or id, a duplicate node id, an edge whose
// relation is not exactly "can-invoke", or an edge whose From/To does not name a node already
// in the graph (a dangling edge). It never mutates g.
func Validate(g CapabilityGraphV1) error {
	seen := make(map[string]bool, len(g.Nodes))
	for _, n := range g.Nodes {
		if n.ID == "" || n.RegistryRef == "" || !validKind(n.Kind) {
			return ErrMalformedGraph
		}
		if seen[n.ID] {
			return ErrMalformedGraph
		}
		seen[n.ID] = true
	}
	for _, e := range g.Edges {
		if e.Relation != RelationCanInvoke {
			return ErrMalformedGraph
		}
		if e.From == "" || e.To == "" || !seen[e.From] || !seen[e.To] {
			return ErrMalformedGraph
		}
	}
	return nil
}

// Actor mirrors the P0 authenticated-actor contract every AGP module attaches to ctx. There
// is no IdempotencyKey: this module performs no writes.
type Actor struct {
	PrincipalID, Role, RequestID, TraceID, SpanID, Environment string
}

type actorKey struct{}

func WithActor(ctx context.Context, actor Actor) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

var (
	traceHex = regexp.MustCompile(`^[0-9a-f]{32}$`)
	spanHex  = regexp.MustCompile(`^[0-9a-f]{16}$`)
	// environments is the full canonical topology vocabulary (matches
	// internal/modules/governance/agent and internal/modules/governance/delegation).
	environments = []string{"local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap"}
)

func actorFrom(ctx context.Context) (Actor, bool) {
	actor, ok := ctx.Value(actorKey{}).(Actor)
	if !ok || actor.Role == "" || !types.Valid(types.PrincipalID(actor.PrincipalID)) || !types.Valid(types.PrincipalID(actor.RequestID)) ||
		!traceHex.MatchString(actor.TraceID) || !spanHex.MatchString(actor.SpanID) ||
		strings.Trim(actor.TraceID, "0") == "" || strings.Trim(actor.SpanID, "0") == "" || !oneOf(actor.Environment, environments) {
		return Actor{}, false
	}
	return actor, true
}

func oneOf(value string, allowed []string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}

// AgentRef is the minimal read-only shape this module needs from the agent registry.
// AttachmentMode is required, not cosmetic: see isDiscoveredAgent.
type AgentRef struct {
	ID             string
	Origin         string
	AttachmentMode string
}

// ToolRef is the minimal read-only shape this module needs from the tool registry.
type ToolRef struct {
	Name string
}

// DelegationRef is the minimal read-only shape this module needs from the delegation
// registry. Live is resolved by the caller (via shared.Delegation.ActiveAt), never
// recomputed here, so this package never forks P4's activity policy.
type DelegationRef struct {
	ID                 string
	GranteePrincipalID string
	Capabilities       []string
	Live               bool
}

// AgentLister, ToolLister and DelegationLister are this module's three read-only upstreams,
// composed at wiring time from the real agent/tool/delegation services (via the adapters
// below) or from fakes in unit tests. None of them is ever written to.
type AgentLister interface {
	ListAgents(ctx context.Context) ([]AgentRef, error)
}

type ToolLister interface {
	ListTools(ctx context.Context) ([]ToolRef, error)
}

type DelegationLister interface {
	ListDelegations(ctx context.Context) ([]DelegationRef, error)
}

// AgentRegistry adapts the real agent registry service to AgentLister, reading through its
// own public List method (and therefore its own agp.core pack gate and tenancy scope) --
// never a direct SQL join across module boundaries.
type AgentRegistry struct{ Agents *agent.Service }

func (a AgentRegistry) ListAgents(ctx context.Context) ([]AgentRef, error) {
	items, err := a.Agents.List(ctx, agent.ListFilter{})
	if err != nil {
		return nil, err
	}
	out := make([]AgentRef, 0, len(items))
	for _, it := range items {
		out = append(out, AgentRef{ID: string(it.ID), Origin: it.Origin, AttachmentMode: it.AttachmentMode})
	}
	return out, nil
}

// ToolRegistry adapts the real tool registry service to ToolLister, reading through its own
// public ListTools method (and therefore its own agp.tools pack gate and tenancy scope).
type ToolRegistry struct{ Tools *tool.Service }

func (t ToolRegistry) ListTools(ctx context.Context) ([]ToolRef, error) {
	items, err := t.Tools.ListTools(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ToolRef, 0, len(items))
	for _, it := range items {
		out = append(out, ToolRef{Name: it.Name})
	}
	return out, nil
}

// DelegationRegistry adapts the real delegation service to DelegationLister, reading through
// its own public List method (and therefore its own agp.identity pack gate and tenancy
// scope). Now defaults to time.Now when unset.
type DelegationRegistry struct {
	Delegations *delegation.Service
	Now         func() time.Time
}

func (d DelegationRegistry) ListDelegations(ctx context.Context) ([]DelegationRef, error) {
	items, err := d.Delegations.List(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now
	if d.Now != nil {
		now = d.Now
	}
	at := now()
	out := make([]DelegationRef, 0, len(items))
	for _, v := range items {
		out = append(out, DelegationRef{
			ID:                 v.ID,
			GranteePrincipalID: string(v.GranteePrincipalID),
			Capabilities:       append([]string(nil), v.Capabilities...),
			Live:               v.ActiveAt(at) == nil,
		})
	}
	return out, nil
}

type Option func(*Service)

// WithPack supplies the agp.graph entitlement check; without it every call is 404.
func WithPack(enabled func(context.Context) bool) Option {
	return func(s *Service) { s.pack = enabled }
}

// WithAgents, WithTools and WithDelegations supply the three read-only upstreams. Without all
// three, Graph fails with ErrUnavailable rather than serving an incomplete graph.
func WithAgents(a AgentLister) Option           { return func(s *Service) { s.agents = a } }
func WithTools(t ToolLister) Option             { return func(s *Service) { s.tools = t } }
func WithDelegations(d DelegationLister) Option { return func(s *Service) { s.delegations = d } }

type Service struct {
	pack        func(context.Context) bool
	agents      AgentLister
	tools       ToolLister
	delegations DelegationLister
}

func NewService(opts ...Option) *Service {
	s := &Service{}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (s *Service) enabled(ctx context.Context) bool {
	return s != nil && s.pack != nil && s.pack(ctx)
}

// authorize denies before any upstream read: pack, tenancy and RBAC all run first (fail
// closed).
func (s *Service) authorize(ctx context.Context) (tenancy.Scope, Actor, error) {
	if !s.enabled(ctx) {
		return tenancy.Scope{}, Actor{}, ErrNotFound
	}
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return tenancy.Scope{}, Actor{}, ErrUnauthenticated
	}
	actor, ok := actorFrom(ctx)
	if !ok {
		return tenancy.Scope{}, Actor{}, ErrUnauthenticated
	}
	if !rbac.Allowed(actor.Role, capability) {
		return tenancy.Scope{}, Actor{}, ErrForbidden
	}
	return scope, actor, nil
}

// upstreamActorCtx attaches the already-authorized actor to ctx under each upstream
// module's own actor-context key (agent.Actor, tool.Actor, delegation.Actor), none of which
// this package can set directly. Every upstream List call is read-only (write=false in its
// own authorize), so no IdempotencyKey is needed here; the RBAC capability string
// ("agent.manage") is identical across every AGP governance module, so an actor this
// module's own authorize already accepted is accepted by each upstream in turn.
func upstreamActorCtx(ctx context.Context, a Actor) context.Context {
	ctx = agent.WithActor(ctx, agent.Actor{PrincipalID: a.PrincipalID, Role: a.Role, RequestID: a.RequestID, TraceID: a.TraceID, SpanID: a.SpanID, Environment: a.Environment})
	ctx = tool.WithActor(ctx, tool.Actor{PrincipalID: a.PrincipalID, Role: a.Role, RequestID: a.RequestID, TraceID: a.TraceID, SpanID: a.SpanID, Environment: a.Environment})
	ctx = delegation.WithActor(ctx, delegation.Actor{PrincipalID: a.PrincipalID, Role: a.Role, RequestID: a.RequestID, TraceID: a.TraceID, SpanID: a.SpanID, Environment: a.Environment})
	return ctx
}

// Graph resolves the tenant-scoped, registered-only capability graph. Pack off,
// unauthenticated or unauthorized all fail before any upstream read. A missing upstream
// wiring, or any upstream read failure (including its own pack being off, which every
// upstream module's List reports as the same ErrNotFound its own routes would return), is
// ErrUnavailable: this module never serves a silently incomplete graph.
func (s *Service) Graph(ctx context.Context) (CapabilityGraphV1, error) {
	_, actor, err := s.authorize(ctx)
	if err != nil {
		return CapabilityGraphV1{}, err
	}
	if s.agents == nil || s.tools == nil || s.delegations == nil {
		return CapabilityGraphV1{}, ErrUnavailable
	}
	ctx = upstreamActorCtx(ctx, actor)
	agents, err := s.agents.ListAgents(ctx)
	if err != nil {
		return CapabilityGraphV1{}, ErrUnavailable
	}
	tools, err := s.tools.ListTools(ctx)
	if err != nil {
		return CapabilityGraphV1{}, ErrUnavailable
	}
	delegations, err := s.delegations.ListDelegations(ctx)
	if err != nil {
		return CapabilityGraphV1{}, ErrUnavailable
	}
	g := buildGraph(agents, tools, delegations)
	if verr := validateGraph(g); verr != nil {
		// Defense in depth: buildGraph must never produce this. Treat it as a dependency
		// fault rather than ever serve a graph that could violate the registered-only or
		// can-invoke-only contract.
		return CapabilityGraphV1{}, ErrUnavailable
	}
	return g, nil
}

// validateGraph is a seam over Validate: Graph calls it instead of
// Validate directly so a unit test can force this defense-in-depth branch to fire without
// needing buildGraph to ever actually produce an invalid graph (it never does).
var validateGraph = Validate

// buildGraph is pure and deterministic (sorted output) so unit tests need no database. See
// the package doc for its exact inclusion/exclusion rules.
func buildGraph(agents []AgentRef, tools []ToolRef, delegations []DelegationRef) CapabilityGraphV1 {
	var g CapabilityGraphV1
	agentNode := make(map[string]string, len(agents)) // agent id -> node id
	for _, a := range agents {
		if a.ID == "" || isDiscoveredAgent(a) {
			continue
		}
		id := "agent:" + a.ID
		agentNode[a.ID] = id
		g.Nodes = append(g.Nodes, CapabilityNodeV1{ID: id, Kind: NodeAgent, RegistryRef: a.ID})
	}
	toolNode := make(map[string]string, len(tools)) // tool name -> node id
	for _, t := range tools {
		if t.Name == "" {
			continue
		}
		id := "tool:" + t.Name
		toolNode[t.Name] = id
		g.Nodes = append(g.Nodes, CapabilityNodeV1{ID: id, Kind: NodeTool, RegistryRef: t.Name})
	}
	seenEdges := make(map[CapabilityEdgeV1]bool)
	addEdge := func(from, to string) {
		e := CapabilityEdgeV1{From: from, To: to, Relation: RelationCanInvoke}
		if seenEdges[e] {
			return
		}
		seenEdges[e] = true
		g.Edges = append(g.Edges, e)
	}
	for _, d := range delegations {
		if d.ID == "" || !d.Live {
			continue
		}
		granteeNode, ok := agentNode[d.GranteePrincipalID]
		if !ok {
			// Grantee is missing, deleted, discovered/shadow-origin or otherwise
			// unregistered: the whole delegation row is rejected, per spec.
			continue
		}
		delegationNodeID := "delegation:" + d.ID
		g.Nodes = append(g.Nodes, CapabilityNodeV1{ID: delegationNodeID, Kind: NodeDelegation, RegistryRef: d.ID})
		addEdge(granteeNode, delegationNodeID)
		for _, capName := range d.Capabilities {
			toolNodeID, ok := toolNode[capName]
			if !ok {
				// Names no registered tool (a vendor SaaS/Copilot declared tool, a typo, or a
				// retired tool): never mediated by this graph.
				continue
			}
			addEdge(delegationNodeID, toolNodeID)
		}
	}
	sortGraph(&g)
	return g
}

func sortGraph(g *CapabilityGraphV1) {
	sort.Slice(g.Nodes, func(i, j int) bool { return g.Nodes[i].ID < g.Nodes[j].ID })
	sort.Slice(g.Edges, func(i, j int) bool {
		if g.Edges[i].From != g.Edges[j].From {
			return g.Edges[i].From < g.Edges[j].From
		}
		return g.Edges[i].To < g.Edges[j].To
	})
}
