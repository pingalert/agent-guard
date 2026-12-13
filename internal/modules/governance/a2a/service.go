package a2a

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/modules/governance/delegation"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	shared "github.com/pingalert/agent-guard/internal/shared/delegation"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	eventSource = "urn:pingalert:agentguard:agp:a2a"
	eventSchema = "https://schemas.agentguard.pingalert.io/v1/a2a-peer-call-event.json"

	eventCreated = "agp.a2a.peer-call.created"
	eventRevoked = "agp.a2a.peer-call.revoked"

	// capability is the base action of PeerCalls: reads (rbac.matrix.v2 agent.manage).
	capability = rbac.AgentManage
	// actionGrant creates and revokes a PeerCall.
	actionGrant     = rbac.A2AGrant
	envelopePurpose = "agp.a2a"
	resourceType    = "a2a_peer_call"

	// defaultLifetime and maxLifetime bound a PeerCall: a peer hop is short-lived.
	defaultLifetime = time.Hour
	maxLifetime     = 24 * time.Hour

	listLimit = 500
)

var (
	traceHex     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	spanHex      = regexp.MustCompile(`^[0-9a-f]{16}$`)
	safeKey      = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,256}$`)
	keyLeak      = regexp.MustCompile(`(?i)(password|secret|token|authorization|credential|bearer|sk_live_|ghp_|AKIA)`)
	environments = []string{"local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap"}
)

// Actor must originate from trusted upstream authentication and tracing. Its fields match
// agent.Actor and delegation.Actor so the registry adapters convert it without copying.
type Actor struct {
	PrincipalID, Role, RequestID, TraceID, SpanID, IdempotencyKey, Environment string
}

type actorKey struct{}

func WithActor(ctx context.Context, actor Actor) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

func actorFrom(ctx context.Context) (Actor, bool) {
	actor, ok := ctx.Value(actorKey{}).(Actor)
	if !ok || actor.Role == "" || !types.Valid(types.PrincipalID(actor.PrincipalID)) || !types.Valid(types.PrincipalID(actor.RequestID)) ||
		!traceHex.MatchString(actor.TraceID) || !spanHex.MatchString(actor.SpanID) ||
		strings.Trim(actor.TraceID, "0") == "" || strings.Trim(actor.SpanID, "0") == "" || !slices.Contains(environments, actor.Environment) {
		return Actor{}, false
	}
	return actor, true
}

// CreateInput is presence-checked: every field except expires_at is required; a missing
// or null required field is 400. chain_depth is derived server-side and never accepted.
type CreateInput struct {
	CallerAgentID *string    `json:"caller_agent_id"`
	CalleeAgentID *string    `json:"callee_agent_id"`
	Capability    *string    `json:"capability"`
	Environment   *string    `json:"environment"`
	TrustTier     *string    `json:"trust_tier"`
	ExpiresAt     *time.Time `json:"expires_at"`
}

// AgentInfo is the registry view of a live agent the A2A resource needs.
type AgentInfo struct {
	Origin, AttachmentMode, ControlMode, ObservationTraces string
}

// Agents resolves a live agent in the tenant bound to ctx; ok is false when it is missing,
// deleted or another tenant's (indistinguishable).
type Agents interface {
	Agent(ctx context.Context, agentID string) (AgentInfo, bool, error)
}

// Grants returns the Delegation-based sources of an agent's authority for one capability
// and environment at now (active, in window, covering both).
type Grants interface {
	Sources(ctx context.Context, agentID, capability, environment string, now time.Time) ([]Source, error)
}

// AgentRegistry reads agents through the P3 agent registry's public service API
//, never its tables.
type AgentRegistry struct {
	Agents *agent.Service
}

func (a AgentRegistry) Agent(ctx context.Context, agentID string) (AgentInfo, bool, error) {
	actor, ok := actorFrom(ctx)
	if !ok || a.Agents == nil {
		return AgentInfo{}, false, ErrUnavailable
	}
	id, err := types.Parse[types.AgentID](agentID)
	if err != nil {
		return AgentInfo{}, false, nil
	}
	got, err := a.Agents.Get(agent.WithActor(ctx, agent.Actor{PrincipalID: actor.PrincipalID, Role: actor.Role, RequestID: actor.RequestID, TraceID: actor.TraceID, SpanID: actor.SpanID, IdempotencyKey: actor.IdempotencyKey, Environment: actor.Environment}), id)
	if errors.Is(err, agent.ErrNotFound) {
		return AgentInfo{}, false, nil
	}
	if err != nil {
		return AgentInfo{}, false, ErrUnavailable
	}
	return AgentInfo{Origin: got.Origin, AttachmentMode: got.AttachmentMode, ControlMode: got.ControlMode, ObservationTraces: got.ObservationTraces}, true, nil
}

// DelegationRegistry reads P4 Delegations through the delegation module's public service
// API. A grant to the agent that is active at now and covers the
// capability and environment is a source: its tier is GrantTier(environment), its depth the
// grant's chain_depth, its root the grantor of the depth-1 grant of its chain. With
// agp.identity off there are no delegations (no source; the caller holds no authority).
type DelegationRegistry struct {
	Delegations *delegation.Service
}

func (d DelegationRegistry) Sources(ctx context.Context, agentID, capability, environment string, now time.Time) ([]Source, error) {
	actor, ok := actorFrom(ctx)
	if !ok || d.Delegations == nil {
		return nil, ErrUnavailable
	}
	views, err := d.Delegations.List(delegation.WithActor(ctx, delegation.Actor(actor)))
	if errors.Is(err, delegation.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	byID := make(map[string]shared.Delegation, len(views))
	for _, v := range views {
		byID[v.ID] = v.Delegation
	}
	var out []Source
	for _, v := range views {
		g := v.Delegation
		if string(g.GranteePrincipalID) != agentID || g.ActiveAt(now) != nil || !g.Covers(capability, environment) {
			continue
		}
		root, expires, ok := chainRoot(byID, g, now)
		if !ok {
			continue
		}
		out = append(out, Source{Kind: SourceDelegation, Tier: GrantTier(environment), Depth: g.ChainDepth, Root: root, ID: g.ID, ExpiresAt: expires})
	}
	return out, nil
}

// chainRoot walks a grant's parents to the depth-1 grant; every link must be usable at now
// and at most MaxChainDepth hops long, or the grant is not a source. It returns the root
// grantor and the earliest expiry along the chain.
func chainRoot(byID map[string]shared.Delegation, g shared.Delegation, now time.Time) (string, time.Time, bool) {
	expires := g.ExpiresAt
	for hops := 0; hops < MaxChainDepth; hops++ {
		if g.ActiveAt(now) != nil {
			return "", time.Time{}, false
		}
		if g.ExpiresAt.Before(expires) {
			expires = g.ExpiresAt
		}
		if g.ParentID == "" {
			return string(g.GrantorPrincipalID), expires, g.ChainDepth == 1
		}
		parent, ok := byID[g.ParentID]
		if !ok {
			return "", time.Time{}, false
		}
		g = parent
	}
	return "", time.Time{}, false
}

type Option func(*Service)

func WithClock(now func() time.Time) Option { return func(s *Service) { s.now = now } }

func WithIDs(ids func() (string, error)) Option { return func(s *Service) { s.ids = ids } }

// WithPack supplies the agp.a2a entitlement check; without it every call is 404.
func WithPack(enabled func(context.Context) bool) Option {
	return func(s *Service) { s.pack = enabled }
}

// WithAgents supplies the agent registry; without it every call is 503.
func WithAgents(agents Agents) Option { return func(s *Service) { s.agents = agents } }

// WithGrants supplies the Delegation source; without it every call is 503.
func WithGrants(grants Grants) Option { return func(s *Service) { s.grants = grants } }

// WithKillGuard supplies the shared kill guard; without it every Create is 503.
func WithKillGuard(guard *kill.Guard) Option { return func(s *Service) { s.kill = guard } }

type Service struct {
	db     *sql.DB
	now    func() time.Time
	ids    func() (string, error)
	pack   func(context.Context) bool
	agents Agents
	grants Grants
	audit  audit.AuditWriter
	outbox events.OutboxWriter
	kill   *kill.Guard
}

func NewService(db *sql.DB, opts ...Option) *Service {
	s := &Service{db: db, now: time.Now, ids: types.NewUUIDv7}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (s *Service) enabled(ctx context.Context) bool {
	return s != nil && s.pack != nil && s.pack(ctx)
}

func (s *Service) clock() time.Time { return s.now().UTC().Truncate(time.Microsecond) }

// authorize denies before any side effect: pack, identity, RBAC, key and dependency checks
// run before the database is reached.
func (s *Service) authorize(ctx context.Context, action string, write bool) (tenancy.Scope, Actor, error) {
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
	if !rbac.Allowed(actor.Role, action) {
		return tenancy.Scope{}, Actor{}, ErrForbidden
	}
	if write && (!safeKey.MatchString(actor.IdempotencyKey) || keyLeak.MatchString(actor.IdempotencyKey)) {
		return tenancy.Scope{}, Actor{}, ErrInvalid
	}
	if s.agents == nil || s.grants == nil {
		return tenancy.Scope{}, Actor{}, ErrUnavailable
	}
	return scope, actor, nil
}

func (s *Service) begin(ctx context.Context, scope tenancy.Scope, actor Actor, write bool) (*sql.Tx, error) {
	if s.db == nil {
		return nil, ErrUnavailable
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: !write})
	if err != nil {
		return nil, ErrUnavailable
	}
	if err = tenancy.BindTx(ctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, ErrUnavailable
	}
	if write {
		// Serializes same-key writers so a concurrent replay sees the committed row.
		if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", scope.TenantID+":a2a:"+actor.IdempotencyKey); err != nil {
			_ = tx.Rollback()
			return nil, ErrUnavailable
		}
	}
	return tx, nil
}

type normalized struct {
	caller, callee, capability, environment string
	tier                                    Tier
	expiresAt                               *time.Time
}

func validateCreate(in CreateInput) (normalized, error) {
	if in.CallerAgentID == nil || in.CalleeAgentID == nil || in.Capability == nil || in.Environment == nil || in.TrustTier == nil {
		return normalized{}, ErrInvalid
	}
	n := normalized{caller: *in.CallerAgentID, callee: *in.CalleeAgentID, capability: *in.Capability, environment: *in.Environment}
	if !types.Valid(types.AgentID(n.caller)) || !types.Valid(types.AgentID(n.callee)) || n.caller == n.callee {
		return normalized{}, ErrInvalid
	}
	if !shared.ValidCapability(n.capability) || !slices.Contains(environments, n.environment) {
		return normalized{}, ErrInvalid
	}
	tier, err := ParseTier(*in.TrustTier)
	if err != nil {
		return normalized{}, err
	}
	n.tier = tier
	if in.ExpiresAt != nil {
		at := in.ExpiresAt.UTC().Truncate(time.Microsecond)
		n.expiresAt = &at
	}
	return n, nil
}

// requestHash binds an idempotency key to the exact request (a replay with a different
// body is 409).
func requestHash(operation string, body any) string {
	raw, _ := json.Marshal(map[string]any{"op": operation, "body": body})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// replay resolves a committed mutation for the actor's key: (true, nil) replays, a key
// used for another operation, subject or body conflicts.
func replay(ctx context.Context, tx *sql.Tx, key, eventType, subject, hash string) (bool, error) {
	gotType, gotSubject, gotHash, found, err := eventForKey(ctx, tx, key)
	if err != nil {
		return false, ErrUnavailable
	}
	if !found {
		return false, nil
	}
	if gotType != eventType || gotHash != hash || (subject != "" && gotSubject != subject) {
		return false, ErrConflict
	}
	return true, nil
}

// Create records a peer hop. Every check that can deny runs before the insert: both agents
// must be live in the tenant (404 otherwise, cross-tenant indistinguishable), the callee's
// registry mode must admit the tier (412), the caller must hold authority for the
// capability and environment rooted at the actor (403), the requested tier may not exceed
// that authority (403, upgrade denied), and the resulting depth may not exceed the cap
// (412). The row, its redacted audit record and its CloudEvent commit in one transaction. A killed
// caller, callee or capability is refused first (403).
func (s *Service) Create(ctx context.Context, in CreateInput) (PeerCall, error) {
	scope, actor, err := s.authorize(ctx, actionGrant, true)
	if err != nil {
		return PeerCall{}, err
	}
	n, err := validateCreate(in)
	if err != nil {
		return PeerCall{}, err
	}
	now := s.clock()
	expires := now.Add(defaultLifetime)
	if n.expiresAt != nil {
		expires = *n.expiresAt
	}
	if !expires.After(now) || expires.Sub(now) > maxLifetime {
		return PeerCall{}, ErrInvalid
	}
	// a hop from or to a killed agent, or for a killed capability, is refused before the
	// transaction: no replay, no registry or Delegation read and no row.
	if err = s.killCheck(ctx, scope.TenantID, n); err != nil {
		return PeerCall{}, err
	}
	hash := requestHash("create", in)
	tx, err := s.begin(ctx, scope, actor, true)
	if err != nil {
		return PeerCall{}, err
	}
	defer tx.Rollback()
	// lifecycle admission on the create's own transaction, before the replay: no PeerCall is created
	// or replayed after a suspend of the tenant commits.
	if err = admitTx(ctx, tx, scope.TenantID); err != nil {
		return PeerCall{}, err
	}
	if done, err := replay(ctx, tx, actor.IdempotencyKey, eventCreated, "", hash); err != nil || done {
		if err != nil {
			return PeerCall{}, err
		}
		stored, err := peerCallByKey(ctx, tx, actor.IdempotencyKey)
		if err != nil {
			return PeerCall{}, storeErr(err)
		}
		return stored, commit(tx)
	}
	if _, found, err := s.agents.Agent(ctx, n.caller); err != nil {
		return PeerCall{}, ErrUnavailable
	} else if !found {
		return PeerCall{}, ErrNotFound
	}
	callee, found, err := s.agents.Agent(ctx, n.callee)
	if err != nil {
		return PeerCall{}, ErrUnavailable
	}
	if !found {
		return PeerCall{}, ErrNotFound
	}
	if err = AdmitCallee(n.tier, callee.Origin, callee.ControlMode); err != nil {
		return PeerCall{}, err
	}
	sources, err := s.sources(ctx, tx, n.caller, n.capability, n.environment, now)
	if err != nil {
		return PeerCall{}, err
	}
	// Only the human at the root of the caller's authority may hand it on.
	sources = slices.DeleteFunc(sources, func(src Source) bool { return src.Root != actor.PrincipalID })
	source, err := Resolve(sources, n.tier)
	if err != nil {
		return PeerCall{}, err
	}
	depth, err := PeerDepth(source.Depth)
	if err != nil {
		return PeerCall{}, err
	}
	// A PeerCall never outlives the grant it rests on.
	if source.ExpiresAt.IsZero() || !source.ExpiresAt.After(now) || !types.Valid(types.PrincipalID(source.ID)) {
		return PeerCall{}, ErrNoAuthority
	}
	if expires.After(source.ExpiresAt) {
		expires = source.ExpiresAt.UTC().Truncate(time.Microsecond)
	}
	id, err := s.ids()
	if err != nil || !types.Valid(types.PrincipalID(id)) {
		return PeerCall{}, ErrUnavailable
	}
	p := PeerCall{
		ID: id, TenantID: types.TenantID(scope.TenantID), CallerAgentID: types.AgentID(n.caller), CalleeAgentID: types.AgentID(n.callee),
		RootPrincipalID: types.PrincipalID(actor.PrincipalID), Capability: n.capability, Environment: n.environment, TrustTier: n.tier,
		ChainDepth: depth, State: StateActive, CreatedAt: now, ExpiresAt: expires, SourceKind: source.Kind, SourceID: source.ID,
	}
	if err = insertPeerCall(ctx, tx, p, actor.IdempotencyKey); err != nil {
		return PeerCall{}, storeErr(err)
	}
	data := peerData(p)
	data["request_sha256"] = hash
	if err = s.emit(ctx, tx, scope, actor, now, "agp.a2a.peer-call.create", id, eventCreated, data); err != nil {
		return PeerCall{}, err
	}
	return p, commit(tx)
}

// sources is the caller's authority: its Delegations plus the live PeerCalls it is the
// callee of for the same capability and environment.
func (s *Service) sources(ctx context.Context, tx *sql.Tx, caller, capability, environment string, now time.Time) ([]Source, error) {
	grants, err := s.grants.Sources(ctx, caller, capability, environment, now)
	if err != nil {
		return nil, ErrUnavailable
	}
	peers, err := inboundPeerCalls(ctx, tx, caller, capability, environment, now)
	if err != nil {
		return nil, ErrUnavailable
	}
	out := append([]Source(nil), grants...)
	for _, p := range peers {
		out = append(out, Source{Kind: SourcePeerCall, Tier: p.TrustTier, Depth: p.ChainDepth, Root: string(p.RootPrincipalID), ID: p.ID, ExpiresAt: p.ExpiresAt})
	}
	return out, nil
}

func (s *Service) Get(ctx context.Context, id string) (PeerCall, error) {
	scope, actor, err := s.authorize(ctx, capability, false)
	if err != nil {
		return PeerCall{}, err
	}
	tx, err := s.begin(ctx, scope, actor, false)
	if err != nil {
		return PeerCall{}, err
	}
	defer tx.Rollback()
	p, err := peerCallByID(ctx, tx, id)
	if err != nil {
		return PeerCall{}, storeErr(err)
	}
	return p, commit(tx)
}

func (s *Service) List(ctx context.Context) ([]PeerCall, error) {
	scope, actor, err := s.authorize(ctx, capability, false)
	if err != nil {
		return nil, err
	}
	tx, err := s.begin(ctx, scope, actor, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	items, err := listPeerCalls(ctx, tx)
	if err != nil {
		return nil, ErrUnavailable
	}
	return items, commit(tx)
}

// Revoke ends a PeerCall: active or suspended -> revoked, a terminal compare-and-set. A
// suspended PeerCall may be revoked; the kill's re-enable then leaves it revoked.
// The gateway reads the row on every call, so the next peer call is denied.
func (s *Service) Revoke(ctx context.Context, id string) (PeerCall, error) {
	scope, actor, err := s.authorize(ctx, actionGrant, true)
	if err != nil {
		return PeerCall{}, err
	}
	hash := requestHash("revoke", id)
	tx, err := s.begin(ctx, scope, actor, true)
	if err != nil {
		return PeerCall{}, err
	}
	defer tx.Rollback()
	done, err := replay(ctx, tx, actor.IdempotencyKey, eventRevoked, id, hash)
	if err != nil {
		return PeerCall{}, err
	}
	p, err := peerCallByID(ctx, tx, id)
	if err != nil {
		return PeerCall{}, storeErr(err)
	}
	if done {
		return p, commit(tx)
	}
	if p.State != StateActive && p.State != StateSuspended {
		return PeerCall{}, ErrPrecondition
	}
	now := s.clock()
	if err = revokePeerCall(ctx, tx, id, now); err != nil {
		return PeerCall{}, storeErr(err)
	}
	p.State, p.RevokedAt, p.SuspendedAt = StateRevoked, &now, nil
	data := peerData(p)
	data["request_sha256"] = hash
	if err = s.emit(ctx, tx, scope, actor, now, "agp.a2a.peer-call.revoke", id, eventRevoked, data); err != nil {
		return PeerCall{}, err
	}
	return p, commit(tx)
}

// Coverage reports the observe/enforce coverage of the tenant's live peer calls: each
// callee's registry control_mode and its P3 coverage percent. A callee that is no longer
// in the registry, or whose fields are outside the table, is unknown (never inflated).
func (s *Service) Coverage(ctx context.Context) (Coverage, error) {
	scope, actor, err := s.authorize(ctx, capability, false)
	if err != nil {
		return Coverage{}, err
	}
	tx, err := s.begin(ctx, scope, actor, false)
	if err != nil {
		return Coverage{}, err
	}
	defer tx.Rollback()
	live, err := livePeerCalls(ctx, tx, s.clock())
	if err != nil {
		return Coverage{}, ErrUnavailable
	}
	if err = commit(tx); err != nil {
		return Coverage{}, err
	}
	out := Coverage{Items: make([]CoverageItem, 0, len(live))}
	for _, p := range live {
		item := CoverageItem{PeerCallID: p.ID, CallerAgentID: p.CallerAgentID, CalleeAgentID: p.CalleeAgentID, Capability: p.Capability,
			Environment: p.Environment, TrustTier: p.TrustTier, ChainDepth: p.ChainDepth, Mode: ModeUnknown}
		info, found, err := s.agents.Agent(ctx, string(p.CalleeAgentID))
		if err != nil {
			return Coverage{}, ErrUnavailable
		}
		if found {
			if percent, ok := CoveragePercent(info.AttachmentMode, info.ControlMode, info.ObservationTraces); ok {
				item.Mode, item.CoveragePercent = info.ControlMode, &percent
			}
		}
		switch item.Mode {
		case ModeEnforce:
			out.Enforce++
		case ModeObserve:
			out.Observe++
		default:
			out.Unknown++
		}
		out.Items = append(out.Items, item)
	}
	out.Total = len(out.Items)
	if out.Total > 0 {
		percent := out.Enforce * 100 / out.Total
		out.EnforcePercent = &percent
	}
	return out, nil
}

// peerData is the redacted audit/event payload: strings only, never principal, agent or
// tenant ids.
func peerData(p PeerCall) map[string]string {
	return map[string]string{
		"state": p.State, "trust_tier": string(p.TrustTier), "chain_depth": strconv.Itoa(p.ChainDepth), "capability": p.Capability,
		"environment": p.Environment, "expires_at": p.ExpiresAt.Format(time.RFC3339Nano), "source": p.SourceKind,
	}
}

// envelope derives and validates the ActionEnvelopeV1 for a mutation; its digest binds the
// audit row and event to the authorization input.
func (s *Service) envelope(scope tenancy.Scope, actor Actor, now time.Time, resourceID string) (string, error) {
	actionID, err := types.NewUUIDv7()
	if err != nil {
		return "", ErrUnavailable
	}
	bundle, policyDigest, _ := strings.Cut(rbac.BundleID(), ":sha256:")
	score := uint32(0)
	message := &platformv1.ActionEnvelopeV1{
		Version: "1", ActionId: actionID, TenantId: scope.TenantID,
		Principal:   &platformv1.PrincipalRefV1{Id: actor.PrincipalID, Type: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER},
		Purpose:     envelopePurpose,
		Capability:  capability,
		Resource:    &platformv1.ResourceRefV1{Type: resourceType, Id: resourceID},
		Environment: actor.Environment, Classification: []string{"internal"},
		Risk:           &platformv1.RiskRefV1{Level: platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW, Score: &score},
		Policy:         &platformv1.PolicyRefV1{BundleId: bundle, Version: "1", Digest: "sha256:" + policyDigest},
		Trace:          &platformv1.TraceContextV1{TraceId: actor.TraceID, SpanId: actor.SpanID},
		OccurredAt:     now.Format(time.RFC3339Nano),
		IdempotencyKey: actor.IdempotencyKey,
	}
	raw, err := (protojson.MarshalOptions{UseProtoNames: true}).Marshal(message)
	if err != nil {
		return "", ErrUnavailable
	}
	if _, err = contracts.ParseActionEnvelopeJSON(raw); err != nil {
		return "", ErrUnavailable
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// emit writes the redacted audit row and its CloudEvent in the caller's transaction.
func (s *Service) emit(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, now time.Time, action, resourceID, eventType string, data map[string]string) error {
	envelopeDigest, err := s.envelope(scope, actor, now, resourceID)
	if err != nil {
		return err
	}
	data["envelope_sha256"] = envelopeDigest
	payload, err := json.Marshal(data)
	if err != nil {
		return ErrUnavailable
	}
	sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + scope.TenantID + ":" + actor.PrincipalID))
	if _, err = s.audit.AppendTx(ctx, tx, audit.Event{
		TenantID: scope.TenantID, OccurredAt: now, Actor: "principal:" + hex.EncodeToString(sum[:]),
		Action: action, Resource: resourceType, Outcome: "success", RequestID: actor.RequestID,
		TraceID: actor.TraceID, PolicyBundle: rbac.BundleID(), Payload: payload,
	}); err != nil {
		return ErrUnavailable
	}
	id, err := types.NewUUIDv7()
	if err != nil {
		return ErrUnavailable
	}
	fields := make(map[string]any, len(data))
	for key, value := range data {
		fields[key] = value
	}
	body, err := structpb.NewStruct(fields)
	if err != nil {
		return ErrUnavailable
	}
	event := &platformv1.PlatformCloudEventV1{
		Specversion: "1.0", Id: id, Source: eventSource, Type: eventType, Subject: resourceID,
		Time: now.Format(time.RFC3339Nano), Datacontenttype: "application/json", Dataschema: eventSchema,
		Tenantid: scope.TenantID, Idempotencykey: actor.IdempotencyKey,
		Traceparent: "00-" + actor.TraceID + "-" + actor.SpanID + "-01", Data: body,
	}
	if err = s.outbox.AddTx(ctx, tx, event); err != nil {
		return ErrUnavailable
	}
	return nil
}

// storeErr keeps domain sentinels and hides every database detail behind ErrUnavailable.
func storeErr(err error) error {
	for _, known := range []error{ErrNotFound, ErrConflict, ErrPrecondition, ErrInvalid, ErrForbidden, ErrUnauthenticated} {
		if errors.Is(err, known) {
			return err
		}
	}
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		switch pqErr.Code {
		case "23505":
			return ErrConflict
		case "23514", "23503":
			return ErrInvalid
		}
	}
	return ErrUnavailable
}

func commit(tx *sql.Tx) error {
	if err := tx.Commit(); err != nil {
		return ErrUnavailable
	}
	return nil
}

// ---- storage ---------------------------------------------------------------------------
// Every query runs in a tenant-bound transaction (tenancy.BindTx); RLS on app.tenant_id is
// the isolation boundary, so no query takes a tenant predicate from the caller.

const selectColumns = `SELECT id::text, tenant_id::text, caller_agent_id::text, callee_agent_id::text, root_principal_id::text,
	capability, environment, trust_tier, chain_depth, state, created_at, expires_at, revoked_at, source_kind, source_id::text,
	suspended_at FROM a2a_peer_calls`

type rowScanner interface{ Scan(...any) error }

func scanPeerCall(row rowScanner) (PeerCall, error) {
	var p PeerCall
	var tenant, caller, callee, root, tier string
	var revoked, suspended sql.NullTime
	err := row.Scan(&p.ID, &tenant, &caller, &callee, &root, &p.Capability, &p.Environment, &tier, &p.ChainDepth, &p.State,
		&p.CreatedAt, &p.ExpiresAt, &revoked, &p.SourceKind, &p.SourceID, &suspended)
	if errors.Is(err, sql.ErrNoRows) {
		return PeerCall{}, ErrNotFound
	}
	if err != nil {
		return PeerCall{}, err
	}
	p.TenantID, p.CallerAgentID, p.CalleeAgentID, p.RootPrincipalID, p.TrustTier = types.TenantID(tenant), types.AgentID(caller), types.AgentID(callee), types.PrincipalID(root), Tier(tier)
	p.CreatedAt, p.ExpiresAt = p.CreatedAt.UTC(), p.ExpiresAt.UTC()
	if revoked.Valid {
		at := revoked.Time.UTC()
		p.RevokedAt = &at
	}
	if suspended.Valid {
		since := suspended.Time.UTC()
		p.SuspendedAt = &since
	}
	return p, nil
}

func scanPeerCalls(rows *sql.Rows, err error) ([]PeerCall, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []PeerCall{}
	for rows.Next() {
		p, err := scanPeerCall(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, p)
	}
	return items, rows.Err()
}

func insertPeerCall(ctx context.Context, tx *sql.Tx, p PeerCall, key string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO a2a_peer_calls (id, tenant_id, caller_agent_id, callee_agent_id, root_principal_id, capability,
		environment, trust_tier, chain_depth, state, created_at, expires_at, idempotency_key, source_kind, source_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
		p.ID, p.TenantID, p.CallerAgentID, p.CalleeAgentID, p.RootPrincipalID, p.Capability, p.Environment, string(p.TrustTier),
		p.ChainDepth, p.State, p.CreatedAt, p.ExpiresAt, key, p.SourceKind, p.SourceID)
	return err
}

func peerCallByID(ctx context.Context, tx *sql.Tx, id string) (PeerCall, error) {
	if !types.Valid(types.PrincipalID(id)) {
		return PeerCall{}, ErrNotFound
	}
	return scanPeerCall(tx.QueryRowContext(ctx, selectColumns+` WHERE id = $1::uuid`, id))
}

func peerCallByKey(ctx context.Context, tx *sql.Tx, key string) (PeerCall, error) {
	return scanPeerCall(tx.QueryRowContext(ctx, selectColumns+` WHERE idempotency_key = $1`, key))
}

func listPeerCalls(ctx context.Context, tx *sql.Tx) ([]PeerCall, error) {
	return scanPeerCalls(tx.QueryContext(ctx, selectColumns+` ORDER BY created_at, id LIMIT $1`, listLimit))
}

// livePeerCalls are active and unexpired at now.
func livePeerCalls(ctx context.Context, tx *sql.Tx, now time.Time) ([]PeerCall, error) {
	return scanPeerCalls(tx.QueryContext(ctx, selectColumns+` WHERE state = 'active' AND expires_at > $1 ORDER BY created_at, id LIMIT $2`, now, listLimit))
}

// inboundPeerCalls are the live peer calls naming agentID as callee for the capability and
// environment: the peer-call sources of its authority.
func inboundPeerCalls(ctx context.Context, tx *sql.Tx, agentID, capability, environment string, now time.Time) ([]PeerCall, error) {
	return scanPeerCalls(tx.QueryContext(ctx, selectColumns+` WHERE callee_agent_id = $1::uuid AND capability = $2 AND environment = $3
		AND state = 'active' AND expires_at > $4 ORDER BY created_at, id LIMIT 64`, agentID, capability, environment, now))
}

// revokePeerCall is a compare-and-set on state: a concurrent revoke loses (no row). A suspended row is
// revoked too, and its suspended_at cleared (governance 0036, a2a_peer_calls_state).
func revokePeerCall(ctx context.Context, tx *sql.Tx, id string, at time.Time) error {
	result, err := tx.ExecContext(ctx, `UPDATE a2a_peer_calls SET state = 'revoked', revoked_at = $1, suspended_at = NULL
		WHERE id = $2::uuid AND state IN ('active', 'suspended')`, at, id)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrPrecondition
	}
	return nil
}

// eventForKey returns the committed mutation for an idempotency key, if any.
func eventForKey(ctx context.Context, tx *sql.Tx, key string) (eventType, subject, hash string, found bool, err error) {
	var gotHash sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT event_type, aggregate_id, payload->'data'->>'request_sha256' FROM outbox_events WHERE idempotency_key = $1`, key).
		Scan(&eventType, &subject, &gotHash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", "", false, nil
	}
	if err != nil {
		return "", "", "", false, err
	}
	return eventType, subject, gotHash.String, true, nil
}
