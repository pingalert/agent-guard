package toolgw

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/delegation"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// PeerCallGuard wiring. SharedPeerCallGuard proves one agent-to-agent hop
// against the PeerCall the envelope names; InstallPeerCallGuard registers it (backed by
// Postgres) through the P6 registrar. The composition root must call InstallPeerCallGuard
// when agp.a2a is on; until it does, the p6noop default is deny-closed.

// peerTierRank restates the closed trust-tier order of internal/modules/governance/a2a.
var peerTierRank = map[string]int{PeerTierUntrusted: 0, PeerTierInternal: 1, PeerTierProdWrite: 2}

var (
	peerProdEnvironments    = []string{"prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap"}
	peerNonProdEnvironments = []string{"local", "ci", "staging"}
)

// requiredPeerTier restates a2a.RequiredTier: a production write needs prod-write, a
// production dry run or a non-production write needs internal, a non-production dry run is
// open to untrusted; an environment outside the canonical list needs prod-write.
func requiredPeerTier(environment string, dryRun bool) string {
	prod := slices.Contains(peerProdEnvironments, environment)
	switch {
	case !prod && !slices.Contains(peerNonProdEnvironments, environment):
		return PeerTierProdWrite
	case prod && !dryRun:
		return PeerTierProdWrite
	case prod, !dryRun:
		return PeerTierInternal
	default:
		return PeerTierUntrusted
	}
}

// PeerCallRecord is the gateway's read-only view of one a2a_peer_calls row.
type PeerCallRecord struct {
	ID, CallerAgentID, CalleeAgentID, RootPrincipalID string
	Capability, Environment, TrustTier, State         string
	ChainDepth                                        int
	ExpiresAt                                         time.Time
	// SourceKind ("delegation" | "peer_call") and SourceID name the grant the hop rests on.
	SourceKind, SourceID string
}

// DelegationRecord is the gateway's read-only view of one delegations row (a PeerCall source).
type DelegationRecord struct {
	State                string
	NotBefore, ExpiresAt time.Time
	ParentID             string
}

// PeerCallResolver reads the tenant bound to ctx only; found is false for a missing or
// another tenant's row (indistinguishable under RLS).
type PeerCallResolver interface {
	PeerCall(ctx context.Context, id string) (record PeerCallRecord, found bool, err error)
	Delegation(ctx context.Context, id string) (record DelegationRecord, found bool, err error)
	// Agent reports whether id is an agent registry row (registered, deleted or not) and
	// whether that agent is live.
	Agent(ctx context.Context, id string) (registered, live bool, err error)
}

// SharedPeerCallGuard proves a Peer. Both fields are required.
type SharedPeerCallGuard struct {
	Resolver PeerCallResolver
	Now      func() time.Time
}

// Allow denies (403, fixed audited reason) anything it cannot prove, 412s a hop over the
// depth cap before any lookup, and is 503 when it cannot decide. It has no side effects.
//
// For every hop it proves against the agent registry that the root is not an agent and
// that every non-root link is a live agent (the asserted link types are never trusted). A
// direct hop (depth 1) needs nothing more. An agent-to-agent hop needs the PeerCall the
// envelope names, matching every field, active, unexpired, at a sufficient tier, and a
// live source chain: each Delegation or upstream PeerCall it rests on is re-read on every
// call, so revoking or expiring any of them denies the hop. A suspended PeerCall is
// denied a2a_peer_call_suspended, and a hop resting on one a2a_source_suspended.
func (s SharedPeerCallGuard) Allow(ctx context.Context, envelope *platformv1.ActionEnvelopeV1, peer Peer) error {
	if _, ok := tenancy.FromContext(ctx); !ok || s.Resolver == nil || s.Now == nil {
		return ErrDependency
	}
	if peer.ChainDepth > delegation.MaxChainDepth {
		return &PreconditionError{Reason: "a2a_depth_exceeded"}
	}
	if envelope == nil || peer.ChainDepth < 1 || len(peer.Links) != peer.ChainDepth-1 || !types.Valid(types.AgentID(peer.Callee)) ||
		!types.Valid(types.PrincipalID(peer.Root)) || peer.Root == peer.Callee {
		return deny("a2a_peer_invalid")
	}
	seen := map[string]bool{peer.Root: true, peer.Callee: true}
	for _, link := range peer.Links {
		if !types.Valid(types.AgentID(link)) || seen[link] {
			return deny("a2a_peer_invalid")
		}
		seen[link] = true
	}
	if len(peer.Links) > 0 && peer.Caller != peer.Links[len(peer.Links)-1] {
		return deny("a2a_peer_invalid")
	}
	required, known := peerTierRank[peer.TrustTier]
	if !known {
		return deny("a2a_peer_invalid")
	}
	// from the root check on, every 403 records the links examined (chain_diagnostics on the
	// call's decision row), the failing one last. The structural denies above, the depth 412, a
	// dependency error and an allow record nothing.
	var chain peerChain
	if registered, _, err := s.Resolver.Agent(ctx, peer.Root); err != nil {
		return ErrDependency
	} else if registered {
		return chain.deny(ctx, decisionlog.ChainLink{Kind: decisionlog.LinkRoot, ID: peer.Root, Result: decisionlog.ResultIsAgent}, "a2a_peer_invalid")
	}
	chain.ok(decisionlog.LinkRoot, peer.Root)
	for _, link := range peer.Links {
		_, live, err := s.Resolver.Agent(ctx, link)
		if err != nil {
			return ErrDependency
		}
		if !live {
			return chain.deny(ctx, decisionlog.ChainLink{Kind: decisionlog.LinkAgent, ID: link, Result: decisionlog.ResultNotLive}, "a2a_peer_invalid")
		}
		chain.ok(decisionlog.LinkAgent, link)
	}
	if peer.ChainDepth == 1 {
		return nil
	}
	if !types.Valid(types.PrincipalID(peer.PeerCallID)) {
		return chain.deny(ctx, decisionlog.ChainLink{Kind: decisionlog.LinkPeerCall, Result: decisionlog.ResultMissing}, "a2a_peer_call_missing")
	}
	record, found, err := s.Resolver.PeerCall(ctx, peer.PeerCallID)
	if err != nil {
		return ErrDependency
	}
	named := decisionlog.ChainLink{Kind: decisionlog.LinkPeerCall, ID: peer.PeerCallID}
	if !found {
		named.Result = decisionlog.ResultUnknown // only the asserted id: another tenant's row reads as unknown
		return chain.deny(ctx, named, "a2a_peer_unknown")
	}
	if field := peerMismatch(record, peer); field != "" {
		named.Result, named.Field = decisionlog.ResultMismatch, field
		return chain.deny(ctx, named, "a2a_peer_mismatch")
	}
	now := s.Now()
	if record.State == "suspended" {
		named.Result = decisionlog.ResultSuspended
		return chain.deny(ctx, named, "a2a_peer_call_suspended") // a kill that stops the caller suspended it until recovery
	}
	if record.State != "active" || !now.Before(record.ExpiresAt) {
		named.Result = decisionlog.ResultExpired
		if record.State != "active" {
			named.Result = decisionlog.ResultRevoked
		}
		return chain.deny(ctx, named, "a2a_peer_call_inactive")
	}
	if have, ok := peerTierRank[record.TrustTier]; !ok || have < required {
		named.Result, named.NeedTier = decisionlog.ResultTier, peer.TrustTier
		if ok {
			named.HaveTier = record.TrustTier
		}
		return chain.deny(ctx, named, "a2a_trust_tier")
	}
	named.Result = decisionlog.ResultOK
	chain.add(named)
	return s.sourceLive(ctx, &chain, record.SourceKind, record.SourceID, now)
}

// peerMismatch is the first field in which the stored PeerCall differs from the hop, in the order
// caller, callee, root, capability, environment, depth; "" when they match.
func peerMismatch(record PeerCallRecord, peer Peer) string {
	switch {
	case record.CallerAgentID != peer.Caller:
		return decisionlog.FieldCallerAgentID
	case record.CalleeAgentID != peer.Callee:
		return decisionlog.FieldCalleeAgentID
	case record.RootPrincipalID != peer.Root:
		return decisionlog.FieldRootPrincipalID
	case record.Capability != peer.Capability:
		return decisionlog.FieldCapability
	case record.Environment != peer.Environment:
		return decisionlog.FieldEnvironment
	case record.ChainDepth != peer.ChainDepth:
		return decisionlog.FieldChainDepth
	}
	return ""
}

// peerChain is the chain_diagnostics of one Allow: the links examined so far, in order. It lives
// in that call only.
type peerChain struct {
	links []decisionlog.ChainLink
}

// add appends link at the next position; an id that is not a UUID is left out.
func (c *peerChain) add(link decisionlog.ChainLink) {
	link.Position, link.ID = len(c.links), factID(link.ID)
	c.links = append(c.links, link)
}

func (c *peerChain) ok(kind, id string) {
	c.add(decisionlog.ChainLink{Kind: kind, ID: id, Result: decisionlog.ResultOK})
}

// deny appends the failing link, records the list for the call's decision row and returns the 403.
func (c *peerChain) deny(ctx context.Context, link decisionlog.ChainLink, reason string) error {
	c.add(link)
	recordChainDiagnostics(ctx, c.links)
	return deny(reason)
}

// sourceLinkKind is the chain_diagnostics kind of a source reference.
func sourceLinkKind(kind string) string {
	switch kind {
	case "peer_call":
		return decisionlog.LinkPeerCall
	case "delegation":
		return decisionlog.LinkDelegation
	}
	return decisionlog.LinkSource
}

// sourceLive walks the grant chain a PeerCall rests on (upstream PeerCalls, then the
// Delegation and its parents) and denies a2a_source_inactive unless every link is present,
// active and inside its window. The walk is bounded by the depth cap. Each link it reads is
// added to chain; the failing one ends the list.
func (s SharedPeerCallGuard) sourceLive(ctx context.Context, chain *peerChain, kind, id string, now time.Time) error {
	for hops := 0; hops <= 2*delegation.MaxChainDepth; hops++ {
		if !types.Valid(types.PrincipalID(id)) {
			return chain.deny(ctx, decisionlog.ChainLink{Kind: sourceLinkKind(kind), Result: decisionlog.ResultInvalid}, "a2a_source_inactive")
		}
		switch kind {
		case "peer_call":
			upstream, found, err := s.Resolver.PeerCall(ctx, id)
			if err != nil {
				return ErrDependency
			}
			link := decisionlog.ChainLink{Kind: decisionlog.LinkPeerCall, ID: id, Result: decisionlog.ResultOK}
			if found && upstream.State == "suspended" {
				link.Result = decisionlog.ResultSuspended
				return chain.deny(ctx, link, "a2a_source_suspended") // the hop rests on a PeerCall a kill suspended
			}
			if !found || upstream.State != "active" || !now.Before(upstream.ExpiresAt) {
				switch {
				case !found:
					link.Result = decisionlog.ResultUnknown
				case upstream.State != "active":
					link.Result = decisionlog.ResultRevoked
				default:
					link.Result = decisionlog.ResultExpired
				}
				return chain.deny(ctx, link, "a2a_source_inactive")
			}
			chain.add(link)
			kind, id = upstream.SourceKind, upstream.SourceID
		case "delegation":
			grant, found, err := s.Resolver.Delegation(ctx, id)
			if err != nil {
				return ErrDependency
			}
			notYet, expired := now.Before(grant.NotBefore), !now.Before(grant.ExpiresAt)
			link := decisionlog.ChainLink{Kind: decisionlog.LinkDelegation, ID: id, Result: decisionlog.ResultOK}
			if !found || grant.State != "active" || notYet || expired {
				switch {
				case !found:
					link.Result = decisionlog.ResultUnknown
				case grant.State != "active":
					link.Result = decisionlog.ResultRevoked
				case notYet:
					link.Result = decisionlog.ResultNotYetValid
				default:
					link.Result = decisionlog.ResultExpired // the grant's window has closed
				}
				return chain.deny(ctx, link, "a2a_source_inactive")
			}
			if grant.ParentID == "" {
				return nil
			}
			chain.add(link)
			id = grant.ParentID
		default:
			return chain.deny(ctx, decisionlog.ChainLink{Kind: decisionlog.LinkSource, ID: id, Result: decisionlog.ResultInvalid}, "a2a_source_inactive")
		}
	}
	// The walk passed its bound: the next link is recorded as invalid.
	return chain.deny(ctx, decisionlog.ChainLink{Kind: sourceLinkKind(kind), ID: id, Result: decisionlog.ResultInvalid}, "a2a_source_inactive")
}

// InstallPeerCallGuard registers the Postgres-backed guard.
func InstallPeerCallGuard(db *sql.DB) error {
	if db == nil {
		return errNilHook
	}
	return RegisterPeerCallGuard(SharedPeerCallGuard{Resolver: PostgresPeerCalls{DB: db}, Now: time.Now})
}

// errPeerCallsUnavailable is any PeerCall lookup failure (the guard maps it to 503).
var errPeerCallsUnavailable = errors.New("toolgw: peer calls unavailable")

// PostgresPeerCalls is a narrow, read-only view of the governance a2a_peer_calls table
// (migrations/modules/governance/0007_a2a), the delegations table (0005_agp_identity) and
// the agents registry (0001_agp_core). internal/exec may not import internal/modules,
// so, like PostgresDelegations, it reads the table in a read-only transaction bound to the
// authenticated tenant with tenancy.BindTx: RLS is the isolation boundary and no query takes
// a tenant predicate from the caller. It never writes. Drift risk: a schema change must keep
// this query and peercall_integration_test.go (seeded through the real migration runner)
// green.
type PostgresPeerCalls struct {
	DB *sql.DB
}

const peerCallQuery = `SELECT id::text, caller_agent_id::text, callee_agent_id::text, root_principal_id::text, capability, environment,
	trust_tier, state, chain_depth, expires_at, source_kind, source_id::text FROM a2a_peer_calls WHERE id = $1::uuid`

const sourceDelegationQuery = `SELECT state, not_before, expires_at, coalesce(parent_id::text, '') FROM delegations WHERE id = $1::uuid`

const registryAgentQuery = `SELECT deleted_at IS NULL FROM agents WHERE id = $1::uuid`

// read runs fn in a read-only transaction bound to the authenticated tenant.
func (p PostgresPeerCalls) read(ctx context.Context, fn func(*sql.Tx) error) error {
	if p.DB == nil {
		return errPeerCallsUnavailable
	}
	if _, ok := tenancy.FromContext(ctx); !ok {
		return errPeerCallsUnavailable
	}
	tx, err := p.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return errPeerCallsUnavailable
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return errPeerCallsUnavailable
	}
	if err = fn(tx); err != nil {
		return errPeerCallsUnavailable
	}
	if err = tx.Commit(); err != nil {
		return errPeerCallsUnavailable
	}
	return nil
}

func (p PostgresPeerCalls) PeerCall(ctx context.Context, id string) (PeerCallRecord, bool, error) {
	var r PeerCallRecord
	found := false
	err := p.read(ctx, func(tx *sql.Tx) error {
		if !types.Valid(types.PrincipalID(id)) {
			return nil
		}
		err := tx.QueryRowContext(ctx, peerCallQuery, id).Scan(&r.ID, &r.CallerAgentID, &r.CalleeAgentID, &r.RootPrincipalID, &r.Capability,
			&r.Environment, &r.TrustTier, &r.State, &r.ChainDepth, &r.ExpiresAt, &r.SourceKind, &r.SourceID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		found = err == nil
		return err
	})
	if err != nil {
		return PeerCallRecord{}, false, err
	}
	return r, found, nil
}

// Delegation reads one governance delegations row (0005_agp_identity) read-only under RLS.
func (p PostgresPeerCalls) Delegation(ctx context.Context, id string) (DelegationRecord, bool, error) {
	var d DelegationRecord
	found := false
	err := p.read(ctx, func(tx *sql.Tx) error {
		if !types.Valid(types.PrincipalID(id)) {
			return nil
		}
		err := tx.QueryRowContext(ctx, sourceDelegationQuery, id).Scan(&d.State, &d.NotBefore, &d.ExpiresAt, &d.ParentID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		found = err == nil
		return err
	})
	if err != nil {
		return DelegationRecord{}, false, err
	}
	return d, found, nil
}

// Agent reads the governance agent registry (0001_agp_core) read-only under RLS.
func (p PostgresPeerCalls) Agent(ctx context.Context, id string) (bool, bool, error) {
	registered, live := false, false
	err := p.read(ctx, func(tx *sql.Tx) error {
		if !types.Valid(types.AgentID(id)) {
			return nil
		}
		err := tx.QueryRowContext(ctx, registryAgentQuery, id).Scan(&live)
		if errors.Is(err, sql.ErrNoRows) {
			live = false
			return nil
		}
		registered = err == nil
		return err
	})
	if err != nil {
		return false, false, err
	}
	return registered, registered && live, nil
}
