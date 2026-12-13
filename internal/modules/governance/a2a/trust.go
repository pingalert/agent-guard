package a2a

import (
	"slices"
	"time"
)

// Trust tiers. A tier is what a peer may do with a capability in an environment:
//
//	untrusted  dry runs outside production only
//	internal   non-production writes and production dry runs
//	prod-write production writes
//
// Tiers are totally ordered untrusted < internal < prod-write. They are never inherited:
// an agent's tier comes only from a grant naming it (a P4 Delegation it is the grantee of,
// or a PeerCall it is the callee of), and a PeerCall may hand its callee at most the
// caller's own tier. The Tool Gateway restates this closed vocabulary and the required-tier
// table (internal/exec/toolgw/peercall_register.go) because exec may not import modules.

// Tier is one of the closed trust-tier values.
type Tier string

const (
	TierUntrusted Tier = "untrusted"
	TierInternal  Tier = "internal"
	TierProdWrite Tier = "prod-write"
)

var tierRank = map[Tier]int{TierUntrusted: 0, TierInternal: 1, TierProdWrite: 2}

// prodEnvironments are the canonical production topologies (a write there is a prod write).
var prodEnvironments = []string{"prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap"}

// nonProdEnvironments are the remaining canonical environments.
var nonProdEnvironments = []string{"local", "ci", "staging"}

// ParseTier accepts exactly one of the closed values; anything else is ErrInvalid.
func ParseTier(value string) (Tier, error) {
	tier := Tier(value)
	if _, ok := tierRank[tier]; !ok {
		return "", ErrInvalid
	}
	return tier, nil
}

// Covers reports whether t is at least required. An unknown tier on either side covers
// nothing and is covered by nothing (fail closed).
func (t Tier) Covers(required Tier) bool {
	have, ok := tierRank[t]
	need, known := tierRank[required]
	return ok && known && have >= need
}

// ProdEnvironment reports a canonical production environment.
func ProdEnvironment(env string) bool { return slices.Contains(prodEnvironments, env) }

// RequiredTier is the tier a tool call needs: a production write needs prod-write, a
// production dry run or a non-production write needs internal, a non-production dry run is
// open to untrusted. An environment outside the canonical list needs the highest tier
// (fail closed).
func RequiredTier(env string, dryRun bool) Tier {
	prod := ProdEnvironment(env)
	switch {
	case !prod && !slices.Contains(nonProdEnvironments, env):
		return TierProdWrite
	case prod && !dryRun:
		return TierProdWrite
	case prod, !dryRun:
		return TierInternal
	default:
		return TierUntrusted
	}
}

// GrantTier is the tier a Delegation covering an environment confers on its grantee: a
// production grant is prod-write, any other grant internal.
func GrantTier(env string) Tier {
	if ProdEnvironment(env) {
		return TierProdWrite
	}
	return TierInternal
}

// Source kinds: where a caller's authority for one (capability, environment) comes from.
const (
	SourceDelegation = "delegation"
	SourcePeerCall   = "peer_call"
)

// Source is one usable basis of an agent's authority for a capability and environment:
// its tier, its depth from the human root, that root principal, the grant it rests on (a
// Delegation or an upstream PeerCall) and the instant that grant stops being usable. A
// PeerCall made from a source never outlives it (Create clamps expires_at) and the Tool
// Gateway re-verifies the whole source chain on every call.
type Source struct {
	Kind      string
	Tier      Tier
	Depth     int
	Root      string
	ID        string
	ExpiresAt time.Time
}

// Effective is the highest tier any source confers; with no usable source it is untrusted.
func Effective(sources []Source) Tier {
	best := TierUntrusted
	for _, s := range sources {
		if rank, ok := tierRank[s.Tier]; ok && rank > tierRank[best] {
			best = s.Tier
		}
	}
	return best
}

// Resolve picks the source that lets the caller hand out the requested tier: among the
// sources whose tier covers it, the shallowest (then the first). No usable source at all is
// ErrNoAuthority; sources that exist but are all below the requested tier are
// ErrTrustWidening (an upgrade). Sources with an unknown tier or depth are ignored.
func Resolve(sources []Source, requested Tier) (Source, error) {
	var best *Source
	usable := false
	for i := range sources {
		s := sources[i]
		if _, ok := tierRank[s.Tier]; !ok || s.Depth < 1 {
			continue
		}
		usable = true
		if !s.Tier.Covers(requested) {
			continue
		}
		if best == nil || s.Depth < best.Depth {
			best = &sources[i]
		}
	}
	switch {
	case !usable:
		return Source{}, ErrNoAuthority
	case best == nil:
		return Source{}, ErrTrustWidening
	}
	return *best, nil
}

// AdmitCallee applies the callee's registry mode: a discovered (unmediated) agent is never a
// peer, and an observe-mode callee cannot receive prod-write. An unknown control mode is
// not admitted (fail closed).
func AdmitCallee(requested Tier, origin, controlMode string) error {
	switch {
	case origin == "discovered":
		return ErrCalleeNotAdmitted
	case controlMode != ModeEnforce && controlMode != ModeObserve:
		return ErrCalleeNotAdmitted
	case controlMode == ModeObserve && requested == TierProdWrite:
		return ErrCalleeNotAdmitted
	}
	return nil
}
