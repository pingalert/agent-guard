package delegation

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// ErrUnavailable is a lookup or configuration failure. Callers fail closed (503).
var ErrUnavailable = errors.New("delegation: unavailable")

// Principal is one hop of an invocation chain.
type Principal struct {
	ID   string
	Kind string // KindUser | KindAgent | KindService
}

// Subject is what one tool invocation asks the checker to prove. Chain is the
// ActionEnvelopeV1 delegation_chain (root human first, immediate grantor last) and
// Principal is the authenticated acting principal (the last grantee).
type Subject struct {
	Principal   Principal
	Chain       []Principal
	Capability  string
	Environment string
	// Privileged marks a high-risk or irreversible tool: an orphan sponsor denies it.
	Privileged bool
}

// Resolver reads delegations and registry sponsors in the tenant bound to ctx. It never
// takes a tenant from the caller; RLS is the isolation boundary.
type Resolver interface {
	// Delegations returns every grant (any state) from grantor to grantee.
	Delegations(ctx context.Context, grantor, grantee string) ([]Delegation, error)
	// AgentSponsor returns the registry sponsor of a live agent; ok is false when the
	// agent is missing or deleted.
	AgentSponsor(ctx context.Context, agentID string) (sponsor string, ok bool, err error)
}

// RankedResolver is a Resolver whose read of a pair is bounded. DelegationsAt returns the grants live at now (active,
// not_before <= now < expires_at: ActiveAt's rule) ahead of the rest, so the bound never hides a live grant behind
// expired, revoked or not-yet-valid ones. now is the checker's own instant, so one clock decides both which grants
// the read keeps and whether each is expired.
type RankedResolver interface {
	Resolver
	DelegationsAt(ctx context.Context, grantor, grantee string, now time.Time) ([]Delegation, error)
}

// MaxLiveGrantsPerPair is the window of a RankedResolver's read of a pair and the most grants of one (grantor,
// grantee) pair that can be live at one instant: governance 0052's insert trigger refuses a grant whose window meets
// this many active, unexpired grants of its pair. So the window never hides a live grant.
const MaxLiveGrantsPerPair = 64

// Decision is an allowed chain. OrphanSponsor is set when a non-privileged call rests on
// a grant whose sponsor is not the grantee agent's registry sponsor: the call proceeds and
// the gateway must audit the flag.
type Decision struct {
	Depth         int
	Delegations   []string
	OrphanSponsor bool
}

// Checker proves a Subject against stored delegations. Both fields are required.
type Checker struct {
	Resolver Resolver
	Now      func() time.Time
}

// Check denies with an *Error (depth before any lookup), returns ErrUnavailable when it
// cannot decide, and otherwise returns the allowed chain. It has no side effects.
func (c Checker) Check(ctx context.Context, s Subject) (Decision, error) {
	if c.Resolver == nil || c.Now == nil {
		return Decision{}, ErrUnavailable
	}
	if err := validSubject(s); err != nil {
		return Decision{}, err
	}
	depth := len(s.Chain) + 1
	if depth > MaxChainDepth {
		return Decision{}, ErrDepthExceeded
	}
	if len(s.Chain) == 0 {
		// A human acting for themselves is depth 1 and needs no grant; anything else
		// acting without a chain has no delegation.
		if s.Principal.Kind == KindUser {
			return Decision{Depth: 1}, nil
		}
		return Decision{}, ErrMissing
	}
	if s.Chain[0].Kind != KindUser {
		return Decision{}, ErrChainInvalid
	}
	now := c.Now().UTC()
	hops := append(append([]Principal(nil), s.Chain...), s.Principal)
	decision := Decision{Depth: depth}
	var previous []Delegation
	for i := 0; i+1 < len(hops); i++ {
		grantor, grantee := hops[i], hops[i+1]
		candidates, err := c.delegations(ctx, grantor.ID, grantee.ID, now)
		if err != nil {
			return Decision{}, fmt.Errorf("%w: delegations", ErrUnavailable)
		}
		valid, err := usable(candidates, previous, i+1, s.Capability, s.Environment, now)
		if err != nil {
			return Decision{}, err
		}
		if grantee.Kind == KindAgent {
			registry, ok, err := c.Resolver.AgentSponsor(ctx, grantee.ID)
			if err != nil {
				return Decision{}, fmt.Errorf("%w: sponsor", ErrUnavailable)
			}
			sponsored := slices.DeleteFunc(slices.Clone(valid), func(d Delegation) bool {
				return !ok || registry == "" || string(d.SponsorPrincipalID) != registry
			})
			if len(sponsored) == 0 {
				decision.OrphanSponsor = true
			} else {
				valid = sponsored
			}
		}
		decision.Delegations = append(decision.Delegations, valid[0].ID)
		previous = valid
	}
	if decision.OrphanSponsor && s.Privileged {
		return Decision{}, ErrOrphanSponsor
	}
	return decision, nil
}

// delegations reads one hop: ranked at the checker's instant when the resolver is a RankedResolver, else unranked.
func (c Checker) delegations(ctx context.Context, grantor, grantee string, now time.Time) ([]Delegation, error) {
	if r, ok := c.Resolver.(RankedResolver); ok {
		return r.DelegationsAt(ctx, grantor, grantee, now)
	}
	return c.Resolver.Delegations(ctx, grantor, grantee)
}

// usable keeps the candidates valid for this hop. With none it returns the error of the
// candidate that got furthest through the checks (so an expired grant reports expired,
// not missing).
func usable(candidates, parents []Delegation, depth int, capability, environment string, now time.Time) ([]Delegation, error) {
	if len(candidates) == 0 {
		return nil, ErrMissing
	}
	var valid []Delegation
	best, bestStage := error(ErrMissing), -1
	for _, d := range candidates {
		stage, err := evaluate(d, parents, depth, capability, environment, now)
		if err == nil {
			valid = append(valid, d)
			continue
		}
		if stage > bestStage {
			best, bestStage = err, stage
		}
	}
	if len(valid) == 0 {
		return nil, best
	}
	slices.SortFunc(valid, func(a, b Delegation) int { // deterministic: oldest grant first
		if c := a.CreatedAt.Compare(b.CreatedAt); c != 0 {
			return c
		}
		if a.ID < b.ID {
			return -1
		}
		return 1
	})
	return valid, nil
}

func evaluate(d Delegation, parents []Delegation, depth int, capability, environment string, now time.Time) (int, error) {
	if d.ChainDepth != depth {
		return 0, ErrChainInvalid
	}
	if depth == 1 && d.ParentID != "" || depth > 1 && !slices.ContainsFunc(parents, func(p Delegation) bool { return p.ID == d.ParentID }) {
		return 0, ErrChainInvalid
	}
	if d.State != StateActive {
		return 1, ErrRevoked
	}
	if !slices.Contains(d.Capabilities, capability) {
		return 2, ErrCapability
	}
	if !slices.Contains(d.Environments, environment) {
		return 3, ErrEnvironment
	}
	if now.Before(d.NotBefore) {
		return 4, ErrNotYetValid
	}
	if !now.Before(d.ExpiresAt) {
		return 5, ErrExpired
	}
	return 6, nil
}

// validSubject fails closed on anything it cannot classify: malformed ids, unknown kinds,
// a principal repeated in the chain (a cycle), an unknown environment or tool name.
func validSubject(s Subject) error {
	if !ValidCapability(s.Capability) || !ValidEnvironment(s.Environment) {
		return ErrChainInvalid
	}
	seen := map[string]bool{}
	for _, p := range append(append([]Principal(nil), s.Chain...), s.Principal) {
		if !types.Valid(types.PrincipalID(p.ID)) || seen[p.ID] {
			return ErrChainInvalid
		}
		switch p.Kind {
		case KindUser, KindAgent, KindService:
		default:
			return ErrChainInvalid
		}
		seen[p.ID] = true
	}
	return nil
}
