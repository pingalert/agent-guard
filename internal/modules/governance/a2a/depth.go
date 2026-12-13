package a2a

import shared "github.com/pingalert/agent-guard/internal/shared/delegation"

// Depth policy (unit "Depth policy"). A PeerCall's chain_depth counts grant hops from the
// human root exactly like a P4 Delegation: Alice->Agent-A is depth 1 (a Delegation), and
// Agent-A->Agent-B is depth 2 (this PeerCall). A peer hop therefore sits at depth 2 or 3;
// MaxChainDepth is the P4 cap and depth 4 is FAILED_PRECONDITION (412). The same cap is
// encoded for policy review in policies/governance/a2a_depth.rego (depth_test.go proves
// parity) and enforced again, independently, by the Tool Gateway PeerCallGuard.

// MaxChainDepth is the hard hop cap, shared with P4 Delegation.
const MaxChainDepth = shared.MaxChainDepth

// minPeerDepth: the caller holds at least a depth-1 grant, so its callee is at least 2.
const minPeerDepth = 2

// CheckDepth classifies a peer-call depth: ErrInvalid below 2 (no human-rooted caller),
// ErrDepthExceeded above the cap, nil otherwise.
func CheckDepth(depth int) error {
	switch {
	case depth < minPeerDepth:
		return ErrInvalid
	case depth > MaxChainDepth:
		return ErrDepthExceeded
	}
	return nil
}

// PeerDepth is the depth of a peer call made by a caller at callerDepth. It checks the cap
// before adding, so no input can overflow into an accepted depth.
func PeerDepth(callerDepth int) (int, error) {
	if callerDepth < 1 {
		return 0, ErrInvalid
	}
	if callerDepth >= MaxChainDepth {
		return 0, ErrDepthExceeded
	}
	depth := callerDepth + 1
	if err := CheckDepth(depth); err != nil {
		return 0, err
	}
	return depth, nil
}
