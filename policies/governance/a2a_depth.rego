package governance.a2a_depth

import rego.v1

# agp.a2a depth policy.
#
# A PeerCall's chain_depth counts grant hops from the human root exactly like a P4
# Delegation (Alice->Agent-A = 1, Agent-A->Agent-B = 2). A peer hop therefore sits at depth
# 2 or 3: the hard cap is 3, the same numeric cap as P4 Delegation, and depth 4 or more is
# FAILED_PRECONDITION. Anything that is not an integer depth, or a depth below 2, is
# invalid (fail closed): this bundle never allows what it cannot classify.
#
# input: {"chain_depth": <integer>}
#
# The Go policy (internal/modules/governance/a2a/depth.go) is authoritative at runtime and
# the Tool Gateway PeerCallGuard enforces the same cap independently;
# internal/modules/governance/a2a/depth_test.go evaluates this bundle for every depth and
# fails on any disagreement. This package is exercised by `opa test` and never loaded into
# the platform authz evaluator (it defines no data.platform.authz rule).

max_chain_depth := 3

min_peer_depth := 2

valid_depth if {
	is_number(input.chain_depth)
	input.chain_depth == floor(input.chain_depth)
}

default decision := {"outcome": "invalid", "reasons": ["a2a_depth_invalid"]}

decision := {"outcome": "allow", "reasons": []} if {
	valid_depth
	input.chain_depth >= min_peer_depth
	input.chain_depth <= max_chain_depth
}

decision := {"outcome": "failed_precondition", "reasons": ["a2a_depth_exceeded"]} if {
	valid_depth
	input.chain_depth > max_chain_depth
}
