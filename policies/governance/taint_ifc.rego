package governance.taint_ifc

import rego.v1

# taint information-flow control (agp.context).
#
# The label lattice is the total order public < internal < confidential < secret; a run's
# level is the join (maximum) of its classification levels, and taint labels only ever
# accumulate. A destination (model or tool) has a registered visibility: public (a
# third-party or public provider) or private (tenant-controlled). Public destinations
# receive nothing whose level is secret and nothing labeled pii. Everything this bundle
# cannot classify is a deny (fail closed); it never allows what it cannot parse.
#
# input: {
#   "destination": {"kind": "model"|"tool", "visibility": "public"|"private"},  # visibility
#                   absent or "" means the destination is not registered
#   "classification": ["public"|"internal"|"confidential"|"secret", ...],     # at least one
#   "taint": ["<label>", ...]                                                   # may be []
# }
#
# The Go policy (internal/shared/taint.CheckFlow via
# internal/modules/governance/contextfw.EvaluateFlow) is authoritative at runtime;
# internal/modules/governance/contextfw/ifc_test.go evaluates this bundle over the same
# table and a generated input grid and fails on any disagreement. This package is
# exercised by `opa test` and never loaded into the platform authz evaluator (it defines
# no data.platform.authz rule).

levels := {"public": 0, "internal": 1, "confidential": 2, "secret": 3}

visibilities := {"public", "private"}

kinds := {"model", "tool"}

label_shape := `^[a-z][a-z0-9-]{0,31}$`

# Mirrors the envelope's forbidden label words (internal/shared/taint.ParseLabel).
sensitive_word := `(?i)(secret|token|password|credential|authorization|api[_-]?key|private[_-]?key)`

visibility := object.get(input, ["destination", "visibility"], "")

kind_valid if object.get(input, ["destination", "kind"], "") in kinds

classes_valid if {
	is_array(input.classification)
	count(input.classification) > 0
	every c in input.classification {
		is_string(c)
		lower(c) in object.keys(levels)
	}
}

taint := object.get(input, "taint", [])

labels_valid if {
	is_array(taint)
	every l in taint {
		is_string(l)
		regex.match(label_shape, lower(l))
		not regex.match(sensitive_word, l)
	}
}

level := max({levels[lower(c)] | some c in input.classification})

has_pii if {
	some l in taint
	lower(l) == "pii"
}

reason := "destination_invalid" if {
	not kind_valid
} else := "destination_unknown" if {
	visibility == ""
} else := "visibility_unknown" if {
	not visibility in visibilities
} else := "classification_unknown" if {
	not classes_valid
} else := "taint_invalid" if {
	not labels_valid
} else := "secret_to_public" if {
	visibility == "public"
	level >= levels.secret
} else := "pii_to_public" if {
	visibility == "public"
	has_pii
} else := ""

decision := {"allow": reason == "", "reason": reason}
