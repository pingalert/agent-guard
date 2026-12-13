# Data-placement egress policy.
#
# input.matrix is the machine-readable DataPlacementMatrix from
# the data-placement matrix document plus its "digest" (sha256 of the canonical JSON).
#
# Three entry points, all fail closed:
#   decision / decision_event  runtime egress request: input.request, input.now
#   helm_violations            Helm values conformance: input.helm
#   matrix_violations          internal consistency of input.matrix
package egress.data_placement

import rego.v1

default allow := false

allowed_key_states := {"active", "rotating"}

req := object.get(input, "request", {})

topologies := object.get(object.get(input, "matrix", {}), "topologies", {})

classes := object.get(object.get(input, "matrix", {}), "data_classes", [])

matrix_digest := object.get(object.get(input, "matrix", {}), "digest", "")

topology := topologies[req.topology]

class_placement := placement if {
	some class in classes
	class.id == req.data_class
	placement := class.placements[req.topology]
}

declared_destination(topo, id) := dest if {
	some dest in topo.destinations
	dest.id == id
}

egress_entry := entry if {
	some entry in class_placement.egress
	entry.destination == req.destination
	declared_destination(topology, req.destination)
}

wildcard_allowed(topo, entry) if {
	entry.fields == ["*"]
	declared_destination(topo, entry.destination).boundary == "in-plane"
}

field_declared(_) if wildcard_allowed(topology, egress_entry)

field_declared(field) if field in egress_entry.fields

now_ns := time.parse_rfc3339_ns(input.now) if input.now

now_ns := time.now_ns() if not input.now

reasons contains "unknown_topology" if not topology

reasons contains "unclassified_data" if not class_placement

reasons contains "undeclared_destination" if not egress_entry

reasons contains "fields_missing" if count(object.get(req, "fields", [])) == 0

reasons contains "undeclared_field" if {
	some field in object.get(req, "fields", [])
	not field_declared(field)
}

reasons contains "airgap_network_egress" if {
	topology.network_egress == "none"
	declared_destination(topology, req.destination).boundary != "in-plane"
}

reasons contains "key_revoked" if req.key_state == "revoked"

reasons contains "key_state_unknown" if {
	not object.get(req, "key_state", "") in allowed_key_states
	object.get(req, "key_state", "") != "revoked"
}

reasons contains "revoked_key_fallback_declared" if {
	object.get(object.get(class_placement, "revocation", {}), "revoked_key_fallback", true) != false
}

reasons contains "stale_policy" if not policy_fresh

policy_fresh if {
	matrix_digest != ""
	req.policy.digest == matrix_digest
	time.parse_rfc3339_ns(req.policy.expires_at) > now_ns
}

allow if count(reasons) == 0

decision := {"allow": true, "reasons": ["declared_egress"]} if {
	allow
} else := {"allow": false, "reasons": sort([r | some r in reasons])}

# Decision event: identifiers and verdict only; request fields and payloads are never copied.
decision_event := {
	"data_class": sprintf("%v", [object.get(req, "data_class", "")]),
	"destination_id": sprintf("%v", [object.get(req, "destination", "")]),
	"topology": sprintf("%v", [object.get(req, "topology", "")]),
	"decision": verdict,
	"policy_digest": sprintf("%v", [object.get(object.get(req, "policy", {}), "digest", "")]),
}

verdict := "allow" if {
	allow
} else := "deny"

# ---- Helm values conformance -------------------------------------------------

helm := object.get(input, "helm", {})

helm_topology_ids contains id if {
	some id, topo in topologies
	topo.helm_topology == helm.helm_topology
}

helm_topology := topologies[id] if {
	count(helm_topology_ids) == 1
	some id in helm_topology_ids
}

helm_declared(dest) := declared if {
	some declared in helm_topology.destinations
	dest.host in declared.hosts
	dest.value_path in declared.value_paths
}

helm_violations contains sprintf("unknown_topology: %v", [object.get(helm, "helm_topology", "")]) if {
	not helm_topology
}

# Unclassified value paths never reach the policy: the extractor in
# validate_data_placement.py fails closed on them. Any other path must bind a declared host.
helm_violations contains sprintf("undeclared_destination: %v -> %v", [dest.value_path, dest.host]) if {
	helm_topology
	some dest in helm.destinations
	not helm_declared(dest)
}

helm_violations contains sprintf("airgap_network_egress: %v -> %v", [dest.value_path, dest.host]) if {
	helm_topology.network_egress == "none"
	some dest in helm.destinations
	helm_declared(dest).boundary != "in-plane"
}

# ---- Matrix consistency -----------------------------------------------------

matrix_violations contains sprintf("undeclared_destination: %v/%v -> %v", [class.id, topo_id, entry.destination]) if {
	some class in classes
	some topo_id, placement in class.placements
	some entry in placement.egress
	not declared_destination(topologies[topo_id], entry.destination)
}

matrix_violations contains sprintf("wildcard_fields_off_plane: %v/%v -> %v", [class.id, topo_id, entry.destination]) if {
	some class in classes
	some topo_id, placement in class.placements
	some entry in placement.egress
	"*" in entry.fields
	declared_destination(topologies[topo_id], entry.destination)
	not wildcard_allowed(topologies[topo_id], entry)
}

matrix_violations contains sprintf("airgap_network_egress: %v/%v -> %v", [class.id, topo_id, entry.destination]) if {
	some class in classes
	some topo_id, placement in class.placements
	topologies[topo_id].network_egress == "none"
	some entry in placement.egress
	declared_destination(topologies[topo_id], entry.destination).boundary != "in-plane"
}

matrix_violations contains sprintf("airgap_destination_off_plane: %v/%v", [topo_id, dest.id]) if {
	some topo_id, topo in topologies
	topo.network_egress == "none"
	some dest in topo.destinations
	dest.boundary != "in-plane"
}

matrix_violations contains sprintf("revoked_key_fallback: %v/%v", [class.id, topo_id]) if {
	some class in classes
	some topo_id, placement in class.placements
	object.get(object.get(placement, "revocation", {}), "revoked_key_fallback", true) != false
}
