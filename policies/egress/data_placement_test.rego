package egress.data_placement_test

import rego.v1

import data.egress.data_placement

# Fixture matrix: a reduced, self-contained copy of the DataPlacementMatrix shape.
# The real matrix is exercised against this
# policy by scripts/security/test_egress_conformance.sh.
matrix := {
	"digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
	"topologies": {
		"pooled": {
			"helm_topology": "prod-saas",
			"network_egress": "allowlisted",
			"destinations": [
				{"id": "object-store", "boundary": "in-plane", "hosts": ["objects.example.invalid"], "value_paths": ["objectStore.endpoint"]},
				{"id": "telemetry-backend", "boundary": "external", "hosts": ["otlp.vendor.example.invalid"], "value_paths": ["telemetry.egressEndpoint", "telemetry.allowedEgressHosts"]},
			],
		},
		"hybrid-dp": {
			"helm_topology": "hybrid-dp",
			"network_egress": "allowlisted",
			"destinations": [
				{"id": "object-store", "boundary": "in-plane", "hosts": ["objects.customer-dp.example.invalid"], "value_paths": ["objectStore.endpoint"]},
				{"id": "control-plane", "boundary": "cross-plane", "hosts": ["control.vendor.example.invalid"], "value_paths": []},
			],
		},
		"airgap": {
			"helm_topology": "airgap",
			"network_egress": "none",
			"destinations": [{"id": "object-store", "boundary": "in-plane", "hosts": ["objects.airgap-site.example.invalid"], "value_paths": ["objectStore.endpoint"]}],
		},
	},
	"data_classes": [
		{
			"id": "payloads",
			"placements": {
				"pooled": {"egress": [{"destination": "object-store", "fields": ["*"]}], "revocation": {"revoked_key_fallback": false}},
				"hybrid-dp": {"egress": [{"destination": "object-store", "fields": ["*"]}], "revocation": {"revoked_key_fallback": false}},
				"airgap": {"egress": [{"destination": "object-store", "fields": ["*"]}], "revocation": {"revoked_key_fallback": false}},
			},
		},
		{
			"id": "telemetry",
			"placements": {
				"pooled": {"egress": [{"destination": "telemetry-backend", "fields": ["platform.tenant.id", "http.request.method"]}], "revocation": {"revoked_key_fallback": false}},
				"hybrid-dp": {"egress": [], "revocation": {"revoked_key_fallback": false}},
				"airgap": {"egress": [], "revocation": {"revoked_key_fallback": false}},
			},
		},
	],
}

fresh_policy := {"digest": matrix.digest, "expires_at": "2026-10-01T00:00:00Z"}

request(overrides) := object.union(
	{
		"topology": "pooled",
		"data_class": "telemetry",
		"destination": "telemetry-backend",
		"fields": ["platform.tenant.id"],
		"key_state": "active",
		"policy": fresh_policy,
	},
	overrides,
)

eval_input(req) := {"matrix": matrix, "request": req, "now": "2026-09-29T00:00:00Z"}

test_declared_destination_and_fields_allowed if {
	d := data_placement.decision with input as eval_input(request({}))
	d.allow == true
	d.reasons == ["declared_egress"]
}

test_undeclared_destination_denied if {
	d := data_placement.decision with input as eval_input(request({"destination": "undeclared.example"}))
	d.allow == false
	"undeclared_destination" in d.reasons
}

test_destination_declared_for_other_class_denied if {
	d := data_placement.decision with input as eval_input(request({"destination": "object-store"}))
	d.allow == false
	"undeclared_destination" in d.reasons
}

test_undeclared_field_denied if {
	d := data_placement.decision with input as eval_input(request({"fields": ["platform.tenant.id", "payload.body"]}))
	d.allow == false
	"undeclared_field" in d.reasons
}

test_wildcard_fields_only_for_in_plane_store if {
	d := data_placement.decision with input as eval_input(request({"data_class": "payloads", "destination": "object-store", "fields": ["tenants/x/record.json"]}))
	d.allow == true
}

test_unclassified_data_class_denied if {
	d := data_placement.decision with input as eval_input(request({"data_class": "unclassified"}))
	d.allow == false
	"unclassified_data" in d.reasons
}

test_unknown_topology_denied if {
	d := data_placement.decision with input as eval_input(request({"topology": "moon-base"}))
	d.allow == false
	"unknown_topology" in d.reasons
}

test_airgap_denies_non_local_egress if {
	d := data_placement.decision with input as eval_input(request({"topology": "airgap"}))
	d.allow == false
	"undeclared_destination" in d.reasons
}

test_airgap_denies_cross_plane_even_if_declared if {
	bad := json.patch(matrix, [{"op": "add", "path": "/topologies/airgap/destinations/-", "value": {"id": "vendor", "boundary": "external", "hosts": ["vendor.example.invalid"], "value_paths": []}}, {"op": "add", "path": "/data_classes/1/placements/airgap/egress/-", "value": {"destination": "vendor", "fields": ["platform.tenant.id"]}}])
	d := data_placement.decision with input as {"matrix": bad, "request": request({"topology": "airgap", "destination": "vendor"}), "now": "2026-09-29T00:00:00Z"}
	d.allow == false
	"airgap_network_egress" in d.reasons
}

test_revoked_key_has_no_fallback if {
	d := data_placement.decision with input as eval_input(request({"key_state": "revoked"}))
	d.allow == false
	"key_revoked" in d.reasons
}

test_unknown_key_state_fails_closed if {
	d := data_placement.decision with input as eval_input(request({"key_state": "unknown"}))
	d.allow == false
	"key_state_unknown" in d.reasons
}

test_stale_policy_digest_fails_closed if {
	d := data_placement.decision with input as eval_input(request({"policy": {"digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222", "expires_at": "2026-10-01T00:00:00Z"}}))
	d.allow == false
	"stale_policy" in d.reasons
}

test_expired_policy_fails_closed if {
	d := data_placement.decision with input as eval_input(request({"policy": {"digest": matrix.digest, "expires_at": "2026-09-28T00:00:00Z"}}))
	d.allow == false
	"stale_policy" in d.reasons
}

test_missing_policy_fails_closed if {
	d := data_placement.decision with input as eval_input(object.remove(request({}), ["policy"]))
	d.allow == false
	"stale_policy" in d.reasons
}

test_revoked_key_fallback_in_matrix_blocks_all_egress if {
	bad := json.patch(matrix, [{"op": "replace", "path": "/data_classes/1/placements/pooled/revocation/revoked_key_fallback", "value": true}])
	d := data_placement.decision with input as {"matrix": bad, "request": request({}), "now": "2026-09-29T00:00:00Z"}
	d.allow == false
	"revoked_key_fallback_declared" in d.reasons
}

test_decision_event_has_no_payload if {
	event := data_placement.decision_event with input as eval_input(request({"payload": {"secret": "do-not-log"}}))
	object.keys(event) == {"data_class", "destination_id", "topology", "decision", "policy_digest"}
	event.decision == "allow"
	event.destination_id == "telemetry-backend"
	event.policy_digest == matrix.digest
}

test_decision_event_records_denial if {
	event := data_placement.decision_event with input as eval_input(request({"destination": "undeclared.example"}))
	event.decision == "deny"
	event.destination_id == "undeclared.example"
}

helm_input(topology, destinations) := {"matrix": matrix, "helm": {"helm_topology": topology, "destinations": destinations}}

test_helm_declared_destinations_conform if {
	v := data_placement.helm_violations with input as helm_input("prod-saas", [
		{"value_path": "objectStore.endpoint", "host": "objects.example.invalid"},
		{"value_path": "telemetry.egressEndpoint", "host": "otlp.vendor.example.invalid"},
	])
	count(v) == 0
}

test_helm_rejects_undeclared_destination if {
	v := data_placement.helm_violations with input as helm_input("hybrid-dp", [{"value_path": "objectStore.endpoint", "host": "undeclared.example"}])
	v == {"undeclared_destination: objectStore.endpoint -> undeclared.example"}
}

test_helm_rejects_unknown_topology if {
	v := data_placement.helm_violations with input as helm_input("pooled-typo", [])
	v == {"unknown_topology: pooled-typo"}
}

test_helm_rejects_declared_host_on_wrong_value_path if {
	v := data_placement.helm_violations with input as helm_input("prod-saas", [{"value_path": "outboxPublisher.sinkURL", "host": "objects.example.invalid"}])
	v == {"undeclared_destination: outboxPublisher.sinkURL -> objects.example.invalid"}
}

test_helm_rejects_empty_value_path if {
	v := data_placement.helm_violations with input as helm_input("prod-saas", [{"value_path": "", "host": "objects.example.invalid"}])
	v == {"undeclared_destination:  -> objects.example.invalid"}
}

test_helm_rejects_ip_literal_destination if {
	v := data_placement.helm_violations with input as helm_input("hybrid-dp", [{"value_path": "objectStore.endpoint", "host": "203.0.113.9"}])
	v == {"undeclared_destination: objectStore.endpoint -> 203.0.113.9"}
}

test_helm_airgap_rejects_external_destination if {
	bad := json.patch(matrix, [{"op": "add", "path": "/topologies/airgap/destinations/-", "value": {"id": "vendor", "boundary": "external", "hosts": ["vendor.example.invalid"], "value_paths": ["telemetry.egressEndpoint"]}}])
	v := data_placement.helm_violations with input as {"matrix": bad, "helm": {"helm_topology": "airgap", "destinations": [{"value_path": "telemetry.egressEndpoint", "host": "vendor.example.invalid"}]}}
	v == {"airgap_network_egress: telemetry.egressEndpoint -> vendor.example.invalid"}
}

test_matrix_violations_clean_fixture if {
	v := data_placement.matrix_violations with input as {"matrix": matrix}
	count(v) == 0
}

test_matrix_violations_detect_undeclared_class_destination if {
	bad := json.patch(matrix, [{"op": "add", "path": "/data_classes/0/placements/pooled/egress/-", "value": {"destination": "nowhere", "fields": ["x"]}}])
	v := data_placement.matrix_violations with input as {"matrix": bad}
	v == {"undeclared_destination: payloads/pooled -> nowhere"}
}

test_matrix_violations_detect_wildcard_to_external if {
	bad := json.patch(matrix, [{"op": "add", "path": "/data_classes/0/placements/pooled/egress/-", "value": {"destination": "telemetry-backend", "fields": ["*"]}}])
	v := data_placement.matrix_violations with input as {"matrix": bad}
	v == {"wildcard_fields_off_plane: payloads/pooled -> telemetry-backend"}
}
