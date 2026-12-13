package svidauth

import (
	"regexp"
	"testing"
)

// TestServicePrincipalIDParity: the exported derivation must equal C1's
// private servicePrincipalID in cmd/control-api/service_identity.go, which this change does not
// change. The vectors were produced by C1's function (the first at main d50fd98fc with the trust domain renamed,
// the others at main e5cd00a0); a drift on either side
// makes this test (or C1's own service-identity tests) fail.
func TestServicePrincipalIDParity(t *testing.T) {
	vectors := map[string]string{
		"spiffe://platform.agent-guard.invalid/ns/platform/sa/worker-temporal": "aee8267c-f772-7c14-8758-d1eb57e7bb86",
		"spiffe://example.org/ns/eval/sa/eval-grader":                          "74900ce5-ab91-77be-8dc6-988027b7f0df",
		"spiffe://td/ns/a/sa/b":                                                "1ede9018-4ed5-77db-8541-8b23381f245b",
	}
	v7 := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	for id, want := range vectors {
		got := ServicePrincipalID(id)
		if got != want {
			t.Fatalf("ServicePrincipalID(%q) = %s, want C1's %s", id, got, want)
		}
		if !v7.MatchString(got) {
			t.Fatalf("%s is not a canonical UUIDv7", got)
		}
	}
	if ServicePrincipalID("spiffe://td/ns/a/sa/b") == ServicePrincipalID("spiffe://td/ns/a/sa/c") {
		t.Fatal("distinct SPIFFE IDs share a principal")
	}
}
