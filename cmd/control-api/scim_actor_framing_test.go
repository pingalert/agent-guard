package main

import (
	"os"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/audit"
)

// TestSCIMActorFramingMatchesAuditFilter pins the bare principal digest the SCIM session
// refusal row carries to the value the audit trail's person filter matches (audit.ActorDigests,
// its third digest, and the filter's golden value).
func TestSCIMActorFramingMatchesAuditFilter(t *testing.T) {
	source, err := os.ReadFile("scim.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(source), `Actor: "principal:" + scimDigest(session.PrincipalID)`) {
		t.Fatal("scim.go no longer writes the bare principal digest the audit filter matches")
	}
	const tenant, principal = "01999999-0000-7000-8000-000000000001", "01999999-0000-7000-8000-0000000000a2"
	// The audit filter's golden bare value (TestActorDigestsMatchWriters), computed outside Go.
	const want = "principal:78b0705566ef755547c3fe212b069dd7712689768114eebc7b135c421ac0f97c"
	if got := "principal:" + scimDigest(principal); got != want {
		t.Fatalf("SCIM actor = %s, want the audit filter's %s", got, want)
	}
	if got := audit.ActorDigests(tenant, principal)[2]; got != want {
		t.Fatalf("audit.ActorDigests bare digest = %s, want %s", got, want)
	}
}
