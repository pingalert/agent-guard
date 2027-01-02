package kill

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// TestKillActorFramingMatchesAuditFilter pins the actor framing this package writes to the
// value the audit trail's person filter matches (audit.ActorDigests, its first digest). If the
// framing changes, the audit filter's golden value must change with it.
func TestKillActorFramingMatchesAuditFilter(t *testing.T) {
	source, err := os.ReadFile("http.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(source), `sha256.Sum256([]byte("ent-harness/actor/v1:" + scope.TenantID + ":" + actor.PrincipalID))`) {
		t.Fatal("http.go no longer writes the ent-harness/actor/v1 framing the audit filter matches")
	}
	const tenant, principal = "01999999-0000-7000-8000-000000000001", "01999999-0000-7000-8000-0000000000a2"
	sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + tenant + ":" + principal))
	// The audit filter's golden actor/v1 value (TestActorDigestsMatchWriters), computed outside Go.
	const want = "principal:ffc70de4c1564839b3ec17ffa27ebbde4a8991698aaaebf32facde55c5cb711b"
	if got := "principal:" + hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("actor/v1 digest = %s, want the audit filter's %s", got, want)
	}
}
