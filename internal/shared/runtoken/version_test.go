package runtoken

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// TestVerifyRefusesVersionedHolder: cnf names the agent. Since wim parses the
// SPIFFE ID of one version of an agent, a token whose cnf names such an ID, authentically signed, is
// still ErrInvalid; the issuer's own tokens keep naming the agent.
func TestVerifyRefusesVersionedHolder(t *testing.T) {
	key := newKey(t)
	ring := ringOf(t, entry{key: key, status: KeyActive})
	verifier, err := NewVerifier(ring, fixed(nowT.Add(time.Minute)))
	if err != nil {
		t.Fatal(err)
	}
	agent := "spiffe://example.org/tenant/" + tenantT + "/agent/" + agentT
	for _, cnf := range []string{agent + "/version/" + versionT, agent + "/version/" + otherT} {
		token := signed(t, key, headerOf(t, key), claimsOf(map[string]string{"cnf": `{"spiffe_id":"` + cnf + `"}`}))
		if _, err := verifier.Verify(token); !errors.Is(err, ErrInvalid) {
			t.Fatalf("cnf %q: %v, want ErrInvalid", cnf, err)
		}
	}
	if _, err := verifier.Verify(signed(t, key, headerOf(t, key), claimsOf(nil))); err != nil {
		t.Fatalf("control: the agent's cnf: %v", err)
	}
	_, claims := issue(t, key, ring, subjectT, nowT.Add(time.Hour))
	if claims.SPIFFEID != agent || strings.Contains(claims.SPIFFEID, "/version/") {
		t.Fatalf("issued cnf %q, want the agent SPIFFE ID", claims.SPIFFEID)
	}
}
