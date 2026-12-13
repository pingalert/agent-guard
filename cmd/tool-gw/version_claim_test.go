package main

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/wim"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// TestLocalIssuerVersionedSVID: booted as main() boots it with the local issuer key, the
// gateway authenticates the SVID of one version of an agent (the identity route shows its SPIFFE ID, the
// principal is the agent), and refuses with 401 a token of that key whose version segment is malformed.
// Keys are generated per test.
func TestLocalIssuerVersionedSVID(t *testing.T) {
	const version = "01999999-0000-7000-8000-000000000a07"
	keys := newLocalIssuerKeys(t)
	localIssuerEnv(t, keys)
	p := mustBoot(t, bootOptions{})
	issuer, err := wim.NewLocalIssuer("local", spiffeid.RequireTrustDomainFromString(testTD), gatewayAudience, localIssuerName, keys.private, nil)
	if err != nil {
		t.Fatal(err)
	}
	token, err := issuer.Mint(wim.WorkloadID{TenantID: testTenant, AgentID: testAgent, AgentVersionID: version}, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	base := "spiffe://" + testTD + "/tenant/" + testTenant + "/agent/" + testAgent
	rec := serve(p.Handler, http.MethodGet, identityPath, bearerHeader(token))
	if rec.Code != http.StatusOK {
		t.Fatalf("identity route with a versioned SVID = %d %s, want 200", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err = json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["spiffe_id"] != base+"/version/"+version || body["tenant_id"] != testTenant || body["agent_id"] != testAgent {
		t.Fatalf("identity body = %v", body)
	}
	for _, sub := range []string{base + "/version/not-a-uuid", base + "/version/018f6b2a-7c3e-4a11-8b4d-9e0f1a2b3c4d",
		base + "/versions/" + version, base + "/version/" + version + "/extra"} {
		claims := localIssuerClaims(testTenant, testAgent, time.Now(), 5*time.Minute)
		claims["sub"] = sub
		bad := keys.sign(t, keys.private, claims)
		for _, route := range []struct{ method, path string }{{http.MethodGet, identityPath}, {http.MethodPost, invokePath}} {
			if rec := serve(p.Handler, route.method, route.path, bearerHeader(bad)); rec.Code != http.StatusUnauthorized {
				t.Fatalf("sub %s on %s = %d %s, want 401", sub, route.path, rec.Code, rec.Body.String())
			}
		}
	}
}
