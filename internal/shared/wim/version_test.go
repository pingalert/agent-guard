package wim

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// unit tests: the SPIFFE ID of one version of an agent, its parse, the local issuer's mint of
// it, its verification (JWT and X.509) and the agent SPIFFE ID a run token's cnf names. Keys are
// generated per test.

const (
	versionOne = "01999999-0000-7000-8000-0000000000c1"
	versionTwo = "01999999-0000-7000-8000-0000000000c2"
)

func versionURI(tenant, agent, version string) string {
	return agentURI(tenant, agent) + "/version/" + version
}

func versionedOne() WorkloadID {
	return WorkloadID{TenantID: tenantOne, AgentID: agentOne, AgentVersionID: versionOne}
}

// TestWorkloadIDVersionRoundTrip (F1, F3, F5): a versioned SPIFFE ID builds, parses back to the
// same WorkloadID with its version, and WorkloadID.SPIFFEID builds it again; a WorkloadID without a
// version still builds the agent SPIFFE ID; a version that is not a lowercase UUIDv7 is refused.
func TestWorkloadIDVersionRoundTrip(t *testing.T) {
	id, err := AgentVersionSPIFFEID(platformTD, tenantOne, agentOne, versionOne)
	if err != nil {
		t.Fatal(err)
	}
	if got := id.String(); got != versionURI(tenantOne, agentOne, versionOne) {
		t.Fatalf("AgentVersionSPIFFEID = %q", got)
	}
	w, err := ParseWorkloadID(id, platformTD)
	if err != nil || w != versionedOne() {
		t.Fatalf("ParseWorkloadID = %+v, %v", w, err)
	}
	if got, err := w.SPIFFEID(platformTD); err != nil || got != id {
		t.Fatalf("WorkloadID.SPIFFEID = %v, %v", got, err)
	}
	if got, err := workloadOne().SPIFFEID(platformTD); err != nil || got.String() != agentURI(tenantOne, agentOne) {
		t.Fatalf("unversioned WorkloadID.SPIFFEID = %v, %v", got, err)
	}
	for _, bad := range []string{"", "01999999-0000-4000-8000-0000000000c1", "01999999-0000-7000-8000-0000000000C1", "v1", "../x"} {
		if _, err := AgentVersionSPIFFEID(platformTD, tenantOne, agentOne, bad); !errors.Is(err, ErrWrongPath) {
			t.Fatalf("AgentVersionSPIFFEID(version %q) err = %v, want ErrWrongPath", bad, err)
		}
		if _, err := (WorkloadID{TenantID: tenantOne, AgentID: agentOne, AgentVersionID: bad}).SPIFFEID(platformTD); bad != "" && !errors.Is(err, ErrWrongPath) {
			t.Fatalf("WorkloadID.SPIFFEID(version %q) err = %v, want ErrWrongPath", bad, err)
		}
	}
	if _, err := AgentVersionSPIFFEID(platformTD, tenantOne, "not-an-agent", versionOne); !errors.Is(err, ErrWrongPath) {
		t.Fatalf("bad agent err = %v", err)
	}
	if _, err := AgentVersionSPIFFEID(spiffeid.TrustDomain{}, tenantOne, agentOne, versionOne); !errors.Is(err, ErrWrongTrustDomain) {
		t.Fatalf("zero trust domain err = %v", err)
	}
}

// TestParseWorkloadIDVersionRefusals (F2): only /version/<lowercase UUIDv7> after the agent is a
// version; every other seven-segment path, a six- or eight-segment path and a foreign trust domain are
// refused.
func TestParseWorkloadIDVersionRefusals(t *testing.T) {
	base := agentURI(tenantOne, agentOne)
	cases := map[string]error{
		base + "/versions/" + versionOne:                           ErrWrongPath,
		base + "/Version/" + versionOne:                            ErrWrongPath,
		base + "/run/" + versionOne:                                ErrWrongPath,
		base + "/version/not-a-uuid":                               ErrWrongPath,
		base + "/version/01999999-0000-4000-8000-0000000000c1":     ErrWrongPath,
		base + "/version/01999999-0000-7000-8000-0000000000C1":     ErrWrongPath,
		base + "/version":                                          ErrWrongPath,
		base + "/version/" + versionOne + "/extra":                 ErrWrongPath,
		base + "/version/" + versionOne + "/version/" + versionTwo: ErrWrongPath,
		"spiffe://platform.local/tenant/" + tenantOne + "/user/" + agentOne + "/version/" + versionOne: ErrWrongPath,
		"spiffe://platform.local/tenant/" + tenantOne + "/agent/x/version/" + versionOne:               ErrWrongPath,
		"spiffe://evil.local/tenant/" + tenantOne + "/agent/" + agentOne + "/version/" + versionOne:    ErrWrongTrustDomain,
	}
	for raw, want := range cases {
		id, err := spiffeid.FromString(raw)
		if err != nil {
			t.Fatalf("fixture %q: %v", raw, err)
		}
		if w, err := ParseWorkloadID(id, platformTD); !errors.Is(err, want) {
			t.Errorf("ParseWorkloadID(%q) = %+v, %v; want %v", raw, w, err, want)
		}
	}
}

// TestVersionedSVIDVerifies (F1, F7): in environment local, a JWT-SVID and an X.509-SVID of one
// version of the agent, signed by a SPIRE-style test authority, verify to an Identity carrying the
// version; Check accepts that identity and refuses it once its Workload names another version or none
// (the SPIFFE ID and the Workload must agree).
func TestVersionedSVIDVerifies(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	clock := func() time.Time { return now }
	a := newTestAuthority(t, platformTD)
	v, err := NewVerifier(hostedPolicy(EnvLocal, clock), a.bundles())
	if err != nil {
		t.Fatal(err)
	}
	claims := claimsAt(now, 5*time.Minute)
	claims["sub"] = versionURI(tenantOne, agentOne, versionOne)
	jwtID, err := v.VerifyJWT(a.token(t, claims))
	if err != nil {
		t.Fatal(err)
	}
	x509ID, err := v.VerifyX509(a.leaf(t, versionURI(tenantOne, agentOne, versionOne), now.Add(-time.Minute), now.Add(9*time.Minute)))
	if err != nil {
		t.Fatal(err)
	}
	for name, id := range map[string]Identity{"jwt": jwtID, "x509": x509ID} {
		if id.Workload != versionedOne() || id.SPIFFEID != versionURI(tenantOne, agentOne, versionOne) {
			t.Fatalf("%s: identity %+v", name, id)
		}
		if err := v.Check(id); err != nil {
			t.Fatalf("%s: Check: %v", name, err)
		}
		for _, other := range []string{versionTwo, ""} {
			mutated := id
			mutated.Workload.AgentVersionID = other
			if err := v.Check(mutated); !errors.Is(err, ErrCrossTenant) {
				t.Fatalf("%s: Check with Workload version %q = %v, want ErrCrossTenant", name, other, err)
			}
		}
	}
	claims["sub"] = agentURI(tenantOne, agentOne) + "/version/not-a-uuid"
	if _, err := v.VerifyJWT(a.token(t, claims)); !errors.Is(err, ErrWrongPath) {
		t.Fatalf("malformed version segment: %v, want ErrWrongPath", err)
	}
}

// TestVersionedSVIDLocalOnly (F21): outside environment local a verifier refuses a JWT-SVID and an
// X.509-SVID that name a version ErrWrongPath, as a verifier built before does, although its own
// authority signed them; it still accepts the agent's unversioned SVIDs.
func TestVersionedSVIDLocalOnly(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	clock := func() time.Time { return now }
	a := newTestAuthority(t, platformTD)
	for _, environment := range []string{EnvStaging, EnvProdSaaS, EnvCI} {
		v, err := NewVerifier(hostedPolicy(environment, clock), a.bundles())
		if err != nil {
			t.Fatal(err)
		}
		claims := claimsAt(now, 5*time.Minute)
		claims["sub"] = versionURI(tenantOne, agentOne, versionOne)
		if id, err := v.VerifyJWT(a.token(t, claims)); !errors.Is(err, ErrWrongPath) {
			t.Fatalf("%s: versioned JWT-SVID = %+v, %v; want ErrWrongPath", environment, id, err)
		}
		leaf := a.leaf(t, versionURI(tenantOne, agentOne, versionOne), now.Add(-time.Minute), now.Add(9*time.Minute))
		if id, err := v.VerifyX509(leaf); !errors.Is(err, ErrWrongPath) {
			t.Fatalf("%s: versioned X.509-SVID = %+v, %v; want ErrWrongPath", environment, id, err)
		}
		claims["sub"] = agentURI(tenantOne, agentOne)
		if id, err := v.VerifyJWT(a.token(t, claims)); err != nil || id.Workload != workloadOne() {
			t.Fatalf("%s: unversioned JWT-SVID = %+v, %v", environment, id, err)
		}
		leaf = a.leaf(t, agentURI(tenantOne, agentOne), now.Add(-time.Minute), now.Add(9*time.Minute))
		if id, err := v.VerifyX509(leaf); err != nil || id.Workload != workloadOne() {
			t.Fatalf("%s: unversioned X.509-SVID = %+v, %v", environment, id, err)
		}
	}
}

// TestLocalIssuerMintsVersionedSVID (F4): the local issuer given a version mints the SVID of that
// version, which its verifier accepts with the version; without one it mints the agent SVID as before.
func TestLocalIssuerMintsVersionedSVID(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	_, issuer, verifier := newLocalPair(t, func() time.Time { return now })
	token, err := issuer.Mint(versionedOne(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if sub := decodeSegment(t, strings.Split(token, ".")[1]); !strings.Contains(sub, `"sub":"`+versionURI(tenantOne, agentOne, versionOne)+`"`) {
		t.Fatalf("claims %s do not name the version", sub)
	}
	id, err := verifier.VerifyJWT(token)
	if err != nil || id.Workload != versionedOne() || id.SPIFFEID != versionURI(tenantOne, agentOne, versionOne) {
		t.Fatalf("VerifyJWT = %+v, %v", id, err)
	}
	plain, err := issuer.Mint(workloadOne(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if id, err = verifier.VerifyJWT(plain); err != nil || id.Workload != workloadOne() || id.Workload.AgentVersionID != "" {
		t.Fatalf("unversioned VerifyJWT = %+v, %v", id, err)
	}
	if _, err = issuer.Mint(WorkloadID{TenantID: tenantOne, AgentID: agentOne, AgentVersionID: "01999999-0000-4000-8000-0000000000c1"}, time.Minute); !errors.Is(err, ErrWrongPath) {
		t.Fatalf("mint with a UUIDv4 version: %v, want ErrWrongPath", err)
	}
}

// TestIdentityAgentSPIFFEID (F6): the agent SPIFFE ID of a versioned identity drops the version and
// keeps the identity's trust domain; an unversioned identity's is its own SPIFFE ID; anything that is
// not an agent SPIFFE ID gives none.
func TestIdentityAgentSPIFFEID(t *testing.T) {
	cases := map[string]string{
		versionURI(tenantOne, agentOne, versionOne): agentURI(tenantOne, agentOne),
		agentURI(tenantOne, agentOne):               agentURI(tenantOne, agentOne),
		"spiffe://other.example/tenant/" + tenantOne + "/agent/" + agentOne + "/version/" + versionOne: "spiffe://other.example/tenant/" + tenantOne + "/agent/" + agentOne,
		"spiffe://platform.local/ns/x/sa/y":          "",
		agentURI(tenantOne, agentOne) + "/version/x": "",
		"": "",
	}
	for raw, want := range cases {
		if got := (Identity{SPIFFEID: raw}).AgentSPIFFEID(); got != want {
			t.Errorf("AgentSPIFFEID(%q) = %q, want %q", raw, got, want)
		}
	}
}
