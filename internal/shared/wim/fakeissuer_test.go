package wim

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// FakeIssuer unit tests: short-lived attached-agent tokens minted and verified locally,
// and the local-only guard that makes FakeIssuer unusable (and its tokens unacceptable)
// in ci, staging, prod-saas, dedicated, hybrid-control, hybrid-dp and airgap.

// TestFakeIssuerMintVerify: a local FakeIssuer mints a JWT-SVID for the agent's SPIFFE
// ID that its own local verifier accepts; tampering, another issuer's key, a TTL over the
// cap, a malformed workload and an expired mint are refused.
func TestFakeIssuerMintVerify(t *testing.T) {
	issuer, err := NewFakeIssuer(EnvLocal, platformTD, gwAud, nil)
	if err != nil {
		t.Fatal(err)
	}
	token, err := issuer.Mint(workloadOne(), 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	id, err := issuer.Verify(token)
	if err != nil {
		t.Fatalf("minted token rejected: %v", err)
	}
	if id.Workload != workloadOne() || id.Kind != KindJWT || id.Issuer != FakeIssuerURI ||
		id.SPIFFEID != agentURI(tenantOne, agentOne) || id.ExpiresAt.Sub(id.IssuedAt) != 2*time.Minute {
		t.Fatalf("identity = %+v", id)
	}

	parts := strings.Split(token, ".")
	_, err = issuer.Verify(parts[0] + "." + parts[1] + "." + strings.Repeat("A", len(parts[2])))
	assertReason(t, err, ErrBadSignature)

	other, err := NewFakeIssuer(EnvLocal, platformTD, gwAud, nil)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := other.Mint(workloadOne(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	_, err = issuer.Verify(foreign)
	assertReason(t, err, ErrBadSignature)

	for _, ttl := range []time.Duration{0, -time.Second, MaxTokenLifetime + time.Second} {
		if _, err := issuer.Mint(workloadOne(), ttl); !errors.Is(err, ErrPolicy) {
			t.Fatalf("Mint ttl %v err = %v", ttl, err)
		}
	}
	if _, err := issuer.Mint(WorkloadID{TenantID: tenantOne, AgentID: "nope"}, time.Minute); !errors.Is(err, ErrWrongPath) {
		t.Fatalf("Mint malformed workload err = %v", err)
	}

	past := time.Now().Add(-time.Hour)
	stale, err := NewFakeIssuer(EnvLocal, platformTD, gwAud, func() time.Time { return past })
	if err != nil {
		t.Fatal(err)
	}
	expired, err := stale.Mint(workloadOne(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := stale.VerifierAt(time.Now)
	if err != nil {
		t.Fatal(err)
	}
	_, err = verifier.VerifyJWT(expired)
	assertReason(t, err, ErrExpired)

	audience, err := NewFakeIssuer(EnvLocal, platformTD, "control-api", nil)
	if err != nil {
		t.Fatal(err)
	}
	wrongAud, err := audience.Mint(workloadOne(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	_, err = issuer.Verify(wrongAud)
	assertReason(t, err, ErrAudience)
	gwVerifier, err := NewVerifier(Policy{Environment: EnvLocal, TrustDomain: platformTD, Audience: gwAud,
		Issuer: FakeIssuerURI, MaxLifetime: MaxTokenLifetime, ClockSkew: DefaultClockSkew}, audience.Bundles())
	if err != nil {
		t.Fatal(err)
	}
	_, err = gwVerifier.VerifyJWT(wrongAud)
	assertReason(t, err, ErrAudience)
}

// TestFakeIssuerLocalOnly: FakeIssuer cannot be constructed for any environment other
// than exactly "local"; the zero value cannot mint; a verifier outside local refuses
// FakeIssuer bundles and the FakeIssuer issuer; and a hosted (SPIRE) verifier rejects a
// FakeIssuer token.
func TestFakeIssuerLocalOnly(t *testing.T) {
	for _, env := range []string{"", "Local", "LOCAL", " local", "local ", "ci", "staging", "prod", "prod-saas",
		"dedicated", "hybrid-control", "hybrid-dp", "airgap", "dev"} {
		if issuer, err := NewFakeIssuer(env, platformTD, gwAud, nil); !errors.Is(err, ErrFakeIssuerNotLocal) || issuer != nil {
			t.Errorf("NewFakeIssuer(%q) = %v, %v", env, issuer, err)
		}
		if FakeIssuerAllowed(env) {
			t.Errorf("FakeIssuerAllowed(%q) = true", env)
		}
	}
	if !FakeIssuerAllowed(EnvLocal) {
		t.Fatal("FakeIssuerAllowed(local) = false")
	}

	var zero FakeIssuer
	if _, err := zero.Mint(workloadOne(), time.Minute); !errors.Is(err, ErrFakeIssuerNotLocal) {
		t.Fatalf("zero FakeIssuer minted: %v", err)
	}
	// Defense in depth: even a FakeIssuer carrying a key refuses to mint or verify unless
	// its environment is local (the fields are unexported; only NewFakeIssuer sets them).
	forged := &FakeIssuer{environment: "staging", td: platformTD, audience: gwAud, key: mustKey(t), keyID: "forged", now: time.Now}
	if _, err := forged.Mint(workloadOne(), time.Minute); !errors.Is(err, ErrFakeIssuerNotLocal) {
		t.Fatalf("non-local FakeIssuer minted: %v", err)
	}
	if _, err := forged.VerifierAt(nil); !errors.Is(err, ErrFakeIssuerNotLocal) {
		t.Fatalf("non-local FakeIssuer verifier: %v", err)
	}
	if _, fake := forged.Bundles().(localOnlyBundles); !fake {
		t.Fatal("FakeIssuer bundles must always carry the local-only marker")
	}
	var nilIssuer *FakeIssuer
	if _, err := nilIssuer.Mint(workloadOne(), time.Minute); !errors.Is(err, ErrFakeIssuerNotLocal) {
		t.Fatalf("nil FakeIssuer minted: %v", err)
	}
	if _, err := nilIssuer.Verify("a.b.c"); !errors.Is(err, ErrFakeIssuerNotLocal) {
		t.Fatalf("nil FakeIssuer verified: %v", err)
	}

	issuer, err := NewFakeIssuer(EnvLocal, platformTD, gwAud, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, env := range []string{"ci", "staging", "prod", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap"} {
		p := Policy{Environment: env, TrustDomain: platformTD, Audience: gwAud, Issuer: spireIss,
			MaxLifetime: MaxTokenLifetime, ClockSkew: DefaultClockSkew}
		if _, err := NewVerifier(p, issuer.Bundles()); !errors.Is(err, ErrFakeIssuerNotLocal) {
			t.Errorf("%s verifier accepted FakeIssuer bundles: %v", env, err)
		}
		a := newTestAuthority(t, platformTD)
		p.Issuer = FakeIssuerURI
		if _, err := NewVerifier(p, a.bundles()); !errors.Is(err, ErrFakeIssuerNotLocal) {
			t.Errorf("%s verifier accepted the FakeIssuer issuer: %v", env, err)
		}
	}

	token, err := issuer.Mint(workloadOne(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	hosted := newHostedVerifier(t, newTestAuthority(t, platformTD), nil)
	_, err = hosted.VerifyJWT(token)
	assertReason(t, err, ErrWrongIssuer)
}
