package wim

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// the bearer rules and the single-use guard of VerifyPresented. Tokens are
// signed at run time by the test authority of token_test.go and the trusted issuer of
// federation_test.go; the replay cache is a fake that records every claim.

// fakeCache is a ReplayCache that remembers keys and records each claim's key and ttl.
type fakeCache struct {
	mu   sync.Mutex
	seen map[string]bool
	keys []string
	ttls []time.Duration
	fail bool
}

func newFakeCache() *fakeCache { return &fakeCache{seen: map[string]bool{}} }

func (c *fakeCache) Claim(_ context.Context, key string, ttl time.Duration) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.keys = append(c.keys, key)
	c.ttls = append(c.ttls, ttl)
	if c.fail {
		return false, errors.New("cache unavailable")
	}
	if c.seen[key] {
		return false, nil
	}
	c.seen[key] = true
	return true, nil
}

func (c *fakeCache) claims() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.keys)
}

// digestKey is the expected cache key, computed here independently of replayKey.
func digestKey(kind, scope, jti string) string {
	sum := sha256.Sum256([]byte(scope + "\x00" + jti))
	return kind + ":" + hex.EncodeToString(sum[:])
}

// bearer presents token as "Authorization: Bearer".
func bearer(token string) Presentation { return Presentation{Scheme: "Bearer", Token: token} }

// someThumbprint is a well-formed jkt (any 32-byte digest).
var someThumbprint = fedB64(make([]byte, 32))

// TestBearerRules: without a replay policy an unbound token is reusable; a token whose cnf
// binds a key is never a bearer token (also through VerifyJWT); any other or malformed cnf is
// refused; a proof beside Bearer, an unknown scheme and DPoP without a cache are refused.
func TestBearerRules(t *testing.T) {
	a := newTestAuthority(t, platformTD)
	now := time.Now().UTC().Truncate(time.Second)
	v := newHostedVerifier(t, a, func() time.Time { return now })
	ctx := context.Background()
	plain := a.token(t, claimsAt(now, 5*time.Minute))
	for i := 0; i < 2; i++ {
		if _, err := v.VerifyPresented(ctx, Presentation{Scheme: "bearer", Token: plain}); err != nil {
			t.Fatalf("unbound token, presentation %d: %v", i+1, err)
		}
	}
	withCnf := func(cnf any) string {
		claims := claimsAt(now, 5*time.Minute)
		claims["cnf"] = cnf
		return a.token(t, claims)
	}
	bound := withCnf(map[string]any{"jkt": someThumbprint})
	refused(t, v, "bound token as Bearer", bearer(bound), ErrDPoPRequired)
	if _, err := v.VerifyJWT(bound); !errors.Is(err, ErrDPoPRequired) {
		t.Fatalf("VerifyJWT of a bound token = %v, want dpop_required", err)
	}
	for name, c := range map[string]struct {
		cnf  any
		want error
	}{
		"mTLS thumbprint":   {map[string]any{"x5t#S256": someThumbprint}, ErrBindingUnsupported},
		"jkt and another":   {map[string]any{"jkt": someThumbprint, "spiffe_id": "spiffe://x/y"}, ErrBindingUnsupported},
		"empty object":      {map[string]any{}, ErrBindingUnsupported},
		"short jkt":         {map[string]any{"jkt": someThumbprint[:42]}, ErrMalformed},
		"jkt not base64url": {map[string]any{"jkt": strings.Repeat("+", 43)}, ErrMalformed},
		"jkt not a string":  {map[string]any{"jkt": 7}, ErrMalformed},
		"cnf not an object": {"jkt", ErrMalformed},
		"cnf null":          {nil, ErrMalformed},
	} {
		refused(t, v, name, bearer(withCnf(c.cnf)), c.want)
	}
	refused(t, v, "proof beside Bearer", Presentation{Scheme: "Bearer", Token: plain, Proofs: []string{"x.y.z"}},
		ErrDPoPInvalid)
	refused(t, v, "unknown scheme", Presentation{Scheme: "Basic", Token: plain}, ErrStaticKey)
	refused(t, v, "DPoP without a cache", Presentation{Scheme: SchemeDPoP, Token: bound, Proofs: []string{"x.y.z"}},
		ErrDPoPUnavailable)
	refused(t, v, "DPoP with an unbound token", Presentation{Scheme: SchemeDPoP, Token: plain, Proofs: []string{"x.y.z"}},
		ErrDPoPUnbound)
}

// refused presents p to v and checks it is refused with want.
func refused(t *testing.T, v *Verifier, name string, p Presentation, want error) {
	t.Helper()
	id, err := v.VerifyPresented(context.Background(), p)
	if !errors.Is(err, ErrUnverified) || !errors.Is(err, want) || id != (Identity{}) {
		t.Fatalf("%s: error %v (identity %+v), want %v", name, err, id, want)
	}
}

// TestSingleUseGuard: with SingleUse an unbound token living longer than 60 s needs a jti and is
// accepted once per (tenant, issuer, jti), its key kept until exp plus the skew margin; at exactly 60 s
// it stays reusable; a forged token never spends a jti; a cache that cannot answer refuses;
// VerifyJWT takes the same guard; without SingleUse long tokens stay reusable.
func TestSingleUseGuard(t *testing.T) {
	a := newTestAuthority(t, platformTD)
	now := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time { return now }
	v := newHostedVerifier(t, a, clock)
	cache := newFakeCache()
	if err := v.SetReplay(ReplayPolicy{Cache: cache, SingleUse: true}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	mint := func(ttl time.Duration, jti any) string {
		claims := claimsAt(now, ttl)
		if jti != nil {
			claims["jti"] = jti
		}
		return a.token(t, claims)
	}
	long := mint(61*time.Second, "jti-0001")
	if _, err := v.VerifyPresented(ctx, bearer(long)); err != nil {
		t.Fatalf("first presentation: %v", err)
	}
	if cache.keys[0] != digestKey("tok", tenantOne+"\x00"+spireIss, "jti-0001") || cache.ttls[0] != 121*time.Second {
		t.Fatalf("claim %q for %s, want the tenant- and issuer-scoped digest for 121s", cache.keys[0], cache.ttls[0])
	}
	refused(t, v, "second presentation", bearer(long), ErrReplayed)
	if _, err := v.VerifyJWT(mint(61*time.Second, "jti-0002")); err != nil {
		t.Fatalf("VerifyJWT, first: %v", err)
	}
	if _, err := v.VerifyJWT(mint(61*time.Second, "jti-0002")); !errors.Is(err, ErrReplayed) {
		t.Fatalf("VerifyJWT, second = %v, want replayed", err)
	}
	before := cache.claims()
	at60 := mint(60*time.Second, nil)
	for i := 0; i < 2; i++ {
		if _, err := v.VerifyPresented(ctx, bearer(at60)); err != nil {
			t.Fatalf("60 s token, presentation %d: %v", i+1, err)
		}
	}
	if cache.claims() != before {
		t.Fatal("a 60 s token was claimed")
	}
	for name, jti := range map[string]any{"no jti": nil, "empty jti": "", "257-byte jti": strings.Repeat("j", 257)} {
		refused(t, v, name, bearer(mint(61*time.Second, jti)), ErrJTIRequired)
	}
	if _, err := v.VerifyPresented(ctx, bearer(mint(61*time.Second, strings.Repeat("j", 256)))); err != nil {
		t.Fatalf("256-byte jti: %v", err)
	}
	other := newTestAuthority(t, platformTD)
	forged := other.token(t, map[string]any{"sub": agentURI(tenantOne, agentOne), "aud": []any{gwAud}, "iss": spireIss,
		"iat": now.Unix(), "exp": now.Add(61 * time.Second).Unix(), "jti": "jti-victim"})
	before = cache.claims()
	refused(t, v, "forged token", bearer(forged), ErrBadSignature)
	if cache.claims() != before {
		t.Fatal("a forged token was claimed")
	}
	if _, err := v.VerifyPresented(ctx, bearer(mint(61*time.Second, "jti-victim"))); err != nil {
		t.Fatalf("the victim's token after the forgery: %v", err)
	}
	cache.fail = true
	refused(t, v, "cache down", bearer(mint(61*time.Second, "jti-0003")), ErrReplayUnavailable)
	cache.fail = false

	reusable := newHostedVerifier(t, a, clock)
	if err := reusable.SetReplay(ReplayPolicy{Cache: newFakeCache()}); err != nil {
		t.Fatal(err)
	}
	longer := mint(5*time.Minute, "jti-0004")
	for i := 0; i < 2; i++ {
		if _, err := reusable.VerifyPresented(ctx, bearer(longer)); err != nil {
			t.Fatalf("without SingleUse, presentation %d: %v", i+1, err)
		}
	}
}

// TestSingleUseFederated: a trusted issuer's token is single use under its tenant and issuer.
// When a second tenant registers the same issuer string under its own audience (there is no
// domain-ownership check), the same jti is fresh once in each tenant, so one tenant cannot spend
// another's; the same jti from the platform issuer is another key.
func TestSingleUseFederated(t *testing.T) {
	fx := newFedFixture(t)
	audienceU := "tool-gw:" + fedTenantU
	fx.fed.add(TrustedIssuer{ID: "01999999-0000-7000-8000-0000000000c4", TenantID: fedTenantU, Issuer: fedIssuer, Audience: audienceU,
		JWKSURI: "https://idp.example.com/keys", AgentClaim: "sub", MaxLifetime: 900 * time.Second,
		Subjects: map[string]string{fedSubject: fedAgent}}, fedECSet(t, fx.ecKey, fedKid))
	cache := newFakeCache()
	if err := fx.verifier.SetReplay(ReplayPolicy{Cache: cache, SingleUse: true}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	token := fedMint(t, fx.ecKey, "ES256", fedKid, nil, map[string]any{"iss": fedIssuer, "aud": fedAudience, "sub": fedSubject,
		"iat": fx.now.Unix(), "exp": fx.now.Add(2 * time.Minute).Unix(), "jti": "shared-jti"})
	if _, err := fx.verifier.VerifyPresented(ctx, bearer(token)); err != nil {
		t.Fatalf("federated, first: %v", err)
	}
	refused(t, fx.verifier, "federated, second", bearer(token), ErrReplayed)
	// go-spiffe refuses a JWT-SVID whose jti is not a string; a trusted issuer's reaches the guard.
	numeric := fedMint(t, fx.ecKey, "ES256", fedKid, nil, map[string]any{"iss": fedIssuer, "aud": fedAudience, "sub": fedSubject,
		"iat": fx.now.Unix(), "exp": fx.now.Add(2 * time.Minute).Unix(), "jti": 7})
	refused(t, fx.verifier, "federated numeric jti", bearer(numeric), ErrJTIRequired)
	if cache.keys[0] != digestKey("tok", fedTenant+"\x00"+fedIssuer, "shared-jti") {
		t.Fatalf("federated key %q", cache.keys[0])
	}
	platform, err := signES256(fx.issuer.key, fx.issuer.keyID, map[string]any{"sub": agentURI(fedTenant, fedAgent), "aud": []string{"tool-gw"},
		"iss": FakeIssuerURI, "iat": fx.now.Unix(), "exp": fx.now.Add(2 * time.Minute).Unix(), "jti": "shared-jti"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = fx.verifier.VerifyPresented(ctx, bearer(platform)); err != nil {
		t.Fatalf("the platform issuer's token with the same jti: %v", err)
	}
	if cache.keys[2] != digestKey("tok", fedTenant+"\x00"+FakeIssuerURI, "shared-jti") {
		t.Fatalf("platform key %q", cache.keys[2])
	}
	inU := fedMint(t, fx.ecKey, "ES256", fedKid, nil, map[string]any{"iss": fedIssuer, "aud": audienceU, "sub": fedSubject,
		"iat": fx.now.Unix(), "exp": fx.now.Add(2 * time.Minute).Unix(), "jti": "shared-jti"})
	if id, err := fx.verifier.VerifyPresented(ctx, bearer(inU)); err != nil || id.Workload.TenantID != fedTenantU {
		t.Fatalf("the same issuer and jti in tenant U, first: %+v %v", id, err)
	}
	if cache.keys[3] != digestKey("tok", fedTenantU+"\x00"+fedIssuer, "shared-jti") {
		t.Fatalf("tenant U key %q", cache.keys[3])
	}
	refused(t, fx.verifier, "tenant U, second", bearer(inU), ErrReplayed)
}

// TestSingleUseConcurrent: one single-use token presented by 16 goroutines at once, and one DPoP
// proof presented by 16, are each accepted exactly once; every other presentation is replayed.
// It has no plant: atomicity is the cache's (one SET ... NX in Valkey, TestClaimOnValkey), and
// the verifier holds no lock or state across Claim.
func TestSingleUseConcurrent(t *testing.T) {
	signer := newECProofSigner(t)
	fx := newDPoPFixture(t, signer, true)
	claims := claimsAt(fx.now, 5*time.Minute)
	claims["jti"] = "concurrent-jti"
	token := fx.authority.token(t, claims)
	proof := signer.sign(t, proofClaims(fx.token, fx.now), nil)
	for name, c := range map[string]struct {
		p        Presentation
		replayed error
	}{
		"single-use token": {bearer(token), ErrReplayed},
		"DPoP proof":       {fx.present(fx.token, proof), ErrDPoPReplayed},
	} {
		errs := make([]error, 16)
		var wg sync.WaitGroup
		for i := range errs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, errs[i] = fx.verifier.VerifyPresented(context.Background(), c.p)
			}()
		}
		wg.Wait()
		accepted := 0
		for _, err := range errs {
			switch {
			case err == nil:
				accepted++
			case !errors.Is(err, c.replayed):
				t.Fatalf("%s: %v, want nil or %v", name, err, c.replayed)
			}
		}
		if accepted != 1 {
			t.Fatalf("%s: accepted %d of 16 concurrent presentations, want exactly 1", name, accepted)
		}
	}
}

// TestSetReplayOnce: SetReplay needs a cache and takes effect once.
func TestSetReplayOnce(t *testing.T) {
	a := newTestAuthority(t, platformTD)
	v := newHostedVerifier(t, a, nil)
	if err := v.SetReplay(ReplayPolicy{}); !errors.Is(err, ErrPolicy) {
		t.Fatalf("nil cache = %v, want ErrPolicy", err)
	}
	first := newFakeCache()
	if err := v.SetReplay(ReplayPolicy{Cache: first, SingleUse: true}); err != nil {
		t.Fatal(err)
	}
	if err := v.SetReplay(ReplayPolicy{Cache: newFakeCache()}); !errors.Is(err, ErrPolicy) {
		t.Fatalf("second SetReplay = %v, want ErrPolicy", err)
	}
	if p := v.replay.Load(); p == nil || p.Cache != first || !p.SingleUse {
		t.Fatal("the first policy did not stay")
	}
}
