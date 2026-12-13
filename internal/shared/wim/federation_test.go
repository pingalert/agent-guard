package wim

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/idp/oidc/jwks"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// tokens of a tenant's trusted issuer verify through a Federation (the
// gateway's directory in production, a fake here). Keys are generated per run; nothing is
// committed and nothing touches the network.

const (
	fedTenant   = "01999999-0000-7000-8000-0000000000a1"
	fedTenantU  = "01999999-0000-7000-8000-0000000000a2"
	fedAgent    = "01999999-0000-7000-8000-0000000000b1"
	fedRegID    = "01999999-0000-7000-8000-0000000000c1"
	fedRSARegID = "01999999-0000-7000-8000-0000000000c2"
	fedIssuer   = "https://idp.example.com"
	fedRSAIss   = "https://rsa.example.com"
	fedSubject  = "repo:a/b"
	fedKid      = "fed-key-1"
)

var fedAudience = "tool-gw:" + fedTenant

// fakeFederation holds registrations by pair and id, one key set per registration, and
// counts its Lookup and Keys calls.
type fakeFederation struct {
	byPair      map[[2]string]TrustedIssuer
	byID        map[string]TrustedIssuer
	keys        map[string]jwks.Set
	inactive    map[string]bool
	unavailable bool
	keysFail    bool
	lookups     int
	keyCalls    int
}

func newFakeFederation() *fakeFederation {
	return &fakeFederation{byPair: map[[2]string]TrustedIssuer{}, byID: map[string]TrustedIssuer{}, keys: map[string]jwks.Set{},
		inactive: map[string]bool{}}
}

func (f *fakeFederation) add(reg TrustedIssuer, keys jwks.Set) {
	f.byPair[[2]string{reg.Issuer, reg.Audience}] = reg
	f.byID[reg.ID] = reg
	f.keys[reg.ID] = keys
}

func (f *fakeFederation) Lookup(issuer, audience string) (TrustedIssuer, error) {
	f.lookups++
	if f.unavailable {
		return TrustedIssuer{}, ErrIssuerUnavailable
	}
	reg, ok := f.byPair[[2]string{issuer, audience}]
	if !ok {
		return TrustedIssuer{}, ErrWrongIssuer
	}
	return reg, nil
}

// Active is true only for an active id that still maps a value to agentID.
func (f *fakeFederation) Active(id, agentID string) bool {
	reg, ok := f.byID[id]
	if !ok || f.inactive[id] {
		return false
	}
	for _, mapped := range reg.Subjects {
		if mapped == agentID {
			return true
		}
	}
	return false
}

func (f *fakeFederation) Keys(reg TrustedIssuer, kid string) (jwks.Set, error) {
	f.keyCalls++
	if f.keysFail {
		return jwks.Set{}, ErrIssuerUnavailable
	}
	return f.keys[reg.ID], nil
}

func fedB64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func fedPad(n *big.Int, size int) []byte {
	out := make([]byte, size)
	n.FillBytes(out)
	return out
}

func fedECSet(t *testing.T, key *ecdsa.PrivateKey, kid string) jwks.Set {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"kty": "EC", "crv": "P-256", "use": "sig", "kid": kid,
		"x": fedB64(fedPad(key.X, 32)), "y": fedB64(fedPad(key.Y, 32))}}})
	set, err := jwks.Parse(raw, 0)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func fedRSASet(t *testing.T, key *rsa.PrivateKey, kid string) jwks.Set {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
		"n": fedB64(key.N.Bytes()), "e": fedB64(big.NewInt(int64(key.E)).Bytes())}}})
	set, err := jwks.Parse(raw, 0)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// fedMint signs claims under header (alg, kid, and typ when non-nil) with key: an ECDSA
// key signs ES256, an RSA key RS256, whatever alg the header names.
func fedMint(t *testing.T, key crypto.Signer, alg, kid string, typ *string, claims map[string]any) string {
	t.Helper()
	header := map[string]any{"alg": alg}
	if kid != "" {
		header["kid"] = kid
	}
	if typ != nil {
		header["typ"] = *typ
	}
	rawHeader, _ := json.Marshal(header)
	rawClaims, _ := json.Marshal(claims)
	input := fedB64(rawHeader) + "." + fedB64(rawClaims)
	sum := sha256.Sum256([]byte(input))
	var sig []byte
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, k, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		sig = append(fedPad(r, 32), fedPad(s, 32)...)
	case *rsa.PrivateKey:
		var err error
		if sig, err = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, sum[:]); err != nil {
			t.Fatal(err)
		}
	}
	return input + "." + fedB64(sig)
}

func strp(s string) *string { return &s }

type fedFixture struct {
	t        *testing.T
	now      time.Time
	verifier *Verifier
	fed      *fakeFederation
	ecKey    *ecdsa.PrivateKey
	rsaKey   *rsa.PrivateKey
	issuer   *FakeIssuer
}

// newFedFixture builds a local FakeIssuer verifier (as token_test does for local) with the
// fake installed: registration T (EC key) and an RS256 registration.
func newFedFixture(t *testing.T) *fedFixture {
	t.Helper()
	td := spiffeid.RequireTrustDomainFromString(TrustDomainName)
	// The current second: go-spiffe checks an SVID's iat against the wall clock.
	fx := &fedFixture{t: t, now: time.Now().UTC().Truncate(time.Second)}
	clock := func() time.Time { return fx.now }
	var err error
	if fx.issuer, err = NewFakeIssuer(EnvLocal, td, "tool-gw", clock); err != nil {
		t.Fatal(err)
	}
	if fx.verifier, err = fx.issuer.VerifierAt(clock); err != nil {
		t.Fatal(err)
	}
	if fx.ecKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	if fx.rsaKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		t.Fatal(err)
	}
	fx.fed = newFakeFederation()
	fx.fed.add(TrustedIssuer{ID: fedRegID, TenantID: fedTenant, Issuer: fedIssuer, Audience: fedAudience, JWKSURI: "https://idp.example.com/keys",
		AgentClaim: "sub", MaxLifetime: 900 * time.Second, Subjects: map[string]string{fedSubject: fedAgent}}, fedECSet(t, fx.ecKey, fedKid))
	fx.fed.add(TrustedIssuer{ID: fedRSARegID, TenantID: fedTenant, Issuer: fedRSAIss, Audience: fedAudience, JWKSURI: "https://rsa.example.com/keys",
		AgentClaim: "sub", MaxLifetime: 900 * time.Second, Subjects: map[string]string{fedSubject: fedAgent}}, fedRSASet(t, fx.rsaKey, fedKid))
	if err = fx.verifier.SetFederation(fx.fed); err != nil {
		t.Fatal(err)
	}
	return fx
}

// claims is a valid claim set of registration T issued at now for ttl.
func (fx *fedFixture) claims(ttl time.Duration) map[string]any {
	return map[string]any{"iss": fedIssuer, "aud": fedAudience, "sub": fedSubject, "iat": fx.now.Unix(), "exp": fx.now.Add(ttl).Unix()}
}

// good signs claims with registration T's key (ES256, kid, typ JWT).
func (fx *fedFixture) good(claims map[string]any) string {
	return fedMint(fx.t, fx.ecKey, "ES256", fedKid, strp("JWT"), claims)
}

func with(base map[string]any, key string, value any) map[string]any {
	out := map[string]any{}
	for k, v := range base {
		out[k] = v
	}
	if value == nil {
		delete(out, key)
	} else {
		out[key] = value
	}
	return out
}

// TestFederatedTokenVerifies: a registered issuer's token verifies as the mapped agent of the
// registration's tenant, and the gate's re-check follows the directory.
func TestFederatedTokenVerifies(t *testing.T) {
	fx := newFedFixture(t)
	id, err := fx.verifier.VerifyJWT(fx.good(fx.claims(10 * time.Minute)))
	if err != nil {
		t.Fatalf("good token: %v", err)
	}
	wantID := "spiffe://platform.local/tenant/" + fedTenant + "/agent/" + fedAgent
	if id.Kind != KindFederatedJWT || id.Workload != (WorkloadID{TenantID: fedTenant, AgentID: fedAgent}) || id.SPIFFEID != wantID ||
		id.TrustedIssuerID != fedRegID || id.Issuer != fedIssuer {
		t.Fatalf("identity = %+v", id)
	}
	// A tenant_id claim naming tenant U changes nothing: the tenant is the registration's.
	idU, err := fx.verifier.VerifyJWT(fx.good(with(fx.claims(10*time.Minute), "tenant_id", fedTenantU)))
	if err != nil || idU.Workload.TenantID != fedTenant {
		t.Fatalf("tenant_id claim of U = %+v %v, want tenant T", idU.Workload, err)
	}
	if err = fx.verifier.Check(id); err != nil {
		t.Fatalf("Check of a fresh federated identity = %v", err)
	}

	// Boundaries that verify: exp - iat equal to the cap, nbf exactly at now + ClockSkew.
	if _, err = fx.verifier.VerifyJWT(fx.good(fx.claims(900 * time.Second))); err != nil {
		t.Fatalf("exp - iat equal to the cap: %v", err)
	}
	if _, err = fx.verifier.VerifyJWT(fx.good(with(fx.claims(10*time.Minute), "nbf", fx.now.Add(DefaultClockSkew).Unix()))); err != nil {
		t.Fatalf("nbf exactly at now + ClockSkew: %v", err)
	}

	// An RS256 key registration verifies too.
	rsaID, err := fx.verifier.VerifyJWT(fedMint(t, fx.rsaKey, "RS256", fedKid, nil, with(fx.claims(10*time.Minute), "iss", fedRSAIss)))
	if err != nil || rsaID.TrustedIssuerID != fedRSARegID {
		t.Fatalf("RS256 registration = %+v %v", rsaID, err)
	}

	// The fake drops A's mapping (the registration stays active): Check is wrong_issuer.
	reg := fx.fed.byID[fedRegID]
	reg.Subjects = map[string]string{fedSubject: "01999999-0000-7000-8000-0000000000b2"}
	fx.fed.byID[fedRegID] = reg
	assertReason(t, fx.verifier.Check(id), ErrWrongIssuer)
	// The mapping restored, then the registration deactivated: Check is wrong_issuer.
	reg.Subjects = map[string]string{fedSubject: fedAgent}
	fx.fed.byID[fedRegID] = reg
	if err = fx.verifier.Check(id); err != nil {
		t.Fatalf("Check with the mapping restored = %v", err)
	}
	fx.fed.inactive[fedRegID] = true
	assertReason(t, fx.verifier.Check(id), ErrWrongIssuer)
}

// TestFederatedTokenRefused: each token rule refuses with its reason; every refusal before the
// signature stage makes no Keys call.
func TestFederatedTokenRefused(t *testing.T) {
	fx := newFedFixture(t)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	base := fx.claims(10 * time.Minute)
	iatPast := fx.now.Add(-100 * time.Second).Unix()
	cases := []struct {
		name  string
		token string
		want  error
	}{
		{"unknown issuer", fx.good(with(base, "iss", "https://unknown.example.com")), ErrWrongIssuer},
		{"unknown audience", fx.good(with(base, "aud", "tool-gw:other")), ErrWrongIssuer},
		{"two audiences", fx.good(with(base, "aud", []string{fedAudience, "other"})), ErrAudience},
		{"empty audience", fx.good(with(base, "aud", "")), ErrAudience},
		{"numeric audience", fx.good(with(base, "aud", 7)), ErrAudience},
		{"HS256", fedMint(t, fx.ecKey, "HS256", fedKid, nil, base), ErrBadSignature},
		{"none", fedMint(t, fx.ecKey, "none", fedKid, nil, base), ErrBadSignature},
		{"PS256", fedMint(t, fx.ecKey, "PS256", fedKid, nil, base), ErrBadSignature},
		{"ES512", fedMint(t, fx.ecKey, "ES512", fedKid, nil, base), ErrBadSignature},
		{"missing kid", fedMint(t, fx.ecKey, "ES256", "", nil, base), ErrBadSignature},
		{"typ secevent+jwt", fedMint(t, fx.ecKey, "ES256", fedKid, strp("secevent+jwt"), base), ErrMalformed},
		{"typ dpop+jwt", fedMint(t, fx.ecKey, "ES256", fedKid, strp("dpop+jwt"), base), ErrMalformed},
		{"901 s", fx.good(fx.claims(901 * time.Second)), ErrLongLived},
		{"no iat", fx.good(with(base, "iat", nil)), ErrLongLived},
		{"no exp", fx.good(with(base, "exp", nil)), ErrLongLived},
		{"exp equal to iat", fx.good(with(with(base, "iat", iatPast), "exp", iatPast)), ErrMalformed},
		{"exp before iat", fx.good(with(with(base, "iat", iatPast), "exp", iatPast-10)), ErrMalformed},
		{"expired", fx.good(with(with(base, "iat", fx.now.Add(-600*time.Second).Unix()), "exp", fx.now.Add(-time.Second).Unix())), ErrExpired},
		{"exp exactly now", fx.good(with(with(base, "iat", fx.now.Add(-600*time.Second).Unix()), "exp", fx.now.Unix())), ErrExpired},
		{"nbf beyond the skew", fx.good(with(base, "nbf", fx.now.Add(DefaultClockSkew+time.Second).Unix())), ErrNotYetValid},
		{"no sub", fx.good(with(base, "sub", nil)), ErrUnmappedSubject},
		// VerifyJWT's claims decode (sub is a string) refuses a numeric sub before the federation branch.
		{"numeric sub", fx.good(with(base, "sub", 42)), ErrMalformed},
		{"unmapped sub", fx.good(with(base, "sub", "repo:a/other")), ErrUnmappedSubject},
	}
	for _, tc := range cases {
		before := fx.fed.keyCalls
		_, err := fx.verifier.VerifyJWT(tc.token)
		if err == nil || !errors.Is(err, tc.want) {
			t.Fatalf("%s = %v, want %v", tc.name, err, tc.want)
		}
		if fx.fed.keyCalls != before {
			t.Fatalf("%s reached Keys (%d calls), want none before the signature stage", tc.name, fx.fed.keyCalls-before)
		}
	}

	good := fx.good(base)
	fx.fed.unavailable = true
	before := fx.fed.keyCalls
	if _, err = fx.verifier.VerifyJWT(good); !errors.Is(err, ErrIssuerUnavailable) || fx.fed.keyCalls != before {
		t.Fatalf("directory unavailable = %v (Keys calls %d), want issuer_unavailable and none", err, fx.fed.keyCalls-before)
	}
	fx.fed.unavailable = false

	fx.fed.keysFail = true
	before = fx.fed.keyCalls
	if _, err = fx.verifier.VerifyJWT(good); !errors.Is(err, ErrIssuerUnavailable) || fx.fed.keyCalls != before+1 {
		t.Fatalf("Keys failing = %v (Keys calls %d), want issuer_unavailable after one", err, fx.fed.keyCalls-before)
	}
	fx.fed.keysFail = false

	before = fx.fed.keyCalls
	foreign := fedMint(t, other, "ES256", fedKid, strp("JWT"), base)
	if _, err = fx.verifier.VerifyJWT(foreign); !errors.Is(err, ErrBadSignature) || fx.fed.keyCalls != before+1 {
		t.Fatalf("another key under the registered kid = %v (Keys calls %d), want bad_signature after one", err, fx.fed.keyCalls-before)
	}
	if _, err = fx.verifier.VerifyJWT(good); err != nil {
		t.Fatalf("the good token after the refusals: %v", err)
	}
}

// TestFederationNeverSeesPlatformIssuer: the platform issuer's tokens never reach the
// Federation, even one holding a registration for that issuer.
func TestFederationNeverSeesPlatformIssuer(t *testing.T) {
	fx := newFedFixture(t)
	fx.fed.add(TrustedIssuer{ID: "01999999-0000-7000-8000-0000000000c3", TenantID: fedTenant, Issuer: FakeIssuerURI, Audience: "tool-gw",
		JWKSURI: "https://idp.example.com/keys", AgentClaim: "sub", MaxLifetime: 900 * time.Second,
		Subjects: map[string]string{"spiffe://platform.local/tenant/" + tenantOne + "/agent/" + agentOne: fedAgent}}, fedECSet(t, fx.ecKey, fedKid))
	svid, err := fx.issuer.Mint(workloadOne(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	id, err := fx.verifier.VerifyJWT(svid)
	if err != nil || id.Kind != KindJWT || id.Workload != workloadOne() {
		t.Fatalf("SVID with federation installed = %+v %v, want jwt-svid", id, err)
	}
	if fx.fed.lookups != 0 {
		t.Fatalf("the platform issuer reached Lookup %d times", fx.fed.lookups)
	}

	// Without a federation, a foreign issuer is wrong_issuer.
	plain, err := fx.issuer.VerifierAt(func() time.Time { return fx.now })
	if err != nil {
		t.Fatal(err)
	}
	_, err = plain.VerifyJWT(fx.good(fx.claims(10 * time.Minute)))
	assertReason(t, err, ErrWrongIssuer)
}

// TestSetFederationOnce: a nil Federation and a second install are ErrPolicy; the first stays.
func TestSetFederationOnce(t *testing.T) {
	fx := newFedFixture(t)
	if err := fx.verifier.SetFederation(nil); !errors.Is(err, ErrPolicy) {
		t.Fatalf("SetFederation(nil) = %v, want ErrPolicy", err)
	}
	second := newFakeFederation()
	if err := fx.verifier.SetFederation(second); !errors.Is(err, ErrPolicy) {
		t.Fatalf("second SetFederation = %v, want ErrPolicy", err)
	}
	if _, err := fx.verifier.VerifyJWT(fx.good(fx.claims(10 * time.Minute))); err != nil {
		t.Fatalf("token after a refused second install: %v", err)
	}
	if second.lookups != 0 || fx.fed.lookups == 0 {
		t.Fatalf("lookups first=%d second=%d, want the first fake only", fx.fed.lookups, second.lookups)
	}
	var fresh *Verifier
	if err := fresh.SetFederation(fx.fed); !errors.Is(err, ErrPolicy) {
		t.Fatalf("SetFederation on a nil verifier = %v, want ErrPolicy", err)
	}
}

// TestValidIssuerURL: plain https URLs with a host only.
func TestValidIssuerURL(t *testing.T) {
	for _, ok := range []string{"https://token.actions.githubusercontent.com",
		"https://login.microsoftonline.com/01999999-0000-7000-8000-000000000001/v2.0"} {
		if !ValidIssuerURL(ok, 512) {
			t.Fatalf("%s refused", ok)
		}
	}
	for _, bad := range []string{"http://idp.example.com", "https://", "https://a@b", "https://a?x=1", "https://a#f", `https://a\b`,
		"https://a b", "https://a\xc3\xa9", "https://" + strings.Repeat("a", 505)} {
		if ValidIssuerURL(bad, 512) {
			t.Fatalf("%q accepted", bad)
		}
	}
	if len("https://"+strings.Repeat("a", 505)) != 513 || !ValidIssuerURL("https://"+strings.Repeat("a", 504), 512) {
		t.Fatal("the 512-byte boundary is not where the test expects it")
	}
}
