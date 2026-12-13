package wim

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// Local issuer unit tests: the mint and the verifier built from the two halves of
// one key agree; the verifier applies every JWT-SVID rule it applies to SPIRE tokens and
// accepts ES256 only; and neither half can be built outside environment=local. Every key is
// generated at test time.

const localIss = "https://local-issuer.platform.local"

// notLocalEnvironments is every environment name other than exactly "local": the canonical
// ones, the legacy alias, unset, and near misses of "local".
var notLocalEnvironments = []string{EnvCI, EnvStaging, EnvProdSaaS, EnvDedicated, EnvHybridControl, EnvHybridDP, EnvAirgap,
	"prod", "", "Local", "LOCAL", " local", "local ", "localhost", "dev"}

func localPolicy(now func() time.Time) Policy {
	return Policy{Environment: EnvLocal, TrustDomain: platformTD, Audience: gwAud, Issuer: localIss,
		MaxLifetime: MaxTokenLifetime, ClockSkew: DefaultClockSkew, Now: now}
}

func newLocalPair(t testing.TB, now func() time.Time) (*ecdsa.PrivateKey, *LocalIssuer, *Verifier) {
	t.Helper()
	key := mustKey(t)
	issuer, err := NewLocalIssuer(EnvLocal, platformTD, gwAud, localIss, key, now)
	if err != nil {
		t.Fatal(err)
	}
	bundles, err := LocalIssuerBundles(EnvLocal, platformTD, &key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVerifier(localPolicy(now), bundles)
	if err != nil {
		t.Fatal(err)
	}
	return key, issuer, verifier
}

// localClaims are valid local-issuer claims issued now for ttl.
func localClaims(now time.Time, ttl time.Duration) map[string]any {
	return map[string]any{"sub": agentURI(tenantOne, agentOne), "aud": []string{gwAud}, "iss": localIss,
		"iat": now.Unix(), "exp": now.Add(ttl).Unix()}
}

func localKeyID(t testing.TB, key *ecdsa.PrivateKey) string {
	t.Helper()
	kid, err := LocalIssuerKeyID(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return kid
}

// rawToken assembles a compact JWS from a header, claims and a signature over the signing input.
func rawToken(t testing.TB, header map[string]any, claims map[string]any, sign func(signing string) []byte) string {
	t.Helper()
	h, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	c, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signing := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	return signing + "." + base64.RawURLEncoding.EncodeToString(sign(signing))
}

// TestLocalIssuerMintVerify: a token minted from the private key file's key is accepted by a
// verifier that holds only the public half, with the ordinary agent identity.
func TestLocalIssuerMintVerify(t *testing.T) {
	_, issuer, verifier := newLocalPair(t, nil)
	token, err := issuer.Mint(workloadOne(), 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	id, err := verifier.VerifyJWT(token)
	if err != nil {
		t.Fatalf("minted token rejected: %v", err)
	}
	if id.Workload != workloadOne() || id.Kind != KindJWT || id.Issuer != localIss ||
		id.SPIFFEID != agentURI(tenantOne, agentOne) || id.ExpiresAt.Sub(id.IssuedAt) != 10*time.Minute {
		t.Fatalf("identity = %+v", id)
	}
	if err = verifier.Check(id); err != nil {
		t.Fatalf("Check of a fresh identity: %v", err)
	}
	// The maximum lifetime mints and verifies; one second more does not mint.
	if token, err = issuer.Mint(workloadOne(), MaxTokenLifetime); err != nil {
		t.Fatal(err)
	}
	if _, err = verifier.VerifyJWT(token); err != nil {
		t.Fatalf("900s token rejected: %v", err)
	}
	for _, ttl := range []time.Duration{0, -time.Second, MaxTokenLifetime + time.Second, 1500 * time.Millisecond} {
		if _, err = issuer.Mint(workloadOne(), ttl); !errors.Is(err, ErrPolicy) {
			t.Fatalf("Mint ttl %v err = %v, want ErrPolicy", ttl, err)
		}
	}
	if _, err = issuer.Mint(WorkloadID{TenantID: tenantOne, AgentID: "nope"}, time.Minute); !errors.Is(err, ErrWrongPath) {
		t.Fatalf("Mint malformed workload err = %v", err)
	}
	var zero *LocalIssuer
	if _, err = zero.Mint(workloadOne(), time.Minute); !errors.Is(err, ErrLocalIssuerNotLocal) {
		t.Fatalf("nil issuer Mint err = %v", err)
	}
	if _, err = (&LocalIssuer{}).Mint(workloadOne(), time.Minute); !errors.Is(err, ErrLocalIssuerNotLocal) {
		t.Fatalf("zero issuer Mint err = %v", err)
	}
}

// TestLocalIssuerOnlyInLocal: neither the mint nor a verifier on the local issuer's bundles
// can be built in any environment other than exactly "local".
func TestLocalIssuerOnlyInLocal(t *testing.T) {
	key := mustKey(t)
	bundles, err := LocalIssuerBundles(EnvLocal, platformTD, &key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, environment := range notLocalEnvironments {
		t.Run("env_"+environment, func(t *testing.T) {
			if LocalIssuerAllowed(environment) {
				t.Fatalf("LocalIssuerAllowed(%q) = true", environment)
			}
			if _, err := NewLocalIssuer(environment, platformTD, gwAud, localIss, key, nil); !errors.Is(err, ErrLocalIssuerNotLocal) {
				t.Fatalf("NewLocalIssuer(%q) err = %v, want ErrLocalIssuerNotLocal", environment, err)
			}
			p := localPolicy(nil)
			p.Environment = environment
			v, err := NewVerifier(p, bundles)
			if err == nil || v != nil {
				t.Fatalf("NewVerifier accepted local issuer bundles in %q", environment)
			}
			// A canonical environment is refused by the local-only rule itself; anything else
			// is not an environment at all.
			if _, canonical := canonicalEnvironment(environment); canonical && !errors.Is(err, ErrLocalIssuerNotLocal) {
				t.Fatalf("NewVerifier(%q) err = %v, want ErrLocalIssuerNotLocal", environment, err)
			}
		})
	}
	if !LocalIssuerAllowed(EnvLocal) {
		t.Fatal("LocalIssuerAllowed(local) = false")
	}
	// A hosted verifier with ordinary SPIRE bundles is unaffected by the rule.
	if _, err = NewVerifier(hostedPolicy(EnvStaging, nil), newTestAuthority(t, platformTD).bundles()); err != nil {
		t.Fatalf("hosted verifier: %v", err)
	}
}

// TestLocalIssuerConfigRefused: unusable mint and bundle configurations.
func TestLocalIssuerConfigRefused(t *testing.T) {
	key := mustKey(t)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, build := range map[string]func() error{
		"nil_key":  func() error { _, err := NewLocalIssuer(EnvLocal, platformTD, gwAud, localIss, nil, nil); return err },
		"p384_key": func() error { _, err := NewLocalIssuer(EnvLocal, platformTD, gwAud, localIss, p384, nil); return err },
		"zero_trust_domain": func() error {
			_, err := NewLocalIssuer(EnvLocal, spiffeid.TrustDomain{}, gwAud, localIss, key, nil)
			return err
		},
		"empty_audience": func() error { _, err := NewLocalIssuer(EnvLocal, platformTD, "", localIss, key, nil); return err },
		"empty_issuer":   func() error { _, err := NewLocalIssuer(EnvLocal, platformTD, gwAud, "", key, nil); return err },
		"fake_issuer_uri": func() error {
			_, err := NewLocalIssuer(EnvLocal, platformTD, gwAud, FakeIssuerURI, key, nil)
			return err
		},
		"bundles_nil_key":  func() error { _, err := LocalIssuerBundles(EnvLocal, platformTD, nil); return err },
		"bundles_p384_key": func() error { _, err := LocalIssuerBundles(EnvLocal, platformTD, &p384.PublicKey); return err },
		"bundles_zero_td": func() error {
			_, err := LocalIssuerBundles(EnvLocal, spiffeid.TrustDomain{}, &key.PublicKey)
			return err
		},
		"key_id_nil":  func() error { _, err := LocalIssuerKeyID(nil); return err },
		"key_id_p384": func() error { _, err := LocalIssuerKeyID(&p384.PublicKey); return err },
		"verifier_fake_iss": func() error {
			bundles, err := LocalIssuerBundles(EnvLocal, platformTD, &key.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			p := localPolicy(nil)
			p.Issuer = FakeIssuerURI
			_, err = NewVerifier(p, bundles)
			return err
		},
	} {
		if err := build(); !errors.Is(err, ErrPolicy) {
			t.Fatalf("%s: err = %v, want ErrPolicy", name, err)
		}
	}
}

// TestLocalIssuerVerifierRejects: every way a presented token can be wrong is refused with
// the same reasons a SPIRE token gets, and only ES256 is accepted.
func TestLocalIssuerVerifierRejects(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	clock := func() time.Time { return now }
	key, issuer, verifier := newLocalPair(t, clock)
	kid := localKeyID(t, key)
	sign := func(claims map[string]any) string {
		t.Helper()
		tok, err := signES256(key, kid, claims)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	with := func(mutate func(map[string]any)) map[string]any {
		claims := localClaims(now, 10*time.Minute)
		mutate(claims)
		return claims
	}
	good := sign(localClaims(now, 10*time.Minute))
	if _, err := verifier.VerifyJWT(good); err != nil {
		t.Fatalf("control token rejected: %v", err)
	}
	if len(verifier.jwtAlgs) != 1 || !verifier.jwtAlgs["ES256"] {
		t.Fatalf("local issuer verifier algorithms = %v, want ES256 only", verifier.jwtAlgs)
	}

	otherKey := mustKey(t)
	wrongKeySameKid, err := signES256(otherKey, kid, localClaims(now, 10*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	otherIssuer, err := NewLocalIssuer(EnvLocal, platformTD, gwAud, localIss, otherKey, clock)
	if err != nil {
		t.Fatal(err)
	}
	wrongKeyOwnKid, err := otherIssuer.Mint(workloadOne(), 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	fake, err := NewFakeIssuer(EnvLocal, platformTD, gwAud, clock)
	if err != nil {
		t.Fatal(err)
	}
	fakeToken, err := fake.Mint(workloadOne(), 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	hs256 := func(secret []byte) string {
		return rawToken(t, map[string]any{"alg": "HS256", "kid": kid, "typ": "JWT"}, localClaims(now, 10*time.Minute), func(signing string) []byte {
			m := hmac.New(sha256.New, secret)
			m.Write([]byte(signing))
			return m.Sum(nil)
		})
	}
	// ES384 in the header over a P-256 signature of the SHA-384 digest. The verifier's own
	// algorithm set (asserted below) refuses it before the JOSE library is asked.
	es384 := rawToken(t, map[string]any{"alg": "ES384", "kid": kid, "typ": "JWT"}, localClaims(now, 10*time.Minute), func(signing string) []byte {
		digest := sha512.Sum384([]byte(signing))
		r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		sig := make([]byte, 96)
		r.FillBytes(sig[:48])
		s.FillBytes(sig[48:])
		return sig
	})
	parts := strings.Split(good, ".")
	algNone := rawToken(t, map[string]any{"alg": "none", "kid": kid, "typ": "JWT"}, localClaims(now, 10*time.Minute), func(string) []byte { return nil })
	if !strings.Contains(decodeSegment(t, strings.Split(algNone, ".")[0]), `"alg":"none"`) {
		t.Fatal("the alg none token does not carry alg none")
	}

	cases := []struct {
		name  string
		token string
		want  error
	}{
		{"wrong_key_same_kid", wrongKeySameKid, ErrBadSignature},
		{"wrong_key_own_kid", wrongKeyOwnKid, ErrBadSignature},
		{"fake_issuer_token", fakeToken, ErrWrongIssuer},
		{"wrong_audience", sign(with(func(c map[string]any) { c["aud"] = []string{"control-api"} })), ErrAudience},
		{"two_audiences", sign(with(func(c map[string]any) { c["aud"] = []string{gwAud, "control-api"} })), ErrAudience},
		{"missing_audience", sign(with(func(c map[string]any) { delete(c, "aud") })), ErrAudience},
		{"wrong_issuer", sign(with(func(c map[string]any) { c["iss"] = spireIss })), ErrWrongIssuer},
		{"missing_issuer", sign(with(func(c map[string]any) { delete(c, "iss") })), ErrMissingIssuer},
		{"expired", sign(localClaims(now.Add(-11*time.Minute), 10*time.Minute)), ErrExpired},
		{"expires_exactly_now", sign(localClaims(now.Add(-10*time.Minute), 10*time.Minute)), ErrExpired},
		{"ttl_901s", sign(localClaims(now, MaxTokenLifetime+time.Second)), ErrLongLived},
		{"ttl_one_hour", sign(localClaims(now, time.Hour)), ErrLongLived},
		{"missing_iat", sign(with(func(c map[string]any) { delete(c, "iat") })), ErrLongLived},
		{"missing_exp", sign(with(func(c map[string]any) { delete(c, "exp") })), ErrLongLived},
		{"issued_in_the_future", sign(localClaims(now.Add(5*time.Minute), 10*time.Minute)), ErrNotYetValid},
		{"nbf_in_the_future", sign(with(func(c map[string]any) { c["nbf"] = now.Add(5 * time.Minute).Unix() })), ErrNotYetValid},
		{"other_tenant_claim", sign(with(func(c map[string]any) { c["tenant_id"] = tenantTwo })), ErrCrossTenant},
		{"foreign_trust_domain", sign(with(func(c map[string]any) {
			c["sub"] = "spiffe://foreign.example/tenant/" + tenantOne + "/agent/" + agentOne
		})), ErrWrongTrustDomain},
		{"not_an_agent_path", sign(with(func(c map[string]any) { c["sub"] = "spiffe://platform.local/ns/platform/sa/worker" })), ErrWrongPath},
		{"user_path", sign(with(func(c map[string]any) { c["sub"] = "spiffe://platform.local/tenant/" + tenantOne + "/user/" + agentOne })), ErrWrongPath},
		{"alg_none", algNone, ErrBadSignature},
		{"es256_header_empty_signature", parts[0] + "." + parts[1] + ".", ErrBadSignature},
		{"alg_hs256_public_pem_as_secret", hs256(pubPEM), ErrBadSignature},
		{"alg_hs256_public_der_as_secret", hs256(pubDER), ErrBadSignature},
		{"alg_es384_header", es384, ErrBadSignature},
		{"unknown_kid", func() string {
			tok, err := signES256(key, "local-000000000000000000000000", localClaims(now, 10*time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			return tok
		}(), ErrBadSignature},
		{"missing_kid", rawToken(t, map[string]any{"alg": "ES256", "typ": "JWT"}, localClaims(now, 10*time.Minute), func(string) []byte { return make([]byte, 64) }), ErrBadSignature},
		{"tampered_signature", parts[0] + "." + parts[1] + "." + strings.Repeat("A", len(parts[2])), ErrBadSignature},
		{"opaque_static_key", "local-static-agent-key", ErrStaticKey},
		{"empty", "", ErrMalformed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id, err := verifier.VerifyJWT(tc.token)
			assertReason(t, err, tc.want)
			if id != (Identity{}) {
				t.Fatalf("a rejected token produced an identity: %+v", id)
			}
		})
	}
	// A tampered payload (another tenant in sub) under the original signature.
	forged, err := json.Marshal(with(func(c map[string]any) { c["sub"] = agentURI(tenantTwo, agentOne) }))
	if err != nil {
		t.Fatal(err)
	}
	_, err = verifier.VerifyJWT(parts[0] + "." + base64.RawURLEncoding.EncodeToString(forged) + "." + parts[2])
	assertReason(t, err, ErrBadSignature)

	// The local issuer mints for the tenant it is asked for; the tenant in the identity is
	// the one in sub (the gateway then binds the envelope to it).
	other, err := issuer.Mint(WorkloadID{TenantID: tenantTwo, AgentID: agentOne}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	id, err := verifier.VerifyJWT(other)
	if err != nil || id.Workload.TenantID != tenantTwo {
		t.Fatalf("token for tenant two: id=%+v err=%v", id, err)
	}

	// An X.509-SVID never verifies against the local issuer's bundles (no X.509 authority).
	authority := newTestAuthority(t, platformTD)
	_, err = verifier.VerifyX509(authority.leaf(t, agentURI(tenantOne, agentOne), now.Add(-time.Minute), now.Add(5*time.Minute)))
	assertReason(t, err, ErrBadSignature)

	// A local-issuer token is not accepted by a FakeIssuer verifier or a hosted verifier.
	_, err = fake.Verify(good)
	assertReason(t, err, ErrWrongIssuer)
	_, err = newHostedVerifier(t, authority, clock).VerifyJWT(good)
	assertReason(t, err, ErrWrongIssuer)
}

func decodeSegment(t testing.TB, segment string) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// TestLocalIssuerHostedVerifierKeepsItsAlgorithms: the ES256-only rule belongs to the local
// issuer's bundles alone; an ordinary verifier still accepts what it accepted before (ES384
// from a P-384 authority).
func TestLocalIssuerHostedVerifierKeepsItsAlgorithms(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	authority := newTestAuthority(t, platformTD)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = authority.jwt.AddJWTAuthority("p384", &p384.PublicKey); err != nil {
		t.Fatal(err)
	}
	claims := localClaims(now, 5*time.Minute)
	claims["iss"] = spireIss
	token := rawToken(t, map[string]any{"alg": "ES384", "kid": "p384", "typ": "JWT"}, claims, func(signing string) []byte {
		digest := sha512.Sum384([]byte(signing))
		r, s, err := ecdsa.Sign(rand.Reader, p384, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		sig := make([]byte, 96)
		r.FillBytes(sig[:48])
		s.FillBytes(sig[48:])
		return sig
	})
	hosted := newHostedVerifier(t, authority, func() time.Time { return now })
	if _, err = hosted.VerifyJWT(token); err != nil {
		t.Fatalf("hosted verifier refused an ES384 SVID it accepted before: %v", err)
	}
	if len(hosted.jwtAlgs) != len(allowedAlgs) {
		t.Fatalf("hosted verifier algorithms = %v, want the unrestricted set", hosted.jwtAlgs)
	}
}

// TestLocalIssuerKeyPEM: the public half is one PKIX PUBLIC KEY block, the private half one
// SEC1 or PKCS#8 block, both ECDSA P-256; the key id is the same from either half.
func TestLocalIssuerKeyPEM(t *testing.T) {
	key := mustKey(t)
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	sec1, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	block := func(kind string, der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}) }
	pubPEM, sec1PEM, pkcs8PEM := block("PUBLIC KEY", pubDER), block("EC PRIVATE KEY", sec1), block("PRIVATE KEY", pkcs8)

	pub, err := ParseLocalIssuerPublicKeyPEM(append(pubPEM, '\n'))
	if err != nil || !pub.Equal(&key.PublicKey) {
		t.Fatalf("public key: %v", err)
	}
	for name, raw := range map[string][]byte{"sec1": sec1PEM, "pkcs8": pkcs8PEM} {
		parsed, err := ParseLocalIssuerPrivateKeyPEM(raw)
		if err != nil || !parsed.Equal(key) {
			t.Fatalf("%s private key: %v", name, err)
		}
		fromPrivate, err := LocalIssuerKeyID(&parsed.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		fromPublic, err := LocalIssuerKeyID(pub)
		if err != nil {
			t.Fatal(err)
		}
		if fromPrivate != fromPublic || !strings.HasPrefix(fromPublic, "local-") || len(fromPublic) != len("local-")+24 {
			t.Fatalf("key ids differ or are malformed: %q %q", fromPrivate, fromPublic)
		}
	}
	if a, b := localKeyID(t, key), localKeyID(t, mustKey(t)); a == b {
		t.Fatal("two keys share a key id")
	}

	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384Pub, _ := x509.MarshalPKIXPublicKey(&p384.PublicKey)
	p384Sec1, _ := x509.MarshalECPrivateKey(p384)
	p384PKCS8, _ := x509.MarshalPKCS8PrivateKey(p384)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPub, _ := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	rsaPKCS8, _ := x509.MarshalPKCS8PrivateKey(rsaKey)

	for name, raw := range map[string][]byte{
		"empty":             nil,
		"not_pem":           []byte("not a pem file"),
		"private_as_public": sec1PEM,
		"pkcs8_as_public":   pkcs8PEM,
		"certificate_label": block("CERTIFICATE", pubDER),
		"two_blocks":        append(append([]byte{}, pubPEM...), pubPEM...),
		"trailing_data":     append(append([]byte{}, pubPEM...), []byte("extra")...),
		"p384":              block("PUBLIC KEY", p384Pub),
		"rsa":               block("PUBLIC KEY", rsaPub),
		"garbage_der":       block("PUBLIC KEY", []byte("garbage")),
	} {
		if got, err := ParseLocalIssuerPublicKeyPEM(raw); err == nil || got != nil {
			t.Fatalf("public %s accepted", name)
		}
	}
	for name, raw := range map[string][]byte{
		"empty":             nil,
		"not_pem":           []byte("not a pem file"),
		"public_as_private": pubPEM,
		"two_blocks":        append(append([]byte{}, sec1PEM...), sec1PEM...),
		"trailing_data":     append(append([]byte{}, pkcs8PEM...), []byte("extra")...),
		"p384_sec1":         block("EC PRIVATE KEY", p384Sec1),
		"p384_pkcs8":        block("PRIVATE KEY", p384PKCS8),
		"rsa_pkcs8":         block("PRIVATE KEY", rsaPKCS8),
		"garbage_sec1":      block("EC PRIVATE KEY", []byte("garbage")),
		"garbage_pkcs8":     block("PRIVATE KEY", []byte("garbage")),
	} {
		got, err := ParseLocalIssuerPrivateKeyPEM(raw)
		if err == nil || got != nil {
			t.Fatalf("private %s accepted", name)
		}
		if strings.Contains(err.Error(), "BEGIN") {
			t.Fatalf("private %s error carries PEM text: %v", name, err)
		}
	}
}

// wrappedBundles hides the concrete type of a bundle source, as a caller that decorates the
// source does (the security review's reproduction, finding F2).
type wrappedBundles struct{ Bundles }

// TestLocalIssuerBundlesOnlyInLocal: the local issuer's bundle source cannot be built in any
// environment other than exactly "local", whatever else it is given.
func TestLocalIssuerBundlesOnlyInLocal(t *testing.T) {
	key := mustKey(t)
	for _, environment := range notLocalEnvironments {
		t.Run("env_"+environment, func(t *testing.T) {
			bundles, err := LocalIssuerBundles(environment, platformTD, &key.PublicKey)
			if !errors.Is(err, ErrLocalIssuerNotLocal) || bundles != nil {
				t.Fatalf("LocalIssuerBundles(%q) = %v, %v, want nil and ErrLocalIssuerNotLocal", environment, bundles, err)
			}
			// The environment is refused before the trust domain or the key is looked at.
			if _, err = LocalIssuerBundles(environment, spiffeid.TrustDomain{}, nil); !errors.Is(err, ErrLocalIssuerNotLocal) {
				t.Fatalf("LocalIssuerBundles(%q) with nothing usable: err = %v, want ErrLocalIssuerNotLocal", environment, err)
			}
		})
	}
	if bundles, err := LocalIssuerBundles(EnvLocal, platformTD, &key.PublicKey); err != nil || bundles == nil {
		t.Fatalf("LocalIssuerBundles(local): %v", err)
	}
}

// ecToken signs claims with key under kid, with alg in the header and the matching SHA-2
// digest and signature size (ES384: SHA-384, 96 bytes; ES512: SHA-512, 132 bytes), whatever
// curve key is on.
func ecToken(t testing.TB, alg, kid string, key *ecdsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	return rawToken(t, map[string]any{"alg": alg, "kid": kid, "typ": "JWT"}, claims, func(signing string) []byte {
		var digest []byte
		var size int
		switch alg {
		case "ES384":
			sum := sha512.Sum384([]byte(signing))
			digest, size = sum[:], 48
		case "ES512":
			sum := sha512.Sum512([]byte(signing))
			digest, size = sum[:], 66
		default:
			t.Fatalf("ecToken: unsupported alg %s", alg)
		}
		r, s, err := ecdsa.Sign(rand.Reader, key, digest)
		if err != nil {
			t.Fatal(err)
		}
		sig := make([]byte, 2*size)
		r.FillBytes(sig[:size])
		s.FillBytes(sig[size:])
		return sig
	})
}

// TestLocalIssuerWrappedBundles: wrapping the local issuer's bundle source (which hides its
// type from NewVerifier) does not lift either rule. Outside environment=local no verifier
// accepts a locally issued token from it, and in local it still verifies ES256 only.
func TestLocalIssuerWrappedBundles(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	clock := func() time.Time { return now }
	key := mustKey(t)
	kid := localKeyID(t, key)
	issuer, err := NewLocalIssuer(EnvLocal, platformTD, gwAud, localIss, key, clock)
	if err != nil {
		t.Fatal(err)
	}
	token, err := issuer.Mint(workloadOne(), 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	bundles, err := LocalIssuerBundles(EnvLocal, platformTD, &key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	named := wrappedBundles{bundles}
	wrappers := map[string]Bundles{"named": named, "pointer": &named, "anonymous": struct{ Bundles }{bundles}}

	// The review's reproduction: a wrapper in staging (and in every other environment).
	for _, environment := range notLocalEnvironments {
		for name, wrapped := range wrappers {
			t.Run("env_"+environment+"_"+name, func(t *testing.T) {
				p := localPolicy(clock)
				p.Environment = environment
				verifier, err := NewVerifier(p, wrapped)
				if _, canonical := canonicalEnvironment(environment); !canonical {
					if err == nil || verifier != nil {
						t.Fatalf("NewVerifier accepted %q, which is not an environment", environment)
					}
					return
				}
				if err != nil {
					return // refused at construction: no verifier at all
				}
				id, err := verifier.VerifyJWT(token)
				assertReason(t, err, ErrBadSignature)
				if id != (Identity{}) {
					t.Fatalf("a verifier in %s accepted a locally issued token through a wrapper: %+v", environment, id)
				}
			})
		}
	}

	// In local a wrapped source verifies the issuer's ES256 tokens and nothing else.
	for name, wrapped := range wrappers {
		t.Run("local_"+name, func(t *testing.T) {
			verifier, err := NewVerifier(localPolicy(clock), wrapped)
			if err != nil {
				t.Fatal(err)
			}
			if id, err := verifier.VerifyJWT(token); err != nil || id.Workload != workloadOne() {
				t.Fatalf("control token through a wrapper in local: id=%+v err=%v", id, err)
			}
			for _, alg := range []string{"ES384", "ES512"} {
				id, err := verifier.VerifyJWT(ecToken(t, alg, kid, key, localClaims(now, 10*time.Minute)))
				assertReason(t, err, ErrBadSignature)
				if id != (Identity{}) {
					t.Fatalf("%s token accepted through a wrapper in local: %+v", alg, id)
				}
			}
		})
	}

	// The rule itself, apart from the JOSE library: it is on the key the source hands back.
	for _, tc := range []struct {
		name        string
		source      Bundles
		td          spiffeid.TrustDomain
		environment string
		kid, alg    string
		refused     bool
	}{
		{"local_es256", named, platformTD, EnvLocal, kid, "ES256", false},
		{"local_es256_unwrapped", bundles, platformTD, EnvLocal, kid, "ES256", false},
		{"local_es384", named, platformTD, EnvLocal, kid, "ES384", true},
		{"local_es512", named, platformTD, EnvLocal, kid, "ES512", true},
		{"local_rs256", named, platformTD, EnvLocal, kid, "RS256", true},
		{"local_ps256", named, platformTD, EnvLocal, kid, "PS256", true},
		{"local_none", named, platformTD, EnvLocal, kid, "none", true},
		{"local_no_alg", named, platformTD, EnvLocal, kid, "", true},
		{"local_es384_unwrapped", bundles, platformTD, EnvLocal, kid, "ES384", true},
		{"ci_es256", named, platformTD, EnvCI, kid, "ES256", true},
		{"staging_es256", named, platformTD, EnvStaging, kid, "ES256", true},
		{"prod_saas_es256", named, platformTD, EnvProdSaaS, kid, "ES256", true},
		{"dedicated_es256", named, platformTD, EnvDedicated, kid, "ES256", true},
		{"hybrid_control_es256", named, platformTD, EnvHybridControl, kid, "ES256", true},
		{"hybrid_dp_es256", named, platformTD, EnvHybridDP, kid, "ES256", true},
		{"airgap_es256", named, platformTD, EnvAirgap, kid, "ES256", true},
		{"staging_unwrapped_es256", bundles, platformTD, EnvStaging, kid, "ES256", true},
		// Not the local issuer's key: another key id, or another trust domain's bundle.
		{"staging_unknown_local_kid", named, platformTD, EnvStaging, "local-000000000000000000000000", "ES256", false},
		{"staging_ordinary_kid", named, platformTD, EnvStaging, "spire-key-1", "ES384", false},
		{"staging_other_trust_domain", named, spiffeid.RequireTrustDomainFromString("foreign.example"), EnvStaging, kid, "ES256", false},
	} {
		if got := localIssuerKeyRefused(tc.source, tc.td, tc.environment, tc.kid, tc.alg); got != tc.refused {
			t.Fatalf("%s: localIssuerKeyRefused = %v, want %v", tc.name, got, tc.refused)
		}
	}
}

// TestLocalIssuerKeyRuleLeavesOrdinaryKeysAlone: the rule is for a key filed under its own
// LocalIssuerKeyID. A hosted authority whose key id merely starts with "local-" verifies as
// it did before, with its own algorithm.
func TestLocalIssuerKeyRuleLeavesOrdinaryKeysAlone(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	authority := newTestAuthority(t, platformTD)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256 := mustKey(t)
	if err = authority.jwt.AddJWTAuthority("local-p384", &p384.PublicKey); err != nil {
		t.Fatal(err)
	}
	if err = authority.jwt.AddJWTAuthority("local-not-derived", &p256.PublicKey); err != nil {
		t.Fatal(err)
	}
	claims := localClaims(now, 5*time.Minute)
	claims["iss"] = spireIss
	hosted := newHostedVerifier(t, authority, func() time.Time { return now })
	if _, err = hosted.VerifyJWT(ecToken(t, "ES384", "local-p384", p384, claims)); err != nil {
		t.Fatalf("hosted verifier refused an ES384 SVID under a local- key id: %v", err)
	}
	es256, err := signES256(p256, "local-not-derived", claims)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = hosted.VerifyJWT(es256); err != nil {
		t.Fatalf("hosted verifier refused an ES256 SVID under a local- key id: %v", err)
	}
}
