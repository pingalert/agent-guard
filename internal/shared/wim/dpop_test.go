package wim

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// DPoP proofs (RFC 9449). Proof keys are generated per run; the only fixed
// key material is the two public keys of the RFC 7638 and RFC 9449 thumbprint examples.

const (
	proofMethod = "POST"
	// proofHTU names the request URI with the default port, a query and a fragment;
	// proofRequest is the URI the gateway reconstructs for the same request.
	proofHTU     = "https://tool-gw.example:443/v1/tool-gateway/invoke?trace=1#f"
	proofRequest = "https://Tool-GW.example/v1/tool-gateway/invoke"
)

// proofSigner is a client's DPoP key: its public jwk, its RFC 7638 thumbprint (built here as
// the RFC's canonical string, independently of proofKey) and the JWS alg it signs with.
type proofSigner struct {
	key        crypto.Signer
	alg        string
	jwk        map[string]any
	thumbprint string
}

func newECProofSigner(t *testing.T) *proofSigner {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x, y := fedB64(fedPad(key.X, 32)), fedB64(fedPad(key.Y, 32))
	return &proofSigner{key: key, alg: "ES256", jwk: map[string]any{"kty": "EC", "crv": "P-256", "x": x, "y": y},
		thumbprint: canonicalThumbprint(`{"crv":"P-256","kty":"EC","x":"` + x + `","y":"` + y + `"}`)}
}

func newRSAProofSigner(t *testing.T) *proofSigner {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	n, e := fedB64(key.N.Bytes()), fedB64(big.NewInt(int64(key.E)).Bytes())
	return &proofSigner{key: key, alg: "RS256", jwk: map[string]any{"kty": "RSA", "n": n, "e": e},
		thumbprint: canonicalThumbprint(`{"e":"` + e + `","kty":"RSA","n":"` + n + `"}`)}
}

func canonicalThumbprint(canonical string) string {
	sum := sha256.Sum256([]byte(canonical))
	return fedB64(sum[:])
}

var proofCounter atomic.Int64

// proofClaims are valid claims for token at now, with a fresh 16-byte jti.
func proofClaims(token string, now time.Time) map[string]any {
	ath := sha256.Sum256([]byte(token))
	return map[string]any{"jti": fmt.Sprintf("proof-jti-%06d", proofCounter.Add(1)), "htm": proofMethod, "htu": proofHTU,
		"iat": now.Unix(), "ath": fedB64(ath[:])}
}

// sign makes a proof with header (typ dpop+jwt, the signer's alg and jwk, then edits) over claims.
func (s *proofSigner) sign(t *testing.T, claims map[string]any, edit func(header map[string]any)) string {
	t.Helper()
	header := map[string]any{"typ": "dpop+jwt", "alg": s.alg, "jwk": s.jwk}
	if edit != nil {
		edit(header)
	}
	rawHeader, _ := json.Marshal(header)
	rawClaims, _ := json.Marshal(claims)
	input := fedB64(rawHeader) + "." + fedB64(rawClaims)
	sum := sha256.Sum256([]byte(input))
	var sig []byte
	switch k := s.key.(type) {
	case *ecdsa.PrivateKey:
		r, ss, err := ecdsa.Sign(rand.Reader, k, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		sig = append(fedPad(r, 32), fedPad(ss, 32)...)
	case *rsa.PrivateKey:
		hash, digest := crypto.SHA256, sum[:]
		if header["alg"] == "RS384" {
			sum384 := sha512.Sum384([]byte(input))
			hash, digest = crypto.SHA384, sum384[:]
		}
		var err error
		if sig, err = rsa.SignPKCS1v15(rand.Reader, k, hash, digest); err != nil {
			t.Fatal(err)
		}
	}
	return input + "." + fedB64(sig)
}

// dpopFixture is a hosted verifier with a fake replay cache and a JWT-SVID bound to signer.
type dpopFixture struct {
	authority *testAuthority
	now       time.Time
	verifier  *Verifier
	cache     *fakeCache
	signer    *proofSigner
	token     string
}

func newDPoPFixture(t *testing.T, signer *proofSigner, singleUse bool) *dpopFixture {
	t.Helper()
	fx := &dpopFixture{authority: newTestAuthority(t, platformTD), now: time.Now().UTC().Truncate(time.Second), cache: newFakeCache(), signer: signer}
	fx.verifier = newHostedVerifier(t, fx.authority, func() time.Time { return fx.now })
	if err := fx.verifier.SetReplay(ReplayPolicy{Cache: fx.cache, SingleUse: singleUse}); err != nil {
		t.Fatal(err)
	}
	fx.token = fx.boundToken(t, signer.thumbprint, 5*time.Minute)
	return fx
}

func (fx *dpopFixture) boundToken(t *testing.T, jkt string, ttl time.Duration) string {
	t.Helper()
	claims := claimsAt(fx.now, ttl)
	claims["cnf"] = map[string]any{"jkt": jkt}
	return fx.authority.token(t, claims)
}

func (fx *dpopFixture) present(token string, proofs ...string) Presentation {
	return Presentation{Scheme: "dpop", Token: token, Proofs: proofs, Method: proofMethod, URL: proofRequest}
}

// TestDPoPProofAccepted: a bound JWT-SVID with a valid EC or RSA proof verifies; the proof's jti
// is spent under the key's thumbprint until iat plus 120 s, so the same proof again is
// dpop_replayed and a new one verifies; a bound token is not single use; proofs exactly 60 s old
// or exactly at the clock skew verify; a trusted issuer's bound token verifies the same way.
func TestDPoPProofAccepted(t *testing.T) {
	ctx := context.Background()
	for _, signer := range []*proofSigner{newECProofSigner(t), newRSAProofSigner(t)} {
		fx := newDPoPFixture(t, signer, true)
		claims := proofClaims(fx.token, fx.now)
		proof := signer.sign(t, claims, nil)
		id, err := fx.verifier.VerifyPresented(ctx, fx.present(fx.token, proof))
		if err != nil || id.Workload != workloadOne() || id.Kind != KindJWT {
			t.Fatalf("%s proof: %+v %v", signer.alg, id, err)
		}
		if fx.cache.keys[0] != digestKey("dpop", signer.thumbprint, claims["jti"].(string)) || fx.cache.ttls[0] != 120*time.Second {
			t.Fatalf("%s claim %q for %s, want the thumbprint-scoped digest for 120s", signer.alg, fx.cache.keys[0], fx.cache.ttls[0])
		}
		refused(t, fx.verifier, signer.alg+" proof again", fx.present(fx.token, proof), ErrDPoPReplayed)
		if _, err = fx.verifier.VerifyPresented(ctx, fx.present(fx.token, signer.sign(t, proofClaims(fx.token, fx.now), nil))); err != nil {
			t.Fatalf("%s second proof (bound token, single use on): %v", signer.alg, err)
		}
	}
	fx := newDPoPFixture(t, newECProofSigner(t), false)
	for name, iat := range map[string]time.Time{"60 s old": fx.now.Add(-DPoPProofMaxAge), "at the skew": fx.now.Add(DefaultClockSkew)} {
		claims := proofClaims(fx.token, fx.now)
		claims["iat"] = iat.Unix()
		if _, err := fx.verifier.VerifyPresented(ctx, fx.present(fx.token, fx.signer.sign(t, claims, nil))); err != nil {
			t.Fatalf("proof %s: %v", name, err)
		}
	}

	fed := newFedFixture(t)
	if err := fed.verifier.SetReplay(ReplayPolicy{Cache: newFakeCache()}); err != nil {
		t.Fatal(err)
	}
	signer := newECProofSigner(t)
	token := fedMint(t, fed.ecKey, "ES256", fedKid, strp("at+jwt"), map[string]any{"iss": fedIssuer, "aud": fedAudience, "sub": fedSubject,
		"iat": fed.now.Unix(), "exp": fed.now.Add(10 * time.Minute).Unix(), "cnf": map[string]any{"jkt": signer.thumbprint}})
	present := Presentation{Scheme: SchemeDPoP, Token: token, Proofs: []string{signer.sign(t, proofClaims(token, fed.now), nil)},
		Method: proofMethod, URL: proofRequest}
	if id, err := fed.verifier.VerifyPresented(ctx, present); err != nil || id.Kind != KindFederatedJWT {
		t.Fatalf("trusted issuer's bound token: %+v %v", id, err)
	}
	refused(t, fed.verifier, "trusted issuer's bound token as Bearer", bearer(token), ErrDPoPRequired)
}

// TestDPoPProofRefused: every proof that breaks one rule is dpop_invalid and spends nothing; a
// missing or second proof too; a cache that cannot answer refuses.
func TestDPoPProofRefused(t *testing.T) {
	signer := newECProofSigner(t)
	fx := newDPoPFixture(t, signer, false)
	other := newECProofSigner(t)
	rsaSigner := newRSAProofSigner(t)
	rsaBound := fx.boundToken(t, rsaSigner.thumbprint, 5*time.Minute)
	valid := func() map[string]any { return proofClaims(fx.token, fx.now) }
	with := func(name string, value any) string {
		claims := valid()
		if value == nil {
			delete(claims, name)
		} else {
			claims[name] = value
		}
		return signer.sign(t, claims, nil)
	}
	header := func(edit func(map[string]any)) string { return signer.sign(t, valid(), edit) }
	otherATH := sha256.Sum256([]byte(fx.token + "x"))
	otherBound := fx.boundToken(t, other.thumbprint, 5*time.Minute)
	cases := map[string]Presentation{
		"no proof":                   fx.present(fx.token),
		"two proofs":                 fx.present(fx.token, with("jti", "proof-jti-two-001"), with("jti", "proof-jti-two-002")),
		"empty proof":                fx.present(fx.token, ""),
		"not a JWS":                  fx.present(fx.token, "a.b"),
		"oversized proof":            fx.present(fx.token, with("pad", strings.Repeat("p", MaxProofBytes))),
		"typ JWT":                    fx.present(fx.token, header(func(h map[string]any) { h["typ"] = "JWT" })),
		"no typ":                     fx.present(fx.token, header(func(h map[string]any) { delete(h, "typ") })),
		"alg none":                   fx.present(fx.token, header(func(h map[string]any) { h["alg"] = "none" })),
		"alg HS256":                  fx.present(fx.token, header(func(h map[string]any) { h["alg"] = "HS256" })),
		"alg ES384 on P-256":         fx.present(fx.token, header(func(h map[string]any) { h["alg"] = "ES384" })),
		"alg RS384 (not offered)":    fx.present(rsaBound, rsaSigner.sign(t, proofClaims(rsaBound, fx.now), func(h map[string]any) { h["alg"] = "RS384" })),
		"crit":                       fx.present(fx.token, header(func(h map[string]any) { h["crit"] = []string{"exp"} })),
		"no jwk":                     fx.present(fx.token, header(func(h map[string]any) { delete(h, "jwk") })),
		"private jwk":                fx.present(fx.token, header(func(h map[string]any) { h["jwk"] = withMember(signer.jwk, "d", "AAAA") })),
		"symmetric jwk":              fx.present(fx.token, header(func(h map[string]any) { h["jwk"] = map[string]any{"kty": "oct", "k": "AAAA"} })),
		"jwk use enc":                fx.present(fx.token, header(func(h map[string]any) { h["jwk"] = withMember(signer.jwk, "use", "enc") })),
		"another key's jwk":          fx.present(fx.token, header(func(h map[string]any) { h["jwk"] = other.jwk })),
		"signed by another":          fx.present(fx.token, other.sign(t, valid(), func(h map[string]any) { h["jwk"] = signer.jwk })),
		"other key, own jwk":         fx.present(fx.token, other.sign(t, valid(), nil)),
		"htm GET":                    fx.present(fx.token, with("htm", "GET")),
		"htm lower case":             fx.present(fx.token, with("htm", "post")),
		"no htm":                     fx.present(fx.token, with("htm", nil)),
		"htu other path":             fx.present(fx.token, with("htu", "https://tool-gw.example/v1/tool-gateway/identity")),
		"htu other host":             fx.present(fx.token, with("htu", "https://other.example/v1/tool-gateway/invoke")),
		"htu http":                   fx.present(fx.token, with("htu", "http://tool-gw.example/v1/tool-gateway/invoke")),
		"htu other port":             fx.present(fx.token, with("htu", "https://tool-gw.example:8443/v1/tool-gateway/invoke")),
		"no htu":                     fx.present(fx.token, with("htu", nil)),
		"iat 61 s old":               fx.present(fx.token, with("iat", fx.now.Add(-DPoPProofMaxAge-time.Second).Unix())),
		"iat beyond the skew":        fx.present(fx.token, with("iat", fx.now.Add(DefaultClockSkew+time.Second).Unix())),
		"no iat":                     fx.present(fx.token, with("iat", nil)),
		"ath of another":             fx.present(fx.token, with("ath", fedB64(otherATH[:]))),
		"no ath":                     fx.present(fx.token, with("ath", nil)),
		"15-byte jti":                fx.present(fx.token, with("jti", "proof-jti-15byt")),
		"257-byte jti":               fx.present(fx.token, with("jti", strings.Repeat("j", 257))),
		"no jti":                     fx.present(fx.token, with("jti", nil)),
		"wrong method":               {Scheme: SchemeDPoP, Token: fx.token, Proofs: []string{with("jti", "proof-jti-method-1")}, Method: "PUT", URL: proofRequest},
		"token bound to another key": fx.present(otherBound, signer.sign(t, proofClaims(otherBound, fx.now), nil)),
	}
	for name, p := range cases {
		before := fx.cache.claims()
		refused(t, fx.verifier, name, p, ErrDPoPInvalid)
		if fx.cache.claims() != before {
			t.Fatalf("%s: an invalid proof was claimed", name)
		}
	}
	if _, err := fx.verifier.VerifyPresented(context.Background(), fx.present(fx.token, with("jti", strings.Repeat("j", MaxJTIBytes)))); err != nil {
		t.Fatalf("a %d-byte proof jti: %v", MaxJTIBytes, err)
	}
	if _, err := fx.verifier.VerifyPresented(context.Background(), fx.present(fx.token, with("jti", "proof-jti-16byte"))); err != nil {
		t.Fatalf("a 16-byte proof jti: %v", err)
	}
	fx.cache.fail = true
	refused(t, fx.verifier, "cache down", fx.present(fx.token, signer.sign(t, valid(), nil)), ErrReplayUnavailable)
}

func withMember(jwk map[string]any, name string, value any) map[string]any {
	out := map[string]any{name: value}
	for k, v := range jwk {
		out[k] = v
	}
	return out
}

// TestProofKeyThumbprintKnownAnswer: proofKey's thumbprint of the RFC 7638 section 3.1 RSA key
// (whose alg and kid members are not part of it) and of the RFC 9449 EC key are the RFCs'.
func TestProofKeyThumbprintKnownAnswer(t *testing.T) {
	for name, c := range map[string]struct{ jwk, want string }{
		"RFC 7638 RSA": {`{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB","alg":"RS256","kid":"2011-04-29"}`,
			"NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"},
		"RFC 9449 EC": {`{"kty":"EC","x":"l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs","y":"9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA","crv":"P-256"}`,
			"0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"},
	} {
		got, keys, ok := proofKey(json.RawMessage(c.jwk))
		if !ok || got != c.want || keys.Len() != 1 {
			t.Fatalf("%s: thumbprint %q (ok %t, %d keys), want %q", name, got, ok, keys.Len(), c.want)
		}
	}
}

// TestSameTarget: htu and the request URI compare by scheme, host and path, case folded,
// default ports dropped, the htu's query and fragment ignored.
func TestSameTarget(t *testing.T) {
	for _, c := range []struct {
		htu, request string
		want         bool
	}{
		{"https://gw.example/v1/x", "https://gw.example/v1/x", true},
		{"HTTPS://GW.Example:443/v1/x?q=1#f", "https://gw.example/v1/x", true},
		{"http://gw.example:80/v1/x", "http://gw.example/v1/x", true},
		{"https://gw.example", "https://gw.example/", true},
		{"https://gw.example:8443/v1/x", "https://gw.example:8443/v1/x", true},
		{"https://gw.example/v1/X", "https://gw.example/v1/x", false},
		{"https://gw.example/v1/x/", "https://gw.example/v1/x", false},
		{"https://gw.example:443/v1/x", "http://gw.example:443/v1/x", false},
		{"https://gw.example:8443/v1/x", "https://gw.example/v1/x", false},
		{"https://user@gw.example/v1/x", "https://gw.example/v1/x", false},
		{"/v1/x", "https://gw.example/v1/x", false},
		{"https:gw.example/v1/x", "https://gw.example/v1/x", false},
		{"https://gw.example/v1/x", "/v1/x", false},
		{"https://[::1]/v1/x", "https://[::1]:443/v1/x", true},
	} {
		if got := sameTarget(c.htu, c.request); got != c.want {
			t.Fatalf("sameTarget(%q, %q) = %t, want %t", c.htu, c.request, got, c.want)
		}
	}
}
