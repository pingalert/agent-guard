package ssf

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/idp/oidc/jwks"
)

// Fixture values (fixtures only: no real IdP transmitter, / task map).
const (
	tIssuer   = "https://idp.example.com/tenant-ci"
	tAudience = "tool-gw:01999999-0000-7000-8000-00000000a001"
	tTenantA  = "01999999-0000-7000-8000-00000000a001"
	tTenantB  = "01999999-0000-7000-8000-00000000b001"
	tRegA     = "01999999-0000-7000-8000-0000000051a1"
	tRegB     = "01999999-0000-7000-8000-0000000051b1"
	tAgentA   = "01999999-0000-7000-8000-00000000aa01"
	tAgentB   = "01999999-0000-7000-8000-00000000bb01"
	tSub      = "repo:acme/payments:ref:refs/heads/main"
	tKid      = "ssf-key-1"
)

// signer is a per-test P-256 key (generated per test; never committed) and its JWKS.
type signer struct {
	key *ecdsa.PrivateKey
	kid string
	set jwks.Set
}

func newSigner(t *testing.T, kid string) *signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pad := func(n *big.Int) string {
		out := make([]byte, 32)
		n.FillBytes(out)
		return base64.RawURLEncoding.EncodeToString(out)
	}
	doc, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256",
		"kid": kid, "x": pad(key.X), "y": pad(key.Y)}}})
	set, err := jwks.Parse(doc, 32)
	if err != nil {
		t.Fatal(err)
	}
	return &signer{key: key, kid: kid, set: set}
}

func b64(v any) string {
	raw, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(raw)
}

// sign signs header and claims (ES256).
func (s *signer) sign(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	input := b64(header) + "." + b64(claims)
	sum := sha256.Sum256([]byte(input))
	r, sig, err := ecdsa.Sign(rand.Reader, s.key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	sig.FillBytes(out[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(out)
}

func (s *signer) header() map[string]any {
	return map[string]any{"alg": "ES256", "kid": s.kid, "typ": "secevent+jwt"}
}

// claimsOf is a session-revoked SET for tSub of tIssuer at iat.
func claimsOf(iat time.Time, jti string) map[string]any {
	return map[string]any{"iss": tIssuer, "aud": tAudience, "iat": iat.Unix(), "jti": jti,
		"sub_id": map[string]any{"format": "iss_sub", "iss": tIssuer, "sub": tSub},
		"events": map[string]any{EventSessionRevoked: map[string]any{"event_timestamp": iat.Unix()}}}
}

func with(c map[string]any, key string, value any) map[string]any {
	out := map[string]any{}
	for k, v := range c {
		out[k] = v
	}
	if value == nil {
		delete(out, key)
	} else {
		out[key] = value
	}
	return out
}

// TestParseSET: shape checks before any key is consulted (F1).
func TestParseSET(t *testing.T) {
	s := newSigner(t, tKid)
	now := time.Now()
	good := claimsOf(now, "jti-1")
	hdr := func(k string, v any) map[string]any { return with(s.header(), k, v) }
	cases := []struct {
		name string
		raw  string
		want error
	}{
		{"two parts", "a.b", errMalformed},
		{"empty signature", b64(s.header()) + "." + b64(good) + ".", errMalformed},
		{"header not base64url", "*." + b64(good) + ".c2ln", errMalformed},
		{"claims not base64url", b64(s.header()) + ".*.c2ln", errMalformed},
		{"no typ", s.sign(t, hdr("typ", nil), good), errType},
		{"typ JWT", s.sign(t, hdr("typ", "JWT"), good), errType},
		{"typ at+jwt", s.sign(t, hdr("typ", "at+jwt"), good), errType},
		{"crit", s.sign(t, hdr("crit", []string{"exp"}), good), errMalformed},
		{"alg none", s.sign(t, hdr("alg", "none"), good), errAlg},
		{"alg HS256", s.sign(t, hdr("alg", "HS256"), good), errAlg},
		{"alg PS256", s.sign(t, hdr("alg", "PS256"), good), errAlg},
		{"no kid", s.sign(t, hdr("kid", nil), good), errAlg},
		{"kid 257 bytes", s.sign(t, hdr("kid", strings.Repeat("k", 257)), good), errAlg},
		{"no iss", s.sign(t, s.header(), with(good, "iss", nil)), errClaims},
		{"empty iss", s.sign(t, s.header(), with(good, "iss", "")), errClaims},
		{"no aud", s.sign(t, s.header(), with(good, "aud", nil)), errClaims},
		{"two audiences", s.sign(t, s.header(), with(good, "aud", []string{tAudience, "other"})), errClaims},
		{"no iat", s.sign(t, s.header(), with(good, "iat", nil)), errClaims},
		{"iat string", s.sign(t, s.header(), with(good, "iat", "1700000000")), errClaims},
		{"iat negative", s.sign(t, s.header(), with(good, "iat", -5)), errClaims},
		{"no jti", s.sign(t, s.header(), with(good, "jti", nil)), errClaims},
		{"empty jti", s.sign(t, s.header(), with(good, "jti", "")), errClaims},
		{"jti 257 bytes", s.sign(t, s.header(), with(good, "jti", strings.Repeat("j", 257))), errClaims},
		{"no events", s.sign(t, s.header(), with(good, "events", nil)), errClaims},
		{"two events", s.sign(t, s.header(), with(good, "events", map[string]any{EventSessionRevoked: map[string]any{}, EventAccountDisabled: map[string]any{}})), errClaims},
		{"event body null", s.sign(t, s.header(), with(good, "events", map[string]any{EventSessionRevoked: nil})), errClaims},
		{"event body string", s.sign(t, s.header(), with(good, "events", map[string]any{EventSessionRevoked: "x"})), errClaims},
	}
	for _, c := range cases {
		if _, err := Parse(c.raw); err != c.want {
			t.Errorf("%s: Parse = %v, want %v", c.name, err, c.want)
		}
	}
	// The bounds are inclusive: a kid and a jti of exactly 256 bytes are accepted.
	for name, raw := range map[string]string{"kid 256 bytes": s.sign(t, hdr("kid", strings.Repeat("k", 256)), good),
		"jti 256 bytes": s.sign(t, s.header(), with(good, "jti", strings.Repeat("j", MaxJTI)))} {
		if _, err := Parse(raw); err != nil {
			t.Errorf("%s: Parse = %v, want accepted", name, err)
		}
	}
	for _, typ := range []string{"secevent+jwt", "application/secevent+jwt", "SECEVENT+JWT"} {
		raw := s.sign(t, hdr("typ", typ), with(good, "aud", []string{tAudience}))
		set, err := Parse(raw)
		if err != nil {
			t.Fatalf("typ %s: %v", typ, err)
		}
		if set.Issuer != tIssuer || set.Audience != tAudience || set.JTI != "jti-1" || set.IssuedAt.Unix() != now.Unix() ||
			set.EventType != EventSessionRevoked || set.alg != "ES256" || set.kid != tKid || set.raw != raw {
			t.Fatalf("typ %s: parsed %+v", typ, set)
		}
	}
	// The trusted-issuer access-token verifier refuses typ secevent+jwt (wim federatedTypes), and
	// Parse refuses an access token's typ: neither token is accepted as the other.
}

// TestSETFreshness: iat within [now - 24 h, now + 60 s] (F2).
func TestSETFreshness(t *testing.T) {
	if MaxAge != 24*time.Hour || ClockSkew != 60*time.Second {
		t.Fatalf("MaxAge = %v, ClockSkew = %v, want 24h and 60s", MaxAge, ClockSkew)
	}
	now := time.Unix(1_800_000_000, 0)
	for _, c := range []struct {
		offset time.Duration
		fresh  bool
	}{{0, true}, {ClockSkew, true}, {ClockSkew + time.Second, false}, {-MaxAge, true}, {-MaxAge - time.Second, false}} {
		set := SET{IssuedAt: now.Add(c.offset)}
		if got := set.fresh(now); got != c.fresh {
			t.Errorf("iat now%+v: fresh = %v, want %v", c.offset, got, c.fresh)
		}
	}
}

// TestSETClassifyAndSubject: the honoured events, credential-change by change_type, and the subject
// resolution (sub_id first, then the event's subject; iss_sub of the registration's issuer, or complex
// with such a user) (F3, F4).
func TestSETClassifyAndSubject(t *testing.T) {
	ev := func(eventType string, body map[string]any) SET {
		raw, _ := json.Marshal(body)
		return SET{EventType: eventType, event: raw}
	}
	for eventType, want := range map[string]string{EventSessionRevoked: "caep.session-revoked", EventAccountDisabled: "risc.account-disabled",
		EventAccountPurged: "risc.account-purged", EventCredentialCompromise: "risc.credential-compromise", EventSessionsRevoked: "risc.sessions-revoked"} {
		if name, revokes := ev(eventType, map[string]any{}).Classify(); name != want || !revokes {
			t.Errorf("%s: Classify = %s %v", eventType, name, revokes)
		}
	}
	for change, revokes := range map[string]bool{"revoke": true, "delete": true, "update": false, "create": false, "": false} {
		if name, got := ev(EventCredentialChange, map[string]any{"change_type": change}).Classify(); name != "caep.credential-change" || got != revokes {
			t.Errorf("credential-change %q: Classify = %s %v", change, name, got)
		}
	}
	for eventType, want := range map[string]string{EventAccountEnabled: "risc.account-enabled", EventVerification: "ssf.verification",
		"https://schemas.openid.net/secevent/caep/event-type/assurance-level-change": "other", "urn:example:event": "other"} {
		if name, revokes := ev(eventType, map[string]any{}).Classify(); name != want || revokes {
			t.Errorf("%s: Classify = %s %v", eventType, name, revokes)
		}
	}

	issSubOf := func(iss, sub string) map[string]any {
		return map[string]any{"format": "iss_sub", "iss": iss, "sub": sub}
	}
	raw := func(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
	cases := []struct {
		name    string
		set     SET
		value   string
		present bool
	}{
		{"sub_id iss_sub", SET{subID: raw(issSubOf(tIssuer, tSub)), event: raw(map[string]any{})}, tSub, true},
		{"event subject", SET{event: raw(map[string]any{"subject": issSubOf(tIssuer, tSub)})}, tSub, true},
		{"sub_id wins", SET{subID: raw(issSubOf(tIssuer, "other-sub")), event: raw(map[string]any{"subject": issSubOf(tIssuer, tSub)})}, "other-sub", true},
		{"null sub_id falls back", SET{subID: raw(nil), event: raw(map[string]any{"subject": issSubOf(tIssuer, tSub)})}, tSub, true},
		{"another issuer", SET{subID: raw(issSubOf("https://idp.example.org/other", tSub)), event: raw(map[string]any{})}, "", true},
		{"email format", SET{subID: raw(map[string]any{"format": "email", "email": "a@example.invalid"}), event: raw(map[string]any{})}, "", true},
		{"opaque format", SET{subID: raw(map[string]any{"format": "opaque", "id": tSub}), event: raw(map[string]any{})}, "", true},
		{"complex user", SET{subID: raw(map[string]any{"format": "complex", "user": issSubOf(tIssuer, tSub)}), event: raw(map[string]any{})}, tSub, true},
		{"complex in complex", SET{subID: raw(map[string]any{"format": "complex", "user": map[string]any{"format": "complex", "user": issSubOf(tIssuer, tSub)}}), event: raw(map[string]any{})}, "", true},
		{"sub 256 bytes", SET{subID: raw(issSubOf(tIssuer, strings.Repeat("s", MaxSubject))), event: raw(map[string]any{})}, strings.Repeat("s", MaxSubject), true},
		{"sub 257 bytes", SET{subID: raw(issSubOf(tIssuer, strings.Repeat("s", 257))), event: raw(map[string]any{})}, "", true},
		{"empty sub", SET{subID: raw(issSubOf(tIssuer, "")), event: raw(map[string]any{})}, "", true},
		{"no subject", SET{event: raw(map[string]any{"event_timestamp": 1})}, "", false},
	}
	for _, c := range cases {
		if value, present := c.set.Subject(tIssuer); value != c.value || present != c.present {
			t.Errorf("%s: Subject = %q %v, want %q %v", c.name, value, present, c.value, c.present)
		}
	}
}

// TestKey: the kill's idempotency key is ssf: and 64 hex digits of the registration and the SET's signed
// part, fixed for the same pair, different for another registration or one other byte, the same for
// another signature over the same signed part, and a valid kill key (F5).
func TestKey(t *testing.T) {
	shape := regexp.MustCompile(`^ssf:[0-9a-f]{64}$`)
	k := Key(tRegA, "a.b")
	if !shape.MatchString(k) || k != Key(tRegA, "a.b") {
		t.Fatalf("Key = %q", k)
	}
	if k == Key(tRegB, "a.b") || k == Key(tRegA, "a.c") {
		t.Fatal("Key ignores the registration or the SET's signed part")
	}
	sum := sha256.Sum256([]byte("ent-harness/ssf/kill/v1:" + tRegA + ":a.b"))
	if k != "ssf:"+strings.ToLower(hexOf(sum[:])) {
		t.Fatalf("Key = %q, want the pinned derivation", k)
	}
	// Two signatures of one SET (ECDSA signs with a fresh nonce): one signed part, one key.
	s := newSigner(t, tKid)
	claims := claimsOf(time.Now(), "jti-key")
	one, err := Parse(s.sign(t, s.header(), claims))
	if err != nil {
		t.Fatal(err)
	}
	two, err := Parse(s.sign(t, s.header(), claims))
	if err != nil {
		t.Fatal(err)
	}
	if one.signature == two.signature || one.signingInput != two.signingInput || Key(tRegA, one.signingInput) != Key(tRegA, two.signingInput) {
		t.Fatal("two signatures of one SET give two keys")
	}
}

func hexOf(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&0xf])
	}
	return string(out)
}
