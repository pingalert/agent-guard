package runtoken

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// Keys are generated at run time. The only fixed key material is TestKnownAnswer's public key, key id and
// signature (its private key was discarded after signing); no private key is committed.

const (
	tenantT  = "01999999-0000-7000-8000-000000000001"
	agentT   = "01999999-0000-7000-8000-0000000000a1"
	versionT = "01999999-0000-7000-8000-0000000000c1"
	runT     = "01999999-0000-7000-8000-0000000000e1"
	otherT   = "01999999-0000-7000-8000-0000000000a2"
)

var (
	trustDomainT = spiffeid.RequireTrustDomainFromString("example.org")
	nowT         = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	subjectT     = Subject{TenantID: tenantT, AgentID: agentT, AgentVersionID: versionT, RunID: runT}
)

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

type entry struct {
	key      *ecdsa.PrivateKey
	status   string
	notAfter string
}

func ringJSON(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var keys []map[string]string
	for _, e := range entries {
		id, pub, err := EncodePublicKey(&e.key.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]string{"key_id": id, "public_key": pub, "status": e.status}
		if e.notAfter != "" {
			m["not_after"] = e.notAfter
		}
		keys = append(keys, m)
	}
	raw, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func ringOf(t *testing.T, entries ...entry) *Keyring {
	t.Helper()
	ring, err := ParseKeyring(ringJSON(t, entries...))
	if err != nil {
		t.Fatal(err)
	}
	return ring
}

func fixed(at time.Time) func() time.Time { return func() time.Time { return at } }

func issue(t *testing.T, key *ecdsa.PrivateKey, ring *Keyring, sub Subject, exp time.Time) (string, Claims) {
	t.Helper()
	issuer, err := NewIssuer(key, ring, trustDomainT, fixed(nowT))
	if err != nil {
		t.Fatal(err)
	}
	token, claims, err := issuer.Issue(sub, exp)
	if err != nil {
		t.Fatal(err)
	}
	return token, claims
}

// signed builds a token over the given header and claims JSON, signed by key.
func signed(t *testing.T, key *ecdsa.PrivateKey, header, claims string) string {
	t.Helper()
	input := base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString([]byte(claims))
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func headerOf(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	kid, err := KeyID(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return `{"alg":"ES256","kid":"` + kid + `","typ":"agp-run+jwt"}`
}

// claimsOf is a valid claims object issued at nowT for an hour, with the given members replaced
// (a value of "" drops the member; any other value is the raw JSON).
func claimsOf(replace map[string]string) string {
	members := [][2]string{
		{"iss", `"agp-control-api"`}, {"aud", `"agp-gateway"`}, {"sub", `"` + runT + `"`}, {"tid", `"` + tenantT + `"`},
		{"aid", `"` + agentT + `"`}, {"avid", `"` + versionT + `"`}, {"jti", `"01999999-0000-7000-8000-0000000000f1"`},
		{"iat", fmt.Sprint(nowT.Unix())}, {"exp", fmt.Sprint(nowT.Add(time.Hour).Unix())},
		{"cnf", `{"spiffe_id":"spiffe://example.org/tenant/` + tenantT + `/agent/` + agentT + `"}`},
	}
	var parts []string
	for _, m := range members {
		value, ok := replace[m[0]]
		if !ok {
			value = m[1]
		}
		if value != "" {
			parts = append(parts, `"`+m[0]+`":`+value)
		}
	}
	for name, value := range replace {
		known := false
		for _, m := range members {
			known = known || m[0] == name
		}
		if !known {
			parts = append(parts, `"`+name+`":`+value)
		}
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// TestIssueVerifyRoundTrip (F12): an issued token verifies to the same claims, its header is exactly the
// three fixed members, and cnf names the agent's SVID in the issuer's trust domain.
func TestIssueVerifyRoundTrip(t *testing.T) {
	key := newKey(t)
	ring := ringOf(t, entry{key: key, status: KeyActive})
	token, issued := issue(t, key, ring, subjectT, nowT.Add(time.Hour))
	verifier, err := NewVerifier(ring, fixed(nowT.Add(time.Minute)))
	if err != nil {
		t.Fatal(err)
	}
	got, err := verifier.Verify(token)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got != issued {
		t.Fatalf("verified %+v, issued %+v", got, issued)
	}
	if want := "spiffe://example.org/tenant/" + tenantT + "/agent/" + agentT; got.SPIFFEID != want || got.Subject != subjectT {
		t.Fatalf("claims %+v", got)
	}
	if !got.ExpiresAt.Equal(nowT.Add(time.Hour)) || !got.IssuedAt.Equal(nowT) {
		t.Fatalf("iat %v exp %v", got.IssuedAt, got.ExpiresAt)
	}
	rawHeader, _ := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[0])
	if string(rawHeader) != headerOf(t, key) {
		t.Fatalf("header %s", rawHeader)
	}
	if len(token) > MaxBytes {
		t.Fatalf("token is %d bytes", len(token))
	}
}

// TestIssueRefuses (F11): ids that are not UUIDv7s, an expiry not in the future (ErrExpired), one beyond
// MaxLifetime, an issuer whose key is not an active, unexpired key of its keyring or has no trust domain,
// and an issue after the key's not_after passed while the issuer runs (ErrKeyNotActive).
func TestIssueRefuses(t *testing.T) {
	key := newKey(t)
	ring := ringOf(t, entry{key: key, status: KeyActive})
	issuer, err := NewIssuer(key, ring, trustDomainT, fixed(nowT))
	if err != nil {
		t.Fatal(err)
	}
	for name, sub := range map[string]Subject{
		"tenant":  {TenantID: "acme", AgentID: agentT, AgentVersionID: versionT, RunID: runT},
		"agent":   {TenantID: tenantT, AgentID: strings.ToUpper(agentT), AgentVersionID: versionT, RunID: runT},
		"version": {TenantID: tenantT, AgentID: agentT, AgentVersionID: "", RunID: runT},
		"run":     {TenantID: tenantT, AgentID: agentT, AgentVersionID: versionT, RunID: "01999999-0000-4000-8000-0000000000e1"},
	} {
		if _, _, err := issuer.Issue(sub, nowT.Add(time.Hour)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
	for _, exp := range []time.Time{nowT, nowT.Add(-time.Second), nowT.Add(999 * time.Millisecond)} {
		if _, _, err := issuer.Issue(subjectT, exp); !errors.Is(err, ErrExpired) {
			t.Errorf("exp %v: %v, want ErrExpired", exp, err)
		}
	}
	if _, _, err := issuer.Issue(subjectT, nowT.Add(MaxLifetime+time.Second)); !errors.Is(err, ErrInvalid) {
		t.Errorf("beyond MaxLifetime: %v", err)
	}
	if _, c, err := issuer.Issue(subjectT, nowT.Add(MaxLifetime+999*time.Millisecond)); err != nil || !c.ExpiresAt.Equal(nowT.Add(MaxLifetime)) {
		t.Errorf("exp is cut down to the second: %v %v", c.ExpiresAt, err)
	}
	clock := nowT
	expiring, err := NewIssuer(key, ringOf(t, entry{key: key, status: KeyActive, notAfter: nowT.Add(time.Hour).Format(time.RFC3339)}),
		trustDomainT, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = expiring.Issue(subjectT, nowT.Add(time.Hour)); err != nil {
		t.Fatalf("before the key's not_after: %v", err)
	}
	clock = nowT.Add(time.Hour)
	if _, _, err = expiring.Issue(subjectT, clock.Add(time.Hour)); !errors.Is(err, ErrKeyNotActive) {
		t.Fatalf("at the key's not_after: %v, want ErrKeyNotActive", err)
	}
	other := newKey(t)
	for name, build := range map[string]func() (*Issuer, error){
		"key not in the keyring": func() (*Issuer, error) { return NewIssuer(other, ring, trustDomainT, fixed(nowT)) },
		"retired key": func() (*Issuer, error) {
			return NewIssuer(key, ringOf(t, entry{key: key, status: KeyRetired}, entry{key: other, status: KeyActive}), trustDomainT, fixed(nowT))
		},
		"key past not_after": func() (*Issuer, error) {
			return NewIssuer(key, ringOf(t, entry{key: key, status: KeyActive, notAfter: nowT.Format(time.RFC3339)}), trustDomainT, fixed(nowT))
		},
		"no trust domain": func() (*Issuer, error) { return NewIssuer(key, ring, spiffeid.TrustDomain{}, fixed(nowT)) },
		"no key":          func() (*Issuer, error) { return NewIssuer(nil, ring, trustDomainT, fixed(nowT)) },
	} {
		if _, err := build(); err == nil {
			t.Errorf("%s: NewIssuer accepted it", name)
		}
	}
}

// TestVerifyRefusesForgeries (F1, F2, F3, F4, F6, F7): every token that is not exactly an issued one is ErrInvalid, never
// ErrExpired and never accepted; cases marked signed carry a valid signature of the keyring's key, so
// only the rule they break refuses them.
func TestVerifyRefusesForgeries(t *testing.T) {
	key, stranger := newKey(t), newKey(t)
	ring := ringOf(t, entry{key: key, status: KeyActive})
	verifier, err := NewVerifier(ring, fixed(nowT.Add(time.Minute)))
	if err != nil {
		t.Fatal(err)
	}
	good, _ := issue(t, key, ring, subjectT, nowT.Add(time.Hour))
	parts := strings.Split(good, ".")
	header := headerOf(t, key)
	kid, _ := KeyID(&key.PublicKey)
	enc := base64.RawURLEncoding.EncodeToString
	tampered, _ := base64.RawURLEncoding.DecodeString(parts[1])
	cases := map[string]string{
		"empty":                    "",
		"two segments":             parts[0] + "." + parts[1],
		"four segments":            good + "." + parts[2],
		"oversize":                 good + strings.Repeat("A", MaxBytes),
		"padding":                  parts[0] + "." + parts[1] + "." + parts[2] + "=",
		"short signature":          parts[0] + "." + parts[1] + "." + enc(make([]byte, 63)),
		"long signature":           parts[0] + "." + parts[1] + "." + enc(make([]byte, 65)),
		"zero signature":           parts[0] + "." + parts[1] + "." + enc(make([]byte, 64)),
		"tampered claims":          parts[0] + "." + enc([]byte(strings.Replace(string(tampered), runT, otherT, 1))) + "." + parts[2],
		"alg none":                 enc([]byte(`{"alg":"none","kid":"`+kid+`","typ":"agp-run+jwt"}`)) + "." + parts[1] + ".",
		"stranger's key, our kid":  signed(t, stranger, header, claimsOf(nil)),
		"stranger's key and kid":   signed(t, stranger, headerOf(t, stranger), claimsOf(nil)),
		"signed alg HS256":         signed(t, key, `{"alg":"HS256","kid":"`+kid+`","typ":"agp-run+jwt"}`, claimsOf(nil)),
		"signed typ JWT":           signed(t, key, `{"alg":"ES256","kid":"`+kid+`","typ":"JWT"}`, claimsOf(nil)),
		"signed header crit":       signed(t, key, `{"alg":"ES256","kid":"`+kid+`","typ":"agp-run+jwt","crit":["exp"]}`, claimsOf(nil)),
		"signed header repeated":   signed(t, key, `{"alg":"ES256","alg":"ES256","kid":"`+kid+`","typ":"agp-run+jwt"}`, claimsOf(nil)),
		"signed header no typ":     signed(t, key, `{"alg":"ES256","kid":"`+kid+`"}`, claimsOf(nil)),
		"signed iss":               signed(t, key, header, claimsOf(map[string]string{"iss": `"someone-else"`})),
		"signed aud array":         signed(t, key, header, claimsOf(map[string]string{"aud": `["agp-gateway"]`})),
		"signed aud":               signed(t, key, header, claimsOf(map[string]string{"aud": `"tool-gw"`})),
		"signed no jti":            signed(t, key, header, claimsOf(map[string]string{"jti": ""})),
		"signed no cnf":            signed(t, key, header, claimsOf(map[string]string{"cnf": ""})),
		"signed extra nbf":         signed(t, key, header, claimsOf(map[string]string{"nbf": fmt.Sprint(nowT.Unix())})),
		"signed null avid":         signed(t, key, header, claimsOf(map[string]string{"avid": "null"})),
		"signed repeated sub":      signed(t, key, header, strings.Replace(claimsOf(nil), `"sub":`, `"sub":"`+otherT+`","sub":`, 1)),
		"signed trailing data":     signed(t, key, header, claimsOf(nil)+" {}"),
		"signed float iat":         signed(t, key, header, claimsOf(map[string]string{"iat": fmt.Sprintf("%d.0", nowT.Unix())})),
		"signed exponent exp":      signed(t, key, header, claimsOf(map[string]string{"exp": "1.8e9"})),
		"signed string exp":        signed(t, key, header, claimsOf(map[string]string{"exp": `"` + fmt.Sprint(nowT.Add(time.Hour).Unix()) + `"`})),
		"signed sub not UUIDv7":    signed(t, key, header, claimsOf(map[string]string{"sub": `"run-1"`})),
		"signed jti not UUIDv7":    signed(t, key, header, claimsOf(map[string]string{"jti": `"1"`})),
		"signed cnf other agent":   signed(t, key, header, claimsOf(map[string]string{"cnf": `{"spiffe_id":"spiffe://example.org/tenant/` + tenantT + `/agent/` + otherT + `"}`})),
		"signed cnf not agent":     signed(t, key, header, claimsOf(map[string]string{"cnf": `{"spiffe_id":"spiffe://example.org/ns/x/sa/y"}`})),
		"signed cnf extra member":  signed(t, key, header, claimsOf(map[string]string{"cnf": `{"spiffe_id":"spiffe://example.org/tenant/` + tenantT + `/agent/` + agentT + `","jkt":"x"}`})),
		"signed cnf string":        signed(t, key, header, claimsOf(map[string]string{"cnf": `"spiffe://example.org/tenant/` + tenantT + `/agent/` + agentT + `"`})),
		"signed lifetime too long": signed(t, key, header, claimsOf(map[string]string{"exp": fmt.Sprint(nowT.Add(MaxLifetime + time.Second).Unix())})),
		"signed exp at iat":        signed(t, key, header, claimsOf(map[string]string{"exp": fmt.Sprint(nowT.Unix())})),
		"signed iat in the future": signed(t, key, header, claimsOf(map[string]string{"iat": fmt.Sprint(nowT.Add(time.Minute + ClockSkew + time.Second).Unix()), "exp": fmt.Sprint(nowT.Add(2 * time.Hour).Unix())})),
	}
	if _, err := verifier.Verify(signed(t, key, header, claimsOf(nil))); err != nil {
		t.Fatalf("control: a well-formed token signed by the keyring's key: %v", err)
	}
	for name, token := range cases {
		if _, err := verifier.Verify(token); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
}

// TestVerifyExpiry (F5): an authentic token verifies until exp + ClockSkew and is ErrExpired from then on;
// a forged expired token is ErrInvalid, so expired never tells a forger anything.
func TestVerifyExpiry(t *testing.T) {
	key := newKey(t)
	ring := ringOf(t, entry{key: key, status: KeyActive})
	token, _ := issue(t, key, ring, subjectT, nowT.Add(time.Hour))
	at := func(now time.Time) error {
		v, err := NewVerifier(ring, fixed(now))
		if err != nil {
			t.Fatal(err)
		}
		_, err = v.Verify(token)
		return err
	}
	if err := at(nowT.Add(time.Hour + ClockSkew - time.Second)); err != nil {
		t.Fatalf("within the skew: %v", err)
	}
	if err := at(nowT.Add(time.Hour + ClockSkew)); !errors.Is(err, ErrExpired) || Reason(err) != "expired" {
		t.Fatalf("at exp + skew: %v", err)
	}
	if err := at(nowT.Add(-ClockSkew)); err != nil {
		t.Fatalf("issued within the skew ahead of the verifier's clock: %v", err)
	}
	forged := signed(t, newKey(t), headerOf(t, key), claimsOf(nil))
	v, _ := NewVerifier(ring, fixed(nowT.Add(48*time.Hour)))
	if _, err := v.Verify(forged); !errors.Is(err, ErrInvalid) || Reason(err) != "invalid" {
		t.Fatalf("forged and expired: %v", err)
	}
}

// TestKeyringRotation (F8): a token of a retired key still verifies; a key left out of the keyring, or
// one whose not_after is before the token's iat, verifies nothing.
func TestKeyringRotation(t *testing.T) {
	old, next := newKey(t), newKey(t)
	token, _ := issue(t, old, ringOf(t, entry{key: old, status: KeyActive}), subjectT, nowT.Add(time.Hour))
	for name, tc := range map[string]struct {
		ring *Keyring
		ok   bool
	}{
		"retired":              {ringOf(t, entry{key: next, status: KeyActive}, entry{key: old, status: KeyRetired}), true},
		"not_after after iat":  {ringOf(t, entry{key: next, status: KeyActive}, entry{key: old, status: KeyRetired, notAfter: nowT.Add(time.Second).Format(time.RFC3339)}), true},
		"not_after before iat": {ringOf(t, entry{key: next, status: KeyActive}, entry{key: old, status: KeyRetired, notAfter: nowT.Add(-time.Second).Format(time.RFC3339)}), false},
		"removed":              {ringOf(t, entry{key: next, status: KeyActive}), false},
	} {
		v, err := NewVerifier(tc.ring, fixed(nowT.Add(time.Minute)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.Verify(token); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestParseKeyring (F9, F37): the keyring is parsed strictly, and a valid one is accepted with its members
// in any order, as is one of exactly MaxKeys keys.
func TestParseKeyring(t *testing.T) {
	key, other := newKey(t), newKey(t)
	id, pub, _ := EncodePublicKey(&key.PublicKey)
	otherID, _, _ := EncodePublicKey(&other.PublicKey)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p384DER, _ := x509.MarshalPKIXPublicKey(&p384.PublicKey)
	p384Sum := sha256.Sum256(p384DER)
	p384ID := "es256:" + hex.EncodeToString(p384Sum[:16]) // the key id KeyID would give it, were it P-256
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	edDER, _ := x509.MarshalPKIXPublicKey(edPub)
	one := func(members string) string { return `{"keys":[{` + members + `}]}` }
	valid := `"key_id":"` + id + `","public_key":"` + pub + `","status":"active"`
	many := make([]string, MaxKeys+1)
	for i := range many {
		k := newKey(t)
		kid, kpub, _ := EncodePublicKey(&k.PublicKey)
		many[i] = `{"key_id":"` + kid + `","public_key":"` + kpub + `","status":"active"}`
	}
	for name, raw := range map[string]string{
		"not an object":      `[]`,
		"no keys":            `{}`,
		"keys null":          `{"keys":null}`,
		"keys not an array":  `{"keys":{}}`,
		"empty":              `{"keys":[]}`,
		"too many":           `{"keys":[` + strings.Join(many, ",") + `]}`,
		"unknown top member": `{"keys":[{` + valid + `}],"v":1}`,
		"repeated keys":      `{"keys":[{` + valid + `}],"keys":[{` + valid + `}]}`,
		"trailing data":      one(valid) + `{}`,
		"duplicate key id":   `{"keys":[{` + valid + `},{` + valid + `}]}`,
		"key id of another":  one(`"key_id":"` + otherID + `","public_key":"` + pub + `","status":"active"`),
		"key id form":        one(`"key_id":"` + strings.TrimPrefix(id, "es256:") + `","public_key":"` + pub + `","status":"active"`),
		"P-384":              one(`"key_id":"` + p384ID + `","public_key":"` + base64.StdEncoding.EncodeToString(p384DER) + `","status":"active"`),
		"Ed25519":            one(`"key_id":"es256:00000000000000000000000000000000","public_key":"` + base64.StdEncoding.EncodeToString(edDER) + `","status":"active"`),
		"base64url":          one(`"key_id":"` + id + `","public_key":"` + strings.NewReplacer("+", "-", "/", "_").Replace(pub) + `x","status":"active"`),
		"status":             one(`"key_id":"` + id + `","public_key":"` + pub + `","status":"revoked"`),
		"no active key":      one(`"key_id":"` + id + `","public_key":"` + pub + `","status":"retired"`),
		"not_after":          one(valid + `,"not_after":"tomorrow"`),
		"not_after null":     one(valid + `,"not_after":null`),
		"unknown member":     one(valid + `,"tenant_id":"` + tenantT + `"`),
		"missing status":     one(`"key_id":"` + id + `","public_key":"` + pub + `"`),
		"repeated member":    one(valid + `,"status":"active"`),
	} {
		if _, err := ParseKeyring([]byte(raw)); !errors.Is(err, ErrKeyring) {
			t.Errorf("%s: %v, want ErrKeyring", name, err)
		}
	}
	if _, err := ParseKeyring([]byte(`{"keys":[` + strings.Join(many[:MaxKeys], ",") + `]}`)); err != nil {
		t.Fatalf("a keyring of exactly MaxKeys keys: %v", err)
	}
	sorted := `{"keys":[{"key_id":"` + id + `","not_after":"2027-01-01T00:00:00Z","public_key":"` + pub + `","status":"active"}]}`
	ring, err := ParseKeyring([]byte(" \n" + sorted + "\n"))
	if err != nil {
		t.Fatalf("valid keyring: %v", err)
	}
	if err = ring.RequireActive(&key.PublicKey, nowT); err != nil {
		t.Fatalf("RequireActive: %v", err)
	}
	if err = ring.RequireActive(&key.PublicKey, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)); !errors.Is(err, ErrKeyNotActive) {
		t.Fatalf("RequireActive at not_after: %v", err)
	}
	if err = ring.RequireActive(&other.PublicKey, nowT); !errors.Is(err, ErrKeyNotActive) {
		t.Fatalf("RequireActive of another key: %v", err)
	}
}

// TestParsePrivateKeyPEM (F10): only one PEM "PRIVATE KEY" block (PKCS #8) of an ECDSA P-256 key.
func TestParsePrivateKeyPEM(t *testing.T) {
	key := newKey(t)
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(key)
	sec1, _ := x509.MarshalECPrivateKey(key)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p384DER, _ := x509.MarshalPKCS8PrivateKey(p384)
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	edDER, _ := x509.MarshalPKCS8PrivateKey(edKey)
	block := func(kind string, der []byte, headers map[string]string) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Headers: headers, Bytes: der}))
	}
	good := block("PRIVATE KEY", pkcs8, nil)
	parsed, err := ParsePrivateKeyPEM([]byte("\n" + good + "\n"))
	if err != nil || !parsed.Equal(key) {
		t.Fatalf("PKCS #8 P-256: %v", err)
	}
	for name, raw := range map[string]string{
		"empty":         "",
		"SEC1":          block("EC PRIVATE KEY", sec1, nil),
		"P-384":         block("PRIVATE KEY", p384DER, nil),
		"Ed25519":       block("PRIVATE KEY", edDER, nil),
		"two blocks":    good + good,
		"leading text":  "key:\n" + good,
		"trailing text": good + "x",
		"headers":       block("PRIVATE KEY", pkcs8, map[string]string{"Proc-Type": "4,ENCRYPTED"}),
		"public key":    block("PUBLIC KEY", pkcs8, nil),
	} {
		if _, err := ParsePrivateKeyPEM([]byte(raw)); !errors.Is(err, ErrKey) {
			t.Errorf("%s: %v, want ErrKey", name, err)
		}
	}
}

// TestKnownAnswer (F36): a token made by openssl, not by Issue, verifies to exactly its claims, so the
// signing input, the base64url form, the r || s layout and KeyID follow RFC 7515/7518 and the operator
// recipe (`openssl pkey -pubout -outform DER | base64`; the first 32 hex digits of its SHA-256), not only
// this package's own Issue. The fixed material is a public key, its key id and a signature: the P-256 key
// was made once with `openssl genpkey`, the fixed header and claims below were signed with `openssl dgst
// -sha256 -sign` (the DER signature converted to r || s), and the private key was then discarded. The
// token is assembled here at run time, so no token-shaped literal is in source.
func TestKnownAnswer(t *testing.T) {
	const (
		spkiK = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEl+kSEQl47i/XGKqwVA4kktivZg5cj7n7WY3MaOiT1Xa73jce36KJElKbNJc4uBV5o1nPDwAn4FFO4Qr/gSQWeA=="
		kidK  = "es256:ab731006ae43d7a1d84389582682ad44"
		sigK  = "4d0e2b89210872997b26080d9cebf698f1f35ab3f0d525b5fdcc00bb00938e91588e1c693c030493b164678acfdb07caec94c85668776d422b30270fe30b095b" // r || s
		jtiK  = "01999999-0000-7000-8000-0000000000f1"
	)
	header := `{"alg":"ES256","kid":"` + kidK + `","typ":"agp-run+jwt"}`
	claims := `{"iss":"agp-control-api","aud":"agp-gateway","sub":"` + runT + `","tid":"` + tenantT + `","aid":"` + agentT +
		`","avid":"` + versionT + `","jti":"` + jtiK + `","iat":1795953600,"exp":1795957200,` +
		`"cnf":{"spiffe_id":"spiffe://example.org/tenant/` + tenantT + `/agent/` + agentT + `"}}`
	der, err := base64.StdEncoding.DecodeString(spkiK)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("public key %T", parsed)
	}
	if id, err := KeyID(pub); err != nil || id != kidK {
		t.Fatalf("KeyID = %q %v, want the openssl key id %q", id, err, kidK)
	}
	if id, encoded, err := EncodePublicKey(pub); err != nil || id != kidK || encoded != spkiK {
		t.Fatalf("EncodePublicKey = %q %q %v", id, encoded, err)
	}
	ring, err := ParseKeyring([]byte(`{"keys":[{"key_id":"` + kidK + `","public_key":"` + spkiK + `","status":"active"}]}`))
	if err != nil {
		t.Fatalf("ParseKeyring: %v", err)
	}
	sig, err := hex.DecodeString(sigK)
	if err != nil || len(sig) != 64 {
		t.Fatalf("signature: %d bytes %v", len(sig), err)
	}
	segments := [][]byte{[]byte(header), []byte(claims), sig}
	assemble := func(segs [][]byte) string {
		enc := base64.RawURLEncoding.EncodeToString
		return enc(segs[0]) + "." + enc(segs[1]) + "." + enc(segs[2])
	}
	verifier, err := NewVerifier(ring, fixed(nowT.Add(30*time.Minute)))
	if err != nil {
		t.Fatal(err)
	}
	want := Claims{Subject: subjectT, SPIFFEID: "spiffe://example.org/tenant/" + tenantT + "/agent/" + agentT, ID: jtiK,
		IssuedAt: nowT, ExpiresAt: nowT.Add(time.Hour), KeyID: kidK}
	if got, err := verifier.Verify(assemble(segments)); err != nil || got != want {
		t.Fatalf("Verify = %+v %v, want %+v", got, err, want)
	}
	for i, name := range []string{"header", "claims", "signature"} {
		changed := make([][]byte, len(segments))
		for j, seg := range segments {
			changed[j] = append([]byte(nil), seg...)
		}
		changed[i][len(changed[i])/2] ^= 0x01
		if _, err := verifier.Verify(assemble(changed)); !errors.Is(err, ErrInvalid) {
			t.Errorf("one byte of the %s changed: %v, want ErrInvalid", name, err)
		}
	}
}
