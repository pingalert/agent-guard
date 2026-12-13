package policyversion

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
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var updateVector = flag.Bool("update-vector", false, "rewrite testdata/vector.json with a signature by a new key that is generated in memory and never stored")

const vectorFile = "testdata/vector.json"

// vector is the committed test vector of the signature contract. It holds a public key and a
// signature, never a private key: -update-vector signs with a key that exists only for the
// duration of that test run.
type vector struct {
	Comment          string          `json:"comment"`
	TenantID         string          `json:"tenant_id"`
	Version          int             `json:"version"`
	TemplateID       string          `json:"template_id"`
	TemplateDigest   string          `json:"template_digest"`
	Overlay          json.RawMessage `json:"overlay"`
	OverlayCanonical string          `json:"overlay_canonical"`
	OverlayDigest    string          `json:"overlay_digest"`
	ContentDigest    string          `json:"content_digest"`
	PublishedAt      string          `json:"published_at"`
	CanonicalMessage string          `json:"canonical_message"`
	MessageSHA256    string          `json:"message_sha256"`
	PublicKeyPEM     string          `json:"public_key_pem"`
	KeyID            string          `json:"key_id"`
	Signature        string          `json:"signature"`
}

// vectorOverlay is deliberately not canonical: unsorted keys, spacing, an escaped character.
const vectorOverlay = `{
  "deny_capabilities": ["crm.export"],
  "capabilities": [
    {"max_risk": "medium", "capability": "kb.search", "principal_types": ["agent", "user"]},
    {"capability": "billing.lookup", "principal_types": ["agent"], "max_risk": "low", "environments": ["local", "staging"]}
  ],
  "pre_approvals": [{"agent_id": "018f6b2a-7c3e-7a11-8b4d-000000000001", "capability": "billing.lookup", "max_per_day": 20}],
  "deny_agent_capabilities": [{"capability": "kb.search", "agent_id": "018f6b2a-7c3e-7a11-8b4d-000000000009"}]
}`

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func publicPEM(t *testing.T, pub any) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func sample() Signed {
	return Signed{
		TenantID: "018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d", Version: 7, TemplateID: "tool-access",
		TemplateDigest: "sha256:" + strings.Repeat("1a", 32), OverlayDigest: "sha256:" + strings.Repeat("2b", 32),
		PublishedAt: time.Date(2026, 10, 11, 9, 30, 0, 123456000, time.UTC),
	}
}

func TestVector(t *testing.T) {
	if *updateVector {
		writeVector(t)
	}
	raw, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err = json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	canonical, err := CanonicalJSON(v.Overlay)
	if err != nil || string(canonical) != v.OverlayCanonical {
		t.Fatalf("CanonicalJSON(overlay) = %s, %v; want %s", canonical, err, v.OverlayCanonical)
	}
	if digest, err := OverlayDigest(v.Overlay); err != nil || digest != v.OverlayDigest {
		t.Fatalf("OverlayDigest = %s, %v; want %s", digest, err, v.OverlayDigest)
	}
	// What a verifier does with the jsonb text it reads back: the digest does not depend on
	// key order or spacing.
	if digest, err := OverlayDigest([]byte(v.OverlayCanonical)); err != nil || digest != v.OverlayDigest {
		t.Fatalf("OverlayDigest(canonical) = %s, %v", digest, err)
	}
	if digest, err := ContentDigest(v.TemplateID, v.TemplateDigest, v.OverlayDigest); err != nil || digest != v.ContentDigest {
		t.Fatalf("ContentDigest = %s, %v; want %s", digest, err, v.ContentDigest)
	}
	at, err := time.Parse(TimeLayout, v.PublishedAt)
	if err != nil {
		t.Fatal(err)
	}
	signed := Signed{TenantID: v.TenantID, Version: v.Version, TemplateID: v.TemplateID, TemplateDigest: v.TemplateDigest,
		OverlayDigest: v.OverlayDigest, PublishedAt: at}
	message, err := signed.Canonical()
	if err != nil || string(message) != v.CanonicalMessage {
		t.Fatalf("Canonical = %q, %v; want %q", message, err, v.CanonicalMessage)
	}
	if sum := sha256.Sum256(message); hex.EncodeToString(sum[:]) != v.MessageSHA256 {
		t.Fatalf("message digest %x, want %s", sum, v.MessageSHA256)
	}
	keys, err := ParsePublicKeysPEM([]byte(v.PublicKeyPEM))
	if err != nil || len(keys) != 1 {
		t.Fatalf("ParsePublicKeysPEM: %v", err)
	}
	if id, err := KeyID(keys[0]); err != nil || id != v.KeyID {
		t.Fatalf("KeyID = %s, %v; want %s", id, err, v.KeyID)
	}
	verifier, err := NewVerifier(keys...)
	if err != nil {
		t.Fatal(err)
	}
	if err = verifier.Verify(signed, v.KeyID, v.Signature); err != nil {
		t.Fatalf("the vector's signature does not verify: %v", err)
	}
	// Independent of this package's Verify: plain crypto/ecdsa over SHA-256 of the message.
	der, err := base64.StdEncoding.DecodeString(v.Signature)
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256([]byte(v.CanonicalMessage)); !ecdsa.VerifyASN1(keys[0], sum[:], der) {
		t.Fatal("ecdsa.VerifyASN1 over the vector's message fails")
	}
}

func writeVector(t *testing.T) {
	t.Helper()
	key := newKey(t)
	signer, err := NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := CanonicalJSON([]byte(vectorOverlay))
	if err != nil {
		t.Fatal(err)
	}
	s := sample()
	s.TemplateDigest = SourceDigest([]byte("package templates.example\n"))
	if s.OverlayDigest, err = OverlayDigest([]byte(vectorOverlay)); err != nil {
		t.Fatal(err)
	}
	content, err := ContentDigest(s.TemplateID, s.TemplateDigest, s.OverlayDigest)
	if err != nil {
		t.Fatal(err)
	}
	message, err := s.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	signature, err := signer.Sign(s)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(message)
	v := vector{
		Comment:  "Signature contract of a policy version (internal/shared/contracts/policyversion). The key pair was generated in memory by `go test -run TestVector -update-vector`; only its public half is here.",
		TenantID: s.TenantID, Version: s.Version, TemplateID: s.TemplateID, TemplateDigest: s.TemplateDigest,
		Overlay: json.RawMessage(vectorOverlay), OverlayCanonical: string(canonical), OverlayDigest: s.OverlayDigest, ContentDigest: content,
		PublishedAt: s.PublishedAt.Format(TimeLayout), CanonicalMessage: string(message), MessageSHA256: hex.EncodeToString(sum[:]),
		PublicKeyPEM: string(publicPEM(t, &key.PublicKey)), KeyID: signer.KeyID(), Signature: signature,
	}
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(filepath.Dir(vectorFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(vectorFile, append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCanonicalMessageIsExact(t *testing.T) {
	message, err := sample().Canonical()
	if err != nil {
		t.Fatal(err)
	}
	want := "ent-harness/policy-version/v1\n" +
		"tenant_id=018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d\n" +
		"version=7\n" +
		"template_id=tool-access\n" +
		"template_digest=sha256:" + strings.Repeat("1a", 32) + "\n" +
		"overlay_digest=sha256:" + strings.Repeat("2b", 32) + "\n" +
		"published_at=2026-10-11T09:30:00.123456Z\n"
	if string(message) != want {
		t.Fatalf("canonical message\n%q\nwant\n%q", message, want)
	}
	// A time in another zone is the same instant and signs the same bytes.
	shifted := sample()
	shifted.PublishedAt = shifted.PublishedAt.In(time.FixedZone("x", 5*3600+1800))
	if again, err := shifted.Canonical(); err != nil || string(again) != want {
		t.Fatalf("the same instant in another zone: %q, %v", again, err)
	}
}

func TestCanonicalRefusesMalformedFields(t *testing.T) {
	for name, mutate := range map[string]func(*Signed){
		"tenant not a uuid":         func(s *Signed) { s.TenantID = "tenant-a" },
		"tenant upper case":         func(s *Signed) { s.TenantID = strings.ToUpper(s.TenantID) },
		"tenant with a newline":     func(s *Signed) { s.TenantID += "\nversion=1" },
		"version zero":              func(s *Signed) { s.Version = 0 },
		"version negative":          func(s *Signed) { s.Version = -1 },
		"version too large":         func(s *Signed) { s.Version = MaxVersion + 1 },
		"template id empty":         func(s *Signed) { s.TemplateID = "" },
		"template id with newline":  func(s *Signed) { s.TemplateID = "tool-access\ntemplate_digest=x" },
		"template digest no prefix": func(s *Signed) { s.TemplateDigest = strings.Repeat("1a", 32) },
		"template digest upper":     func(s *Signed) { s.TemplateDigest = "sha256:" + strings.Repeat("1A", 32) },
		"overlay digest short":      func(s *Signed) { s.OverlayDigest = "sha256:abcd" },
		"published at zero":         func(s *Signed) { s.PublishedAt = time.Time{} },
		"published at nanoseconds":  func(s *Signed) { s.PublishedAt = s.PublishedAt.Add(time.Nanosecond) },
	} {
		s := sample()
		mutate(&s)
		if message, err := s.Canonical(); !errors.Is(err, ErrInvalid) || message != nil {
			t.Errorf("%s: %q, %v; want ErrInvalid", name, message, err)
		}
	}
}

func TestSignVerifyAndEveryAlteredField(t *testing.T) {
	key := newKey(t)
	signer, err := NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVerifier(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	s := sample()
	signature, err := signer.Sign(s)
	if err != nil {
		t.Fatal(err)
	}
	if err = verifier.Verify(s, signer.KeyID(), signature); err != nil {
		t.Fatalf("a fresh signature does not verify: %v", err)
	}
	if ids := verifier.KeyIDs(); len(ids) != 1 || ids[0] != signer.KeyID() || !ValidKeyID(ids[0]) {
		t.Fatalf("key ids %v, signer %s", ids, signer.KeyID())
	}
	for name, mutate := range map[string]func(*Signed){
		"tenant":          func(s *Signed) { s.TenantID = "018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4e" },
		"version":         func(s *Signed) { s.Version++ },
		"template id":     func(s *Signed) { s.TemplateID = "tool-access2" },
		"template digest": func(s *Signed) { s.TemplateDigest = "sha256:" + strings.Repeat("1b", 32) },
		"overlay digest":  func(s *Signed) { s.OverlayDigest = "sha256:" + strings.Repeat("2c", 32) },
		"published at":    func(s *Signed) { s.PublishedAt = s.PublishedAt.Add(time.Microsecond) },
	} {
		altered := s
		mutate(&altered)
		if err := verifier.Verify(altered, signer.KeyID(), signature); !errors.Is(err, ErrBadSignature) {
			t.Errorf("altered %s: %v, want ErrBadSignature", name, err)
		}
	}
	// A signature by another key, a key the verifier does not know, and damaged signatures.
	other := newKey(t)
	otherSigner, _ := NewSigner(other)
	otherSignature, _ := otherSigner.Sign(s)
	if err := verifier.Verify(s, signer.KeyID(), otherSignature); !errors.Is(err, ErrBadSignature) {
		t.Errorf("another key's signature under the trusted key id: %v", err)
	}
	if err := verifier.Verify(s, otherSigner.KeyID(), otherSignature); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("an untrusted key id: %v, want ErrUnknownKey", err)
	}
	for name, bad := range map[string]string{"empty": "", "not base64": "!!!!", "url alphabet": strings.ReplaceAll(strings.ReplaceAll(signature, "+", "-"), "/", "_") + "-",
		"truncated": signature[:len(signature)-8], "padded with space": signature + " ", "too long": strings.Repeat("A", maxSignatureBytes+4)} {
		if err := verifier.Verify(s, signer.KeyID(), bad); !errors.Is(err, ErrBadSignature) {
			t.Errorf("signature %s: %v, want ErrBadSignature", name, err)
		}
	}
	if err := verifier.Verify(s, "not-a-key-id", signature); !errors.Is(err, ErrInvalid) {
		t.Errorf("malformed key id: %v, want ErrInvalid", err)
	}
	var none *Verifier
	if err := none.Verify(s, signer.KeyID(), signature); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("nil verifier: %v, want ErrUnknownKey", err)
	}
	// Two signatures of the same fields differ (ECDSA is randomised) and both verify.
	again, _ := signer.Sign(s)
	if again == signature {
		t.Error("two signatures are byte-identical")
	}
	if err := verifier.Verify(s, signer.KeyID(), again); err != nil {
		t.Errorf("second signature: %v", err)
	}
}

func TestKeysMustBeP256(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewSigner(p384); !errors.Is(err, ErrInvalid) {
		t.Errorf("P-384 signer: %v", err)
	}
	if _, err := NewSigner(nil); !errors.Is(err, ErrInvalid) {
		t.Errorf("nil signer key: %v", err)
	}
	if _, err := NewVerifier(&p384.PublicKey); !errors.Is(err, ErrInvalid) {
		t.Errorf("P-384 verifier: %v", err)
	}
	if _, err := NewVerifier(); !errors.Is(err, ErrInvalid) {
		t.Errorf("empty verifier: %v", err)
	}
	if _, err := ParsePublicKeysPEM(publicPEM(t, &p384.PublicKey)); !errors.Is(err, ErrInvalid) {
		t.Errorf("P-384 public PEM: %v", err)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePublicKeysPEM(publicPEM(t, edPub)); !errors.Is(err, ErrInvalid) {
		t.Errorf("Ed25519 public PEM: %v", err)
	}
}

func TestParseKeys(t *testing.T) {
	key := newKey(t)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	sec1, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	// The PEM type is assembled so that no private-key header appears in this source file.
	private := func(kind string, der []byte) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: kind + "PRIVATE " + "KEY", Bytes: der})
	}
	for name, raw := range map[string][]byte{"PKCS#8": private("", pkcs8), "SEC 1": private("EC ", sec1)} {
		parsed, err := ParsePrivateKeyPEM(raw)
		if err != nil || !parsed.Equal(key) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, raw := range map[string][]byte{
		"empty": nil, "not PEM": []byte("not a key"), "two blocks": append(private("", pkcs8), private("", pkcs8)...),
		"trailing text": append(private("", pkcs8), []byte("x")...), "a public key": publicPEM(t, &key.PublicKey),
		"wrong DER": private("", []byte{1, 2, 3}), "too large": []byte(strings.Repeat("a", maxKeyFileBytes+1)),
	} {
		if parsed, err := ParsePrivateKeyPEM(raw); !errors.Is(err, ErrInvalid) || parsed != nil {
			t.Errorf("private %s: %v", name, err)
		}
	}
	second := newKey(t)
	both := append(publicPEM(t, &key.PublicKey), publicPEM(t, &second.PublicKey)...)
	keys, err := ParsePublicKeysPEM(both)
	if err != nil || len(keys) != 2 || !keys[0].Equal(&key.PublicKey) || !keys[1].Equal(&second.PublicKey) {
		t.Fatalf("two public keys: %d, %v", len(keys), err)
	}
	var nine []byte
	for range maxPublicKeys + 1 {
		nine = append(nine, publicPEM(t, &key.PublicKey)...)
	}
	for name, raw := range map[string][]byte{"empty": nil, "blank": []byte(" \n"), "not PEM": []byte("x"), "a private key": private("", pkcs8),
		"trailing text": append(publicPEM(t, &key.PublicKey), []byte("x")...), "nine keys": nine} {
		if parsed, err := ParsePublicKeysPEM(raw); !errors.Is(err, ErrInvalid) || parsed != nil {
			t.Errorf("public %s: %v", name, err)
		}
	}
	a, _ := KeyID(&key.PublicKey)
	b, _ := KeyID(&second.PublicKey)
	if a == b || !ValidKeyID(a) || !ValidKeyID(b) {
		t.Errorf("key ids %s %s", a, b)
	}
}

func TestCanonicalJSON(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"keys sorted, spaces dropped", `{ "b" : 1, "a" : [ true , false , null ] }`, `{"a":[true,false,null],"b":1}`},
		{"nested objects sorted", `{"z":{"y":1,"x":2},"a":{"c":3,"b":4}}`, `{"a":{"b":4,"c":3},"z":{"x":2,"y":1}}`},
		{"array order kept", `["b","a","c"]`, `["b","a","c"]`},
		{"html characters stay literal", `{"k":"<a&b>"}`, `{"k":"<a&b>"}`},
		{"escapes normalised", `{"k":"aé\n\t\"\\\/"}`, "{\"k\":\"aé\\n\\t\\\"\\\\/\"}"},
		{"keys sorted by bytes", `{"b":1,"B":2,"a":3,"é":4}`, `{"B":2,"a":3,"b":1,"é":4}`},
		{"negative and zero integers", `[-12,0,7]`, `[-12,0,7]`},
		{"empty containers", `{"a":{},"b":[]}`, `{"a":{},"b":[]}`},
		{"a scalar", `"x"`, `"x"`},
	} {
		got, err := CanonicalJSON([]byte(tc.in))
		if err != nil || string(got) != tc.want {
			t.Errorf("%s: %s, %v; want %s", tc.name, got, err, tc.want)
			continue
		}
		// Canonical is a fixed point.
		if again, err := CanonicalJSON(got); err != nil || string(again) != tc.want {
			t.Errorf("%s: not a fixed point: %s, %v", tc.name, again, err)
		}
	}
	deep := strings.Repeat("[", maxDepth+1) + strings.Repeat("]", maxDepth+1)
	for name, in := range map[string]string{
		"empty": "", "not json": "{", "trailing data": `{} {}`, "duplicate key": `{"a":1,"a":2}`, "nested duplicate": `{"a":{"b":1,"b":1}}`,
		"fraction": `{"a":1.0}`, "exponent": `{"a":1e3}`, "negative zero": `[-0]`, "too many digits": `[1234567890123456789]`,
		"nul in a string": `{"a":"x\u0000y"}`, "nul in a key": `{"a\u0000":1}`, "too deep": deep,
		"invalid utf-8": "{\"a\":\"\xff\"}", "too large": `"` + strings.Repeat("a", MaxCanonicalBytes) + `"`,
	} {
		if got, err := CanonicalJSON([]byte(in)); !errors.Is(err, ErrInvalid) || got != nil {
			t.Errorf("%s: %s, %v; want ErrInvalid", name, got, err)
		}
	}
	if _, err := CanonicalJSON([]byte(strings.Repeat("[", maxDepth) + strings.Repeat("]", maxDepth))); err != nil {
		t.Errorf("depth %d is allowed: %v", maxDepth, err)
	}
}

func TestDigests(t *testing.T) {
	a, err := OverlayDigest([]byte(`{"capabilities":[],"deny_capabilities":["crm.export"]}`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := OverlayDigest([]byte("{\n \"deny_capabilities\": [\"crm.export\"],\n \"capabilities\": []\n}"))
	if err != nil || a != b || !ValidDigest(a) {
		t.Fatalf("the same overlay in another byte form: %s %s %v", a, b, err)
	}
	c, _ := OverlayDigest([]byte(`{"capabilities":[],"deny_capabilities":["crm.exports"]}`))
	if a == c {
		t.Fatal("different overlays, one digest")
	}
	if _, err := OverlayDigest([]byte(`{"a":1.5}`)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("an overlay with a fraction: %v", err)
	}
	template := SourceDigest([]byte("package x\n"))
	content, err := ContentDigest("tool-access", template, a)
	if err != nil || !ValidDigest(content) {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("ent-harness/policy-content/v1\ntool-access\n" + template + "\n" + a + "\n"))
	if content != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatalf("content digest %s", content)
	}
	for name, args := range map[string][3]string{"template id": {"Tool", template, a}, "template digest": {"tool-access", "x", a}, "overlay digest": {"tool-access", template, "x"}} {
		if _, err := ContentDigest(args[0], args[1], args[2]); !errors.Is(err, ErrInvalid) {
			t.Errorf("bad %s: %v", name, err)
		}
	}
	if !ValidTemplateID("tool-access") || ValidTemplateID("Tool") || ValidTemplateID("") {
		t.Error("ValidTemplateID")
	}
}
