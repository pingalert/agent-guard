package jwks

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"testing"
)

// Keys are generated per test run; none is committed.

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func pad(n *big.Int, size int) []byte {
	out := make([]byte, size)
	n.FillBytes(out)
	return out
}

func rsaKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func ecKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func rsaJWK(pub *rsa.PublicKey, kid string, extra map[string]string) map[string]string {
	out := map[string]string{"kty": "RSA", "kid": kid, "n": b64(pub.N.Bytes()), "e": b64(big.NewInt(int64(pub.E)).Bytes())}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func ecJWK(pub *ecdsa.PublicKey, crv, kid string) map[string]string {
	size := (pub.Curve.Params().BitSize + 7) / 8
	return map[string]string{"kty": "EC", "crv": crv, "kid": kid, "x": b64(pad(pub.X, size)), "y": b64(pad(pub.Y, size))}
}

func doc(t *testing.T, keys ...map[string]string) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mustParse(t *testing.T, raw []byte) Set {
	t.Helper()
	set, err := Parse(raw, 0)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return set
}

func digest(hash crypto.Hash, input string) []byte {
	switch hash {
	case crypto.SHA384:
		sum := sha512.Sum384([]byte(input))
		return sum[:]
	case crypto.SHA512:
		sum := sha512.Sum512([]byte(input))
		return sum[:]
	}
	sum := sha256.Sum256([]byte(input))
	return sum[:]
}

func signRSA(t *testing.T, key *rsa.PrivateKey, hash crypto.Hash, input string) string {
	t.Helper()
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, hash, digest(hash, input))
	if err != nil {
		t.Fatal(err)
	}
	return b64(sig)
}

// signEC signs the hash of input with key; the signature is r||s padded to the key's size.
func signEC(t *testing.T, key *ecdsa.PrivateKey, hash crypto.Hash, input string) string {
	t.Helper()
	r, s, err := ecdsa.Sign(rand.Reader, key, digest(hash, input))
	if err != nil {
		t.Fatal(err)
	}
	size := (key.Curve.Params().BitSize + 7) / 8
	return b64(append(pad(r, size), pad(s, size)...))
}

const input = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0"

// TestParseKeepsUsableKeys: Parse keeps only usable signature keys and refuses duplicate kids,
// too many keys and documents with no usable key.
func TestParseKeepsUsableKeys(t *testing.T) {
	good := rsaKey(t, 2048)
	encKey := rsaKey(t, 2048)
	p256 := ecKey(t, elliptic.P256())
	p521 := ecKey(t, elliptic.P521())

	// A 1024-bit modulus (only n and e matter to Parse).
	short := make([]byte, 128)
	if _, err := rand.Read(short); err != nil {
		t.Fatal(err)
	}
	short[0] |= 0x80
	shortKey := map[string]string{"kty": "RSA", "kid": "short", "n": b64(short), "e": "AQAB"}

	// An off-curve P-256 point: the valid point with y + 1.
	offCurve := ecJWK(&p256.PublicKey, "P-256", "off-curve")
	offCurve["y"] = b64(pad(new(big.Int).Add(p256.Y, big.NewInt(1)), 32))
	badB64 := rsaJWK(&good.PublicKey, "bad-b64", nil)
	badB64["n"] = "!!not base64!!"

	set, err := Parse(doc(t,
		rsaJWK(&good.PublicKey, "good", map[string]string{"use": "sig", "alg": "RS256"}),
		shortKey,
		rsaJWK(&encKey.PublicKey, "enc", map[string]string{"use": "enc"}),
		ecJWK(&p521.PublicKey, "P-521", "p521"),
		offCurve,
		badB64,
	), 0)
	if err != nil || set.Len() != 1 || !set.Has("good") {
		t.Fatalf("Parse kept %d keys (err %v), want only the RSA-2048 sig key", set.Len(), err)
	}

	// A key named P-521 whose x and y are a valid P-256 point (32 bytes each) is dropped too.
	disguised := ecJWK(&p256.PublicKey, "P-256", "disguised")
	disguised["crv"] = "P-521"
	set, err = Parse(doc(t, rsaJWK(&good.PublicKey, "good", nil), disguised), 0)
	if err != nil || set.Len() != 1 || set.Has("disguised") {
		t.Fatalf("P-521-named P-256 point: kept %d keys (err %v), want 1", set.Len(), err)
	}

	if _, err = Parse(doc(t, rsaJWK(&good.PublicKey, "same", nil), ecJWK(&p256.PublicKey, "P-256", "same")), 0); !errors.Is(err, ErrDuplicateKid) {
		t.Fatalf("two usable keys under one kid = %v, want ErrDuplicateKid", err)
	}
	three := doc(t, rsaJWK(&good.PublicKey, "a", nil), rsaJWK(&encKey.PublicKey, "b", nil), ecJWK(&p256.PublicKey, "P-256", "c"))
	if _, err = Parse(three, 2); !errors.Is(err, ErrTooManyKeys) {
		t.Fatalf("3 keys with maxKeys 2 = %v, want ErrTooManyKeys", err)
	}
	if set, err = Parse(three, 3); err != nil || set.Len() != 3 {
		t.Fatalf("3 keys with maxKeys 3 = %d %v, want 3", set.Len(), err)
	}
	for name, raw := range map[string][]byte{
		"only unusable": doc(t, shortKey, rsaJWK(&encKey.PublicKey, "enc", map[string]string{"use": "enc"}), offCurve),
		"empty object":  []byte(`{}`),
		"not json":      []byte(`not json`),
	} {
		if _, err = Parse(raw, 0); !errors.Is(err, ErrNoUsableKey) {
			t.Fatalf("%s = %v, want ErrNoUsableKey", name, err)
		}
	}
}

// TestVerifyAlgorithmFitsKey: the header alg must be supported, allowed by the caller and fit
// the key (family, curve and the key's own alg).
func TestVerifyAlgorithmFitsKey(t *testing.T) {
	rsaPriv := rsaKey(t, 2048)
	p256 := ecKey(t, elliptic.P256())
	rsaSet := mustParse(t, doc(t, rsaJWK(&rsaPriv.PublicKey, "rsa", nil)))
	rs256 := signRSA(t, rsaPriv, crypto.SHA256, input)

	if err := rsaSet.Verify("RS256", "rsa", input, rs256, VerifyOptions{}); err != nil {
		t.Fatalf("RS256 = %v, want nil", err)
	}
	if err := rsaSet.Verify("ES256", "rsa", input, rs256, VerifyOptions{}); !errors.Is(err, ErrAlgorithm) {
		t.Fatalf("RS256 signature under an ES256 header = %v, want ErrAlgorithm", err)
	}

	ecSet := mustParse(t, doc(t, ecJWK(&p256.PublicKey, "P-256", "ec")))
	es384OnP256 := signEC(t, p256, crypto.SHA384, input)
	if err := ecSet.Verify("ES384", "ec", input, es384OnP256, VerifyOptions{}); !errors.Is(err, ErrAlgorithm) {
		t.Fatalf("ES384 on a P-256 key = %v, want ErrAlgorithm", err)
	}

	ownAlg := mustParse(t, doc(t, rsaJWK(&rsaPriv.PublicKey, "rsa", map[string]string{"alg": "RS384"})))
	if err := ownAlg.Verify("RS256", "rsa", input, rs256, VerifyOptions{}); !errors.Is(err, ErrAlgorithm) {
		t.Fatalf("a key whose own alg is RS384 under RS256 = %v, want ErrAlgorithm", err)
	}

	for _, alg := range []string{"HS256", "none", "PS256", "ES512"} {
		if err := rsaSet.Verify(alg, "rsa", input, rs256, VerifyOptions{}); !errors.Is(err, ErrAlgorithm) {
			t.Fatalf("alg %s = %v, want ErrAlgorithm", alg, err)
		}
	}
	if err := rsaSet.Verify("RS256", "rsa", input, rs256, VerifyOptions{Algs: map[string]bool{"ES256": true}}); !errors.Is(err, ErrAlgorithm) {
		t.Fatalf("RS256 outside the caller's allowlist = %v, want ErrAlgorithm", err)
	}
}

// TestVerifySignatures: valid signatures verify; altered, truncated or foreign ones do not; the
// kid selects the key and an empty kid selects only the one key of a set, only when allowed.
func TestVerifySignatures(t *testing.T) {
	rsaPriv := rsaKey(t, 2048)
	other := rsaKey(t, 2048)
	p256 := ecKey(t, elliptic.P256())
	p384 := ecKey(t, elliptic.P384())
	set := mustParse(t, doc(t, rsaJWK(&rsaPriv.PublicKey, "rsa", nil), ecJWK(&p256.PublicKey, "P-256", "p256"),
		ecJWK(&p384.PublicKey, "P-384", "p384")))

	for _, tc := range []struct {
		alg, kid, sig string
	}{
		{"RS256", "rsa", signRSA(t, rsaPriv, crypto.SHA256, input)},
		{"RS384", "rsa", signRSA(t, rsaPriv, crypto.SHA384, input)},
		{"ES256", "p256", signEC(t, p256, crypto.SHA256, input)},
		{"ES384", "p384", signEC(t, p384, crypto.SHA384, input)},
	} {
		if err := set.Verify(tc.alg, tc.kid, input, tc.sig, VerifyOptions{}); err != nil {
			t.Fatalf("%s = %v, want nil", tc.alg, err)
		}
	}

	rs256 := signRSA(t, rsaPriv, crypto.SHA256, input)
	if err := set.Verify("RS256", "rsa", input+"x", rs256, VerifyOptions{}); !errors.Is(err, ErrSignature) {
		t.Fatalf("changed signing input = %v, want ErrSignature", err)
	}
	es256 := signEC(t, p256, crypto.SHA256, input)
	if err := set.Verify("ES256", "p256", input, es256[:len(es256)-4], VerifyOptions{}); !errors.Is(err, ErrSignature) {
		t.Fatalf("truncated EC signature = %v, want ErrSignature", err)
	}
	if err := set.Verify("RS256", "rsa", input, signRSA(t, other, crypto.SHA256, input), VerifyOptions{}); !errors.Is(err, ErrSignature) {
		t.Fatalf("another key's signature under the kid = %v, want ErrSignature", err)
	}
	if err := set.Verify("RS256", "nope", input, rs256, VerifyOptions{}); !errors.Is(err, ErrUnknownKid) {
		t.Fatalf("unknown kid = %v, want ErrUnknownKid", err)
	}

	one := mustParse(t, doc(t, rsaJWK(&rsaPriv.PublicKey, "rsa", nil)))
	if err := one.Verify("RS256", "", input, rs256, VerifyOptions{}); !errors.Is(err, ErrUnknownKid) {
		t.Fatalf("empty kid on a one-key set without AllowMissingKid = %v, want ErrUnknownKid", err)
	}
	if err := one.Verify("RS256", "", input, rs256, VerifyOptions{AllowMissingKid: true}); err != nil {
		t.Fatalf("empty kid on a one-key set with AllowMissingKid = %v, want nil", err)
	}
	two := mustParse(t, doc(t, rsaJWK(&rsaPriv.PublicKey, "rsa", nil), rsaJWK(&other.PublicKey, "other", nil)))
	for _, allow := range []bool{false, true} {
		if err := two.Verify("RS256", "", input, rs256, VerifyOptions{AllowMissingKid: allow}); !errors.Is(err, ErrUnknownKid) {
			t.Fatalf("empty kid on a two-key set (allow %t) = %v, want ErrUnknownKid", allow, err)
		}
	}
}
