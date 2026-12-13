package googleregistry

// the RS256 assertion, byte for byte for a fixed clock, verified with the public key.

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestJWTAssertion(t *testing.T) {
	key := rsaKey(t, 2048)
	sa, err := ParseServiceAccount(keyFile(t, key, keyID("a")))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	jwt, err := Assertion(sa, now)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 || strings.ContainsAny(jwt, "=+/") {
		t.Fatalf("not three RawURL parts: %d parts", len(parts))
	}
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	claims, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"alg":"RS256","typ":"JWT","kid":"` + keyID("a") + `"}`; string(header) != want {
		t.Fatalf("header %s, want %s", header, want)
	}
	iat := now.Add(-10 * time.Second).Unix()
	want := `{"iss":"` + testEmail + `","scope":"https://www.googleapis.com/auth/agentregistry.read-only","aud":"https://oauth2.googleapis.com/token",` +
		`"iat":` + strconv.FormatInt(iat, 10) + `,"exp":` + strconv.FormatInt(iat+3600, 10) + `}`
	if string(claims) != want {
		t.Fatalf("claims %s, want %s", claims, want)
	}
	signed := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, signed[:], sig); err != nil {
		t.Fatalf("the signature does not verify over header.claims: %v", err)
	}
	claimsOnly := sha256.Sum256([]byte(parts[1]))
	if rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, claimsOnly[:], sig) == nil {
		t.Fatal("the signature verifies over the claims alone")
	}
	// Deterministic for one key and clock; a new clock is a new assertion.
	again, _ := Assertion(sa, now)
	later, _ := Assertion(sa, now.Add(time.Second))
	if again != jwt || later == jwt {
		t.Fatal("assertion not a function of key and clock")
	}
	if _, err := Assertion(ServiceAccount{ClientEmail: testEmail, PrivateKeyID: keyID("a")}, now); err == nil {
		t.Fatal("an assertion without a key")
	}
}
