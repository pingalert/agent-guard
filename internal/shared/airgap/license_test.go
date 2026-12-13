package airgap

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/bundle"
)

var fixedNow = time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)

// testKey generates an ephemeral P-256 key pair (the key type `cosign generate-key-pair`
// writes); no key material is committed.
func testKey(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// signBlob produces the `cosign sign-blob --key` signature file: base64 of an ASN.1 DER
// ECDSA signature over SHA-256(blob).
func signBlob(t *testing.T, key *ecdsa.PrivateKey, blob []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(blob)
	der, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return []byte(base64.StdEncoding.EncodeToString(der))
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestLicenseParseAcceptsValid(t *testing.T) {
	raw := readFixture(t, "license-ok.json")
	l, err := ParseLicense(raw)
	if err != nil {
		t.Fatalf("ParseLicense(license-ok.json) = %v", err)
	}
	if l.Issuer != "licensing.agent-guard.example" || l.SKU != SKU ||
		l.Digest != "sha256:3f1d0a7c5b2e9f4a6d8c0b1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a" ||
		!l.NotBefore.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) ||
		!l.ExpiresAt.Equal(time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("parsed license = %+v", l)
	}
	if err := l.Check(fixedNow); err != nil {
		t.Fatalf("Check(now) = %v, want nil", err)
	}
	canonical, err := l.Canonical()
	if err != nil || string(canonical) != string(raw) {
		t.Fatalf("Canonical() = %q, %v; want the fixture bytes", canonical, err)
	}
	key, pub := testKey(t)
	got, err := VerifyLicense(raw, signBlob(t, key, raw), pub, fixedNow)
	if err != nil || got != l {
		t.Fatalf("VerifyLicense = %+v, %v", got, err)
	}
}

func TestLicenseParseRejectsExpired(t *testing.T) {
	raw := readFixture(t, "license-expired.json")
	l, err := ParseLicense(raw)
	if err != nil {
		t.Fatalf("expired fixture must still parse (expiry is a deny, not malformed): %v", err)
	}
	if err := l.Check(fixedNow); !errors.Is(err, ErrLicenseExpired) {
		t.Fatalf("Check(expired) = %v, want ErrLicenseExpired", err)
	}
	// expires_at is exclusive: now == expires_at is already expired.
	if err := l.Check(l.ExpiresAt); !errors.Is(err, ErrLicenseExpired) {
		t.Fatalf("Check(at expires_at) = %v, want ErrLicenseExpired", err)
	}
	if err := l.Check(l.NotBefore.Add(-time.Second)); !errors.Is(err, ErrLicenseNotYetValid) {
		t.Fatalf("Check(before not_before) = %v, want ErrLicenseNotYetValid", err)
	}
	// A validly signed expired license is still denied.
	key, pub := testKey(t)
	if got, err := VerifyLicense(raw, signBlob(t, key, raw), pub, fixedNow); !errors.Is(err, ErrLicenseExpired) || got != (LicenseFile{}) {
		t.Fatalf("VerifyLicense(expired) = %+v, %v; want zero, ErrLicenseExpired", got, err)
	}
}

func TestLicenseParseRejectsMalformed(t *testing.T) {
	ok := string(readFixture(t, "license-ok.json"))
	swap := func(old, new string) string {
		if !strings.Contains(ok, old) {
			t.Fatalf("fixture lacks %q", old)
		}
		return strings.Replace(ok, old, new, 1)
	}
	cases := map[string]string{
		"empty":                 "",
		"garbage":               "not json",
		"null":                  "null",
		"array":                 "[]",
		"missing sku":           swap(`,"sku":"airgap"`, ""),
		"null issuer":           swap(`"issuer":"licensing.agent-guard.example"`, `"issuer":null`),
		"unknown field":         swap(`{"issuer"`, `{"seats":"10","issuer"`),
		"duplicate key":         swap(`"sku":"airgap"`, `"sku":"hybrid","sku":"airgap"`),
		"case-variant key":      swap(`"sku":"airgap"`, `"sku":"airgap","SKU":"airgap"`),
		"case-variant only":     swap(`"sku"`, `"Sku"`),
		"whitespace":            swap(`"sku":"airgap"`, `"sku": "airgap"`),
		"reordered":             `{"not_before":"2026-01-01T00:00:00Z","issuer":"licensing.agent-guard.example","expires_at":"2099-01-01T00:00:00Z","sku":"airgap","digest":"sha256:3f1d0a7c5b2e9f4a6d8c0b1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a"}`,
		"trailing data":         ok + "{}",
		"trailing newline":      ok + "\n",
		"numeric sku":           swap(`"sku":"airgap"`, `"sku":1`),
		"hybrid sku":            swap(`"sku":"airgap"`, `"sku":"hybrid"`),
		"empty issuer":          swap(`"issuer":"licensing.agent-guard.example"`, `"issuer":""`),
		"issuer with space":     swap(`"issuer":"licensing.agent-guard.example"`, `"issuer":"a b"`),
		"fractional seconds":    swap(`"2099-01-01T00:00:00Z"`, `"2099-01-01T00:00:00.5Z"`),
		"offset timestamp":      swap(`"2099-01-01T00:00:00Z"`, `"2099-01-01T01:00:00+01:00"`),
		"bad timestamp":         swap(`"2099-01-01T00:00:00Z"`, `"tomorrow"`),
		"expires before start":  swap(`"2099-01-01T00:00:00Z"`, `"2025-12-31T00:00:00Z"`),
		"expires equals start":  swap(`"2099-01-01T00:00:00Z"`, `"2026-01-01T00:00:00Z"`),
		"digest without prefix": swap(`"sha256:3f1d`, `"3f1d`),
		"digest uppercase":      swap(`3f1d0a7c`, `3F1D0A7C`),
		"digest short":          swap(`8d9e0f1a"`, `8d9e0f1"`),
		"oversized":             swap(`"issuer":"licensing.agent-guard.example"`, `"issuer":"`+strings.Repeat("a", MaxLicenseBytes)+`"`),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := ParseLicense([]byte(raw))
			if !errors.Is(err, ErrLicenseMalformed) {
				t.Fatalf("ParseLicense = %+v, %v; want ErrLicenseMalformed", got, err)
			}
			if got != (LicenseFile{}) {
				t.Fatalf("rejected license returned non-zero value %+v", got)
			}
		})
	}
}

func TestLicenseSignatureFailsClosed(t *testing.T) {
	raw := readFixture(t, "license-ok.json")
	key, pub := testKey(t)
	other, _ := testKey(t)
	sig := signBlob(t, key, raw)
	tampered := []byte(strings.Replace(string(raw), "2099", "2199", 1))
	cases := []struct {
		name          string
		raw, sig, pub []byte
		want          error
	}{
		{"unsigned", raw, nil, pub, ErrLicenseUnsigned},
		{"blank signature", raw, []byte(" \n"), pub, ErrLicenseUnsigned},
		{"wrong key", raw, signBlob(t, other, raw), pub, ErrLicenseBadSignature},
		{"tampered license", tampered, sig, pub, ErrLicenseBadSignature},
		{"not base64", raw, []byte("@@@"), pub, ErrLicenseBadSignature},
		{"no key", raw, sig, nil, bundle.ErrMissingKey},
		{"non-PEM key", raw, sig, []byte("cosign.pub"), bundle.ErrMissingKey},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := VerifyLicense(tc.raw, tc.sig, tc.pub, fixedNow)
			if !errors.Is(err, tc.want) || got != (LicenseFile{}) {
				t.Fatalf("VerifyLicense = %+v, %v; want zero, %v", got, err, tc.want)
			}
		})
	}
	// A validly signed but malformed license is still malformed.
	bad := []byte(strings.Replace(string(raw), `"sku":"airgap"`, `"sku":"hybrid"`, 1))
	if _, err := VerifyLicense(bad, signBlob(t, key, bad), pub, fixedNow); !errors.Is(err, ErrLicenseMalformed) {
		t.Fatalf("signed hybrid-SKU license = %v, want ErrLicenseMalformed", err)
	}
}

func TestLicenseCoversOnlyItsBundle(t *testing.T) {
	manifest := []byte(`{"schema":"airgap-bundle/v1"}`)
	sum := sha256.Sum256(manifest)
	l := LicenseFile{Issuer: "licensing.agent-guard.example", NotBefore: fixedNow.Add(-time.Hour), ExpiresAt: fixedNow.Add(time.Hour),
		SKU: SKU, Digest: "sha256:" + hexString(sum[:])}
	if err := l.Covers(manifest); err != nil {
		t.Fatalf("Covers(own manifest) = %v", err)
	}
	if err := l.Covers(append(manifest, ' ')); !errors.Is(err, ErrLicenseBundleMismatch) {
		t.Fatalf("Covers(other manifest) = %v, want ErrLicenseBundleMismatch", err)
	}
}

// TestBlobVerifierAgreesWithPolicyBundleVerify pins the license/bundle-manifest verifier to
// the P5 PolicyBundleV1 Cosign verify-blob semantics: for the same signed bytes, both accept
// or both reject.
func TestBlobVerifierAgreesWithPolicyBundleVerify(t *testing.T) {
	key, pub := testKey(t)
	other, _ := testKey(t)
	pb := bundle.PolicyBundleV1{TenantID: "01890a5d-ac96-774b-bcce-b302099a8057", BundleID: "01890a5d-ac96-774b-bcce-b302099a8058",
		Version: 1, Digest: "sha256:" + strings.Repeat("ab", 32), NotBefore: fixedNow.Add(-time.Hour), ExpiresAt: fixedNow.Add(time.Hour),
		Entitlements: []string{"agp.core"}, PolicyPaths: []string{"authz.rego"}}
	manifest, err := pb.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	for name, sig := range map[string][]byte{"valid": signBlob(t, key, manifest), "wrong key": signBlob(t, other, manifest), "unsigned": nil, "garbage": []byte("@@")} {
		_, p5 := bundle.Verify(manifest, sig, pub)
		ours := verifyBlob(manifest, sig, pub)
		if (p5 == nil) != (ours == nil) {
			t.Fatalf("%s: bundle.Verify=%v verifyBlob=%v disagree", name, p5, ours)
		}
	}
}
