package bundle

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// unit tests: signature verification (Cosign 3.1.3 verify-blob semantics)
// and expiry. The committed fixtures carry real cosign v3.1.3 signatures from a throwaway
// key whose private half was never committed; fresh keys are generated at test time.

type fixture struct {
	Manifest      string `json:"manifest"`
	Signature     string `json:"signature"`
	OtherManifest string `json:"other_manifest"`
	PublicKey     string `json:"public_key"`
}

func loadFixture(t *testing.T, name string) fixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	var f fixture
	if err = json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if f.Manifest == "" || f.Signature == "" || f.PublicKey == "" {
		t.Fatalf("%s: incomplete fixture", name)
	}
	return f
}

type testKey struct {
	priv *ecdsa.PrivateKey
	pem  []byte
}

func newTestKey(t *testing.T, curve elliptic.Curve) testKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testKey{priv: priv, pem: pemPublic(t, &priv.PublicKey)}
}

func pemPublic(t *testing.T, pub any) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// sign produces exactly what `cosign sign-blob --key` writes: base64(ASN.1 DER ECDSA over
// SHA-256(blob)).
func (k testKey) sign(t *testing.T, blob []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(blob)
	der, err := ecdsa.SignASN1(rand.Reader, k.priv, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return []byte(base64.StdEncoding.EncodeToString(der) + "\n")
}

func sampleBundle() PolicyBundleV1 {
	return PolicyBundleV1{
		TenantID: "01928f4e-2b3c-7d4e-8f5a-6b7c8d9e0f1a", BundleID: "01928f4e-2b3c-7d4e-9f5a-6b7c8d9e0f2b", Version: 7,
		Digest:    "sha256:" + strings.Repeat("ab", 32),
		NotBefore: time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC), ExpiresAt: time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC),
		Entitlements: []string{"agp.hybrid", "agp.tools"}, PolicyPaths: []string{"governance/tools.rego"},
	}
}

func canonical(t *testing.T, b PolicyBundleV1) []byte {
	t.Helper()
	raw, err := b.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func cosignCLI(t *testing.T) (string, bool) {
	t.Helper()
	path, err := exec.LookPath("cosign")
	if err != nil {
		return "", false
	}
	out, _ := exec.Command(path, "version").CombinedOutput()
	if !strings.Contains(string(out), "GitVersion:    v"+CosignVersion) {
		t.Fatalf("cosign on PATH is not v%s (only Cosign %s may sign bundles):\n%s", CosignVersion, CosignVersion, out)
	}
	return path, true
}

// TestVerifyAcceptsCosignBlob: a manifest signed by `cosign sign-blob` (v3.1.3, key pair
// generated at test time) verifies in-process, and an in-process signature verifies with
// `cosign verify-blob` -- the same scheme in both directions. Without cosign on PATH the
// committed cosign-produced signature (testdata/expired-bundle.json) is verified instead,
// so this test never passes by skipping.
func TestVerifyAcceptsCosignBlob(t *testing.T) {
	f := loadFixture(t, "expired-bundle.json")
	got, err := Verify([]byte(f.Manifest), []byte(f.Signature), []byte(f.PublicKey))
	if err != nil {
		t.Fatalf("committed cosign v%s signature rejected: %v", CosignVersion, err)
	}
	if got.Version != 3 || got.TenantID != "01928f4e-2b3c-7d4e-8f5a-6b7c8d9e0f1a" || !got.Entitled("agp.hybrid") {
		t.Fatalf("parsed manifest = %+v", got)
	}
	if err = Fresh(got, got.NotBefore.Add(time.Hour)); err != nil {
		t.Fatalf("inside its window the committed bundle must be fresh: %v", err)
	}

	cosign, ok := cosignCLI(t)
	if !ok {
		t.Logf("cosign not on PATH: verified the committed cosign v%s signature only", CosignVersion)
		return
	}
	dir := t.TempDir()
	run := func(env []string, args ...string) string {
		t.Helper()
		cmd := exec.Command(cosign, args...)
		cmd.Dir, cmd.Env = dir, append(os.Environ(), env...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("cosign %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	run([]string{"COSIGN_PASSWORD="}, "generate-key-pair", "--output-key-prefix", "bundle")
	manifest := canonical(t, sampleBundle())
	if err = os.WriteFile(filepath.Join(dir, "7.json"), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	run([]string{"COSIGN_PASSWORD="}, "sign-blob", "--key", "bundle.key", "--tlog-upload=false", "--use-signing-config=false",
		"--new-bundle-format=false", "--output-signature", "7.json.sig", "7.json", "-y")
	pub, _ := os.ReadFile(filepath.Join(dir, "bundle.pub"))
	sig, _ := os.ReadFile(filepath.Join(dir, "7.json.sig"))
	if got, err = Verify(manifest, sig, pub); err != nil || got.Version != 7 {
		t.Fatalf("cosign sign-blob signature rejected in-process: %+v %v", got, err)
	}
	if _, err = Verify(append(append([]byte(nil), manifest[:len(manifest)-2]...), '8', '}'), sig, pub); !errors.Is(err, ErrBadSignature) && !errors.Is(err, ErrMalformed) {
		t.Fatalf("tampered manifest = %v", err)
	}

	key := newTestKey(t, elliptic.P256())
	_ = os.WriteFile(filepath.Join(dir, "go.pub"), key.pem, 0o600)
	_ = os.WriteFile(filepath.Join(dir, "go.sig"), key.sign(t, manifest), 0o600)
	if out := run(nil, "verify-blob", "--key", "go.pub", "--signature", "go.sig", "--insecure-ignore-tlog=true", "7.json"); !strings.Contains(out, "Verified OK") {
		t.Fatalf("cosign verify-blob: %s", out)
	}
}

// TestVerifyRejectsBadSignature: a real cosign signature over a different manifest, a
// tampered manifest, and every unusable signature or key fail closed.
func TestVerifyRejectsBadSignature(t *testing.T) {
	f := loadFixture(t, "bad-signature.json")
	pub := []byte(f.PublicKey)
	// The fixture signature is genuine: it verifies over the manifest it was made for.
	if _, err := Verify([]byte(f.OtherManifest), []byte(f.Signature), pub); err != nil {
		t.Fatalf("fixture signature does not verify its own manifest: %v", err)
	}
	if _, err := Verify([]byte(f.Manifest), []byte(f.Signature), pub); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("cosign signature over another manifest = %v, want ErrBadSignature", err)
	}

	key := newTestKey(t, elliptic.P256())
	manifest := canonical(t, sampleBundle())
	good := key.sign(t, manifest)
	if _, err := Verify(manifest, good, key.pem); err != nil {
		t.Fatalf("control: %v", err)
	}
	other := newTestKey(t, elliptic.P256())
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	flipped := []byte(base64.StdEncoding.EncodeToString(append([]byte{0x30}, make([]byte, 70)...)))
	caseVariant := []byte(strings.Replace(string(manifest), `"version":7`, `"Version":7`, 1))
	duplicate := []byte(strings.Replace(string(manifest), `"version":7`, `"version":1,"version":7`, 1))
	spaced := []byte(strings.Replace(string(manifest), `,"digest"`, `, "digest"`, 1))
	unknown := []byte(strings.Replace(string(manifest), `{"tenant_id"`, `{"x":1,"tenant_id"`, 1))

	cases := []struct {
		name          string
		manifest, sig []byte
		key           []byte
		want          error
	}{
		{"tampered manifest", []byte(strings.Replace(string(manifest), `"version":7`, `"version":9`, 1)), good, key.pem, ErrBadSignature},
		{"signed by an untrusted key", manifest, other.sign(t, manifest), key.pem, ErrBadSignature},
		{"garbled DER", manifest, flipped, key.pem, ErrBadSignature},
		{"not base64", manifest, []byte("!!!not-base64!!!"), key.pem, ErrBadSignature},
		{"trailing garbage after signature", manifest, append(good[:len(good)-1:len(good)-1], []byte("AAAA")...), key.pem, ErrBadSignature},
		{"empty signature", manifest, nil, key.pem, ErrUnsigned},
		{"whitespace signature", manifest, []byte(" \n"), key.pem, ErrUnsigned},
		{"missing key", manifest, good, nil, ErrMissingKey},
		{"key without PEM block", manifest, good, []byte("not a key"), ErrMissingKey},
		{"RSA key", manifest, good, pemPublic(t, &rsaKey.PublicKey), ErrUnsupportedAlgorithm},
		{"Ed25519 key", manifest, good, pemPublic(t, edPub), ErrUnsupportedAlgorithm},
		{"ECDSA P-384 key", manifest, good, newTestKey(t, elliptic.P384()).pem, ErrUnsupportedAlgorithm},
		{"private key PEM type", manifest, good, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte{1}}), ErrUnsupportedAlgorithm},
		{"two PEM blocks", manifest, good, append(append([]byte(nil), key.pem...), other.pem...), ErrUnsupportedAlgorithm},
		{"validly signed case-variant key", caseVariant, key.sign(t, caseVariant), key.pem, ErrMalformed},
		{"validly signed duplicate key", duplicate, key.sign(t, duplicate), key.pem, ErrMalformed},
		{"validly signed non-canonical whitespace", spaced, key.sign(t, spaced), key.pem, ErrMalformed},
		{"validly signed unknown field", unknown, key.sign(t, unknown), key.pem, ErrMalformed},
		{"empty manifest", nil, key.sign(t, nil), key.pem, ErrMalformed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := Verify(c.manifest, c.sig, c.key)
			if !errors.Is(err, c.want) {
				t.Fatalf("Verify = %v, want %v", err, c.want)
			}
			if got.Version != 0 || got.TenantID != "" {
				t.Fatalf("a rejected bundle leaked its contents: %+v", got)
			}
		})
	}
}

// TestVerifyRejectsExpired: now >= expires_at is stale; now < not_before is not yet valid;
// the committed bundle's cosign signature is valid and it is still refused as stale.
func TestVerifyRejectsExpired(t *testing.T) {
	f := loadFixture(t, "expired-bundle.json")
	now := time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)
	got, err := VerifyFresh([]byte(f.Manifest), []byte(f.Signature), []byte(f.PublicKey), now)
	if !errors.Is(err, ErrExpired) || got.Version != 0 {
		t.Fatalf("expired committed bundle = %+v %v, want ErrExpired", got, err)
	}

	b := sampleBundle()
	for _, c := range []struct {
		name string
		at   time.Time
		want error
	}{
		{"exactly expires_at is stale", b.ExpiresAt, ErrExpired},
		{"after expires_at", b.ExpiresAt.Add(time.Nanosecond), ErrExpired},
		{"one nanosecond before expires_at", b.ExpiresAt.Add(-time.Nanosecond), nil},
		{"exactly not_before", b.NotBefore, nil},
		{"before not_before", b.NotBefore.Add(-time.Nanosecond), ErrNotYetValid},
		{"zero clock", time.Time{}, ErrNotYetValid},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := Fresh(b, c.at); !errors.Is(err, c.want) {
				t.Fatalf("Fresh = %v, want %v", err, c.want)
			}
		})
	}

	key := newTestKey(t, elliptic.P256())
	manifest := canonical(t, b)
	if _, err = VerifyFresh(manifest, key.sign(t, manifest), key.pem, b.ExpiresAt); !errors.Is(err, ErrExpired) {
		t.Fatalf("VerifyFresh at expires_at = %v, want ErrExpired", err)
	}
	// Signature is checked before freshness: a bad signature on an expired bundle is a bad
	// signature, never merely stale.
	if _, err = VerifyFresh(manifest, newTestKey(t, elliptic.P256()).sign(t, manifest), key.pem, b.ExpiresAt); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("VerifyFresh bad signature = %v, want ErrBadSignature", err)
	}
	// A window that is not strictly increasing cannot even be encoded.
	b.ExpiresAt = b.NotBefore
	if _, err = b.Canonical(); !errors.Is(err, ErrMalformed) {
		t.Fatalf("expires_at == not_before = %v, want ErrMalformed", err)
	}
}
