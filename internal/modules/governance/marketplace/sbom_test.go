package marketplace

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func fixtureSBOM(t *testing.T) ([]byte, string) {
	t.Helper()
	var fx unsignedFixture
	loadJSON(t, "unsigned-agent.json", &fx)
	raw, err := base64.StdEncoding.DecodeString(fx.SBOMBase64)
	if err != nil {
		t.Fatal(err)
	}
	return raw, fx.SBOMDigest
}

func mutateSBOM(t *testing.T, raw []byte, edit func(map[string]any)) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	edit(doc)
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestSBOMRequiresPinnedSyftSPDX: only a Syft 1.52.0 SPDX 2.3 JSON document is an SBOM;
// its digest is computed server-side over the exact bytes.
func TestSBOMRequiresPinnedSyftSPDX(t *testing.T) {
	raw, want := fixtureSBOM(t)
	got, err := ParseSBOM(raw)
	if err != nil || got != want {
		t.Fatalf("ParseSBOM(syft 1.52.0 fixture) = %q, %v; want %q", got, err, want)
	}
	creators := func(list ...any) func(map[string]any) {
		return func(doc map[string]any) { doc["creationInfo"].(map[string]any)["creators"] = list }
	}
	cases := map[string][]byte{
		"invented syft version":  mutateSBOM(t, raw, creators("Organization: Anchore, Inc", "Tool: syft-1.51.0")),
		"two syft versions":      mutateSBOM(t, raw, creators("Tool: syft-1.52.0", "Tool: syft-9.9.9")),
		"not syft":               mutateSBOM(t, raw, creators("Tool: other-1.0")),
		"no creators":            mutateSBOM(t, raw, creators()),
		"creators not strings":   mutateSBOM(t, raw, creators(1)),
		"spdx 2.2":               mutateSBOM(t, raw, func(d map[string]any) { d["spdxVersion"] = "SPDX-2.2" }),
		"no document id":         mutateSBOM(t, raw, func(d map[string]any) { delete(d, "SPDXID") }),
		"wrong license":          mutateSBOM(t, raw, func(d map[string]any) { d["dataLicense"] = "MIT" }),
		"no packages":            mutateSBOM(t, raw, func(d map[string]any) { d["packages"] = []any{} }),
		"packages not an array":  mutateSBOM(t, raw, func(d map[string]any) { d["packages"] = "x" }),
		"cyclonedx":              []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6"}`),
		"trailing value":         append(append([]byte(nil), raw...), []byte(` {}`)...),
		"array":                  []byte(`[]`),
		"empty":                  nil,
		"not json":               []byte("SPDXVersion: SPDX-2.3"),
		"too large":              bytes.Repeat([]byte(" "), MaxSBOMBytes+1),
		"duplicate spdxVersion":  []byte(strings.Replace(string(raw), `"spdxVersion":"SPDX-2.3"`, `"spdxVersion":"SPDX-2.3","spdxVersion":"SPDX-2.2"`, 1)),
		"creation info is array": mutateSBOM(t, raw, func(d map[string]any) { d["creationInfo"] = []any{} }),
	}
	if !strings.Contains(string(raw), `"spdxVersion":"SPDX-2.3"`) {
		t.Fatal("fixture layout changed; duplicate-key case would be vacuous")
	}
	for name, doc := range cases {
		if digest, err := ParseSBOM(doc); !errors.Is(err, ErrInvalidSBOM) || !errors.Is(err, ErrInvalid) || digest != "" {
			t.Errorf("%s: ParseSBOM = %q, %v; want ErrInvalidSBOM", name, digest, err)
		}
	}
}

// TestToolchainPinsMatchSupplyChainPolicy: the marketplace verifies with exactly the
// Syft/Cosign versions ci/supply-chain/policy.yaml pins; it never invents a version.
func TestToolchainPinsMatchSupplyChainPolicy(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "ci", "supply-chain", "policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	pins := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if m := regexp.MustCompile(`^(syft|cosign|require_sbom|require_signature|allow_bypass|sbom_attestation_type):\s*"?([^"#\s]+)"?`).FindStringSubmatch(line); m != nil {
			pins[m[1]] = m[2]
		}
	}
	if pins["syft"] != SyftVersion || pins["cosign"] != CosignVersion {
		t.Fatalf("policy pins syft=%s cosign=%s; marketplace pins syft=%s cosign=%s", pins["syft"], pins["cosign"], SyftVersion, CosignVersion)
	}
	if pins["require_sbom"] != "true" || pins["require_signature"] != "true" || pins["allow_bypass"] != "false" || pins["sbom_attestation_type"] != "spdxjson" {
		t.Fatalf("supply-chain policy semantics changed: %v", pins)
	}
}

// TestKeyRingMatchesCosignVerifyBlob cross-checks the in-process verifier against the
// pinned Cosign CLI in both directions. Skipped (not passed) when cosign v3.1.3 is not
// on PATH; the committed fixtures carry signatures produced by that CLI regardless.
func TestKeyRingMatchesCosignVerifyBlob(t *testing.T) {
	cosign, err := exec.LookPath("cosign")
	if err != nil {
		t.Skip("cosign not on PATH; fixture signatures from cosign v3.1.3 are verified by TestUnsignedAgentCannotListAsApproved")
	}
	version, _ := exec.Command(cosign, "version").CombinedOutput()
	if !strings.Contains(string(version), "GitVersion:    v"+CosignVersion) {
		t.Skipf("cosign on PATH is not v%s", CosignVersion)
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
	run([]string{"COSIGN_PASSWORD="}, "generate-key-pair", "--output-key-prefix", "mk")
	statement := Statement(Listing{ArtifactDigest: digestOf("a"), ConfigDigest: digestOf("c"), SBOMDigest: ptr(digestOf("s"))})
	if err = os.WriteFile(filepath.Join(dir, "blob"), statement, 0o600); err != nil {
		t.Fatal(err)
	}
	run([]string{"COSIGN_PASSWORD="}, "sign-blob", "--key", "mk.key", "--tlog-upload=false", "--use-signing-config=false", "--new-bundle-format=false", "--output-signature", "sig", "blob", "-y")
	pub, _ := os.ReadFile(filepath.Join(dir, "mk.pub"))
	sig, _ := os.ReadFile(filepath.Join(dir, "sig"))
	ring, err := NewKeyRing(map[string]string{"cli": string(pub)})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil {
		t.Fatal(err)
	}
	if err = ring.VerifyBlob("cli", statement, raw); err != nil {
		t.Fatalf("cosign sign-blob signature rejected in-process: %v", err)
	}
	if err = ring.VerifyBlob("cli", append(statement, ' '), raw); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tampered blob = %v", err)
	}
	// And a signature made the in-process way verifies with `cosign verify-blob`.
	signer := newTestSigner(t)
	_ = os.WriteFile(filepath.Join(dir, "go.pub"), []byte(signer.pem), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "go.sig"), []byte(signer.sign(t, string(statement))), 0o600)
	out := run(nil, "verify-blob", "--key", "go.pub", "--signature", "go.sig", "--insecure-ignore-tlog=true", "blob")
	if !strings.Contains(out, "Verified OK") {
		t.Fatalf("cosign verify-blob: %s", out)
	}
}

func ptr(s string) *string { return &s }
