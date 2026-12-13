package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/marketplace"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/qualification"
	"github.com/pingalert/agent-guard/internal/shared/wim"
)

// generateInto runs the helper on a fresh directory and returns it with every file's bytes.
func generateInto(t *testing.T) (string, map[string][]byte) {
	t.Helper()
	dir := t.TempDir()
	var stderr bytes.Buffer
	if code := run([]string{"--dir", dir}, &stderr); code != 0 {
		t.Fatalf("demokeys exit %d: %s", code, stderr.String())
	}
	files := map[string][]byte{}
	for _, name := range targets {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("%s not written: %v", name, err)
		}
		files[name] = raw
		if strings.Contains(stderr.String(), string(raw)) {
			t.Fatalf("%s bytes printed", name)
		}
	}
	return dir, files
}

// F2: the outputs parse with the repository's own parsers.
func TestDemoKeysParseWithRepositoryParsers(t *testing.T) {
	_, files := generateInto(t)
	if _, err := kill.ParsePrivateKeyPEM(files[killFile]); err != nil {
		t.Fatalf("kill signing key: %v", err)
	}
	if !bytes.HasPrefix(files[killFile], []byte("-----BEGIN EC PRIVATE KEY-----\n")) {
		t.Fatal("kill signing key is not one SEC1 EC PRIVATE KEY block")
	}
	// the verdict seed is 64 lowercase hex of an Ed25519 seed, and its keyring holds exactly
	// its public key, active.
	if _, err := qualification.ParseSeed(files[verdictFile]); err != nil || len(files[verdictFile]) != 2*ed25519.SeedSize {
		t.Fatalf("verdict seed: %d bytes, %v; want 64 lowercase hex", len(files[verdictFile]), err)
	}
	verdictSigner, err := decisionlog.ParseVerdictSeed(files[verdictFile])
	if err != nil {
		t.Fatal(err)
	}
	if ring, err := decisionlog.ParseVerdictKeyring(files[verdictKeyringFile]); err != nil || ring.RequireActive(verdictSigner, time.Now()) != nil || len(ring.Keys("")) != 1 {
		t.Fatalf("verdict keyring: %v", err)
	}
	// the gateway group. The kill public key is the PKIX public half of the signing key
	// (what tool-gw's kill poller reads); the local issuer pair parses with the parsers
	// cmd/local-svid and tool-gw use, and the public file is the private file's public half.
	signing, _ := kill.ParsePrivateKeyPEM(files[killFile])
	killPublic, err := kill.ParsePublicKeyPEM(files[killPublicFile])
	if err != nil || !killPublic.Equal(&signing.PublicKey) {
		t.Fatalf("kill public key is not the signing key's public half: %v", err)
	}
	issuer, err := wim.ParseLocalIssuerPrivateKeyPEM(files[issuerFile])
	if err != nil {
		t.Fatalf("local issuer key: %v", err)
	}
	issuerPublic, err := wim.ParseLocalIssuerPublicKeyPEM(files[issuerPublicFile])
	if err != nil || !issuerPublic.Equal(&issuer.PublicKey) {
		t.Fatalf("local issuer public key is not the issuer key's public half: %v", err)
	}
	if issuer.Equal(signing) {
		t.Fatal("the local issuer key is the kill signing key")
	}
	// the policy group. The pair parses with the parsers worker-temporal (the signer) and
	// control-api (the verifier) use, the public file is the private file's public half, and the
	// key is neither the kill signing key nor the local issuer key. A signature made with the
	// private file verifies with the public file, under the key id derived from the key.
	policy, err := policyversion.ParsePrivateKeyPEM(files[policyFile])
	if err != nil {
		t.Fatalf("policy signing key: %v", err)
	}
	policyPublic, err := policyversion.ParsePublicKeysPEM(files[policyPublicFile])
	if err != nil || len(policyPublic) != 1 || !policyPublic[0].Equal(&policy.PublicKey) {
		t.Fatalf("policy public key is not the policy signing key's public half: %v", err)
	}
	if policy.Equal(signing) || policy.Equal(issuer) {
		t.Fatal("the policy signing key is the kill signing key or the local issuer key")
	}
	signer, err := policyversion.NewSigner(policy)
	if err != nil {
		t.Fatalf("policy signer: %v", err)
	}
	verifier, err := policyversion.NewVerifier(policyPublic...)
	if err != nil {
		t.Fatalf("policy verifier: %v", err)
	}
	signed := policyversion.Signed{
		TenantID: "018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d", Version: 1, TemplateID: "tool-access",
		TemplateDigest: "sha256:" + strings.Repeat("a", 64), OverlayDigest: "sha256:" + strings.Repeat("b", 64),
		PublishedAt: time.Date(2026, 10, 11, 9, 30, 0, 123456000, time.UTC),
	}
	signature, err := signer.Sign(signed)
	if err != nil {
		t.Fatalf("sign with the generated policy key: %v", err)
	}
	if err := verifier.Verify(signed, signer.KeyID(), signature); err != nil {
		t.Fatalf("the generated public key does not verify the generated key's signature: %v", err)
	}
	// the marketplace group. The public file is a key the product's verifier accepts
	// (marketplace.NewKeyRing: one PKIX P-256 PUBLIC KEY block), it is the private file's public
	// half, and the key is none of the other three. A statement signed with the private file is
	// tested with that verifier in TestSignListingMakesASignatureTheMarketplaceVerifierAccepts.
	market, err := parseP256Private(files[marketplaceFile])
	if err != nil {
		t.Fatalf("marketplace signing key: %v", err)
	}
	marketPublic, err := parseP256Public(files[marketplacePublicFile])
	if err != nil || !marketPublic.Equal(&market.PublicKey) {
		t.Fatalf("marketplace verifier key is not the signing key's public half: %v", err)
	}
	if _, err := marketplace.NewKeyRing(map[string]string{"local-marketplace-1": string(files[marketplacePublicFile])}); err != nil {
		t.Fatalf("the marketplace verifier refuses the generated public key: %v", err)
	}
	if market.Equal(signing) || market.Equal(issuer) || market.Equal(policy) {
		t.Fatal("the marketplace signing key is one of the other keys")
	}
	// (The header is assembled so that no line here holds a whole PEM header for the secret scanner.)
	for name, label := range map[string]string{issuerFile: "EC PRIVATE KEY", killPublicFile: "PUBLIC KEY", issuerPublicFile: "PUBLIC KEY",
		policyFile: "EC PRIVATE KEY", policyPublicFile: "PUBLIC KEY", marketplaceFile: "EC PRIVATE KEY", marketplacePublicFile: "PUBLIC KEY"} {
		if !bytes.HasPrefix(files[name], []byte("-----BEGIN "+label+"-----\n")) || bytes.Count(files[name], []byte("-----BEGIN")) != 1 {
			t.Fatalf("%s is not one %s block", name, label)
		}
	}
	// The public files hold no private key: a private-key parser refuses them.
	for _, name := range []string{killPublicFile, issuerPublicFile, policyPublicFile, marketplacePublicFile} {
		if _, err := parseP256Private(files[name]); err == nil {
			t.Fatalf("%s parses as a private key", name)
		}
		if _, err := wim.ParseLocalIssuerPrivateKeyPEM(files[name]); err == nil {
			t.Fatalf("%s parses as a private key", name)
		}
		if _, err := policyversion.ParsePrivateKeyPEM(files[name]); err == nil {
			t.Fatalf("%s parses as a private key", name)
		}
	}
	// Two runs never produce the same material.
	_, again := generateInto(t)
	for _, name := range targets {
		if bytes.Equal(files[name], again[name]) {
			t.Fatalf("%s repeated across runs", name)
		}
	}
}

// F2: an existing target is never overwritten (exit 1, naming it, bytes and mode unchanged, no
// other file created); created files are 0600; a usage error exits 2.
func TestDemoKeysNeverOverwrite(t *testing.T) {
	dir, files := generateInto(t)
	for _, name := range targets {
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: mode %v, %v; want a 0600 regular file", name, info.Mode(), err)
		}
	}
	for _, name := range targets {
		fresh := t.TempDir()
		existing := filepath.Join(fresh, name)
		if err := os.WriteFile(existing, []byte("operator bytes"), 0o640); err != nil {
			t.Fatal(err)
		}
		var stderr bytes.Buffer
		if code := run([]string{"--dir", fresh}, &stderr); code != 1 {
			t.Fatalf("%s exists: exit %d, want 1", name, code)
		}
		if !strings.Contains(stderr.String(), name) {
			t.Fatalf("refusal does not name %s: %q", name, stderr.String())
		}
		raw, _ := os.ReadFile(existing)
		info, _ := os.Stat(existing)
		if string(raw) != "operator bytes" || info.Mode().Perm() != 0o640 {
			t.Fatalf("%s was changed", name)
		}
		entries, _ := os.ReadDir(fresh)
		if len(entries) != 1 {
			t.Fatalf("refused run left files behind: %v", entries)
		}
	}
	// A symlink, even a dangling one, is an existing target.
	linked := t.TempDir()
	if err := os.Symlink(filepath.Join(linked, "elsewhere"), filepath.Join(linked, killFile)); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"--dir", linked}, &bytes.Buffer{}); code != 1 {
		t.Fatalf("dangling symlink target: exit %d, want 1", code)
	}
	if _, err := os.Lstat(filepath.Join(linked, "elsewhere")); !os.IsNotExist(err) {
		t.Fatal("helper wrote through a symlink")
	}
	// A second run on the generated directory changes nothing.
	if code := run([]string{"--dir", dir}, &bytes.Buffer{}); code != 1 {
		t.Fatalf("second run: exit %d, want 1", code)
	}
	for _, name := range targets {
		raw, _ := os.ReadFile(filepath.Join(dir, name))
		if !bytes.Equal(raw, files[name]) {
			t.Fatalf("%s regenerated", name)
		}
	}
	// A partial group is refused whichever group it is and whatever the other group holds. (The
	// verdict keyring is derived from the verdict seed: TestDemoKeysAddTheVerdictKeyToAnExistingCheckout.)
	for _, missing := range targets[:len(targets)-len(verdictTargets)] {
		partial, _ := generateInto(t)
		if err := os.Remove(filepath.Join(partial, missing)); err != nil {
			t.Fatal(err)
		}
		var stderr bytes.Buffer
		if code := run([]string{"--dir", partial}, &stderr); code != 1 {
			t.Fatalf("%s missing: exit %d, want 1 (%s)", missing, code, stderr.String())
		}
		if _, err := os.Lstat(filepath.Join(partial, missing)); !os.IsNotExist(err) {
			t.Fatalf("%s was regenerated into a partial group", missing)
		}
		entries, _ := os.ReadDir(partial)
		if len(entries) != len(targets)-1 {
			t.Fatalf("%s missing: the refused run changed the directory: %v", missing, entries)
		}
	}
	// The gateway group without the base group is a public key whose signing key is gone: refused.
	orphan, _ := generateInto(t)
	for _, name := range baseTargets {
		if err := os.Remove(filepath.Join(orphan, name)); err != nil {
			t.Fatal(err)
		}
	}
	if code := run([]string{"--dir", orphan}, &bytes.Buffer{}); code != 1 {
		t.Fatalf("gateway group without the base group: exit %d, want 1", code)
	}
	if entries, _ := os.ReadDir(orphan); len(entries) != len(gatewayTargets)+len(policyTargets)+len(marketplaceTargets)+len(verdictTargets) {
		t.Fatalf("the refused run changed the directory: %v", entries)
	}
	for _, args := range [][]string{nil, {"--dir"}, {"--dir", ""}, {"--dir", dir, "extra"}, {"--other", dir}} {
		if code := run(args, &bytes.Buffer{}); code != 2 {
			t.Fatalf("usage %q: exit %d, want 2", args, code)
		}
	}
	if code := run([]string{"--dir", filepath.Join(dir, "missing")}, &bytes.Buffer{}); code != 1 {
		t.Fatalf("missing directory: exit %d, want 1", code)
	}
}

// a directory written before the gateway group existed keeps its base group byte for
// byte and gains the gateway group; the kill public key is derived from the existing signing key,
// which is never regenerated. An existing signing key that cannot be used refuses the run.
func TestDemoKeysAddTheGatewayGroupToAnExistingBaseGroup(t *testing.T) {
	dir, files := generateInto(t)
	for _, name := range gatewayTargets {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	var stderr bytes.Buffer
	if code := run([]string{"--dir", dir}, &stderr); code != 0 {
		t.Fatalf("adding the gateway group: exit %d: %s", code, stderr.String())
	}
	for _, name := range baseTargets {
		raw, _ := os.ReadFile(filepath.Join(dir, name))
		if !bytes.Equal(raw, files[name]) {
			t.Fatalf("%s changed", name)
		}
		if strings.Contains(stderr.String(), name) {
			t.Fatalf("the run reports %s as created: %q", name, stderr.String())
		}
	}
	added := map[string][]byte{}
	for _, name := range gatewayTargets {
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v, %v; want a 0600 regular file", name, info, err)
		}
		added[name], _ = os.ReadFile(filepath.Join(dir, name))
		if strings.Contains(stderr.String(), string(added[name])) {
			t.Fatalf("%s bytes printed", name)
		}
	}
	// The kill public key is deterministic in the signing key; the issuer key is fresh.
	if !bytes.Equal(added[killPublicFile], files[killPublicFile]) {
		t.Fatal("the kill public key is not the existing signing key's public half")
	}
	if bytes.Equal(added[issuerFile], files[issuerFile]) || bytes.Equal(added[issuerPublicFile], files[issuerPublicFile]) {
		t.Fatal("the local issuer key repeated across runs")
	}
	issuer, err := wim.ParseLocalIssuerPrivateKeyPEM(added[issuerFile])
	if err != nil {
		t.Fatal(err)
	}
	if public, err := wim.ParseLocalIssuerPublicKeyPEM(added[issuerPublicFile]); err != nil || !public.Equal(&issuer.PublicKey) {
		t.Fatalf("local issuer public key is not the issuer key's public half: %v", err)
	}

	for name, spoil := range map[string]func(path string) error{
		"not a key":  func(path string) error { return os.WriteFile(path, []byte("operator bytes"), 0o600) },
		"wider mode": func(path string) error { return os.Chmod(path, 0o640) },
	} {
		t.Run(name, func(t *testing.T) {
			dir, _ := generateInto(t)
			for _, gone := range gatewayTargets {
				if err := os.Remove(filepath.Join(dir, gone)); err != nil {
					t.Fatal(err)
				}
			}
			if err := spoil(filepath.Join(dir, killFile)); err != nil {
				t.Fatal(err)
			}
			var stderr bytes.Buffer
			if code := run([]string{"--dir", dir}, &stderr); code != 1 || !strings.Contains(stderr.String(), killFile) {
				t.Fatalf("exit %d, %q; want 1 naming %s", code, stderr.String(), killFile)
			}
			if entries, _ := os.ReadDir(dir); len(entries) != len(baseTargets)+len(policyTargets)+len(marketplaceTargets)+len(verdictTargets) {
				t.Fatalf("the refused run left files behind: %v", entries)
			}
		})
	}
}

// a directory written before the policy group existed keeps its four files byte for byte
// and gains the policy signing key pair, a fresh key that is derived from no other file. The
// same holds for a directory from before (the base group only): it gains both later
// groups in one run. With only the policy group left, the base and gateway groups are written
// around it and it is kept.
func TestDemoKeysAddThePolicyGroupToAnExistingCheckout(t *testing.T) {
	remove := func(t *testing.T, dir string, groups ...[]string) {
		t.Helper()
		for _, group := range groups {
			for _, name := range group {
				if err := os.Remove(filepath.Join(dir, name)); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	for _, tc := range []struct {
		name        string
		gone, added [][]string
		kept        [][]string
	}{
		{"without the policy group", [][]string{policyTargets}, [][]string{policyTargets}, [][]string{baseTargets, gatewayTargets}},
		{"the base group only", [][]string{gatewayTargets, policyTargets}, [][]string{gatewayTargets, policyTargets}, [][]string{baseTargets}},
		{"the policy group alone", [][]string{baseTargets, gatewayTargets}, [][]string{baseTargets, gatewayTargets}, [][]string{policyTargets}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, files := generateInto(t)
			remove(t, dir, tc.gone...)
			var stderr bytes.Buffer
			if code := run([]string{"--dir", dir}, &stderr); code != 0 {
				t.Fatalf("exit %d: %s", code, stderr.String())
			}
			for _, group := range tc.kept {
				for _, name := range group {
					raw, _ := os.ReadFile(filepath.Join(dir, name))
					if !bytes.Equal(raw, files[name]) {
						t.Fatalf("%s changed", name)
					}
					if strings.Contains(stderr.String(), name) {
						t.Fatalf("the run reports %s as created: %q", name, stderr.String())
					}
				}
			}
			for _, group := range tc.added {
				for _, name := range group {
					info, err := os.Lstat(filepath.Join(dir, name))
					if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
						t.Fatalf("%s: %v, %v; want a 0600 regular file", name, info, err)
					}
					raw, _ := os.ReadFile(filepath.Join(dir, name))
					if strings.Contains(stderr.String(), string(raw)) {
						t.Fatalf("%s bytes printed", name)
					}
					if !strings.Contains(stderr.String(), name) {
						t.Fatalf("the run does not report %s as created: %q", name, stderr.String())
					}
					// Fresh material, except the kill public key, which is derived from the kept signing key.
					if derived := name == killPublicFile && tc.name == "the base group only"; derived != bytes.Equal(raw, files[name]) {
						t.Fatalf("%s: repeated or changed against the rule for it", name)
					}
				}
			}
			policy, err := policyversion.ParsePrivateKeyPEM(mustRead(t, dir, policyFile))
			if err != nil {
				t.Fatal(err)
			}
			if public, err := policyversion.ParsePublicKeysPEM(mustRead(t, dir, policyPublicFile)); err != nil || len(public) != 1 || !public[0].Equal(&policy.PublicKey) {
				t.Fatalf("policy public key is not the policy signing key's public half: %v", err)
			}
			// A complete directory is refused again, unchanged.
			if code := run([]string{"--dir", dir}, &bytes.Buffer{}); code != 1 {
				t.Fatalf("second run: exit %d, want 1", code)
			}
		})
	}
	// The read-back check covers every file, also the ones the run did not write: with an existing
	// key file that is not a 0600 regular file the run fails and removes the policy group it created.
	dir, _ := generateInto(t)
	remove(t, dir, policyTargets)
	if err := os.Chmod(filepath.Join(dir, killFile), 0o640); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	if code := run([]string{"--dir", dir}, &stderr); code != 1 {
		t.Fatalf("an unsafe existing key file: exit %d, want 1 (%s)", code, stderr.String())
	}
	if entries, _ := os.ReadDir(dir); len(entries) != len(baseTargets)+len(gatewayTargets)+len(marketplaceTargets)+len(verdictTargets) {
		t.Fatalf("the refused run left files behind: %v", entries)
	}
}

// a directory written before the marketplace group existed keeps its six files byte for
// byte and gains the marketplace pair, a fresh key that is derived from no other file. A
// directory from before gains the policy pair and the marketplace pair in one run. With
// only the marketplace group left, the other three groups are written around it and it is kept.
func TestDemoKeysAddTheMarketplaceGroupToAnExistingCheckout(t *testing.T) {
	for _, tc := range []struct {
		name              string
		gone, added, kept [][]string
	}{
		{"without the marketplace group", [][]string{marketplaceTargets}, [][]string{marketplaceTargets}, [][]string{baseTargets, gatewayTargets, policyTargets}},
		{"without the policy and marketplace groups", [][]string{policyTargets, marketplaceTargets}, [][]string{policyTargets, marketplaceTargets}, [][]string{baseTargets, gatewayTargets}},
		{"the marketplace group alone", [][]string{baseTargets, gatewayTargets, policyTargets}, [][]string{baseTargets, gatewayTargets, policyTargets}, [][]string{marketplaceTargets}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, files := generateInto(t)
			for _, group := range tc.gone {
				for _, name := range group {
					if err := os.Remove(filepath.Join(dir, name)); err != nil {
						t.Fatal(err)
					}
				}
			}
			var stderr bytes.Buffer
			if code := run([]string{"--dir", dir}, &stderr); code != 0 {
				t.Fatalf("exit %d: %s", code, stderr.String())
			}
			for _, group := range tc.kept {
				for _, name := range group {
					if !bytes.Equal(mustRead(t, dir, name), files[name]) {
						t.Fatalf("%s changed", name)
					}
					if strings.Contains(stderr.String(), name) {
						t.Fatalf("the run reports %s as created: %q", name, stderr.String())
					}
				}
			}
			for _, group := range tc.added {
				for _, name := range group {
					info, err := os.Lstat(filepath.Join(dir, name))
					if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
						t.Fatalf("%s: %v, %v; want a 0600 regular file", name, info, err)
					}
					raw := mustRead(t, dir, name)
					if strings.Contains(stderr.String(), string(raw)) {
						t.Fatalf("%s bytes printed", name)
					}
					if !strings.Contains(stderr.String(), name) {
						t.Fatalf("the run does not report %s as created: %q", name, stderr.String())
					}
					if bytes.Equal(raw, files[name]) {
						t.Fatalf("%s repeated across runs", name)
					}
				}
			}
			market, err := parseP256Private(mustRead(t, dir, marketplaceFile))
			if err != nil {
				t.Fatal(err)
			}
			if public, err := parseP256Public(mustRead(t, dir, marketplacePublicFile)); err != nil || !public.Equal(&market.PublicKey) {
				t.Fatalf("marketplace verifier key is not the signing key's public half: %v", err)
			}
			// A complete directory is refused again, unchanged.
			if code := run([]string{"--dir", dir}, &bytes.Buffer{}); code != 1 {
				t.Fatalf("second run: exit %d, want 1", code)
			}
		})
	}
	// A marketplace pair whose halves do not agree fails the read-back check of the run that would
	// add the policy group, which removes what it created.
	dir, _ := generateInto(t)
	other, _ := generateInto(t)
	if err := os.WriteFile(filepath.Join(dir, marketplacePublicFile), mustRead(t, other, marketplacePublicFile), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range policyTargets {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	var stderr bytes.Buffer
	if code := run([]string{"--dir", dir}, &stderr); code != 1 || !strings.Contains(stderr.String(), marketplacePublicFile) {
		t.Fatalf("a verifier key that is not the signing key's half: exit %d, %q", code, stderr.String())
	}
	if entries, _ := os.ReadDir(dir); len(entries) != len(targets)-len(policyTargets) {
		t.Fatalf("the refused run left files behind: %v", entries)
	}
}

// listingStatement is the statement of a pending listing with an SBOM, built by the product.
func listingStatement(components ...marketplace.Component) []byte {
	sbom := "sha256:" + strings.Repeat("c", 64)
	return marketplace.Statement(marketplace.Listing{ArtifactDigest: "sha256:" + strings.Repeat("a", 64),
		ConfigDigest: "sha256:" + strings.Repeat("b", 64), SBOMDigest: &sbom, Components: components})
}

// sign-listing signs the statement the product builds, and the product's own verifier
// (the one control-api is composed with) accepts the signature under the generated public key
// and refuses it for any other statement or key. Standard output holds the signature and nothing
// else; no output holds key bytes.
func TestSignListingMakesASignatureTheMarketplaceVerifierAccepts(t *testing.T) {
	dir, files := generateInto(t)
	const keyID = "local-marketplace-1"
	ring, err := marketplace.NewKeyRing(map[string]string{keyID: string(files[marketplacePublicFile])})
	if err != nil {
		t.Fatal(err)
	}
	sign := func(t *testing.T, dir string, statement []byte) []byte {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if code := signListing([]string{"--dir", dir}, bytes.NewReader(statement), &stdout, &stderr); code != 0 {
			t.Fatalf("sign-listing exit %d: %s", code, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("a signed statement wrote to stderr: %q", stderr.String())
		}
		line := stdout.String()
		if !strings.HasSuffix(line, "\n") || strings.Count(line, "\n") != 1 {
			t.Fatalf("stdout is not one line: %q", line)
		}
		signature, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSuffix(line, "\n"))
		if err != nil || len(signature) == 0 || len(line) > 1024 {
			t.Fatalf("stdout is not the standard base64 the approve route takes: %q (%v)", line, err)
		}
		for _, name := range targets {
			if bytes.Contains(stdout.Bytes(), bytes.TrimSpace(files[name])) {
				t.Fatalf("%s bytes printed", name)
			}
		}
		return signature
	}
	for _, statement := range [][]byte{
		listingStatement(),
		listingStatement(marketplace.Component{ListingID: "018f6b2a-7c3e-7a11-8b4d-0000000000c1", ArtifactDigest: "sha256:" + strings.Repeat("d", 64)}),
	} {
		signature := sign(t, dir, statement)
		if err := ring.VerifyBlob(keyID, statement, signature); err != nil {
			t.Fatalf("the marketplace verifier refuses the signature: %v", err)
		}
		if err := ring.VerifyBlob(keyID, append(append([]byte{}, statement...), ' '), signature); err == nil {
			t.Fatal("the signature verifies over other bytes")
		}
		if again := sign(t, dir, statement); ring.VerifyBlob(keyID, statement, again) != nil {
			t.Fatal("a second signature of the same statement does not verify")
		}
	}
	// A signature made with another checkout's key is refused under this checkout's verifier key.
	other, _ := generateInto(t)
	if err := ring.VerifyBlob(keyID, listingStatement(), sign(t, other, listingStatement())); err == nil {
		t.Fatal("another key's signature verifies")
	}
	// The directory is read, never written.
	for _, name := range targets {
		if !bytes.Equal(mustRead(t, dir, name), files[name]) {
			t.Fatalf("%s changed", name)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != len(targets) {
		t.Fatalf("sign-listing left files behind: %v", entries)
	}
}

// the key signs listing statements and nothing else, and only from a safe key file. Every
// refusal is exit 1 (usage: 2) with an empty standard output and no input or key bytes on stderr.
func TestSignListingRefusesEverythingElse(t *testing.T) {
	dir, files := generateInto(t)
	good := string(listingStatement())
	refused := func(t *testing.T, args []string, stdin string, want int) string {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if code := signListing(args, strings.NewReader(stdin), &stdout, &stderr); code != want {
			t.Fatalf("exit %d, want %d (%s)", code, want, stderr.String())
		}
		if stdout.Len() != 0 {
			t.Fatalf("a refusal wrote to stdout: %q", stdout.String())
		}
		if stderr.Len() == 0 || strings.Count(stderr.String(), "\n") > 2 {
			t.Fatalf("a refusal says why in a line (two for usage): %q", stderr.String())
		}
		for _, name := range targets {
			if bytes.Contains(stderr.Bytes(), bytes.TrimSpace(files[name])) {
				t.Fatalf("%s bytes printed", name)
			}
		}
		return stderr.String()
	}
	digest := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	for name, statement := range map[string]string{
		"empty":                 "",
		"not JSON":              "sign this",
		"a trailing newline":    good + "\n",
		"a second document":     good + good,
		"spaces":                strings.Replace(good, `","`, `", "`, 1),
		"another type":          strings.Replace(good, "/marketplace/listing/v1", "/marketplace/listing/v2", 1),
		"an unknown field":      strings.Replace(good, `"components":[]`, `"components":[],"note":"x"`, 1),
		"a missing field":       strings.Replace(good, `,"components":[]`, "", 1),
		"null components":       strings.Replace(good, `"components":[]`, `"components":null`, 1),
		"no SBOM":               strings.Replace(good, digest("c"), "", 1),
		"a malformed digest":    strings.Replace(good, digest("a"), "sha256:"+strings.Repeat("A", 64), 1),
		"another field order":   `{"artifact_digest":"` + digest("a") + `","_type":"` + statementType + `","config_digest":"` + digest("b") + `","sbom_digest":"` + digest("c") + `","components":[]}`,
		"a policy version":      `{"tenant_id":"018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d","version":1}`,
		"longer than the bound": good[:len(good)-2] + strings.Repeat(`"`+digest("d")+`",`, 60) + `"` + digest("d") + `"]}`,
	} {
		t.Run(name, func(t *testing.T) {
			said := refused(t, []string{"--dir", dir}, statement, 1)
			if !strings.Contains(said, "nothing was signed") {
				t.Fatalf("the refusal does not say nothing was signed: %q", said)
			}
			if len(statement) > 40 && strings.Contains(said, statement[:40]) {
				t.Fatalf("the refusal echoes its input: %q", said)
			}
		})
	}
	// The statement is checked before the key is read: a refusal for the input needs no key.
	refused(t, []string{"--dir", t.TempDir()}, "sign this", 1)
	// The key file must be the 0600 regular file init-env made.
	for name, spoil := range map[string]func(path string) error{
		"missing":    os.Remove,
		"wider mode": func(path string) error { return os.Chmod(path, 0o640) },
		"not a key":  func(path string) error { return os.WriteFile(path, []byte("operator bytes"), 0o600) },
		"a symlink": func(path string) error {
			target := path + ".real"
			if err := os.Rename(path, target); err != nil {
				return err
			}
			return os.Symlink(target, path)
		},
		"the public half": func(path string) error {
			return os.WriteFile(path, files[marketplacePublicFile], 0o600)
		},
	} {
		t.Run("key "+name, func(t *testing.T) {
			dir, _ := generateInto(t)
			if err := spoil(filepath.Join(dir, marketplaceFile)); err != nil {
				t.Fatal(err)
			}
			if said := refused(t, []string{"--dir", dir}, good, 1); !strings.Contains(said, marketplaceFile) {
				t.Fatalf("the refusal does not name %s: %q", marketplaceFile, said)
			}
		})
	}
	refused(t, []string{"--dir", filepath.Join(dir, "missing")}, good, 1)
	for _, args := range [][]string{nil, {"--dir"}, {"--dir", ""}, {"--dir", dir, "extra"}, {"--key", dir}} {
		refused(t, args, good, 2)
	}
	// The command is reached through run, and no other first argument is taken for it.
	if code := run([]string{"sign-listing"}, &bytes.Buffer{}); code != 2 {
		t.Fatalf("sign-listing without --dir: exit %d, want 2", code)
	}
	if code := run([]string{"sign", "--dir", dir}, &bytes.Buffer{}); code != 2 {
		t.Fatalf("an unknown command: exit %d, want 2", code)
	}
}

func mustRead(t *testing.T, dir, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// a directory written before the verdict key existed keeps its eight files byte for byte and
// gains the verdict seed, a fresh Ed25519 seed, and its keyring;
// a complete directory is then refused again, unchanged. One written before the keyring keeps its
// seed and gains the keyring derived from it; a keyring without its seed is refused.
func TestDemoKeysAddTheVerdictKeyToAnExistingCheckout(t *testing.T) {
	dir, files := generateInto(t)
	for _, name := range verdictTargets {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	var stderr bytes.Buffer
	if code := run([]string{"--dir", dir}, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	for _, name := range targets[:len(targets)-len(verdictTargets)] {
		if !bytes.Equal(mustRead(t, dir, name), files[name]) {
			t.Fatalf("%s changed", name)
		}
	}
	seed := mustRead(t, dir, verdictFile)
	if bytes.Equal(seed, files[verdictFile]) {
		t.Fatal("the verdict seed was not regenerated")
	}
	if _, err := qualification.ParseSeed(seed); err != nil {
		t.Fatalf("verdict seed: %v", err)
	}
	if code := run([]string{"--dir", dir}, &bytes.Buffer{}); code != 1 {
		t.Fatalf("second run: exit %d, want 1", code)
	}
	// The keyring holds exactly the seed's public key, active.
	signer, err := decisionlog.ParseVerdictSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := decisionlog.ParseVerdictKeyring(mustRead(t, dir, verdictKeyringFile))
	if err != nil || ring.RequireActive(signer, time.Now()) != nil || len(ring.Keys("")) != 1 {
		t.Fatalf("verdict keyring: %v", err)
	}
	// A checkout from before the keyring keeps its seed and gains the keyring derived from it.
	if err = os.Remove(filepath.Join(dir, verdictKeyringFile)); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"--dir", dir}, &stderr); code != 0 {
		t.Fatalf("keyring added: exit %d: %s", code, stderr.String())
	}
	if !bytes.Equal(mustRead(t, dir, verdictFile), seed) {
		t.Fatal("the verdict seed changed when the keyring was added")
	}
	if ring, err = decisionlog.ParseVerdictKeyring(mustRead(t, dir, verdictKeyringFile)); err != nil || ring.RequireActive(signer, time.Now()) != nil {
		t.Fatalf("derived verdict keyring: %v", err)
	}
	// A keyring whose seed is gone is refused, and nothing is written.
	if err = os.Remove(filepath.Join(dir, verdictFile)); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"--dir", dir}, &bytes.Buffer{}); code != 1 {
		t.Fatalf("keyring without its seed: exit %d, want 1", code)
	}
	if _, err = os.Lstat(filepath.Join(dir, verdictFile)); !os.IsNotExist(err) {
		t.Fatal("a verdict seed was generated beside an existing keyring")
	}
}

// verdict-rotation writes a second seed and a two-key keyring (the new key active, the base
// verdict key retired with a not_after of the moment it ran). The base verdict key still verifies a
// row it signed before that moment (retired_key), the new key's rows verify, a row decided after
// the not_after is key_expired; the base files are untouched; nothing printed holds key bytes; the
// command refuses to overwrite and refuses without the base seed.
func TestVerdictRotationOverlay(t *testing.T) {
	dir, files := generateInto(t)
	baseSeed, baseRing := files[verdictFile], files[verdictKeyringFile]
	at := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	var stderr bytes.Buffer
	if code := verdictRotation([]string{"--dir", dir}, &stderr, func() time.Time { return at }); code != 0 {
		t.Fatalf("verdict-rotation exit %d: %s", code, stderr.String())
	}
	read := func(name string) []byte {
		t.Helper()
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", name, info, err)
		}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	seed, ringRaw := read(rotationSeedFile), read(rotationKeyringFile)
	for _, raw := range [][]byte{seed, ringRaw, baseSeed} {
		if strings.Contains(stderr.String(), string(raw)) {
			t.Fatal("key bytes printed")
		}
	}
	if !bytes.Equal(read(verdictFile), baseSeed) || !bytes.Equal(read(verdictKeyringFile), baseRing) {
		t.Fatal("the base verdict files changed")
	}
	next, err := decisionlog.ParseVerdictSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	base, err := decisionlog.ParseVerdictSeed(baseSeed)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := decisionlog.ParseVerdictKeyring(ringRaw)
	if err != nil {
		t.Fatal(err)
	}
	if next.KeyID() == base.KeyID() || ring.RequireActive(next, at) != nil || ring.RequireActive(base, at) == nil {
		t.Fatal("the rotation key must be the active one, the base key not")
	}
	if !strings.Contains(string(ringRaw), `"not_after":"2026-10-15T12:00:00Z"`) {
		t.Fatalf("keyring = %s", ringRaw)
	}
	row := func(decided time.Time) decisionlog.Verdict {
		return decisionlog.NewVerdict("01999999-0000-7000-8000-0000000000d1", "01999999-0000-7000-8000-0000000000a1", decided, nil, "bundle", decisionlog.OutcomeDenied, "", "")
	}
	sign := func(s *decisionlog.VerdictSigner, v decisionlog.Verdict) string {
		sig, err := s.Sign(v)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	before, after := row(at.Add(-time.Hour)), row(at.Add(time.Hour))
	if got := ring.Verify(before, base.KeyID(), sign(base, before)); got != decisionlog.VerdictRetiredKey {
		t.Fatalf("row signed by the retired key = %s", got)
	}
	if got := ring.Verify(after, base.KeyID(), sign(base, after)); got != decisionlog.VerdictKeyExpired {
		t.Fatalf("row decided after not_after = %s", got)
	}
	if got := ring.Verify(after, next.KeyID(), sign(next, after)); got != decisionlog.VerdictVerified {
		t.Fatalf("row signed by the active key = %s", got)
	}
	// Never overwritten.
	if code := verdictRotation([]string{"--dir", dir}, &stderr, time.Now); code != 1 || !bytes.Equal(read(rotationSeedFile), seed) {
		t.Fatalf("second run exit %d", code)
	}
	// No base seed: nothing is written.
	empty := t.TempDir()
	if code := verdictRotation([]string{"--dir", empty}, &stderr, time.Now); code != 1 {
		t.Fatalf("without the base seed exit %d", code)
	}
	if _, err := os.Lstat(filepath.Join(empty, rotationSeedFile)); err == nil {
		t.Fatal("a rotation seed was written without a base seed")
	}
	if code := verdictRotation(nil, &stderr, time.Now); code != 2 {
		t.Fatalf("no --dir exit %d", code)
	}
}

// the attestation seed and keyring and the manifest seed left with the data plane. A
// directory that still holds them (the thirteen files of a checkout from before the split) gets
// nothing written and exits as for "nothing left to write"; the three files are never read,
// written, refused or deleted. With a group missing beside them, the run writes that group and
// passes its read-back check even when the removed names are unreadable or dangling symlinks.
func TestDemoKeysLeaveFilesUnderRemovedNamesAlone(t *testing.T) {
	removed := []string{".env.attestation-seed", ".env.attestation-keyring.json", ".env.manifest-signing-seed"}
	for _, name := range removed {
		for _, target := range targets {
			if name == target {
				t.Fatalf("%s is still a target", name)
			}
		}
	}
	plant := func(t *testing.T, dir string) map[string][]byte {
		t.Helper()
		old := map[string][]byte{}
		for i, name := range removed {
			old[name] = []byte(strings.Repeat(string(rune('a'+i)), 64))
			if err := os.WriteFile(filepath.Join(dir, name), old[name], 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return old
	}
	snapshot := func(t *testing.T, dir string) map[string][]byte {
		t.Helper()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string][]byte{}
		for _, entry := range entries {
			got[entry.Name()] = mustRead(t, dir, entry.Name())
		}
		return got
	}

	complete, _ := generateInto(t)
	var want bytes.Buffer
	if code := run([]string{"--dir", complete}, &want); code != 1 {
		t.Fatalf("complete directory: exit %d, want 1", code)
	}
	dir, _ := generateInto(t)
	plant(t, dir)
	before := snapshot(t, dir)
	if len(before) != 13 {
		t.Fatalf("fixture holds %d files, want the thirteen of a checkout from before the split", len(before))
	}
	var stderr bytes.Buffer
	if code := run([]string{"--dir", dir}, &stderr); code != 1 {
		t.Fatalf("thirteen old files: exit %d, want 1 (%s)", code, stderr.String())
	}
	if stderr.String() != want.String() {
		t.Fatalf("thirteen old files: %q, want the nothing-left-to-write refusal %q", stderr.String(), want.String())
	}
	after := snapshot(t, dir)
	if len(after) != len(before) {
		t.Fatalf("the run changed the directory: %d files, want %d", len(after), len(before))
	}
	for name, raw := range before {
		if !bytes.Equal(after[name], raw) {
			t.Fatalf("%s changed", name)
		}
	}

	for _, spoil := range []string{"unreadable", "dangling symlink"} {
		t.Run(spoil, func(t *testing.T) {
			dir, _ := generateInto(t)
			for _, name := range policyTargets {
				if err := os.Remove(filepath.Join(dir, name)); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range removed {
				path := filepath.Join(dir, name)
				var err error
				if spoil == "unreadable" {
					err = os.WriteFile(path, []byte("operator bytes"), 0o000)
				} else {
					err = os.Symlink(filepath.Join(dir, "elsewhere-"+name), path)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			var stderr bytes.Buffer
			if code := run([]string{"--dir", dir}, &stderr); code != 0 {
				t.Fatalf("exit %d: %s", code, stderr.String())
			}
			for _, name := range removed {
				if strings.Contains(stderr.String(), name) {
					t.Fatalf("the run names %s: %q", name, stderr.String())
				}
				if _, err := os.Lstat(filepath.Join(dir, name)); err != nil {
					t.Fatalf("%s removed: %v", name, err)
				}
				if _, err := os.Lstat(filepath.Join(dir, "elsewhere-"+name)); !os.IsNotExist(err) {
					t.Fatalf("the run wrote through %s", name)
				}
			}
			for _, name := range policyTargets {
				if _, err := os.Lstat(filepath.Join(dir, name)); err != nil {
					t.Fatalf("%s not written: %v", name, err)
				}
			}
		})
	}
}
