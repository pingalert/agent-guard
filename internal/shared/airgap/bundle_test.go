package airgap

import (
	"archive/tar"
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/bundle"
	"github.com/pingalert/agent-guard/internal/shared/toolchainpin"
)

func hexString(b []byte) string { return hex.EncodeToString(b) }

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func repoFile(t *testing.T, rel string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), rel))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestBundleIncludesLockCosignSyftContract(t *testing.T) {
	lock, contract := repoFile(t, "deploy/images.lock"), repoFile(t, toolchainpin.Path)
	pins, err := ParseImagesLock(lock)
	if err != nil {
		t.Fatalf("ParseImagesLock(deploy/images.lock) = %v", err)
	}
	plan, err := PlanBundle(lock, contract, nil)
	if err != nil {
		t.Fatalf("PlanBundle = %v", err)
	}
	if !slices.Equal(plan.Images, pins) || len(plan.Images) == 0 {
		t.Fatalf("plan images %v != every images.lock pin %v", plan.Images, pins)
	}
	for _, p := range plan.Images {
		if !strings.Contains(string(lock), " "+p.Ref+"\n") {
			t.Fatalf("plan image %q is not byte-identical to an images.lock line", p.Ref)
		}
		if strings.Contains(strings.ToLower(p.Ref), "minio") {
			t.Fatalf("AGPL MinIO fixture must never enter an air-gap bundle: %s", p.Ref)
		}
	}
	if plan.Tools != (Tools{Cosign: "3.1.3", Syft: "1.52.0"}) || plan.Tools.Cosign != bundle.CosignVersion {
		t.Fatalf("plan tools = %+v, want Cosign 3.1.3 (the P5 bundle pin) and Syft 1.52.0 only", plan.Tools)
	}
	if plan.ImagesLockSHA256 != digestOf(lock) || plan.VersionContractSHA256 != digestOf(contract) {
		t.Fatalf("plan does not bind images.lock / version contract digests: %+v", plan)
	}

	// The tarball script computes the same plan (its --dry-run is the build-side contract).
	cmd := exec.Command("bash", "scripts/airgap/build_bundle.sh", "--dry-run")
	cmd.Dir = repoRoot(t)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("build_bundle.sh --dry-run: %v: %s", err, stderr.String())
	}
	scripted, err := ParseBundlePlan(bytes.TrimSuffix(out, []byte("\n")))
	if err != nil {
		t.Fatalf("ParseBundlePlan(script output) = %v\n%s", err, out)
	}
	if !slices.Equal(scripted.Images, plan.Images) || scripted.Tools != plan.Tools ||
		scripted.ImagesLockSHA256 != plan.ImagesLockSHA256 || scripted.VersionContractSHA256 != plan.VersionContractSHA256 {
		t.Fatalf("script plan %+v != Go plan %+v", scripted, plan)
	}

	// A selected subset stays a subset of the lock; an unknown name is refused.
	sub, err := PlanBundle(lock, contract, []string{"Valkey"})
	if err != nil || len(sub.Images) != 1 || sub.Images[0].Name != "Valkey" {
		t.Fatalf("PlanBundle(Valkey) = %+v, %v", sub, err)
	}
	if _, err := PlanBundle(lock, contract, []string{"Grype scanner"}); !errors.Is(err, ErrUnknownImage) {
		t.Fatalf("PlanBundle(unknown image) = %v, want ErrUnknownImage", err)
	}
}

func TestPlanBundleRejectsInventedToolchain(t *testing.T) {
	lock, contract := repoFile(t, "deploy/images.lock"), string(repoFile(t, toolchainpin.Path))
	for name, edited := range map[string]string{
		"cosign pin changed": strings.Replace(contract, "\"Cosign\" = \"3.1.3\"", "\"Cosign\" = \"3.1.4\"", 1),
		"syft pin removed":   strings.Replace(contract, "\"Syft\" = \"1.52.0\"\n", "", 1),
		"markdown contract":  "| Cosign | `3.1.3` |\n| Syft | `1.52.0` |\n",
	} {
		if edited == contract && name != "markdown contract" {
			t.Fatalf("%s: contract fixture did not change", name)
		}
		if _, err := PlanBundle(lock, []byte(edited), nil); !errors.Is(err, ErrToolchain) {
			t.Fatalf("%s: PlanBundle = %v, want ErrToolchain", name, err)
		}
	}
	minio := append(slices.Clone(lock), []byte("MinIO docker.io/minio/minio:RELEASE.2025-09-07T16-13-09Z@sha256:"+strings.Repeat("0", 64)+"\n")...)
	if _, err := PlanBundle(minio, []byte(contract), nil); !errors.Is(err, ErrForbiddenImage) {
		t.Fatalf("PlanBundle(lock with MinIO) = %v, want ErrForbiddenImage", err)
	}
}

func TestParseImagesLockFailsClosed(t *testing.T) {
	good := "# comment\nValkey docker.io/valkey/valkey:9.1.2@sha256:" + strings.Repeat("a", 64) + "\n"
	if pins, err := ParseImagesLock([]byte(good)); err != nil || len(pins) != 1 || pins[0].Name != "Valkey" ||
		pins[0].TagName() != "docker.io/valkey/valkey:9.1.2" || pins[0].Digest() != "sha256:"+strings.Repeat("a", 64) {
		t.Fatalf("ParseImagesLock(good) = %+v, %v", pins, err)
	}
	for name, raw := range map[string]string{
		"empty":          "# only comments\n",
		"tag only":       "Valkey docker.io/valkey/valkey:9.1.2\n",
		"digest only":    "Valkey docker.io/valkey/valkey@sha256:" + strings.Repeat("a", 64) + "\n",
		"short digest":   "Valkey docker.io/valkey/valkey:9.1.2@sha256:abc\n",
		"no name":        "docker.io/valkey/valkey:9.1.2@sha256:" + strings.Repeat("a", 64) + "\n",
		"duplicate name": good + "Valkey docker.io/valkey/valkey:9.1.3@sha256:" + strings.Repeat("b", 64) + "\n",
		"duplicate ref":  good + "Other docker.io/valkey/valkey:9.1.2@sha256:" + strings.Repeat("a", 64) + "\n",
		"no registry":    "Valkey valkey:9.1.2@sha256:" + strings.Repeat("a", 64) + "\n",
		"latest tag":     "Valkey docker.io/valkey/valkey:latest@sha256:" + strings.Repeat("a", 64) + "\n",
	} {
		if _, err := ParseImagesLock([]byte(raw)); !errors.Is(err, ErrMalformedLock) {
			t.Fatalf("%s: ParseImagesLock = %v, want ErrMalformedLock", name, err)
		}
	}
}

// fixture is a complete, signed bundle directory built in a temp dir with ephemeral keys.
type fixture struct {
	dir                 string
	manifest            BundleManifest
	license, licenseSig []byte
	keys                Keys
	bundleKey, packKey  *ecdsa.PrivateKey
	licenseKey          *ecdsa.PrivateKey
	pin                 ImagePin
	lock                []byte
}

func ociArchive(t *testing.T, index string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, body := range map[string]string{"oci-layout": `{"imageLayoutVersion":"1.0.0"}`, "index.json": index} {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func archiveIndex(p ImagePin) string {
	entry := func(name string) string {
		return `{"mediaType":"application/vnd.oci.image.index.v1+json","digest":"` + p.Digest() + `","size":1216,"annotations":{"io.containerd.image.name":"` + name + `"}}`
	}
	return `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[` + entry(p.TagName()) + `,` + entry(p.DigestName()) + `]}`
}

func writeFile(t *testing.T, dir, rel string, body []byte) FileRef {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, 0o644); err != nil {
		t.Fatal(err)
	}
	return FileRef{Path: rel, SHA256: digestOf(body)}
}

func newFixture(t *testing.T, version int, mutate func(*fixture)) *fixture {
	t.Helper()
	f := &fixture{dir: t.TempDir()}
	f.bundleKey, f.keys.Bundle = testKey(t)
	f.licenseKey, f.keys.License = testKey(t)
	f.packKey, f.keys.Packs = testKey(t)
	f.lock = []byte("Valkey docker.io/valkey/valkey:9.1.2@sha256:c123e3715db63d06d4ad6964884037aa0d5d4d703939b9929954112889708e1d\n")
	pins, err := ParseImagesLock(f.lock)
	if err != nil {
		t.Fatal(err)
	}
	f.pin = pins[0]
	archive := []byte("policy archive bytes")
	pb := bundle.PolicyBundleV1{TenantID: "01890a5d-ac96-774b-bcce-b302099a8057", BundleID: "01890a5d-ac96-774b-bcce-b302099a8058",
		Version: 3, Digest: digestOf(archive), NotBefore: fixedNow.Add(-time.Hour), ExpiresAt: fixedNow.Add(24 * time.Hour),
		Entitlements: []string{"agp.core"}, PolicyPaths: []string{"authz.rego"}}
	packManifest, err := pb.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	f.manifest = BundleManifest{
		Schema: ManifestSchema, Version: version, CreatedAt: fixedNow.Add(-time.Minute),
		Images: []BundleImage{{Name: f.pin.Name, Ref: f.pin.Ref,
			Archive: writeFile(t, f.dir, "images/valkey.tar", ociArchive(t, archiveIndex(f.pin))),
			SBOM:    writeFile(t, f.dir, "sboms/valkey.spdx.json", []byte(`{"spdxVersion":"SPDX-2.3"}`))}},
		Packs: []BundlePack{{
			Manifest:  writeFile(t, f.dir, "packs/platform-authz-3.json", packManifest),
			Signature: writeFile(t, f.dir, "packs/platform-authz-3.json.sig", signBlob(t, f.packKey, packManifest)),
			Archive:   writeFile(t, f.dir, "packs/platform-authz-3.tar.zst", archive)}},
		Chart:           writeFile(t, f.dir, "chart/platform.tgz", []byte("chart bytes")),
		ImagesLock:      writeFile(t, f.dir, "contract/images.lock", f.lock),
		VersionContract: writeFile(t, f.dir, "contract/toolchain.toml", []byte("[versions]\n\"Cosign\" = \"3.1.3\"\n\"Syft\" = \"1.52.0\"\n")),
		Licenses:        writeFile(t, f.dir, "licenses/third-party.json", []byte(`{"images":[]}`)),
		Tools:           Tools{Cosign: "3.1.3", Syft: "1.52.0"},
	}
	if mutate != nil {
		mutate(f)
	}
	f.sign(t)
	return f
}

// sign writes the canonical manifest, its signature and a license bound to it.
func (f *fixture) sign(t *testing.T) {
	t.Helper()
	raw, err := f.manifest.Canonical()
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	f.signRaw(t, raw)
}

func (f *fixture) signRaw(t *testing.T, raw []byte) {
	t.Helper()
	writeFile(t, f.dir, ManifestFile, raw)
	writeFile(t, f.dir, SignatureFile, signBlob(t, f.bundleKey, raw))
	l := LicenseFile{Issuer: "licensing.agent-guard.example", NotBefore: fixedNow.Add(-time.Hour), ExpiresAt: fixedNow.Add(365 * 24 * time.Hour),
		SKU: SKU, Digest: digestOf(raw)}
	lic, err := l.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	f.license, f.licenseSig = lic, signBlob(t, f.licenseKey, lic)
}

func (f *fixture) verify() (Verified, error) {
	return VerifyBundleDir(f.dir, f.license, f.licenseSig, f.keys, fixedNow)
}

func TestVerifyBundleDirAcceptsSignedBundle(t *testing.T) {
	f := newFixture(t, 1, nil)
	v, err := f.verify()
	if err != nil {
		t.Fatalf("VerifyBundleDir = %v", err)
	}
	if v.Manifest().Version != 1 || len(v.Packs()) != 1 || v.Packs()[0].Version != 3 || v.License().SKU != SKU {
		t.Fatalf("verified = %+v %+v %+v", v.Manifest(), v.Packs(), v.License())
	}
	raw, _ := os.ReadFile(filepath.Join(f.dir, ManifestFile))
	parsed, err := ParseBundleManifest(raw)
	if err != nil || parsed.Version != 1 {
		t.Fatalf("ParseBundleManifest = %+v, %v", parsed, err)
	}
}

func TestVerifyBundleDirFailsClosed(t *testing.T) {
	other, otherPub := testKey(t)
	cases := []struct {
		name string
		edit func(t *testing.T, f *fixture)
		want error
	}{
		{"unsigned manifest", func(t *testing.T, f *fixture) { writeFile(t, f.dir, SignatureFile, nil) }, bundle.ErrUnsigned},
		{"manifest signed by another key", func(t *testing.T, f *fixture) {
			raw, _ := os.ReadFile(filepath.Join(f.dir, ManifestFile))
			writeFile(t, f.dir, SignatureFile, signBlob(t, other, raw))
		}, bundle.ErrBadSignature},
		{"tampered image archive", func(t *testing.T, f *fixture) {
			writeFile(t, f.dir, "images/valkey.tar", ociArchive(t, archiveIndex(f.pin)+" "))
		}, ErrBundleContent},
		{"missing sbom", func(t *testing.T, f *fixture) { os.Remove(filepath.Join(f.dir, "sboms/valkey.spdx.json")) }, ErrBundleContent},
		{"symlinked chart", func(t *testing.T, f *fixture) {
			p := filepath.Join(f.dir, "chart/platform.tgz")
			os.Remove(p)
			if err := os.Symlink(filepath.Join(f.dir, "licenses/third-party.json"), p); err != nil {
				t.Fatal(err)
			}
		}, ErrBundleContent},
		{"symlinked sbom directory", func(t *testing.T, f *fixture) {
			real := filepath.Join(t.TempDir(), "sboms")
			if err := os.Rename(filepath.Join(f.dir, "sboms"), real); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, filepath.Join(f.dir, "sboms")); err != nil {
				t.Fatal(err)
			}
		}, ErrBundleContent},
		{"license for another bundle", func(t *testing.T, f *fixture) {
			l, _ := ParseLicense(f.license)
			l.Digest = digestOf([]byte("another manifest"))
			f.license, _ = l.Canonical()
			f.licenseSig = signBlob(t, f.licenseKey, f.license)
		}, ErrLicenseBundleMismatch},
		{"expired license", func(t *testing.T, f *fixture) {
			l, _ := ParseLicense(f.license)
			l.NotBefore, l.ExpiresAt = fixedNow.Add(-48*time.Hour), fixedNow.Add(-time.Hour)
			f.license, _ = l.Canonical()
			f.licenseSig = signBlob(t, f.licenseKey, f.license)
		}, ErrLicenseExpired},
		{"license not signed by licensing key", func(t *testing.T, f *fixture) { f.licenseSig = signBlob(t, other, f.license) }, ErrLicenseBadSignature},
		{"pack signed by another key", func(t *testing.T, f *fixture) { f.keys.Packs = otherPub }, bundle.ErrBadSignature},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, 1, nil)
			tc.edit(t, f)
			v, err := f.verify()
			if !errors.Is(err, tc.want) {
				t.Fatalf("VerifyBundleDir = %v, want %v", err, tc.want)
			}
			if v.ok {
				t.Fatal("a failed verification returned a usable Verified")
			}
		})
	}

	// Cases that need a re-signed manifest (the vendor key signed something wrong).
	resigned := []struct {
		name   string
		mutate func(f *fixture)
		want   error
	}{
		{"pack archive digest mismatch", func(f *fixture) {
			f.manifest.Packs[0].Archive = writeFileNoT(f.dir, "packs/platform-authz-3.tar.zst", []byte("other archive"))
		}, ErrBundleContent},
		{"image archive names another digest", func(f *fixture) {
			p := f.pin
			p.Ref = strings.Replace(p.Ref, "c123", "d123", 1)
			f.manifest.Images[0].Archive = writeFileNoT(f.dir, "images/valkey.tar", ociArchiveNoT(archiveIndex(p)))
		}, ErrBundleContent},
		{"image not in bundled images.lock", func(f *fixture) {
			f.manifest.ImagesLock = writeFileNoT(f.dir, "contract/images.lock",
				[]byte("Valkey docker.io/valkey/valkey:9.1.3@sha256:"+strings.Repeat("e", 64)+"\n"))
		}, ErrBundleContent},
		{"stale pack", func(f *fixture) {
			pb, _ := bundle.ParseManifest(mustRead(f.dir, "packs/platform-authz-3.json"))
			pb.NotBefore, pb.ExpiresAt = fixedNow.Add(-48*time.Hour), fixedNow.Add(-time.Hour)
			raw, _ := pb.Canonical()
			f.manifest.Packs[0].Manifest = writeFileNoT(f.dir, "packs/platform-authz-3.json", raw)
			f.manifest.Packs[0].Signature = writeFileNoT(f.dir, "packs/platform-authz-3.json.sig", signBlobNoT(f.packKey, raw))
		}, bundle.ErrExpired},
	}
	for _, tc := range resigned {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, 1, tc.mutate)
			if _, err := f.verify(); !errors.Is(err, tc.want) {
				t.Fatalf("VerifyBundleDir = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestBundleManifestRejectsInventedToolsAndBadPaths(t *testing.T) {
	base := newFixture(t, 1, nil).manifest
	cases := map[string]func(m *BundleManifest){
		"wrong cosign":      func(m *BundleManifest) { m.Tools.Cosign = "3.1.4" },
		"wrong syft":        func(m *BundleManifest) { m.Tools.Syft = "1.53.0" },
		"traversal path":    func(m *BundleManifest) { m.Chart.Path = "chart/../../etc/passwd" },
		"absolute path":     func(m *BundleManifest) { m.Chart.Path = "/chart/platform.tgz" },
		"unknown directory": func(m *BundleManifest) { m.Chart.Path = "scanner/grype.tgz" },
		"duplicate path":    func(m *BundleManifest) { m.Licenses.Path = m.Chart.Path },
		"bad sha":           func(m *BundleManifest) { m.Chart.SHA256 = "sha256:abc" },
		"no images":         func(m *BundleManifest) { m.Images = nil },
		"no signed packs":   func(m *BundleManifest) { m.Packs = nil },
		"minio image": func(m *BundleManifest) {
			m.Images[0].Ref = "docker.io/minio/minio:RELEASE.2025-09-07T16-13-09Z@sha256:" + strings.Repeat("0", 64)
		},
		"version zero":       func(m *BundleManifest) { m.Version = 0 },
		"wrong schema":       func(m *BundleManifest) { m.Schema = "airgap-bundle/v2" },
		"fractional created": func(m *BundleManifest) { m.CreatedAt = m.CreatedAt.Add(time.Millisecond) },
	}
	for name, edit := range cases {
		m := base
		m.Images = slices.Clone(base.Images)
		edit(&m)
		if _, err := m.Canonical(); !errors.Is(err, ErrMalformedManifest) {
			t.Fatalf("%s: Canonical = %v, want ErrMalformedManifest", name, err)
		}
	}
	good, err := base.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]any
	if err := json.Unmarshal(good, &generic); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"invented scanner tool": strings.Replace(string(good), `"tools":{"cosign":"3.1.3","syft":"1.52.0"}`, `"tools":{"cosign":"3.1.3","syft":"1.52.0","grype":"0.99.0"}`, 1),
		"trivy tool":            strings.Replace(string(good), `"tools":{"cosign":"3.1.3","syft":"1.52.0"}`, `"tools":{"cosign":"3.1.3","syft":"1.52.0","trivy":"0.74.0"}`, 1),
		"duplicate key":         strings.Replace(string(good), `"version":1`, `"version":2,"version":1`, 1),
		"case-variant key":      strings.Replace(string(good), `"version":1`, `"version":1,"Version":1`, 1),
		"whitespace":            strings.Replace(string(good), `"version":1`, `"version": 1`, 1),
		"trailing data":         string(good) + "\n",
	} {
		if raw == string(good) {
			t.Fatalf("%s: edit did not apply", name)
		}
		if _, err := ParseBundleManifest([]byte(raw)); !errors.Is(err, ErrMalformedManifest) {
			t.Fatalf("%s: ParseBundleManifest = %v, want ErrMalformedManifest", name, err)
		}
	}
}

func writeFileNoT(dir, rel string, body []byte) FileRef {
	path := filepath.Join(dir, filepath.FromSlash(rel))
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, body, 0o644); err != nil {
		panic(err)
	}
	return FileRef{Path: rel, SHA256: digestOf(body)}
}

func mustRead(dir, rel string) []byte {
	raw, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
	if err != nil {
		panic(err)
	}
	return raw
}

func ociArchiveNoT(index string) []byte {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	_ = tw.WriteHeader(&tar.Header{Name: "index.json", Mode: 0o644, Size: int64(len(index))})
	_, _ = tw.Write([]byte(index))
	_ = tw.Close()
	return buf.Bytes()
}

func signBlobNoT(key *ecdsa.PrivateKey, blob []byte) []byte {
	sum := sha256.Sum256(blob)
	der, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		panic(err)
	}
	return []byte(base64.StdEncoding.EncodeToString(der))
}

func TestBundleCarriesThePinFile(t *testing.T) {
	if ContractPath != "contract/"+path.Base(toolchainpin.Path) {
		t.Fatalf("ContractPath = %q, want contract/%s", ContractPath, path.Base(toolchainpin.Path))
	}
	m := newFixture(t, 1, nil).manifest
	if _, err := m.Canonical(); err != nil {
		t.Fatalf("valid fixture manifest: %v", err)
	}
	m.VersionContract.Path = "contract/versions.md"
	if _, err := m.Canonical(); !errors.Is(err, ErrMalformedManifest) {
		t.Fatalf("manifest naming another contract path: Canonical = %v, want ErrMalformedManifest", err)
	}
}
