package airgap

import (
	"archive/tar"
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/bundle"
	"github.com/pingalert/agent-guard/internal/shared/toolchainpin"
)

// Bundle layout. scripts/airgap/build_bundle.sh writes exactly these names.
const (
	ManifestSchema = "airgap-bundle/v1"
	PlanSchema     = "airgap-bundle-plan/v1"
	ManifestFile   = "bundle-manifest.json"
	SignatureFile  = "bundle-manifest.json.sig"
	ImagesLockPath = "contract/images.lock"
	ContractPath   = "contract/toolchain.toml"
)

// Toolchain pins the bundle may record (the toolchain pin file). Cosign is the P5 pin;
// no other CLI, scanner or version may appear in a bundle.
const (
	CosignVersion = bundle.CosignVersion
	SyftVersion   = "1.52.0"
)

// Limits.
const (
	MaxManifestBytes = 1 << 20
	MaxVersion       = 1_000_000_000
	maxImages        = 256
	maxPacks         = 64
	maxIndexBytes    = 1 << 20
)

// Bundle errors. Every one is a deny: nothing is imported or installed after it.
var (
	ErrMalformedLock     = errors.New("airgap: malformed images.lock")
	ErrMalformedManifest = errors.New("airgap: malformed bundle manifest")
	ErrMalformedPlan     = errors.New("airgap: malformed bundle plan")
	ErrUnknownImage      = errors.New("airgap: image is not pinned in images.lock")
	ErrForbiddenImage    = errors.New("airgap: image may not be distributed in an air-gap bundle")
	ErrToolchain         = errors.New("airgap: toolchain pin missing or not the approved version")
	ErrBundleContent     = errors.New("airgap: bundle content does not match the signed manifest")
)

var (
	// [registry/]path:tag@sha256:digest; "latest" is never a pin.
	refRE     = regexp.MustCompile(`^([a-z0-9.-]+(?::[0-9]+)?/)?[a-z0-9._-]+(/[a-z0-9._-]+)*:([A-Za-z0-9._-]{1,128})@(sha256:[0-9a-f]{64})$`)
	pinNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 .()+-]{0,63}$`)
	pathRE    = regexp.MustCompile(`^(images|sboms|packs|chart|contract|licenses)/[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	forbidden = []string{"minio"} // AGPL local/CI fixture: never distributed
)

// ImagePin is one deploy/images.lock entry: a display name and a tag@digest reference.
type ImagePin struct {
	Name string `json:"name"`
	Ref  string `json:"ref"`
}

// Digest is the pinned index/manifest digest.
func (p ImagePin) Digest() string { return p.Ref[strings.LastIndex(p.Ref, "@")+1:] }

// repo is the fully qualified repository (containerd/CRI normalization: docker.io default).
func (p ImagePin) repo() string {
	path := p.Ref[:strings.LastIndex(p.Ref[:strings.LastIndex(p.Ref, "@")], ":")]
	first, _, found := strings.Cut(path, "/")
	if !found || !(strings.ContainsAny(first, ".:") || first == "localhost") {
		path = "docker.io/" + path
	}
	return path
}

// TagName is the repo:tag name the archive carries.
func (p ImagePin) TagName() string {
	tagged := p.Ref[:strings.LastIndex(p.Ref, "@")]
	return p.repo() + tagged[strings.LastIndex(tagged, ":"):]
}

// DigestName is the repo@digest name the archive carries, so the CRI resolves the pinned
// reference offline without a registry round-trip.
func (p ImagePin) DigestName() string { return p.repo() + "@" + p.Digest() }

func forbiddenRef(ref string) bool {
	lower := strings.ToLower(ref)
	return slices.ContainsFunc(forbidden, func(s string) bool { return strings.Contains(lower, s) })
}

// ParseImagesLock reads "<name> <ref>" lines; '#' lines and blank lines are ignored. Any other
// line that is not an exact tag@sha256 pin, and any duplicate name or reference, fails closed.
func ParseImagesLock(raw []byte) ([]ImagePin, error) {
	var pins []ImagePin
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 4096), 1<<16)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		i := strings.LastIndex(line, " ")
		if i < 0 {
			return nil, fmt.Errorf("%w: line %d has no name", ErrMalformedLock, n)
		}
		p := ImagePin{Name: line[:i], Ref: line[i+1:]}
		m := refRE.FindStringSubmatch(p.Ref)
		switch {
		case !pinNameRE.MatchString(p.Name):
			return nil, fmt.Errorf("%w: line %d name", ErrMalformedLock, n)
		case m == nil || !strings.Contains(p.Ref, "/"):
			return nil, fmt.Errorf("%w: line %d is not an exact tag@sha256 pin", ErrMalformedLock, n)
		case m[3] == "latest":
			return nil, fmt.Errorf("%w: line %d uses latest", ErrMalformedLock, n)
		}
		for _, q := range pins {
			if q.Name == p.Name || q.Ref == p.Ref {
				return nil, fmt.Errorf("%w: line %d duplicates %q", ErrMalformedLock, n, q.Name)
			}
		}
		pins = append(pins, p)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedLock, err)
	}
	if len(pins) == 0 {
		return nil, fmt.Errorf("%w: no pins", ErrMalformedLock)
	}
	return pins, nil
}

// Tools are the only CLIs a bundle records: Cosign (signatures) and Syft (SBOMs).
type Tools struct {
	Cosign string `json:"cosign"`
	Syft   string `json:"syft"`
}

func approvedTools() Tools { return Tools{Cosign: CosignVersion, Syft: SyftVersion} }

// BundlePlan is the build-side contract: which pins, which tools, which lock and version
// contract. build_bundle.sh --dry-run prints exactly Canonical() of the same plan.
type BundlePlan struct {
	Schema                string     `json:"schema"`
	Images                []ImagePin `json:"images"`
	Tools                 Tools      `json:"tools"`
	ImagesLockSHA256      string     `json:"images_lock_sha256"`
	VersionContractSHA256 string     `json:"version_contract_sha256"`
}

// PlanBundle selects pins from images.lock (all when names is empty, lock order) and checks
// that the version contract pins exactly the approved Cosign and Syft. A MinIO pin anywhere
// in the lock, an unknown name or a contract that does not state the approved pins fails.
func PlanBundle(lock, contract []byte, names []string) (BundlePlan, error) {
	pins, err := ParseImagesLock(lock)
	if err != nil {
		return BundlePlan{}, err
	}
	for _, p := range pins {
		if forbiddenRef(p.Ref) {
			return BundlePlan{}, fmt.Errorf("%w: %s", ErrForbiddenImage, p.Name)
		}
	}
	if err := checkContract(contract); err != nil {
		return BundlePlan{}, err
	}
	selected := pins
	if len(names) > 0 {
		selected = nil
		for _, n := range names {
			if !slices.ContainsFunc(pins, func(p ImagePin) bool { return p.Name == n }) {
				return BundlePlan{}, fmt.Errorf("%w: %q", ErrUnknownImage, n)
			}
		}
		for _, p := range pins {
			if slices.Contains(names, p.Name) {
				selected = append(selected, p)
			}
		}
	}
	return BundlePlan{Schema: PlanSchema, Images: selected, Tools: approvedTools(),
		ImagesLockSHA256: sha256Digest(lock), VersionContractSHA256: sha256Digest(contract)}, nil
}

func checkContract(contract []byte) error {
	pins, err := toolchainpin.Parse(contract)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrToolchain, err)
	}
	if pins["versions"]["Cosign"] != CosignVersion || pins["versions"]["Syft"] != SyftVersion {
		return fmt.Errorf("%w: version contract must pin Cosign %s and Syft %s exactly once", ErrToolchain, CosignVersion, SyftVersion)
	}
	return nil
}

// Canonical is the compact JSON encoding of the plan.
func (p BundlePlan) Canonical() ([]byte, error) { return json.Marshal(p) }

// ParseBundlePlan strictly decodes a canonical plan.
func ParseBundlePlan(raw []byte) (BundlePlan, error) {
	var p BundlePlan
	if err := strictDecode(raw, &p); err != nil {
		return BundlePlan{}, fmt.Errorf("%w: %v", ErrMalformedPlan, err)
	}
	canonical, err := p.Canonical()
	if err != nil || !bytes.Equal(canonical, raw) || p.Schema != PlanSchema || p.Tools != approvedTools() || len(p.Images) == 0 {
		return BundlePlan{}, fmt.Errorf("%w: not canonical", ErrMalformedPlan)
	}
	return p, nil
}

// FileRef is a bundle-relative path and the sha256 of its bytes.
type FileRef struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// BundleImage is one pinned image: its OCI archive and Syft SBOM.
type BundleImage struct {
	Name    string  `json:"name"`
	Ref     string  `json:"ref"`
	Archive FileRef `json:"archive"`
	SBOM    FileRef `json:"sbom"`
}

// BundlePack is one P5 signed policy pack: PolicyBundleV1 manifest, its Cosign signature and
// the policy archive.
type BundlePack struct {
	Manifest  FileRef `json:"manifest"`
	Signature FileRef `json:"signature"`
	Archive   FileRef `json:"archive"`
}

// BundleManifest is bundle-manifest.json, signed by the release key (cosign sign-blob).
type BundleManifest struct {
	Schema          string
	Version         int
	CreatedAt       time.Time
	Images          []BundleImage
	Packs           []BundlePack
	Chart           FileRef
	ImagesLock      FileRef
	VersionContract FileRef
	Licenses        FileRef
	Tools           Tools
}

type manifestWire struct {
	Schema          *string        `json:"schema"`
	Version         *int           `json:"version"`
	CreatedAt       *string        `json:"created_at"`
	Images          *[]BundleImage `json:"images"`
	Packs           *[]BundlePack  `json:"packs"`
	Chart           *FileRef       `json:"chart"`
	ImagesLock      *FileRef       `json:"images_lock"`
	VersionContract *FileRef       `json:"version_contract"`
	Licenses        *FileRef       `json:"licenses"`
	Tools           *Tools         `json:"tools"`
}

func (m BundleManifest) files() []FileRef {
	out := []FileRef{m.Chart, m.ImagesLock, m.VersionContract, m.Licenses}
	for _, i := range m.Images {
		out = append(out, i.Archive, i.SBOM)
	}
	for _, p := range m.Packs {
		out = append(out, p.Manifest, p.Signature, p.Archive)
	}
	return out
}

func under(ref FileRef, dir string) bool { return strings.HasPrefix(ref.Path, dir+"/") }

// Validate checks every field without normalizing.
func (m BundleManifest) Validate() error {
	bad := func(what string) error { return fmt.Errorf("%w: %s", ErrMalformedManifest, what) }
	switch {
	case m.Schema != ManifestSchema:
		return bad("schema")
	case m.Version < 1 || m.Version > MaxVersion:
		return bad("version out of range")
	case !wholeSecondUTC(m.CreatedAt):
		return bad("created_at must be whole-second UTC")
	case len(m.Images) < 1 || len(m.Images) > maxImages:
		return bad("images must be 1..256")
	case len(m.Packs) < 1 || len(m.Packs) > maxPacks:
		return bad("packs must be 1..64: an air-gap bundle carries at least one signed policy pack")
	case m.Tools != approvedTools():
		return bad("tools must be exactly cosign " + CosignVersion + " and syft " + SyftVersion)
	case m.ImagesLock.Path != ImagesLockPath, m.VersionContract.Path != ContractPath,
		!under(m.Chart, "chart"), !under(m.Licenses, "licenses"):
		return bad("contract, chart or licenses path")
	}
	var refs []string
	for _, i := range m.Images {
		p := ImagePin{Name: i.Name, Ref: i.Ref}
		if !pinNameRE.MatchString(i.Name) || refRE.FindStringSubmatch(i.Ref) == nil || !strings.Contains(i.Ref, "/") ||
			forbiddenRef(i.Ref) || slices.Contains(refs, i.Ref) || !under(i.Archive, "images") || !under(i.SBOM, "sboms") {
			return bad("image " + p.Name)
		}
		refs = append(refs, i.Ref)
	}
	for _, p := range m.Packs {
		if !under(p.Manifest, "packs") || !under(p.Signature, "packs") || !under(p.Archive, "packs") {
			return bad("pack path")
		}
	}
	var seen []string
	for _, f := range m.files() {
		if !pathRE.MatchString(f.Path) || !digestRE.MatchString(f.SHA256) || slices.Contains(seen, f.Path) {
			return bad("file " + f.Path)
		}
		seen = append(seen, f.Path)
	}
	return nil
}

// Canonical returns the exact bytes the release key signs.
func (m BundleManifest) Canonical() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	created := m.CreatedAt.Format(bundle.TimeLayout)
	images, packs := slices.Clone(m.Images), slices.Clone(m.Packs)
	if packs == nil {
		packs = []BundlePack{}
	}
	return json.Marshal(manifestWire{Schema: &m.Schema, Version: &m.Version, CreatedAt: &created, Images: &images, Packs: &packs,
		Chart: &m.Chart, ImagesLock: &m.ImagesLock, VersionContract: &m.VersionContract, Licenses: &m.Licenses, Tools: &m.Tools})
}

// ParseBundleManifest decodes a canonical manifest; anything else is ErrMalformedManifest
// (unknown fields such as an extra scanner under tools, duplicate or case-variant keys,
// whitespace, trailing data, absent or null fields).
func ParseBundleManifest(raw []byte) (BundleManifest, error) {
	if len(raw) == 0 || len(raw) > MaxManifestBytes {
		return BundleManifest{}, fmt.Errorf("%w: size", ErrMalformedManifest)
	}
	var w manifestWire
	if err := strictDecode(raw, &w); err != nil {
		return BundleManifest{}, fmt.Errorf("%w: %v", ErrMalformedManifest, err)
	}
	if w.Schema == nil || w.Version == nil || w.CreatedAt == nil || w.Images == nil || w.Packs == nil || w.Chart == nil ||
		w.ImagesLock == nil || w.VersionContract == nil || w.Licenses == nil || w.Tools == nil {
		return BundleManifest{}, fmt.Errorf("%w: missing field", ErrMalformedManifest)
	}
	created, err := time.Parse(bundle.TimeLayout, *w.CreatedAt)
	if err != nil {
		return BundleManifest{}, fmt.Errorf("%w: created_at", ErrMalformedManifest)
	}
	m := BundleManifest{Schema: *w.Schema, Version: *w.Version, CreatedAt: created.UTC(), Images: *w.Images, Packs: *w.Packs,
		Chart: *w.Chart, ImagesLock: *w.ImagesLock, VersionContract: *w.VersionContract, Licenses: *w.Licenses, Tools: *w.Tools}
	canonical, err := m.Canonical()
	if err != nil {
		return BundleManifest{}, err
	}
	if !bytes.Equal(canonical, raw) {
		return BundleManifest{}, fmt.Errorf("%w: not canonical", ErrMalformedManifest)
	}
	return m, nil
}

func strictDecode(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data")
	}
	return nil
}

// Keys are the PEM public keys an air-gapped site trusts: the release key that signs bundle
// manifests, the licensing key and the P5 policy-pack key.
type Keys struct {
	Bundle  []byte
	License []byte
	Packs   []byte
}

// Verified is a bundle that passed VerifyBundleDir. Its zero value is not verified, and it
// cannot be constructed outside this package.
type Verified struct {
	ok       bool
	manifest BundleManifest
	license  LicenseFile
	packs    []bundle.PolicyBundleV1
}

func (v Verified) Manifest() BundleManifest       { return v.manifest }
func (v Verified) License() LicenseFile           { return v.license }
func (v Verified) Packs() []bundle.PolicyBundleV1 { return slices.Clone(v.packs) }

// VerifyBundleDir verifies an extracted bundle completely offline, in this order: the release
// signature over bundle-manifest.json, the manifest, the license (signature, SKU, window, and
// that it covers these manifest bytes), every file's sha256 (regular files only, no
// symlinks), every image against the bundled images.lock and its archive's OCI index, and
// every policy pack with bundle.VerifyFresh plus its archive digest. Any failure is a deny.
func VerifyBundleDir(dir string, license, licenseSig []byte, keys Keys, now time.Time) (Verified, error) {
	raw, err := readRegular(dir, ManifestFile, MaxManifestBytes)
	if err != nil {
		return Verified{}, err
	}
	sig, err := readRegular(dir, SignatureFile, maxSignatureBytes)
	if err != nil {
		return Verified{}, fmt.Errorf("airgap: bundle manifest: %w", bundle.ErrUnsigned)
	}
	if err := verifyBlob(raw, sig, keys.Bundle); err != nil {
		return Verified{}, fmt.Errorf("airgap: bundle manifest: %w", err)
	}
	m, err := ParseBundleManifest(raw)
	if err != nil {
		return Verified{}, err
	}
	l, err := VerifyLicense(license, licenseSig, keys.License, now)
	if err != nil {
		return Verified{}, err
	}
	if err := l.Covers(raw); err != nil {
		return Verified{}, err
	}
	for _, f := range m.files() {
		if err := checkFile(dir, f); err != nil {
			return Verified{}, err
		}
	}
	lock, err := readRegular(dir, ImagesLockPath, MaxManifestBytes)
	if err != nil {
		return Verified{}, err
	}
	pins, err := ParseImagesLock(lock)
	if err != nil {
		return Verified{}, fmt.Errorf("%w: %w", ErrBundleContent, err)
	}
	for _, i := range m.Images {
		pin := ImagePin{Name: i.Name, Ref: i.Ref}
		if !slices.Contains(pins, pin) {
			return Verified{}, fmt.Errorf("%w: %s is not pinned in the bundled images.lock", ErrBundleContent, i.Ref)
		}
		if err := checkArchiveIndex(dir, i.Archive.Path, pin); err != nil {
			return Verified{}, err
		}
	}
	var packs []bundle.PolicyBundleV1
	for _, p := range m.Packs {
		pm, err1 := readRegular(dir, p.Manifest.Path, bundle.MaxManifestBytes)
		ps, err2 := readRegular(dir, p.Signature.Path, maxSignatureBytes)
		if err := errors.Join(err1, err2); err != nil {
			return Verified{}, err
		}
		pb, err := bundle.VerifyFresh(pm, ps, keys.Packs, now)
		if err != nil {
			return Verified{}, fmt.Errorf("airgap: policy pack %s: %w", p.Manifest.Path, err)
		}
		if pb.Digest != p.Archive.SHA256 {
			return Verified{}, fmt.Errorf("%w: policy pack archive %s does not match its signed digest", ErrBundleContent, p.Archive.Path)
		}
		packs = append(packs, pb)
	}
	return Verified{ok: true, manifest: m, license: l, packs: packs}, nil
}

// openRegular opens dir/rel only when every component below dir is a real directory and the
// leaf is a regular file: no symlinked file or sub-directory is followed.
func openRegular(dir, rel string) (*os.File, error) {
	path := dir
	parts := strings.Split(rel, "/")
	for i, part := range parts {
		path = filepath.Join(path, part)
		info, err := os.Lstat(path)
		leaf := i == len(parts)-1
		if err != nil || (leaf && !info.Mode().IsRegular()) || (!leaf && !info.IsDir()) {
			return nil, fmt.Errorf("%w: %s is missing, a symlink or not a regular file", ErrBundleContent, rel)
		}
	}
	f, err := os.Open(path) // #nosec G304 -- every path component was Lstat-checked above (no symlinks, regular leaf) under the bundle root
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrBundleContent, rel, err)
	}
	return f, nil
}

func readRegular(dir, rel string, limit int64) ([]byte, error) {
	f, err := openRegular(dir, rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes", ErrBundleContent, rel, limit)
	}
	return raw, nil
}

func checkFile(dir string, ref FileRef) error {
	f, err := openRegular(dir, ref.Path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrBundleContent, ref.Path, err)
	}
	if "sha256:"+hex.EncodeToString(h.Sum(nil)) != ref.SHA256 {
		return fmt.Errorf("%w: %s sha256 mismatch", ErrBundleContent, ref.Path)
	}
	return nil
}

// checkArchiveIndex requires the archive's OCI index.json to name exactly the pin's
// repo:tag and repo@digest, both targeting the pinned digest, so an archive cannot carry
// other content under a pinned name.
func checkArchiveIndex(dir, rel string, pin ImagePin) error {
	f, err := openRegular(dir, rel)
	if err != nil {
		return err
	}
	defer f.Close()
	tr := tar.NewReader(f)
	for {
		h, err := tr.Next()
		if err != nil {
			return fmt.Errorf("%w: %s has no readable index.json", ErrBundleContent, rel)
		}
		if h.Name != "index.json" {
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(tr, maxIndexBytes+1))
		if err != nil || len(raw) > maxIndexBytes {
			return fmt.Errorf("%w: %s index.json", ErrBundleContent, rel)
		}
		var idx struct {
			Manifests []struct {
				Digest      string            `json:"digest"`
				Annotations map[string]string `json:"annotations"`
			} `json:"manifests"`
		}
		if json.Unmarshal(raw, &idx) != nil || len(idx.Manifests) != 2 {
			return fmt.Errorf("%w: %s index.json must name the pin twice", ErrBundleContent, rel)
		}
		var names []string
		for _, d := range idx.Manifests {
			if d.Digest != pin.Digest() {
				return fmt.Errorf("%w: %s targets %s, pinned %s", ErrBundleContent, rel, d.Digest, pin.Digest())
			}
			names = append(names, d.Annotations["io.containerd.image.name"])
		}
		slices.Sort(names)
		want := []string{pin.TagName(), pin.DigestName()}
		slices.Sort(want)
		if !slices.Equal(names, want) {
			return fmt.Errorf("%w: %s names %v, want %v", ErrBundleContent, rel, names, want)
		}
		return nil
	}
}
