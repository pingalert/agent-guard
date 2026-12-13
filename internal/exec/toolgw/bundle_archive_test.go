package toolgw

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/bundle"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/klauspost/compress/zstd"
)

// unit tests for the policy archive: digest, bounded in-memory extraction
// (every hostile archive is generated here; no hostile bytes are committed), policy_paths
// and the compiled bundle policy. The helpers below are shared by the loader, fetch and
// T01 registration tests.

const (
	testBundleID      = "01999999-0000-7000-8000-00000000b001"
	testPolicyPath    = "governance/tools.rego"
	bundleAllowPolicy = "package entharness.bundle\n\nallow := true\n"
)

type tarEntry struct {
	name string
	body []byte
	typ  byte
	hdr  *tar.Header // overrides name/body/typ when set (format tricks)
}

// tarZst builds a .tar.zst archive; encoder options let a test force the frame window.
func tarZst(t testing.TB, entries []tarEntry, opts ...zstd.EOption) []byte {
	t.Helper()
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	for _, e := range entries {
		hdr := e.hdr
		if hdr == nil {
			typ := e.typ
			if typ == 0 {
				typ = tar.TypeReg
			}
			hdr = &tar.Header{Name: e.name, Typeflag: typ, Mode: 0o644, Size: int64(len(e.body)), ModTime: time.Unix(0, 0)}
			if typ != tar.TypeReg {
				hdr.Size = 0
			}
			if typ == tar.TypeSymlink || typ == tar.TypeLink {
				hdr.Linkname = "/etc/passwd"
			}
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if hdr.Typeflag == tar.TypeReg {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return zstdBytes(t, raw.Bytes(), opts...)
}

func zstdBytes(t testing.TB, raw []byte, opts ...zstd.EOption) []byte {
	t.Helper()
	var out bytes.Buffer
	enc, err := zstd.NewWriter(&out, opts...)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = enc.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err = enc.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// policyArchive is a well-formed archive of regular files (sorted names).
func policyArchive(t testing.TB, files map[string]string) []byte {
	t.Helper()
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	entries := make([]tarEntry, 0, len(names))
	for _, name := range names {
		entries = append(entries, tarEntry{name: name, body: []byte(files[name])})
	}
	return tarZst(t, entries)
}

var (
	defaultArchiveOnce sync.Once
	defaultArchive     []byte
)

// defaultArchiveBytes holds governance/tools.rego allowing every call plus one unlisted
// entry (deterministic bytes, built once).
func defaultArchiveBytes() []byte {
	defaultArchiveOnce.Do(func() {
		var raw bytes.Buffer
		tw := tar.NewWriter(&raw)
		for _, f := range []struct{ name, body string }{{"README.md", "unlisted entries are ignored\n"}, {testPolicyPath, bundleAllowPolicy}} {
			if err := tw.WriteHeader(&tar.Header{Name: f.name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(f.body)), ModTime: time.Unix(0, 0)}); err != nil {
				panic(err)
			}
			if _, err := tw.Write([]byte(f.body)); err != nil {
				panic(err)
			}
		}
		if err := tw.Close(); err != nil {
			panic(err)
		}
		enc, err := zstd.NewWriter(nil)
		if err != nil {
			panic(err)
		}
		defaultArchive = enc.EncodeAll(raw.Bytes(), nil)
	})
	return bytes.Clone(defaultArchive)
}

func defaultTestArchive(testing.TB) []byte { return defaultArchiveBytes() }

func digestOf(archive []byte) string {
	sum := sha256.Sum256(archive)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// signedFor binds b to archive (digest) and signs its canonical manifest.
func signedFor(t testing.TB, s bundleSigner, b bundle.PolicyBundleV1, archive []byte) SignedBundle {
	t.Helper()
	b.Digest = digestOf(archive)
	manifest := mustCanonical(t, b)
	return SignedBundle{Manifest: manifest, Signature: s.sign(t, manifest), Archive: archive}
}

// rawTar assembles USTAR blocks by hand, for headers archive/tar refuses to write.
func rawTar(t testing.TB, blocks ...[]byte) []byte {
	t.Helper()
	var out bytes.Buffer
	for _, b := range blocks {
		out.Write(b)
	}
	out.Write(make([]byte, 1024))
	return zstdBytes(t, out.Bytes())
}

// rawHeader is one 512-byte USTAR header followed by its padded body.
func rawHeader(name string, typ byte, body []byte) []byte {
	h := make([]byte, 512)
	copy(h[0:100], name)
	copy(h[100:108], "0000644\x00")
	copy(h[108:116], "0000000\x00")
	copy(h[116:124], "0000000\x00")
	copy(h[124:136], fmt.Sprintf("%011o\x00", len(body)))
	copy(h[136:148], "00000000000\x00")
	h[156] = typ
	copy(h[257:263], "ustar\x00")
	copy(h[263:265], "00")
	for i := 148; i < 156; i++ {
		h[i] = ' '
	}
	sum := 0
	for _, c := range h {
		sum += int(c)
	}
	copy(h[148:156], fmt.Sprintf("%06o\x00 ", sum))
	padded := make([]byte, (len(body)+511)/512*512)
	copy(padded, body)
	return append(h, padded...)
}

// windowFrame is one zstd frame (no single-segment flag, no content size) whose window
// descriptor declares 2^windowLog bytes, carrying a small tar as one raw last block.
func windowFrame(t testing.TB, windowLog int) []byte {
	t.Helper()
	return windowFrameDesc(t, byte((windowLog-10)<<3))
}

// windowFrameDesc is windowFrame with a raw Window_Descriptor byte (exponent<<3 | mantissa).
func windowFrameDesc(t testing.TB, desc byte) []byte {
	t.Helper()
	var raw bytes.Buffer
	raw.Write(rawHeader("a.rego", tar.TypeReg, []byte("x")))
	raw.Write(make([]byte, 1024))
	body := raw.Bytes()
	frame := []byte{0x28, 0xB5, 0x2F, 0xFD, 0x00, desc}
	header := len(body)<<3 | 1 // Block_Size, Block_Type raw (0), Last_Block
	frame = append(frame, byte(header), byte(header>>8), byte(header>>16))
	return append(frame, body...)
}

// paxRecord is one "<len> key=value\n" PAX record.
func paxRecord(key, value string) string {
	rec := " " + key + "=" + value + "\n"
	n := len(rec)
	for {
		s := fmt.Sprintf("%d%s", n, rec)
		if len(s) == n {
			return s
		}
		n = len(s)
	}
}

// TestArchiveDigestVerified (spec §2 step 6): only the exact compressed bytes the signed
// manifest digests pass; one flipped byte, an empty archive or another archive's digest do
// not. Through the guard a mismatch is 403 bundle_digest_mismatch before any decoding, and
// the committed fixture pair (valid.tar.zst / digest-mismatch.tar.zst) behaves the same.
func TestArchiveDigestVerified(t *testing.T) {
	archive := defaultTestArchive(t)
	if !archiveDigestMatches(archive, digestOf(archive)) {
		t.Fatal("exact archive rejected")
	}
	flipped := bytes.Clone(archive)
	flipped[len(flipped)/2] ^= 0x01
	other := policyArchive(t, map[string]string{testPolicyPath: "package entharness.bundle\n\nallow := false\n"})
	for name, c := range map[string]struct{ archive []byte }{"flipped": {flipped}, "empty": {nil}, "other archive": {other}} {
		if archiveDigestMatches(c.archive, digestOf(archive)) {
			t.Fatalf("%s accepted", name)
		}
	}
	if archiveDigestMatches(archive, strings.ToUpper(digestOf(archive))) || archiveDigestMatches(archive, "") {
		t.Fatal("non-canonical digest accepted")
	}

	// Through the guard, with the digest checked before extraction.
	g := newUnitGuard(t)
	sb := signedFor(t, g.signer, testPolicyBundle(tenantA, 1, g.now.Add(-time.Hour), g.now.Add(time.Hour)), archive)
	sb.Archive = flipped
	g.src.set(sb)
	g.expectDeny(t, reasonDigestMismatch)

	// Committed fixtures: valid.tar.zst matches valid.json's digest, digest-mismatch does not.
	manifest := readFixture(t, "valid.json")
	b, err := bundle.ParseManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if !archiveDigestMatches(readFixture(t, "valid.tar.zst"), b.Digest) || archiveDigestMatches(readFixture(t, "digest-mismatch.tar.zst"), b.Digest) {
		t.Fatal("fixture digests do not behave as committed")
	}
	if _, err = bundle.Verify(manifest, readFixture(t, "valid.json.sig"), readFixture(t, "bundle-fixture-key.pub")); err != nil {
		t.Fatalf("fixture manifest does not verify under the fixture key: %v", err)
	}
}

func readFixture(t testing.TB, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "bundles", name))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestExtractRejects (spec §2 step 7): every bound and entry rule, each a sub-test.
func TestExtractRejects(t *testing.T) {
	longTraversal := strings.Repeat("d/", 60) + strings.Repeat("../", 61) + "etc/evil.rego"
	cases := map[string][]byte{
		// 9 MiB of zeros compresses to a few KiB but decodes past the 8 MiB bound.
		"bomb": tarZst(t, []tarEntry{{name: "big.rego", body: make([]byte, 9<<20)}}),
		// A frame whose header declares a 32 MiB window (over the 8 MiB decoder window).
		"window": windowFrame(t, 25),
		// 12 MiB (exponent 13, mantissa 4): over the 8 MiB window bound but under the 16 MiB
		// memory bound, so only WithDecoderMaxWindow refuses it.
		"window-12MiB": windowFrameDesc(t, 13<<3|4),
		"too-many": func() []byte {
			entries := make([]tarEntry, 0, maxArchiveEntries+1)
			for i := 0; i <= maxArchiveEntries; i++ {
				entries = append(entries, tarEntry{name: fmt.Sprintf("p/%03d.rego", i), body: []byte("x")})
			}
			return tarZst(t, entries)
		}(),
		"symlink":   tarZst(t, []tarEntry{{name: "link.rego", typ: tar.TypeSymlink}}),
		"hardlink":  tarZst(t, []tarEntry{{name: "hard.rego", typ: tar.TypeLink}}),
		"traversal": tarZst(t, []tarEntry{{name: "../evil.rego", body: []byte("x")}}),
		"absolute":  tarZst(t, []tarEntry{{name: "/etc/evil.rego", body: []byte("x")}}),
		"unclean":   tarZst(t, []tarEntry{{name: "a//b.rego", body: []byte("x")}}),
		"dot":       tarZst(t, []tarEntry{{name: "./a.rego", body: []byte("x")}}),
		"duplicate": tarZst(t, []tarEntry{{name: "a.rego", body: []byte("x")}, {name: "a.rego", body: []byte("y")}}),
		"nul": rawTar(t, rawHeader("PaxHeaders/x", tar.TypeXHeader, []byte(paxRecord("path", "a\x00b.rego"))),
			rawHeader("plain.rego", tar.TypeReg, []byte("x"))),
		"backslash": tarZst(t, []tarEntry{{name: `governance\tools.rego`, body: []byte("x")}}),
		// The USTAR name is benign; the PAX path record that overrides it traverses.
		"pax-longname": tarZst(t, []tarEntry{{hdr: &tar.Header{Name: longTraversal, Typeflag: tar.TypeReg, Size: 1, Mode: 0o644,
			Format: tar.FormatPAX, ModTime: time.Unix(0, 0)}, body: []byte("x")}}),
		"gnu-longname": tarZst(t, []tarEntry{{hdr: &tar.Header{Name: longTraversal, Typeflag: tar.TypeReg, Size: 1, Mode: 0o644,
			Format: tar.FormatGNU, ModTime: time.Unix(0, 0)}, body: []byte("x")}}),
		"pax-override": rawTar(t, rawHeader("PaxHeaders/x", tar.TypeXHeader, []byte(paxRecord("path", "../../evil.rego"))),
			rawHeader("benign.rego", tar.TypeReg, []byte("x"))),
		"non-regular": tarZst(t, []tarEntry{{name: "governance/", typ: tar.TypeDir}}),
		"fifo":        tarZst(t, []tarEntry{{name: "pipe", typ: tar.TypeFifo}}),
		"char-device": tarZst(t, []tarEntry{{name: "tty", typ: tar.TypeChar}}),
		"not-zstd":    []byte("plain text, not a zstd frame"),
		"truncated":   defaultTestArchive(t)[:40],
		"oversize":    make([]byte, MaxArchiveBytes+1),
		"empty":       nil,
	}
	for name, archive := range cases {
		t.Run(name, func(t *testing.T) {
			if files, err := extractArchive(archive); !errors.Is(err, errArchiveInvalid) {
				t.Fatalf("extract = %v (%d files), want errArchiveInvalid", err, len(files))
			}
		})
	}
	// Through the guard: a validly signed, digest-matching hostile archive is 403
	// bundle_archive_invalid.
	t.Run("guard", func(t *testing.T) {
		g := newUnitGuard(t)
		g.src.set(signedFor(t, g.signer, testPolicyBundle(tenantA, 1, g.now.Add(-time.Hour), g.now.Add(time.Hour)), cases["traversal"]))
		g.expectDeny(t, reasonArchiveInvalid)
	})
	// Control: the same hand-built frame declaring exactly the 8 MiB window is accepted, so
	// the "window" case fails on its window alone.
	t.Run("window-accepted", func(t *testing.T) {
		if files, err := extractArchive(windowFrame(t, 23)); err != nil || string(files["a.rego"]) != "x" {
			t.Fatalf("8 MiB window frame = %v %v", err, files)
		}
	})
	// Control: exactly 256 regular entries and 8 MiB of content are accepted.
	t.Run("bounds-accepted", func(t *testing.T) {
		entries := make([]tarEntry, 0, maxArchiveEntries)
		for i := 0; i < maxArchiveEntries-1; i++ {
			entries = append(entries, tarEntry{name: fmt.Sprintf("p/%03d.rego", i), body: []byte("x")})
		}
		entries = append(entries, tarEntry{name: "big.bin", body: make([]byte, 7<<20)})
		files, err := extractArchive(tarZst(t, entries))
		if err != nil || len(files) != maxArchiveEntries || len(files["big.bin"]) != 7<<20 {
			t.Fatalf("in-bounds archive = %v (%d files)", err, len(files))
		}
	})
}

// TestMissingPolicyPathDenied (spec §2 step 8): every listed policy path must be in the
// archive (403 bundle_policy_missing); unlisted entries are ignored, never compiled.
func TestMissingPolicyPathDenied(t *testing.T) {
	files := map[string][]byte{testPolicyPath: []byte(bundleAllowPolicy), "extra/broken.rego": []byte("package x\n\nthis is not rego")}
	if _, err := loadBundlePolicy(files, []string{testPolicyPath, "governance/missing.rego"}); !errors.Is(err, errPolicyMissing) {
		t.Fatalf("missing listed path = %v", err)
	}
	if p, err := loadBundlePolicy(files, []string{testPolicyPath}); err != nil || p == nil {
		t.Fatalf("unlisted broken entry was compiled: %v", err)
	}
	g := newUnitGuard(t)
	b := testPolicyBundle(tenantA, 1, g.now.Add(-time.Hour), g.now.Add(time.Hour))
	b.PolicyPaths = []string{testPolicyPath, "governance/absent.rego"}
	g.src.set(signedFor(t, g.signer, b, defaultTestArchive(t)))
	g.expectDeny(t, reasonPolicyMissing)
}

// TestPolicyCompileErrorDenied (spec §2 step 8): a listed .rego that does not
// compile (syntax, rego v0 syntax, an unsafe built-in such as http.send) is 403
// bundle_policy_invalid.
func TestPolicyCompileErrorDenied(t *testing.T) {
	for name, source := range map[string]string{
		"syntax":    "package entharness.bundle\n\nallow := {\n",
		"rego v0":   "package entharness.bundle\n\nallow { true }\n",
		"http.send": "package entharness.bundle\n\nallow := http.send({\"method\": \"GET\", \"url\": \"https://x.invalid\"}).status_code == 200\n",
		"env":       "package entharness.bundle\n\nallow := opa.runtime().env.HOME != \"\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := loadBundlePolicy(map[string][]byte{testPolicyPath: []byte(source)}, []string{testPolicyPath}); !errors.Is(err, errPolicyInvalid) {
				t.Fatalf("compile = %v, want errPolicyInvalid", err)
			}
			g := newUnitGuard(t)
			archive := policyArchive(t, map[string]string{testPolicyPath: source})
			g.src.set(signedFor(t, g.signer, testPolicyBundle(tenantA, 1, g.now.Add(-time.Hour), g.now.Add(time.Hour)), archive))
			g.expectDeny(t, reasonPolicyInvalid)
		})
	}
}

// unitGuard is a SignedBundleGuard over an in-memory source with a fixed clock.
type unitGuard struct {
	guard  *SignedBundleGuard
	src    *setSource
	signer bundleSigner
	now    time.Time
	dir    string
}

type setSource struct {
	mu  sync.Mutex
	b   *SignedBundle
	err error
}

func (s *setSource) set(b SignedBundle) { s.mu.Lock(); s.b, s.err = &b, nil; s.mu.Unlock() }

func (s *setSource) Load(context.Context, string) (SignedBundle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return SignedBundle{}, s.err
	}
	if s.b == nil {
		return SignedBundle{}, ErrBundleMissing
	}
	return cloneBundle(*s.b), nil
}

func newUnitGuard(t testing.TB) *unitGuard {
	t.Helper()
	g := &unitGuard{src: &setSource{}, signer: newBundleSigner(t), now: time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC), dir: t.TempDir()}
	guard, err := NewSignedBundleGuard(BundleGuardConfig{Source: g.src, TrustedKeys: [][]byte{g.signer.pem}, BundleID: testBundleID,
		FloorDir: g.dir, Now: func() time.Time { return g.now }})
	if err != nil {
		t.Fatal(err)
	}
	g.guard = guard
	return g
}

func (g *unitGuard) call(t testing.TB) error {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	return g.guard.Allow(ctx, privilegedEnvelope())
}

func privilegedEnvelope() *platformv1.ActionEnvelopeV1 {
	return &platformv1.ActionEnvelopeV1{TenantId: tenantA, Capability: "payments.refund.execute", Purpose: "support.triage",
		Environment: "hybrid-dp", Classification: []string{"internal"}, Resource: &platformv1.ResourceRefV1{Type: "payment", Id: "r-1"},
		Principal: &platformv1.PrincipalRefV1{Id: principalA, Type: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER}}
}

func (g *unitGuard) expectDeny(t testing.TB, reason string) {
	t.Helper()
	var denied *DeniedError
	if err := g.call(t); !errors.As(err, &denied) || denied.Reason != reason {
		t.Fatalf("guard = %v, want 403 %s", err, reason)
	}
}

func (g *unitGuard) expectPrecondition(t testing.TB, reason string) {
	t.Helper()
	var precondition *PreconditionError
	if err := g.call(t); !errors.As(err, &precondition) || precondition.Reason != reason {
		t.Fatalf("guard = %v, want 412 %s", err, reason)
	}
}
