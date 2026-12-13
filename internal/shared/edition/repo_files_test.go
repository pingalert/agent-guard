package edition

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// repoRoot is the repository root, three levels above this package.
func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func readRepoFile(t *testing.T, rel string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
	return raw
}

// oneLine collapses every run of white space to one space, so a wrapped sentence compares as written.
func oneLine(raw []byte) string { return strings.Join(strings.Fields(string(raw)), " ") }

const (
	apacheSHA256 = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"
	apacheSize   = 11358
	// licenceSentence is the directory rule NOTICE and the README state (spec I-8).
	licenceSentence = "This product is licensed under the Apache License, Version 2.0 (see LICENSE), except the ee/ directory " +
		"and every path listed in ee/PATHS, which are licensed under the PingAlert Agent Guard Enterprise Licence (see ee/LICENSE). " +
		"Enterprise features run only with a valid licence key; see docs/product/editions.md."
	eeLicenceFirstLine = "PingAlert Agent Guard Enterprise Licence (DRAFT — requires legal review before use)"
)

// TestRepositoryLicenceFiles (F11): LICENSE is the apache.org Apache-2.0 text byte for byte, NOTICE and the README
// state the directory rule, ee/LICENSE is marked a draft and ee/README.md exists.
func TestRepositoryLicenceFiles(t *testing.T) {
	licence := readRepoFile(t, "LICENSE")
	sum := sha256.Sum256(licence)
	if got := hex.EncodeToString(sum[:]); got != apacheSHA256 || len(licence) != apacheSize {
		t.Fatalf("LICENSE sha256 %s size %d, want %s size %d", got, len(licence), apacheSHA256, apacheSize)
	}
	notice := readRepoFile(t, "NOTICE")
	if !bytes.HasPrefix(notice, []byte("PingAlert Agent Guard\nCopyright 2026 PingAlert.IO\n\n")) {
		t.Fatalf("NOTICE header: %q", firstLines(notice, 3))
	}
	if !strings.Contains(oneLine(notice), licenceSentence) {
		t.Fatal("NOTICE lacks the licence sentence")
	}
	readme := string(readRepoFile(t, "README.md"))
	licenceAt, statusAt := strings.Index(readme, "\n## Licence\n"), strings.Index(readme, "\n## Status")
	if licenceAt < 0 || statusAt < 0 || licenceAt > statusAt {
		t.Fatalf("README: ## Licence at %d, ## Status at %d", licenceAt, statusAt)
	}
	section := oneLine([]byte(readme[licenceAt:statusAt]))
	if !strings.Contains(section, licenceSentence) || !strings.Contains(section, "draft that requires legal review before use") {
		t.Fatalf("README ## Licence section: %q", section)
	}
	ee := readRepoFile(t, "ee/LICENSE")
	if lines := firstLines(ee, 2); len(lines) != 2 || lines[0] != eeLicenceFirstLine || !strings.Contains(lines[1], "not an offer") {
		t.Fatalf("ee/LICENSE head: %q", lines)
	}
	if n := strings.Count(string(ee), "\n\"Licensor\" means PingAlert.IO.\n"); n != 1 {
		t.Fatalf("ee/LICENSE: want one line %q, found %d", "\"Licensor\" means PingAlert.IO.", n)
	}
	if strings.Contains(string(ee), "[LICENSOR LEGAL NAME]") {
		t.Fatal("ee/LICENSE still holds the Licensor placeholder")
	}
	if n := strings.Count(oneLine(ee), "This licence is governed by the laws of [GOVERNING LAW]."); n != 1 {
		t.Fatalf("ee/LICENSE: governing law placeholder found %d times, want 1", n)
	}
	for name, raw := range map[string][]byte{
		"NOTICE":                   notice,
		"README.md":                []byte(readme),
		"ee/LICENSE":               ee,
		"ee/README.md":             readRepoFile(t, "ee/README.md"),
		"ee/PATHS":                 readRepoFile(t, "ee/PATHS"),
		"docs/product/editions.md": readRepoFile(t, "docs/product/editions.md"),
	} {
		for _, old := range []string{"ent-" + "harness Enterprise Licence", "ent-" + "harness Authors"} { // the old names, never written whole
			if strings.Contains(string(raw), old) {
				t.Fatalf("%s still contains %q", name, old)
			}
		}
	}
	if info, err := os.Stat(filepath.Join(repoRoot(t), "ee", "README.md")); err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		t.Fatalf("ee/README.md: %v", err)
	}
}

func firstLines(raw []byte, n int) []string {
	var out []string
	s := bufio.NewScanner(bytes.NewReader(raw))
	for len(out) < n && s.Scan() {
		out = append(out, s.Text())
	}
	return out
}

// eePaths is spec I-8's list, exactly.
var eePaths = []string{
	"cmd/control-api/dataplane_mtls.go",
	"cmd/control-api/hybrid_retention.go",
	"cmd/control-api/hybrid_worker.go",
	"cmd/control-api/mount_dataplane.go",
	"cmd/control-api/siem_export.go",
	"cmd/control-api/status_fleet.go",
	"internal/adapters/siemsink/",
	"internal/exec/hybrid/",
	"internal/exec/temporal/hybridretention/",
	"internal/exec/toolgw/bundle_archive.go",
	"internal/exec/toolgw/bundle_fetch.go",
	"internal/exec/toolgw/bundle_register.go",
	"internal/exec/toolgw/hybridhooks.go",
	"internal/exec/toolgw/hybridregister.go",
	"internal/modules/governance/bundle/",
	"internal/modules/governance/compliance/",
	"internal/modules/governance/eventsub/sink.go",
	"internal/modules/governance/eventsub/stream.go",
	"internal/modules/governance/eventsub/stream_service.go",
	"internal/modules/governance/eventsub/stream_store.go",
	"internal/modules/governance/hybrid/",
	"internal/modules/governance/sod/tenant_matrix.go",
	"internal/shared/airgap/",
	"internal/shared/audit/archive/exports.go",
	"internal/shared/audit/archive/exports_http.go",
	"internal/shared/audit/archive/exports_worker.go",
	"internal/shared/audit/archive/objectlock.go",
	"internal/shared/audit/archive/ocsf.go",
	"internal/shared/audit/archive/segment_sweep.go",
	"internal/shared/govsnapshot/",
}

// TestEEManifest (F11): ee/PATHS is comments then one repository-relative path per line, sorted bytewise, unique,
// no glob and none under ee/; each path exists (a directory for a trailing /, else a regular file); the list is
// spec I-8's.
func TestEEManifest(t *testing.T) {
	root := repoRoot(t)
	raw := readRepoFile(t, "ee/PATHS")
	if !bytes.HasSuffix(raw, []byte("\n")) {
		t.Fatal("ee/PATHS lacks its final newline")
	}
	var got []string
	inPaths := false
	for i, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		if strings.HasPrefix(line, "#") || (!inPaths && line == "") {
			if inPaths {
				t.Fatalf("line %d: a comment after the first path", i+1)
			}
			continue
		}
		inPaths = true
		if line == "" || line != strings.TrimSpace(line) || strings.ContainsAny(line, "*?[]{}\\ \t") ||
			strings.HasPrefix(line, "/") || strings.HasPrefix(line, "ee/") || strings.Contains(line, "..") ||
			strings.Contains(line, "//") || filepath.ToSlash(filepath.Clean(line))+suffixSlash(line) != line {
			t.Fatalf("line %d: %q is not a plain repository-relative path", i+1, line)
		}
		info, err := os.Stat(filepath.Join(root, filepath.FromSlash(strings.TrimSuffix(line, "/"))))
		if err != nil {
			t.Fatalf("line %d: %q: %v", i+1, line, err)
		}
		if strings.HasSuffix(line, "/") != info.IsDir() || (!info.IsDir() && !info.Mode().IsRegular()) {
			t.Fatalf("line %d: %q: directory %v, trailing slash %v", i+1, line, info.IsDir(), strings.HasSuffix(line, "/"))
		}
		got = append(got, line)
	}
	if !slices.IsSorted(got) || len(slices.Compact(slices.Clone(got))) != len(got) {
		t.Fatalf("ee/PATHS is not sorted bytewise and unique: %q", got)
	}
	if !slices.Equal(got, eePaths) {
		t.Fatalf("ee/PATHS = %q, want the edition's %q", got, eePaths)
	}
}

func suffixSlash(line string) string {
	if strings.HasSuffix(line, "/") {
		return "/"
	}
	return ""
}

// featureIDs are the ten stable feature ids, written out (TestFeatureIDsStable pins Features to them).
var featureIDs = []string{"inventory.cross_vendor", "identity.vendor_connectors", "oversight.maker_checker", "tenancy.multi_tenant",
	"evidence.signed_packs", "siem.sinks", "audit.object_lock", "hybrid.data_planes", "ops.fleet_status", "quota.editions"}

// TestEditionsDocCoversEveryFeature: each feature id has a row of docs/product/editions.md's table.
func TestEditionsDocCoversEveryFeature(t *testing.T) {
	doc := string(readRepoFile(t, "docs/product/editions.md"))
	for _, f := range featureIDs {
		if !strings.Contains(doc, "\n| `"+f+"` |") {
			t.Errorf("docs/product/editions.md has no table row for %s", f)
		}
	}
	if !strings.Contains(doc, "Every feature not in this table is in the open-source edition") {
		t.Error("docs/product/editions.md lacks the open-source sentence")
	}
}

// TestAvailabilityPackageRemoved pins that the removed gate-tool package does not return: not as a directory, not
// as an import string in Go source, and not in the editions doc.
func TestAvailabilityPackageRemoved(t *testing.T) {
	root := repoRoot(t)
	dir := filepath.Join(root, "internal", "modules", "governance", "availability")
	if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("%s exists (stat error %v); the package was removed", dir, err)
	}
	needle := []byte("modules/governance/" + "availability")
	roots := []string{
		filepath.Join(root, "internal"), filepath.Join(root, "cmd"),
		filepath.Join(root, "tools"), filepath.Join(root, "scripts"),
	}
	for _, start := range roots {
		err := filepath.WalkDir(start, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					return nil
				}
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") {
				return nil
			}
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			defer f.Close()
			raw, err := io.ReadAll(io.LimitReader(f, 4<<20))
			if err != nil {
				return err
			}
			if bytes.Contains(raw, needle) {
				t.Errorf("%s contains %q", path, needle)
			}
			return nil
		})
		if err != nil {
			t.Errorf("walk %s: %v", start, err)
		}
	}
	docPath := filepath.Join(root, "docs", "product", "editions.md")
	doc, err := os.ReadFile(docPath)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		t.Errorf("%s: %v", docPath, err)
	case bytes.Contains(doc, []byte("availability/")):
		t.Errorf("%s names availability/", docPath)
	}
}
