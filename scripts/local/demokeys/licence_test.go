package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/edition"
)

// TestLicenceCommand (F10): demokeys licence writes exactly the public key and a development licence of
// every feature, 0600, verified against that key, for 365 days from now; the key is never written and nothing printed
// holds PEM; an existing file (a dangling symlink included) is refused with nothing written.
func TestLicenceCommand(t *testing.T) {
	at := time.Date(2026, 12, 7, 10, 20, 30, 500_000_000, time.UTC)
	now := func() time.Time { return at }
	dir := t.TempDir()
	var stderr bytes.Buffer
	if code := mintLicence([]string{"--dir", dir}, &stderr, now); code != 0 {
		t.Fatalf("licence exit %d: %s", code, stderr.String())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if !slices.Equal(names, []string{licencePublicFile, licenceFile}) { // ReadDir order
		t.Fatalf("files written: %q", names)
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
	pubRaw, licRaw := read(licencePublicFile), read(licenceFile)
	if strings.Contains(string(pubRaw), "PRIVATE") {
		t.Fatal("a private key was written")
	}
	pub, err := edition.ParsePublicKeyPEM(pubRaw)
	if err != nil {
		t.Fatal(err)
	}
	id, err := edition.KeyID(pub)
	if err != nil {
		t.Fatal(err)
	}
	l, err := edition.Verify(licRaw, edition.Keyring{id: pub})
	if err != nil {
		t.Fatalf("the licence does not verify against the written key: %v", err)
	}
	start := at.Truncate(time.Second)
	if !slices.Equal(l.Features, edition.Ascending(edition.Features)) || len(l.Features) != 10 || l.Edition != edition.EditionDevelopment ||
		l.Licensee != "Local development" || !l.NotBefore.Equal(start) || !l.ExpiresAt.Equal(start.Add(365*24*time.Hour)) || l.MaxTenants != 0 {
		t.Fatalf("licence %+v", l)
	}
	st := edition.Load(edition.LoadOptions{LicenceFile: filepath.Join(dir, licenceFile), DevKeyFile: filepath.Join(dir, licencePublicFile),
		AllowDevKey: true, Now: now})
	if st.Status() != edition.StatusActive || st.Trust() != edition.TrustDevelopment || len(st.EnabledFeatures()) != len(edition.Features) {
		t.Fatalf("Load: %s %s %s", st.Status(), st.Reason(), st.Trust())
	}
	out := stderr.String()
	if out != "demokeys: created "+licencePublicFile+", "+licenceFile+" (0600)\n" || strings.Contains(out, "-----BEGIN") || strings.Contains(out, l.Signature) {
		t.Fatalf("printed %q", out)
	}

	// A second run refuses and changes nothing.
	stderr.Reset()
	if code := mintLicence([]string{"--dir", dir}, &stderr, now); code != 1 || !bytes.Equal(read(licenceFile), licRaw) || !bytes.Equal(read(licencePublicFile), pubRaw) {
		t.Fatalf("second run exit %d: %s", code, stderr.String())
	}
	if strings.Contains(stderr.String(), "-----BEGIN") {
		t.Fatal("PEM printed on refusal")
	}
	// One file present (a dangling symlink counts): refused, nothing written.
	for _, name := range []string{licenceFile, licencePublicFile} {
		partial := t.TempDir()
		if err := os.Symlink(filepath.Join(partial, "nowhere"), filepath.Join(partial, name)); err != nil {
			t.Fatal(err)
		}
		if code := mintLicence([]string{"--dir", partial}, &bytes.Buffer{}, now); code != 1 {
			t.Fatalf("%s present: exit %d", name, code)
		}
		if entries, _ := os.ReadDir(partial); len(entries) != 1 {
			t.Fatalf("%s present: %d entries", name, len(entries))
		}
	}
	// Usage errors exit 2; the dispatch in run reaches the command.
	for _, args := range [][]string{nil, {"--dir"}, {"--dir", dir, "extra"}, {"--nope"}} {
		if code := mintLicence(args, &bytes.Buffer{}, now); code != 2 {
			t.Fatalf("usage %q: exit %d", args, code)
		}
	}
	if code := mintLicence([]string{"--dir", filepath.Join(dir, "missing")}, &bytes.Buffer{}, now); code != 1 {
		t.Fatalf("missing directory: exit %d", code)
	}
	viaRun := t.TempDir()
	if code := run([]string{licenceCommand, "--dir", viaRun}, &bytes.Buffer{}); code != 0 {
		t.Fatalf("run licence: exit %d", code)
	}
	if entries, _ := os.ReadDir(viaRun); len(entries) != 2 {
		t.Fatalf("run licence wrote %d files", len(entries))
	}
}
