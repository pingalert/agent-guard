package main

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/hybrid/localpki"
)

// The demo story's tenant and its active data plane (deploy/local/demo/seed/story.json).
const (
	storyTenant    = "018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d"
	storyDataplane = "acme-eu-west-1"
)

var hybridAt = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

func runHybrid(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var stderr bytes.Buffer
	code := run(append([]string{hybridCommand}, args...), &stderr)
	return code, stderr.String()
}

// TestHybridWritesOneCheckedSet (F5): the five files are 0600 regular files holding one set that
// localpki.Check accepts for the story's data plane under the default trust domain and host; no
// authority key is written and no key byte is printed; the other key files are not touched.
func TestHybridWritesOneCheckedSet(t *testing.T) {
	dir, files := generateInto(t)
	var stderr bytes.Buffer
	if code := hybridPKI([]string{"--dir", dir, "--tenant", storyTenant, "--dataplane", storyDataplane}, &stderr, func() time.Time { return hybridAt }); code != 0 {
		t.Fatalf("demokeys hybrid exit %d: %s", code, stderr.String())
	}
	read := map[string][]byte{}
	for _, name := range hybridTargets {
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", name, info, err)
		}
		if read[name], err = os.ReadFile(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(stderr.String(), string(read[name])) {
			t.Fatalf("%s bytes printed", name)
		}
	}
	set := localpki.PKI{CACert: read[hybridCAFile], ControlCert: read[hybridControlFile], ControlKey: read[hybridControlKeyFile],
		DataplaneCert: read[hybridDataplaneFile], DataplaneKey: read[hybridDataplaneKeyFile]}
	cfg := localpki.Config{TrustDomain: "hybrid.local.agent-guard.invalid", TenantID: storyTenant, DataplaneID: storyDataplane, ControlHost: "control-api", Now: hybridAt}
	if err := localpki.Check(set, cfg, hybridAt); err != nil {
		t.Fatalf("the written set: %v", err)
	}
	block, _ := pem.Decode(read[hybridDataplaneFile])
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if want := "spiffe://hybrid.local.agent-guard.invalid/tenant/" + storyTenant + "/dataplane/" + storyDataplane; leaf.Subject.CommonName != want {
		t.Fatalf("data plane CN = %q, want %q", leaf.Subject.CommonName, want)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(targets)+len(hybridTargets) {
		t.Fatalf("%d files in the directory, want the %d key files and the five hybrid files", len(entries), len(targets))
	}
	for name, raw := range files {
		if now, err := os.ReadFile(filepath.Join(dir, name)); err != nil || !bytes.Equal(now, raw) {
			t.Fatalf("%s changed", name)
		}
	}
}

// TestHybridNeverOverwrites (F6): with any one of the five present (a dangling symlink included),
// nothing is written and the refusal says to remove all five; a second run leaves the first set
// byte for byte.
func TestHybridNeverOverwrites(t *testing.T) {
	dir := t.TempDir()
	if code, out := runHybrid(t, "--dir", dir, "--tenant", storyTenant, "--dataplane", storyDataplane); code != 0 {
		t.Fatalf("first run exit %d: %s", code, out)
	}
	first := map[string][]byte{}
	for _, name := range hybridTargets {
		first[name] = mustRead(t, dir, name)
	}
	code, out := runHybrid(t, "--dir", dir, "--tenant", storyTenant, "--dataplane", storyDataplane)
	if code != 1 || !strings.Contains(out, "remove all five hybrid files") {
		t.Fatalf("second run: exit %d %q", code, out)
	}
	for _, name := range hybridTargets {
		if !bytes.Equal(mustRead(t, dir, name), first[name]) {
			t.Fatalf("%s changed", name)
		}
	}
	for _, name := range hybridTargets {
		partial := t.TempDir()
		if err := os.Symlink(filepath.Join(partial, "missing"), filepath.Join(partial, name)); err != nil {
			t.Fatal(err)
		}
		code, out := runHybrid(t, "--dir", partial, "--tenant", storyTenant, "--dataplane", storyDataplane)
		if code != 1 || !strings.Contains(out, name+" exists; nothing was written (remove all five hybrid files") {
			t.Fatalf("%s present: exit %d %q", name, code, out)
		}
		entries, err := os.ReadDir(partial)
		if err != nil || len(entries) != 1 {
			t.Fatalf("%s present: %d entries %v", name, len(entries), err)
		}
	}
}

// TestHybridRefusesBadArguments (F7): a missing flag is a usage error and an identity the
// listener would refuse is refused before anything is written, both exit 2.
func TestHybridRefusesBadArguments(t *testing.T) {
	for name, args := range map[string][]string{
		"no tenant":           {"--dataplane", storyDataplane},
		"no data plane":       {"--tenant", storyTenant},
		"an extra argument":   {"--tenant", storyTenant, "--dataplane", storyDataplane, "extra"},
		"tenant not UUIDv7":   {"--tenant", "acme", "--dataplane", storyDataplane},
		"data plane dot-dot":  {"--tenant", storyTenant, "--dataplane", ".."},
		"trust domain scheme": {"--tenant", storyTenant, "--dataplane", storyDataplane, "--trust-domain", "spiffe://x.invalid"},
		"host with a capital": {"--tenant", storyTenant, "--dataplane", storyDataplane, "--control-host", "Control-api"},
	} {
		dir := t.TempDir()
		if code, out := runHybrid(t, append([]string{"--dir", dir}, args...)...); code != 2 {
			t.Fatalf("%s: exit %d %q", name, code, out)
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Fatalf("%s: %d files written %v", name, len(entries), err)
		}
	}
}
