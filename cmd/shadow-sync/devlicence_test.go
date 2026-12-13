package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/edition"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// TestLoadEditionFollowsBuild: loadEdition trusts the development key only in a devlicence build with
// SHADOW_SYNC_ENVIRONMENT exactly local or ci; a release build with the key set says so once on stderr and runs as
// the open-source edition (reason unknown_key).
func TestLoadEditionFollowsBuild(t *testing.T) {
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	nb := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	raw, err := edition.Sign(edition.Licence{LicenceID: id, Licensee: "build test", Edition: edition.EditionDevelopment,
		Features: edition.Ascending(edition.Features), NotBefore: nb, ExpiresAt: nb.Add(24 * time.Hour)}, key)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	lf, kf := filepath.Join(dir, "licence.json"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(lf, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kf, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	const line = "shadow-sync: warning: PLATFORM_LICENCE_DEV_PUBLIC_KEY_FILE is set: development licences are not accepted by this build\n"
	run := func(env map[string]string) (*edition.State, string) {
		t.Helper()
		var errOut bytes.Buffer
		old := stderr
		stderr = &errOut
		defer func() { stderr = old }()
		return loadEdition(func(k string) string { return env[k] }), errOut.String()
	}
	wantLine := func(release bool) string {
		if release {
			return line
		}
		return ""
	}
	release := !edition.DevLicenceBuild

	st, out := run(map[string]string{"PLATFORM_LICENCE_FILE": lf, "PLATFORM_LICENCE_DEV_PUBLIC_KEY_FILE": kf, "SHADOW_SYNC_ENVIRONMENT": "local"})
	if release {
		if st.Status() != edition.StatusInvalid || st.Reason() != "unknown_key" || st.Enabled(edition.InventoryCrossVendor) {
			t.Errorf("release build, local: status %s reason %s", st.Status(), st.Reason())
		}
	} else if !st.Enabled(edition.InventoryCrossVendor) {
		t.Errorf("devlicence build, local: the development licence did not load: %s", st.Reason())
	}
	if out != wantLine(release) {
		t.Errorf("local: stderr %q, want %q", out, wantLine(release))
	}

	st, out = run(map[string]string{"PLATFORM_LICENCE_FILE": lf, "PLATFORM_LICENCE_DEV_PUBLIC_KEY_FILE": kf, "SHADOW_SYNC_ENVIRONMENT": "staging"})
	if st.Enabled(edition.InventoryCrossVendor) {
		t.Error("staging: the feature is on")
	}
	if out != wantLine(release) {
		t.Errorf("staging: stderr %q, want %q", out, wantLine(release))
	}

	st, out = run(map[string]string{"PLATFORM_LICENCE_DEV_PUBLIC_KEY_FILE": kf, "SHADOW_SYNC_ENVIRONMENT": "local"})
	if st != defaultEdition {
		t.Error("key without a licence file: not defaultEdition")
	}
	if out != wantLine(release) {
		t.Errorf("key only: stderr %q, want %q", out, wantLine(release))
	}
}
