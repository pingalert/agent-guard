package main

// I-11: the package's test licence. An init (never a second TestMain: main_integration_test.go has one
// under the integration tag) replaces defaultEdition with a signed development licence of every feature, so the
// vendor kinds stay admitted; productionDefaultEdition keeps the production value.

import (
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

var productionDefaultEdition *edition.State

func init() {
	dir, err := os.MkdirTemp("", "shadow-sync-licence-")
	if err != nil {
		panic(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	id, err := types.NewUUIDv7()
	if err != nil {
		panic(err)
	}
	nb := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	raw, err := edition.Sign(edition.Licence{LicenceID: id, Licensee: "shadow-sync tests", Edition: edition.EditionDevelopment,
		Features: edition.Ascending(edition.Features), NotBefore: nb, ExpiresAt: nb.Add(24 * time.Hour)}, key)
	if err != nil {
		panic(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		panic(err)
	}
	lf, kf := filepath.Join(dir, "licence.json"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(lf, raw, 0o600); err != nil {
		panic(err)
	}
	if err := os.WriteFile(kf, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		panic(err)
	}
	st := edition.Load(edition.LoadOptions{LicenceFile: lf, DevKeyFile: kf, AllowDevKey: true})
	if !st.Enabled(edition.InventoryCrossVendor) {
		panic("shadow-sync tests: the test licence did not load: " + st.Reason())
	}
	productionDefaultEdition, defaultEdition = defaultEdition, st
	_ = os.RemoveAll(dir)
}

// TestEditionDefaultsToOSSWithoutLicence: production defaultEdition is OSS and lists no vendor kind; no licence file
// gives the test default (licensed), so loadEdition never reads a file the environment does not name.
func TestEditionDefaultsToOSSWithoutLicence(t *testing.T) {
	if productionDefaultEdition.Enabled(edition.InventoryCrossVendor) {
		t.Fatal("production default edition is not OSS")
	}
	if rt := runtime(config{}, nil, productionDefaultEdition); len(rt.Kinds) != 0 {
		t.Fatalf("OSS lists vendor kinds: %+v", rt.Kinds)
	}
	if loadEdition(func(string) string { return "" }) != defaultEdition {
		t.Fatal("no PLATFORM_LICENCE_FILE: not defaultEdition")
	}
	// An unreadable licence runs as the open-source edition.
	st := loadEdition(func(k string) string {
		if k == "PLATFORM_LICENCE_FILE" {
			return "/nonexistent/licence.json"
		}
		return ""
	})
	if st.Enabled(edition.InventoryCrossVendor) {
		t.Fatal("an unreadable licence enabled a feature")
	}
}
