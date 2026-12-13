package edition

import (
	"strings"
	"testing"
	"time"
)

const releaseKeyID = "sha256-28b16d772b21fac3f4d649a7e6026e8d"

// TestProductionKeyringIsTheReleaseKey pins the production trust root: exactly one key, the release key.
func TestProductionKeyringIsTheReleaseKey(t *testing.T) {
	if len(productionPublicKeys) != 1 {
		t.Fatalf("productionPublicKeys holds %d entries, want 1", len(productionPublicKeys))
	}
	ring, err := ProductionKeyring()
	if err != nil {
		t.Fatalf("ProductionKeyring: %v", err)
	}
	if len(ring) != 1 {
		t.Fatalf("ProductionKeyring holds %d keys, want 1", len(ring))
	}
	pub, ok := ring[releaseKeyID]
	if !ok {
		t.Fatalf("ProductionKeyring has no key %s", releaseKeyID)
	}
	if id, err := KeyID(pub); err != nil || id != releaseKeyID {
		t.Fatalf("KeyID = %q, %v; want %s", id, err, releaseKeyID)
	}
	entry := productionPublicKeys[0]
	if _, err := ParsePublicKeyPEM([]byte(entry)); err != nil {
		t.Fatalf("the entry does not parse alone: %v", err)
	}
	if strings.Contains(entry, "PRIVATE") {
		t.Fatal("the entry names a private key")
	}
	if !strings.Contains(string(readRepoFile(t, "ee/README.md")), "`"+releaseKeyID+"`") {
		t.Fatalf("ee/README.md does not name the key id %s", releaseKeyID)
	}

	// The real keyring, no injection: no licence is the open-source edition, an unknown signer is refused.
	now := func() time.Time { return testNotBefore.Add(time.Hour) }
	if st := Load(LoadOptions{Now: now}); st.Status() != StatusOSS || st.Reason() != "" || st.Trust() != "" {
		t.Fatalf("no licence: %s %q %q", st.Status(), st.Reason(), st.Trust())
	}
	file := writeTemp(t, t.TempDir(), "licence.json", mustSign(t, sampleLicence(), newKey(t)))
	if st := Load(LoadOptions{LicenceFile: file, Now: now}); st.Status() != StatusInvalid || st.Reason() != "unknown_key" {
		t.Fatalf("a licence of an unknown key: %s %q", st.Status(), st.Reason())
	}
}
