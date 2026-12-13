//go:build !devlicence

package edition

import (
	"testing"
	"time"
)

// TestReleaseBuildRefusesDevKey: a release build (no devlicence tag) never trusts the development key, in
// any environment; a licence that key signed is invalid with reason unknown_key and enables nothing.
func TestReleaseBuildRefusesDevKey(t *testing.T) {
	if DevLicenceBuild {
		t.Fatal("DevLicenceBuild is true in an untagged build")
	}
	for _, env := range []string{"local", "ci", "", "staging"} {
		if DevKeyAllowed(env) {
			t.Errorf("DevKeyAllowed(%q) is true in a release build", env)
		}
	}
	if DevKeyRefused != "development licences are not accepted by this build" {
		t.Errorf("DevKeyRefused = %q", DevKeyRefused)
	}
	l := devSample()
	file, keyFile := devFiles(t, l)
	st := Load(LoadOptions{LicenceFile: file, DevKeyFile: keyFile, AllowDevKey: DevKeyAllowed("local"),
		Now: func() time.Time { return l.NotBefore.Add(time.Hour) }})
	if st.Status() != StatusInvalid || st.Reason() != "unknown_key" || st.Trust() != "" {
		t.Fatalf("release build: status %s reason %s trust %q", st.Status(), st.Reason(), st.Trust())
	}
	for _, f := range Features {
		if st.Enabled(f) {
			t.Errorf("feature %s is enabled in a release build", f)
		}
	}
}
