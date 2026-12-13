//go:build devlicence

package edition

import (
	"testing"
	"time"
)

// TestDevelopmentBuildTrustsDevKey: a devlicence build trusts the development key only for an environment
// of exactly local or ci.
func TestDevelopmentBuildTrustsDevKey(t *testing.T) {
	if !DevLicenceBuild {
		t.Fatal("DevLicenceBuild is false in a devlicence build")
	}
	for env, want := range map[string]bool{"local": true, "ci": true, "": false, "staging": false, "prod": false,
		"LOCAL": false, " local": false, "local ": false, "ci ": false, "CI": false} {
		if got := DevKeyAllowed(env); got != want {
			t.Errorf("DevKeyAllowed(%q) = %v, want %v", env, got, want)
		}
	}
	l := devSample()
	file, keyFile := devFiles(t, l)
	now := func() time.Time { return l.NotBefore.Add(time.Hour) }
	st := Load(LoadOptions{LicenceFile: file, DevKeyFile: keyFile, AllowDevKey: DevKeyAllowed("local"), Now: now})
	if st.Status() != StatusActive || st.Trust() != TrustDevelopment {
		t.Fatalf("local: status %s trust %q", st.Status(), st.Trust())
	}
	st = Load(LoadOptions{LicenceFile: file, DevKeyFile: keyFile, AllowDevKey: DevKeyAllowed("staging"), Now: now})
	if st.Status() != StatusInvalid || st.Reason() != "unknown_key" {
		t.Fatalf("staging: status %s reason %s", st.Status(), st.Reason())
	}
}
