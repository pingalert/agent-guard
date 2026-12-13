package edition

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeTemp(t *testing.T, dir, name string, raw []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// devLicence is a development licence of the given features signed by key, written with the key's public PEM.
func devFiles(t *testing.T, l Licence) (licenceFile, keyFile string) {
	t.Helper()
	key := newKey(t)
	dir := t.TempDir()
	return writeTemp(t, dir, "licence.json", mustSign(t, l, key)), writeTemp(t, dir, "public.pem", publicPEM(t, key))
}

func devSample() Licence {
	l := sampleLicence()
	l.Edition = "development"
	return l
}

// TestStateWindow (F3): a feature is on only when listed, from NotBefore - MaxSkew, until ExpiresAt + GracePeriod.
func TestStateWindow(t *testing.T) {
	l := devSample()
	file, keyFile := devFiles(t, l)
	var now time.Time
	st := Load(LoadOptions{LicenceFile: file, DevKeyFile: keyFile, AllowDevKey: true, Now: func() time.Time { return now }})
	for _, c := range []struct {
		name    string
		at      time.Time
		enabled bool
		status  Status
	}{
		{"before the skew", l.NotBefore.Add(-MaxSkew - time.Second), false, StatusNotYetValid},
		{"at the skew", l.NotBefore.Add(-MaxSkew), true, StatusActive},
		{"at not_before", l.NotBefore, true, StatusActive},
		{"before expiry", l.ExpiresAt.Add(-time.Second), true, StatusActive},
		{"at expiry", l.ExpiresAt, true, StatusGrace},
		{"end of grace", l.ExpiresAt.Add(GracePeriod - time.Second), true, StatusGrace},
		{"after grace", l.ExpiresAt.Add(GracePeriod), false, StatusExpired},
		{"long after", l.ExpiresAt.Add(400 * 24 * time.Hour), false, StatusExpired},
	} {
		now = c.at
		if got := st.Enabled(SIEMSinks); got != c.enabled {
			t.Errorf("%s: Enabled(siem.sinks) = %v, want %v", c.name, got, c.enabled)
		}
		if got := st.Status(); got != c.status {
			t.Errorf("%s: Status = %s, want %s", c.name, got, c.status)
		}
		if st.Enabled(TenancyMultiTenant) || st.Enabled(QuotaEditions) {
			t.Errorf("%s: an unlisted feature is enabled", c.name)
		}
	}
	oss := OSS()
	var none *State
	for _, f := range Features {
		if oss.Enabled(f) || none.Enabled(f) {
			t.Fatalf("%s enabled on OSS or a nil State", f)
		}
	}
	if oss.Status() != StatusOSS || none.Status() != StatusOSS || oss.Reason() != "" || none.Trust() != "" {
		t.Fatalf("OSS %s, nil %s", oss.Status(), none.Status())
	}
}

// TestLoadOutcomes (F4): every licence fault is Status invalid with its reason word; the development key counts only
// with AllowDevKey, and then only for edition development.
func TestLoadOutcomes(t *testing.T) {
	now := func() time.Time { return testNotBefore.Add(time.Hour) }
	dir := t.TempDir()
	file, keyFile := devFiles(t, devSample())
	enterprise, enterpriseKey := devFiles(t, sampleLicence())
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	tampered := writeTemp(t, dir, "tampered.json", bytes.Replace(raw, []byte(`"Acme Corp"`), []byte(`"Acme Corq"`), 1))
	oversized := writeTemp(t, dir, "oversized.json", append(raw, bytes.Repeat([]byte(" "), MaxLicenceBytes)...))
	malformed := writeTemp(t, dir, "malformed.json", []byte("{}\n"))
	badKey := writeTemp(t, dir, "bad.pem", []byte("not a key"))
	missing := filepath.Join(dir, "missing.json")

	for _, c := range []struct {
		name   string
		o      LoadOptions
		status Status
		reason string
		trust  Trust
	}{
		{"no file", LoadOptions{}, StatusOSS, "", ""},
		{"no file with a dev key", LoadOptions{DevKeyFile: keyFile, AllowDevKey: true}, StatusOSS, "", ""},
		{"unreadable", LoadOptions{LicenceFile: missing, DevKeyFile: keyFile, AllowDevKey: true}, StatusInvalid, "unreadable", ""},
		{"a directory", LoadOptions{LicenceFile: dir, DevKeyFile: keyFile, AllowDevKey: true}, StatusInvalid, "unreadable", ""},
		{"oversized", LoadOptions{LicenceFile: oversized, DevKeyFile: keyFile, AllowDevKey: true}, StatusInvalid, "oversized", ""},
		{"malformed", LoadOptions{LicenceFile: malformed, DevKeyFile: keyFile, AllowDevKey: true}, StatusInvalid, "malformed", ""},
		{"tampered", LoadOptions{LicenceFile: tampered, DevKeyFile: keyFile, AllowDevKey: true}, StatusInvalid, "signature", ""},
		{"dev-signed with AllowDevKey", LoadOptions{LicenceFile: file, DevKeyFile: keyFile, AllowDevKey: true}, StatusActive, "", TrustDevelopment},
		{"dev-signed without AllowDevKey", LoadOptions{LicenceFile: file, DevKeyFile: keyFile}, StatusInvalid, "unknown_key", ""},
		{"dev-signed, no key file", LoadOptions{LicenceFile: file, AllowDevKey: true}, StatusInvalid, "unknown_key", ""},
		{"dev-signed enterprise", LoadOptions{LicenceFile: enterprise, DevKeyFile: enterpriseKey, AllowDevKey: true}, StatusInvalid, "dev_key", ""},
		{"an enterprise licence of an unknown key", LoadOptions{LicenceFile: enterprise}, StatusInvalid, "unknown_key", ""},
		{"another dev key", LoadOptions{LicenceFile: file, DevKeyFile: enterpriseKey, AllowDevKey: true}, StatusInvalid, "unknown_key", ""},
		{"unreadable dev key", LoadOptions{LicenceFile: file, DevKeyFile: missing, AllowDevKey: true}, StatusInvalid, "unreadable", ""},
		{"malformed dev key", LoadOptions{LicenceFile: file, DevKeyFile: badKey, AllowDevKey: true}, StatusInvalid, "keyring", ""},
	} {
		c.o.Now = now
		st := Load(c.o)
		if st.Status() != c.status || st.Reason() != c.reason || st.Trust() != c.trust {
			t.Errorf("%s: status %s reason %q trust %q, want %s %q %q", c.name, st.Status(), st.Reason(), st.Trust(), c.status, c.reason, c.trust)
		}
		if on := st.Enabled(SIEMSinks); on != (c.status == StatusActive) {
			t.Errorf("%s: Enabled(siem.sinks) = %v", c.name, on)
		}
	}
	// The read is bounded: exactly MaxLicenceBytes still reads (and is then malformed, not oversized).
	exact := writeTemp(t, dir, "exact.json", append(bytes.TrimSuffix(raw, []byte("\n")), bytes.Repeat([]byte(" "), MaxLicenceBytes-len(raw)+1)...))
	if st := Load(LoadOptions{LicenceFile: exact, DevKeyFile: keyFile, AllowDevKey: true, Now: now}); st.Reason() != "malformed" {
		t.Fatalf("a file of exactly MaxLicenceBytes: %s", st.Reason())
	}
	// Now defaults to the wall clock.
	if st := Load(LoadOptions{LicenceFile: file, DevKeyFile: keyFile, AllowDevKey: true}); st.Status() == StatusInvalid {
		t.Fatalf("default clock: %s", st.Reason())
	}
}
