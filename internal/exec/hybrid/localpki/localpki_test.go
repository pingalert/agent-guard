package localpki

import (
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"slices"
	"testing"
	"time"
)

// The demo's own values: the tenant of deploy/local/demo/seed/story.json and its active data plane.
const (
	testTD     = "hybrid.local.agent-guard.invalid"
	testTenant = "018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d"
	testDP     = "acme-eu-west-1"
	testHost   = "control-api"
	testID     = "spiffe://hybrid.local.agent-guard.invalid/tenant/018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d/dataplane/acme-eu-west-1"
)

var testNow = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

func testConfig() Config {
	return Config{TrustDomain: testTD, TenantID: testTenant, DataplaneID: testDP, ControlHost: testHost, Now: testNow}
}

func parseCert(t *testing.T, raw []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("not one CERTIFICATE PEM block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func publicOf(t *testing.T, certPEM, keyPEM []byte) *ecdsa.PublicKey {
	t.Helper()
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("key pair: %v", err)
	}
	return &pair.PrivateKey.(*ecdsa.PrivateKey).PublicKey
}

// TestMintIssuesWhatBothPeersTake (F1): the authority is a CA that issues no intermediate; the
// listener's certificate serves control-api (and localhost) only; the data plane's certificate is
// a client certificate whose CN and only URI SAN are its SPIFFE ID; each key is its certificate's;
// no part is the authority's key; and Check accepts the set for its whole validity, not after.
func TestMintIssuesWhatBothPeersTake(t *testing.T) {
	c := testConfig()
	p, err := Mint(c)
	if err != nil {
		t.Fatal(err)
	}
	if err = Check(p, c, testNow); err != nil {
		t.Fatalf("Check of a fresh set: %v", err)
	}
	if err = Check(p, c, testNow.Add(Validity-time.Minute)); err != nil {
		t.Fatalf("Check just before the end of the validity: %v", err)
	}
	if err = Check(p, c, testNow.Add(Validity+time.Minute)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Check after the validity = %v, want ErrInvalid", err)
	}
	ca := parseCert(t, p.CACert)
	if !ca.IsCA || !ca.MaxPathLenZero || ca.MaxPathLen != 0 || ca.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign || ca.Subject.CommonName != caName {
		t.Fatalf("authority: IsCA=%v MaxPathLenZero=%v MaxPathLen=%d KeyUsage=%v CN=%q", ca.IsCA, ca.MaxPathLenZero, ca.MaxPathLen, ca.KeyUsage, ca.Subject.CommonName)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	control, dp := parseCert(t, p.ControlCert), parseCert(t, p.DataplaneCert)
	if !slices.Equal(control.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) || !slices.Equal(control.DNSNames, []string{testHost, "localhost"}) || control.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(control.IPAddresses) != 1 || control.IPAddresses[0].String() != "127.0.0.1" || len(control.URIs) != 0 || control.IsCA {
		t.Fatalf("listener certificate: ExtKeyUsage=%v KeyUsage=%v DNSNames=%v IPs=%v URIs=%v IsCA=%v", control.ExtKeyUsage, control.KeyUsage, control.DNSNames, control.IPAddresses, control.URIs, control.IsCA)
	}
	for _, host := range []string{testHost, "localhost", "127.0.0.1"} {
		if _, err = control.Verify(x509.VerifyOptions{Roots: roots, DNSName: host, CurrentTime: testNow, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
			t.Fatalf("listener certificate for %s: %v", host, err)
		}
	}
	if _, err = control.Verify(x509.VerifyOptions{Roots: roots, DNSName: "tool-gw", CurrentTime: testNow, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err == nil {
		t.Fatal("the listener certificate also serves tool-gw")
	}
	if dp.Subject.CommonName != testID || len(dp.URIs) != 1 || dp.URIs[0].String() != testID || len(dp.DNSNames) != 0 || len(dp.IPAddresses) != 0 ||
		!slices.Equal(dp.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) || dp.KeyUsage != x509.KeyUsageDigitalSignature || dp.IsCA {
		t.Fatalf("data plane certificate: CN=%q URIs=%v DNS=%v IPs=%v ExtKeyUsage=%v KeyUsage=%v IsCA=%v", dp.Subject.CommonName, dp.URIs, dp.DNSNames, dp.IPAddresses, dp.ExtKeyUsage, dp.KeyUsage, dp.IsCA)
	}
	if _, err = dp.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: testNow, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err == nil {
		t.Fatal("the data plane certificate can serve")
	}
	controlKey, dpKey := publicOf(t, p.ControlCert, p.ControlKey), publicOf(t, p.DataplaneCert, p.DataplaneKey)
	caKey := ca.PublicKey.(*ecdsa.PublicKey)
	if controlKey.Equal(caKey) || dpKey.Equal(caKey) || controlKey.Equal(dpKey) {
		t.Fatal("two parts of the set share a key")
	}
	for _, cert := range []*x509.Certificate{ca, control, dp} {
		if !cert.NotBefore.Equal(time.Date(2026, 12, 5, 11, 55, 0, 0, time.UTC)) || !cert.NotAfter.Equal(time.Date(2027, 12, 5, 12, 0, 0, 0, time.UTC)) {
			t.Fatalf("%s: validity %s..%s", cert.Subject.CommonName, cert.NotBefore, cert.NotAfter)
		}
	}
	if ca.SerialNumber.Cmp(control.SerialNumber) == 0 || ca.SerialNumber.Cmp(dp.SerialNumber) == 0 || control.SerialNumber.Cmp(dp.SerialNumber) == 0 {
		t.Fatal("two certificates share a serial number")
	}
	again, err := Mint(c)
	if err != nil {
		t.Fatal(err)
	}
	if parseCert(t, again.CACert).PublicKey.(*ecdsa.PublicKey).Equal(caKey) {
		t.Fatal("a second Mint reused the authority's key")
	}
}

// TestMintRefusesABadConfig (F2): an identity the listener would refuse, a host that is no DNS
// name, or no time is ErrInvalid, and nothing is issued.
func TestMintRefusesABadConfig(t *testing.T) {
	for name, mutate := range map[string]func(*Config){
		"trust domain with a capital": func(c *Config) { c.TrustDomain = "Hybrid.local.agent-guard.invalid" },
		"trust domain with a scheme":  func(c *Config) { c.TrustDomain = "spiffe://hybrid.local.agent-guard.invalid" },
		"no trust domain":             func(c *Config) { c.TrustDomain = "" },
		"tenant not a UUIDv7":         func(c *Config) { c.TenantID = "tenant-a" },
		"tenant a UUIDv4":             func(c *Config) { c.TenantID = "018f6b2a-7c3e-4a11-8b4d-9e0f1a2b3c4d" },
		"data plane dot-dot":          func(c *Config) { c.DataplaneID = ".." },
		"data plane with a slash":     func(c *Config) { c.DataplaneID = "acme/eu" },
		"no data plane":               func(c *Config) { c.DataplaneID = "" },
		"host with an underscore":     func(c *Config) { c.ControlHost = "control_api" },
		"host with a capital":         func(c *Config) { c.ControlHost = "Control-api" },
		"no host":                     func(c *Config) { c.ControlHost = "" },
		"no time":                     func(c *Config) { c.Now = time.Time{} },
	} {
		c := testConfig()
		mutate(&c)
		if p, err := Mint(c); !errors.Is(err, ErrInvalid) || p.CACert != nil || p.DataplaneKey != nil {
			t.Fatalf("%s: Mint = %v, want ErrInvalid and nothing issued", name, err)
		}
	}
	if id, err := SPIFFEID(testTD, testTenant, testDP); err != nil || id != testID {
		t.Fatalf("SPIFFEID = %q %v", id, err)
	}
}

// TestCheckRefusesAMismatchedSet (F3): parts of two sets, a key that is not its certificate's, a
// data plane certificate read under another identity and a listener read under another host are
// all ErrInvalid.
func TestCheckRefusesAMismatchedSet(t *testing.T) {
	c := testConfig()
	a, err := Mint(c)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Mint(c)
	if err != nil {
		t.Fatal(err)
	}
	other := c
	other.DataplaneID = "acme-us-east-1"
	host := c
	host.ControlHost = "tool-gw"
	cases := map[string]struct {
		p PKI
		c Config
	}{
		"another set's data plane":    {PKI{a.CACert, a.ControlCert, a.ControlKey, b.DataplaneCert, b.DataplaneKey}, c},
		"another set's listener":      {PKI{a.CACert, b.ControlCert, b.ControlKey, a.DataplaneCert, a.DataplaneKey}, c},
		"another set's authority":     {PKI{b.CACert, a.ControlCert, a.ControlKey, a.DataplaneCert, a.DataplaneKey}, c},
		"swapped data plane key":      {PKI{a.CACert, a.ControlCert, a.ControlKey, a.DataplaneCert, b.DataplaneKey}, c},
		"listener as the data plane":  {PKI{a.CACert, a.ControlCert, a.ControlKey, a.ControlCert, a.ControlKey}, c},
		"data plane as the listener":  {PKI{a.CACert, a.DataplaneCert, a.DataplaneKey, a.DataplaneCert, a.DataplaneKey}, c},
		"another data plane identity": {a, other},
		"another listener host":       {a, host},
		"a leaf as the authority":     {PKI{a.ControlCert, a.ControlCert, a.ControlKey, a.DataplaneCert, a.DataplaneKey}, c},
		"two blocks as the authority": {PKI{append(append([]byte{}, a.CACert...), b.CACert...), a.ControlCert, a.ControlKey, a.DataplaneCert, a.DataplaneKey}, c},
	}
	for name, tc := range cases {
		if err := Check(tc.p, tc.c, testNow); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: Check = %v, want ErrInvalid", name, err)
		}
	}
}
