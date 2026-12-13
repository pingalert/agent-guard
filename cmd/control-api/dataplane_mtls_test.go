package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/entitlement"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

const dpTrustDomain = "hybrid.agent-guard.invalid"

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

var serialN struct {
	sync.Mutex
	n int64
}

func nextSerial() *big.Int {
	serialN.Lock()
	defer serialN.Unlock()
	serialN.n++
	return big.NewInt(0x1000 + serialN.n)
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: nextSerial(), Subject: pkix.Name{CommonName: "hybrid test CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// issue signs a leaf; client leaves use cn (and optional URI SANs), the server leaf 127.0.0.1.
// issue signs a client leaf.
func (ca *testCA) issue(t *testing.T, cn string, uris ...string) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	return ca.issueLeaf(t, cn, false, uris...)
}

func (ca *testCA) issueLeaf(t *testing.T, cn string, server bool, uris ...string) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: nextSerial(), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	if server {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	for _, u := range uris {
		parsed, err := url.Parse(u)
		if err != nil {
			t.Fatal(err)
		}
		tmpl.URIs = append(tmpl.URIs, parsed)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, leaf
}

func dpCN(tenant, dataplane string) string {
	return fmt.Sprintf("spiffe://%s/tenant/%s/dataplane/%s", dpTrustDomain, tenant, dataplane)
}

func revocationJSON(issued time.Time, serials, planes []string) string {
	q := func(xs []string) string {
		if len(xs) == 0 {
			return "[]"
		}
		return `["` + strings.Join(xs, `","`) + `"]`
	}
	return fmt.Sprintf(`{"schema":"dataplane-revocations.v1","serials":%s,"dataplanes":%s,"issued_at":%q}`, q(serials), q(planes), issued.UTC().Format(time.RFC3339))
}

// dpFixture is a running data-plane listener with a controllable clock and revocation file.
type dpFixture struct {
	ca      *testCA
	srv     *httptest.Server
	revFile string
	clock   *time.Time
	mu      *sync.Mutex
	guard   dataplaneGuard
}

const dpTestRoute = "POST /v1/hybrid/test/{tenant_id}/{dataplane_id}"

func newDPFixture(t *testing.T) *dpFixture {
	t.Helper()
	prev := dataplaneInventory
	dataplaneInventory = []inventoryEntry{{Constructor: "test.dataplane", Plane: planeDataplane, Packs: packs(packAgpHybrid), Routes: []string{dpTestRoute}}}
	t.Cleanup(func() { dataplaneInventory = prev })
	ca := newTestCA(t)
	dir := t.TempDir()
	now := time.Now()
	mu := &sync.Mutex{}
	revFile := filepath.Join(dir, "revocations.json")
	if err := os.WriteFile(revFile, []byte(revocationJSON(now, nil, nil)), 0o600); err != nil {
		t.Fatal(err)
	}
	db, ents := fakeEntDB(t)
	ents.set(tenantA, string(packAgpHybrid), "enabled")
	f := &dpFixture{ca: ca, revFile: revFile, clock: &now, mu: mu}
	revoked := newRevocationList(revFile, time.Hour, func() time.Time { mu.Lock(); defer mu.Unlock(); return *f.clock })
	f.guard = dataplaneGuard{td: spiffeid.RequireTrustDomainFromString(dpTrustDomain), revoked: revoked,
		ents: entitlement.NewPostgres(db, nil, nil, allInstall()), refusals: newCompositionMetrics().dpRefusals}
	echo := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := dataplaneFrom(r.Context())
		body, _ := io.ReadAll(r.Body)
		_, _ = fmt.Fprintf(w, "%s|%s|%s", id.TenantID, id.DataplaneID, body)
	})
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.pem)
	serverCert, _ := ca.issueLeaf(t, "control-api", true)
	srv := httptest.NewUnstartedServer(dataplaneMux(f.guard, map[string]http.Handler{"test.dataplane": echo}))
	srv.TLS = dataplaneTLSConfig(pool, serverCert, f.guard)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	f.srv = srv
	return f
}

func (f *dpFixture) advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	*f.clock = f.clock.Add(d)
}

func (f *dpFixture) client(cert tls.Certificate, root *testCA) *http.Client {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(f.ca.pem)
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: pool, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}}}
}

func (f *dpFixture) post(c *http.Client, tenant, dataplane, body string) (int, string, error) {
	resp, err := c.Post(f.srv.URL+"/v1/hybrid/test/"+tenant+"/"+dataplane, "application/json", strings.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw), nil
}

// TestDataplaneCertificateIdentity: only a CA-verified certificate whose CN is the shipped
// SPIFFE form in the configured trust domain (and whose URI SAN, if any, equals it) completes
// the handshake; its tenant/dataplane become the request identity.
func TestDataplaneCertificateIdentity(t *testing.T) {
	f := newDPFixture(t)
	good, _ := f.ca.issue(t, dpCN(tenantA, "dp-1"))
	if code, body, err := f.post(f.client(good, f.ca), tenantA, "dp-1", `{}`); err != nil || code != 200 || !strings.HasPrefix(body, tenantA+"|dp-1|") {
		t.Fatalf("valid certificate: %d %q %v", code, body, err)
	}
	agreeing, _ := f.ca.issue(t, dpCN(tenantA, "dp-1"), dpCN(tenantA, "dp-1"))
	if code, _, err := f.post(f.client(agreeing, f.ca), tenantA, "dp-1", `{}`); err != nil || code != 200 {
		t.Fatalf("agreeing URI SAN: %d %v", code, err)
	}
	other := newTestCA(t)
	foreignCA, _ := other.issue(t, dpCN(tenantA, "dp-1"))
	refused := map[string]tls.Certificate{}
	refused["CN not SPIFFE"], _ = f.ca.issue(t, "dataplane-dp-1")
	refused["wrong trust domain"], _ = f.ca.issue(t, fmt.Sprintf("spiffe://evil.invalid/tenant/%s/dataplane/dp-1", tenantA))
	refused["wrong path"], _ = f.ca.issue(t, fmt.Sprintf("spiffe://%s/tenants/%s/dataplane/dp-1", dpTrustDomain, tenantA))
	refused["tenant not UUIDv7"], _ = f.ca.issue(t, dpCN("tenant-a", "dp-1"))
	refused["extra path segment"], _ = f.ca.issue(t, dpCN(tenantA, "dp-1/x"))
	refused["SAN disagreement"], _ = f.ca.issue(t, dpCN(tenantA, "dp-1"), dpCN(tenantA, "dp-2"))
	refused["unknown CA"] = foreignCA
	for name, cert := range refused {
		if code, _, err := f.post(f.client(cert, f.ca), tenantA, "dp-1", `{}`); err == nil {
			t.Fatalf("%s: handshake completed (%d)", name, code)
		}
	}
	// No client certificate at all.
	noCert := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: f.client(good, f.ca).Transport.(*http.Transport).TLSClientConfig.RootCAs, MinVersion: tls.VersionTLS13}}}
	if _, _, err := f.post(noCert, tenantA, "dp-1", `{}`); err == nil {
		t.Fatal("handshake without a client certificate completed")
	}
	// Unit: certIdentity parses exactly.
	_, leaf := f.ca.issue(t, dpCN(tenantA, "dp-9"))
	id, err := certIdentity(leaf, spiffeid.RequireTrustDomainFromString(dpTrustDomain))
	if err != nil || id.TenantID != tenantA || id.DataplaneID != "dp-9" {
		t.Fatalf("certIdentity = %+v %v", id, err)
	}
	_, disagree := f.ca.issue(t, dpCN(tenantA, "dp-1"), dpCN(tenantA, "dp-2"))
	if _, err := certIdentity(disagree, spiffeid.RequireTrustDomainFromString(dpTrustDomain)); err == nil || !strings.Contains(err.Error(), "URI SAN") {
		t.Fatalf("SAN disagreement accepted: %v", err)
	}
}

// TestDataplaneIdentityMismatch404: a path or body tenant_id/dataplane_id that differs from the
// certificate is 404, byte-identical to an unknown data plane (here: an unrouted path).
func TestDataplaneIdentityMismatch404(t *testing.T) {
	f := newDPFixture(t)
	cert, _ := f.ca.issue(t, dpCN(tenantA, "dp-1"))
	c := f.client(cert, f.ca)
	resp, err := c.Get(f.srv.URL + "/v1/hybrid/unknown")
	if err != nil {
		t.Fatal(err)
	}
	unknown, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	strip := func(s string) string { return requestIDField.ReplaceAllString(s, `"request_id":"-"`) }
	for name, tc := range map[string][3]string{
		"path tenant":       {tenantB, "dp-1", `{}`},
		"path dataplane":    {tenantA, "dp-2", `{}`},
		"body tenant":       {tenantA, "dp-1", `{"tenant_id":"` + tenantB + `"}`},
		"body dataplane":    {tenantA, "dp-1", `{"dataplane_id":"dp-2"}`},
		"case-variant key":  {tenantA, "dp-1", `{"Tenant_ID":"` + tenantA + `"}`},
		"duplicate key":     {tenantA, "dp-1", `{"tenant_id":"` + tenantA + `","tenant_id":"` + tenantB + `"}`},
		"non-string tenant": {tenantA, "dp-1", `{"tenant_id":1}`},
	} {
		code, body, err := f.post(c, tc[0], tc[1], tc[2])
		if err != nil {
			t.Fatal(err)
		}
		if code != http.StatusNotFound || strip(body) != strip(string(unknown)) {
			t.Fatalf("%s: %d %q (unknown data plane: %q)", name, code, body, unknown)
		}
	}
	if code, _, _ := f.post(c, tenantA, "dp-1", `{"tenant_id":"`+tenantA+`","dataplane_id":"dp-1"}`); code != 200 {
		t.Fatalf("matching body = %d", code)
	}
}

// TestRevocationHandshakeAndPerRequest: a revoked serial or data plane is refused at the
// handshake, and on an already-open keep-alive connection at its next request.
func TestRevocationHandshakeAndPerRequest(t *testing.T) {
	f := newDPFixture(t)
	cert, leaf := f.ca.issue(t, dpCN(tenantA, "dp-1"))
	c := f.client(cert, f.ca)
	if code, _, err := f.post(c, tenantA, "dp-1", `{}`); err != nil || code != 200 {
		t.Fatalf("before revocation: %d %v", code, err)
	}
	for _, tc := range []struct {
		name            string
		serials, planes []string
	}{{"serial", []string{fmt.Sprintf("%x", leaf.SerialNumber)}, nil}, {"dataplane", nil, []string{"dp-1"}}} {
		if err := os.WriteFile(f.revFile, []byte(revocationJSON(time.Now(), tc.serials, tc.planes)), 0o600); err != nil {
			t.Fatal(err)
		}
		f.advance(revocationReloadPeriod)
		// Same client: the keep-alive connection is reused; the per-request check refuses it.
		if code, _, err := f.post(c, tenantA, "dp-1", `{}`); err != nil || code != http.StatusUnauthorized {
			t.Fatalf("%s on open connection: %d %v", tc.name, code, err)
		}
		// A new connection fails the handshake.
		if _, _, err := f.post(f.client(cert, f.ca), tenantA, "dp-1", `{}`); err == nil {
			t.Fatalf("%s: handshake completed", tc.name)
		}
		_ = os.WriteFile(f.revFile, []byte(revocationJSON(time.Now(), nil, nil)), 0o600)
		f.advance(revocationReloadPeriod)
	}
}

// TestRevocationFileFailsClosed: an unreadable, invalid or stale revocation file refuses every
// connection and request and makes readiness unready.
func TestRevocationFileFailsClosed(t *testing.T) {
	f := newDPFixture(t)
	cert, _ := f.ca.issue(t, dpCN(tenantA, "dp-1"))
	c := f.client(cert, f.ca)
	if err := f.guard.revoked.Ready(context.Background()); err != nil {
		t.Fatalf("fresh file unready: %v", err)
	}
	for name, content := range map[string]string{
		"invalid JSON":   `{`,
		"unknown schema": `{"schema":"v0","serials":[],"dataplanes":[],"issued_at":"2026-10-01T00:00:00Z"}`,
		"unknown key":    `{"schema":"dataplane-revocations.v1","serials":[],"dataplanes":[],"issued_at":"2026-10-01T00:00:00Z","x":1}`,
		"bad serial":     `{"schema":"dataplane-revocations.v1","serials":["XYZ"],"dataplanes":[],"issued_at":"2026-10-01T00:00:00Z"}`,
		"stale":          revocationJSON(time.Now().Add(-2*time.Hour), nil, nil),
		"unreadable":     "",
	} {
		if name == "unreadable" {
			_ = os.Remove(f.revFile)
		} else if err := os.WriteFile(f.revFile, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		f.advance(revocationReloadPeriod)
		if f.guard.revoked.Ready(context.Background()) == nil {
			t.Fatalf("%s: readiness still ready", name)
		}
		if _, _, err := f.post(f.client(cert, f.ca), tenantA, "dp-1", `{}`); err == nil {
			t.Fatalf("%s: new connection accepted", name)
		}
		if code, _, err := f.post(c, tenantA, "dp-1", `{}`); err == nil && code == 200 {
			t.Fatalf("%s: request on an open connection served", name)
		}
	}
}

var requestIDField = regexp.MustCompile(`"request_id":"[^"]*"`)
