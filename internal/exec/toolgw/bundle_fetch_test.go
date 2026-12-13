package toolgw

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/exec/hybrid"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

// unit tests for the data-plane loader: the HTTPBundleSource against an
// in-process control plane over real mutual TLS (certificates minted here, never
// committed), the maximum validity window, the (tenant, bundle) rollback floor, the cache
// fallback, the AND-ed bundle policy and fail-closed environment wiring.

// testPKI is a throwaway CA, a control-plane server certificate and a data-plane client
// certificate naming tenant A.
type testPKI struct {
	caPEM, clientCertPEM, clientKeyPEM []byte
	server                             tls.Certificate
	pool                               *x509.CertPool
}

func newTestPKI(t testing.TB) *testPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "c4-test-ca"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	p := &testPKI{caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), pool: x509.NewCertPool()}
	p.pool.AddCert(ca)
	leaf := func(serial int64, cn string, server bool) ([]byte, []byte) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
		if server {
			tmpl.ExtKeyUsage, tmpl.IPAddresses, tmpl.DNSNames = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, []net.IP{net.IPv4(127, 0, 0, 1)}, []string{"localhost"}
		} else {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	}
	serverCert, serverKey := leaf(2, "control-api", true)
	if p.server, err = tls.X509KeyPair(serverCert, serverKey); err != nil {
		t.Fatal(err)
	}
	p.clientCertPEM, p.clientKeyPEM = leaf(3, "spiffe://hybrid.agent-guard.invalid/tenant/"+tenantA+"/dataplane/dp-1", false)
	return p
}

func (p *testPKI) client(t testing.TB) *http.Client {
	t.Helper()
	c, err := hybrid.NewMTLSClient(hybrid.ClientCertificate{Cert: p.clientCertPEM, Key: p.clientKeyPEM, CACert: p.caPEM}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// files writes the client identity where HYBRID_MTLS_* point.
func (p *testPKI) files(t testing.TB) map[string]string {
	t.Helper()
	dir := t.TempDir()
	out := map[string]string{}
	for name, raw := range map[string][]byte{"HYBRID_MTLS_CA_FILE": p.caPEM, "HYBRID_MTLS_CERT_FILE": p.clientCertPEM, "HYBRID_MTLS_KEY_FILE": p.clientKeyPEM} {
		path := filepath.Join(dir, strings.ToLower(name))
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		out[name] = path
	}
	return out
}

// fakeControl serves GET /v1/policy-bundles/{bundle}/current/{artifact} over mTLS the way
// bundle.NewFetchHandler does (exact bytes, ETag = quoted manifest SHA-256).
type fakeControl struct {
	mu        sync.Mutex
	b         *SignedBundle
	mode      string // "" | "down" | "missing" | "redirect" | "oversize" | "oversize-chunked" | "torn"
	hits      atomic.Int64
	redirects atomic.Int64
	pki       *testPKI
	srv       *httptest.Server
	plain     *httptest.Server // the redirect target (plaintext); must never be reached
}

func newFakeControl(t testing.TB) *fakeControl {
	t.Helper()
	c := &fakeControl{pki: newTestPKI(t)}
	c.plain = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { c.redirects.Add(1) }))
	t.Cleanup(c.plain.Close)
	c.srv = httptest.NewUnstartedServer(http.HandlerFunc(c.serve))
	c.srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: c.pki.pool,
		Certificates: []tls.Certificate{c.pki.server}}
	c.srv.StartTLS()
	t.Cleanup(c.srv.Close)
	return c
}

func (c *fakeControl) set(b SignedBundle) { c.mu.Lock(); c.b, c.mode = &b, ""; c.mu.Unlock() }
func (c *fakeControl) setMode(m string)   { c.mu.Lock(); c.mode = m; c.mu.Unlock() }
func (c *fakeControl) url() string        { return c.srv.URL + "/v1/policy-bundles" }

func (c *fakeControl) serve(w http.ResponseWriter, r *http.Request) {
	c.hits.Add(1)
	c.mu.Lock()
	b, mode := c.b, c.mode
	c.mu.Unlock()
	prefix := "/v1/policy-bundles/" + testBundleID + "/current/"
	if r.Method != http.MethodGet || len(r.TLS.PeerCertificates) == 0 || !strings.HasPrefix(r.URL.Path, prefix) {
		http.NotFound(w, r)
		return
	}
	switch mode {
	case "down":
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	case "redirect":
		http.Redirect(w, r, c.plain.URL+r.URL.Path, http.StatusFound)
		return
	}
	if b == nil || mode == "missing" {
		http.NotFound(w, r)
		return
	}
	sum := sha256.Sum256(b.Manifest)
	etag := `"` + hex.EncodeToString(sum[:]) + `"`
	var body []byte
	switch strings.TrimPrefix(r.URL.Path, prefix) {
	case "manifest":
		body = b.Manifest
	case "signature":
		body = b.Signature
	case "archive":
		body = b.Archive
		if mode == "torn" {
			etag = `"` + strings.Repeat("0", 64) + `"`
		}
		if strings.HasPrefix(mode, "oversize") {
			body = make([]byte, MaxArchiveBytes+1)
		}
	default:
		http.NotFound(w, r)
		return
	}
	w.Header().Set("ETag", etag)
	if mode == "oversize-chunked" && len(body) > MaxArchiveBytes {
		w.WriteHeader(http.StatusOK)
		for off := 0; off < len(body); off += 1 << 20 {
			_, _ = w.Write(body[off:min(off+1<<20, len(body))])
			w.(http.Flusher).Flush()
		}
		return
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = w.Write(body)
}

// env is a complete, valid data-plane environment for this control plane.
func (c *fakeControl) env(t testing.TB, dir string, keyFiles ...string) map[string]string {
	t.Helper()
	env := map[string]string{"AGP_HYBRID_ENABLED": "true", "TOOLGW_BUNDLE_DIR": dir, "TOOLGW_BUNDLE_PUBLIC_KEY_FILES": strings.Join(keyFiles, ","),
		"TOOLGW_BUNDLE_SOURCE_URL": c.url(), "TOOLGW_BUNDLE_ID": testBundleID, "HYBRID_TENANT_ID": tenantA}
	for k, v := range c.pki.files(t) {
		env[k] = v
	}
	return env
}

// loader is an HTTPBundleSource plus guard over one cache directory and one clock.
type loader struct {
	src   *HTTPBundleSource
	guard *SignedBundleGuard
	clock *testClock
	dir   string
}

func newLoader(t testing.TB, c *fakeControl, signer bundleSigner, dir string, clock *testClock) *loader {
	t.Helper()
	src, err := NewHTTPBundleSource(HTTPBundleSourceConfig{Client: c.pki.client(t), BaseURL: c.url(), TenantID: tenantA, BundleID: testBundleID,
		CacheDir: dir, Refresh: 10 * time.Second, Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	guard, err := NewSignedBundleGuard(BundleGuardConfig{Source: src, TrustedKeys: [][]byte{signer.pem}, BundleID: testBundleID,
		FloorDir: dir, Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	return &loader{src: src, guard: guard, clock: clock, dir: dir}
}

func (l *loader) allow(t testing.TB) error {
	t.Helper()
	return l.guard.Allow(bundleCtx(t, tenantA), privilegedEnvelope())
}

// refetch lifts the per-tenant rate limit so the next Load fetches.
func refetch(src *HTTPBundleSource) {
	src.mu.Lock()
	src.lastFetch = time.Time{}
	src.mu.Unlock()
}

func wantPrecondition(t testing.TB, err error, reason string) {
	t.Helper()
	var precondition *PreconditionError
	if !errors.As(err, &precondition) || precondition.Reason != reason {
		t.Fatalf("guard = %v, want 412 %s", err, reason)
	}
}

func wantDenied(t testing.TB, err error, reason string) {
	t.Helper()
	var denied *DeniedError
	if !errors.As(err, &denied) || denied.Reason != reason {
		t.Fatalf("guard = %v, want 403 %s", err, reason)
	}
}

func floorFile(dir string) string {
	return filepath.Join(dir, tenantA+"."+testBundleID+".floor")
}

// TestMaxValidityWindow (spec §2 step 4): expires_at - not_before above the maximum
// (default 72h) is 412 bundle_validity_too_long even while inside the window; exactly the
// maximum is accepted; the configured maximum is bounded 1h..720h.
func TestMaxValidityWindow(t *testing.T) {
	g := newUnitGuard(t)
	archive := defaultTestArchive(t)
	g.src.set(signedFor(t, g.signer, testPolicyBundle(tenantA, 1, g.now.Add(-time.Hour), g.now.Add(71*time.Hour)), archive))
	if err := g.call(t); err != nil {
		t.Fatalf("exactly 72h = %v", err)
	}
	g.src.set(signedFor(t, g.signer, testPolicyBundle(tenantA, 2, g.now.Add(-time.Hour), g.now.Add(71*time.Hour+time.Second)), archive))
	g.expectPrecondition(t, reasonBundleValidityLong)
	g.src.set(signedFor(t, g.signer, testPolicyBundle(tenantA, 2, g.now.Add(-24*time.Hour), g.now.Add(720*time.Hour)), archive))
	g.expectPrecondition(t, reasonBundleValidityLong)

	short, err := NewSignedBundleGuard(BundleGuardConfig{Source: g.src, TrustedKeys: [][]byte{g.signer.pem}, BundleID: testBundleID,
		FloorDir: t.TempDir(), MaxValidity: time.Hour, Now: func() time.Time { return g.now }})
	if err != nil {
		t.Fatal(err)
	}
	g.src.set(signedFor(t, g.signer, testPolicyBundle(tenantA, 3, g.now.Add(-time.Minute), g.now.Add(time.Hour)), archive))
	wantPrecondition(t, short.Allow(bundleCtx(t, tenantA), privilegedEnvelope()), reasonBundleValidityLong)
	for _, bad := range []time.Duration{59 * time.Minute, 721 * time.Hour, -time.Hour} {
		if _, err := NewSignedBundleGuard(BundleGuardConfig{Source: g.src, TrustedKeys: [][]byte{g.signer.pem}, BundleID: testBundleID,
			FloorDir: t.TempDir(), MaxValidity: bad}); err == nil {
			t.Fatalf("max validity %s accepted", bad)
		}
	}
}

// TestRollbackFloorMonotonic (spec §2 step 5): the floor per (tenant, bundle_id) rises with
// every successful load and never falls; a version below it is 412 bundle_rollback; the same
// version again is fine; another bundle id has its own floor file; a manifest naming another
// bundle_id than the configured one is 403 bundle_malformed.
func TestRollbackFloorMonotonic(t *testing.T) {
	g := newUnitGuard(t)
	archive := defaultTestArchive(t)
	at := func(version int) SignedBundle {
		return signedFor(t, g.signer, testPolicyBundle(tenantA, version, g.now.Add(-time.Hour), g.now.Add(time.Hour)), archive)
	}
	floor := func() string { raw, _ := os.ReadFile(floorFile(g.dir)); return string(raw) }
	g.src.set(at(3))
	if err := g.call(t); err != nil || floor() != "3\n" {
		t.Fatalf("v3 = %v floor %q", err, floor())
	}
	g.src.set(at(2))
	g.expectPrecondition(t, reasonBundleRollback)
	if floor() != "3\n" {
		t.Fatalf("rollback attempt moved the floor: %q", floor())
	}
	g.src.set(at(3))
	if err := g.call(t); err != nil {
		t.Fatalf("same version = %v", err)
	}
	g.src.set(at(5))
	if err := g.call(t); err != nil || floor() != "5\n" {
		t.Fatalf("v5 = %v floor %q", err, floor())
	}
	for _, v := range []int{4, 3, 1} {
		g.src.set(at(v))
		g.expectPrecondition(t, reasonBundleRollback)
	}
	if floor() != "5\n" {
		t.Fatalf("floor fell: %q", floor())
	}
	// A denied bundle policy still loaded: the floor rises after step 8, before step 9.
	denyAll := policyArchive(t, map[string]string{testPolicyPath: "package entharness.bundle\n\nallow := false\n"})
	g.src.set(signedFor(t, g.signer, testPolicyBundle(tenantA, 6, g.now.Add(-time.Hour), g.now.Add(time.Hour)), denyAll))
	g.expectDeny(t, reasonPolicyDenied)
	if floor() != "6\n" {
		t.Fatalf("floor after a loaded v6 = %q", floor())
	}
	// A failed load never raises the floor.
	g.src.set(signedFor(t, g.signer, testPolicyBundle(tenantA, 9, g.now.Add(-time.Hour), g.now.Add(time.Hour)), policyArchive(t, map[string]string{"x": "y"})))
	g.expectDeny(t, reasonPolicyMissing)
	if floor() != "6\n" {
		t.Fatalf("failed load moved the floor: %q", floor())
	}

	// Another bundle id over the same directory: its own floor, no interference.
	otherID := "01999999-0000-7000-8000-00000000b002"
	other, err := NewSignedBundleGuard(BundleGuardConfig{Source: g.src, TrustedKeys: [][]byte{g.signer.pem}, BundleID: otherID, FloorDir: g.dir,
		Now: func() time.Time { return g.now }})
	if err != nil {
		t.Fatal(err)
	}
	b := testPolicyBundle(tenantA, 1, g.now.Add(-time.Hour), g.now.Add(time.Hour))
	b.BundleID = otherID
	g.src.set(signedFor(t, g.signer, b, archive))
	if err = other.Allow(bundleCtx(t, tenantA), privilegedEnvelope()); err != nil {
		t.Fatalf("other bundle v1 = %v", err)
	}
	if raw, _ := os.ReadFile(filepath.Join(g.dir, tenantA+"."+otherID+".floor")); string(raw) != "1\n" || floor() != "6\n" {
		t.Fatalf("floors not keyed by (tenant, bundle): other=%q this=%q", raw, floor())
	}
	// The configured guard refuses that other bundle's manifest outright.
	g.expectDeny(t, reasonBundleMalformed)
}

// TestFloorRecheckedOnCache (spec §2 step 5): a cached copy served while the control plane
// is unreachable is re-checked against the floor -- from memory and after a restart from
// the cache directory -- so a floor raised meanwhile turns it into 412 bundle_rollback.
func TestFloorRecheckedOnCache(t *testing.T) {
	ctl := newFakeControl(t)
	signer := newBundleSigner(t)
	clock := &testClock{now: time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC)}
	dir := t.TempDir()
	l := newLoader(t, ctl, signer, dir, clock)
	ctl.set(signedFor(t, signer, testPolicyBundle(tenantA, 3, clock.Now().Add(-time.Hour), clock.Now().Add(time.Hour)), defaultTestArchive(t)))
	if err := l.allow(t); err != nil {
		t.Fatalf("v3 = %v", err)
	}
	ctl.setMode("down")
	clock.Advance(11 * time.Second)
	if err := l.allow(t); err != nil {
		t.Fatalf("cached v3 with control down = %v", err)
	}
	// Another loader instance over the same directory loaded v4 (floor 4).
	if err := os.WriteFile(floorFile(dir), []byte("4\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	clock.Advance(11 * time.Second)
	wantPrecondition(t, l.allow(t), reasonBundleRollback)
	restarted := newLoader(t, ctl, signer, dir, clock)
	wantPrecondition(t, restarted.allow(t), reasonBundleRollback)
}

// TestFloorCorruptFailsClosed (spec §2 step 5): a floor file that exists but cannot be read
// as one canonical version is 503 (ErrDependency), never "no floor", and is left untouched.
func TestFloorCorruptFailsClosed(t *testing.T) {
	for name, content := range map[string]string{"garbage": "abc\n", "zero": "0\n", "negative": "-1\n", "two values": "3 4\n",
		"empty": "", "leading zero": "03\n", "oversized": strings.Repeat("9", 64), "over max": "1000000001\n", "crlf": "3\r\n"} {
		t.Run(name, func(t *testing.T) {
			g := newUnitGuard(t)
			if err := os.WriteFile(floorFile(g.dir), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			g.src.set(signedFor(t, g.signer, testPolicyBundle(tenantA, 7, g.now.Add(-time.Hour), g.now.Add(time.Hour)), defaultTestArchive(t)))
			if err := g.call(t); !errors.Is(err, ErrDependency) {
				t.Fatalf("corrupt floor %q = %v, want 503", content, err)
			}
			if raw, _ := os.ReadFile(floorFile(g.dir)); string(raw) != content {
				t.Fatalf("corrupt floor overwritten: %q", raw)
			}
		})
	}
	t.Run("directory", func(t *testing.T) {
		g := newUnitGuard(t)
		if err := os.Mkdir(floorFile(g.dir), 0o700); err != nil {
			t.Fatal(err)
		}
		g.src.set(signedFor(t, g.signer, testPolicyBundle(tenantA, 7, g.now.Add(-time.Hour), g.now.Add(time.Hour)), defaultTestArchive(t)))
		if err := g.call(t); !errors.Is(err, ErrDependency) {
			t.Fatalf("floor directory = %v, want 503", err)
		}
	})
	t.Run("unwritable", func(t *testing.T) {
		g := newUnitGuard(t)
		g.guard.floorDir = filepath.Join(g.dir, "absent")
		g.src.set(signedFor(t, g.signer, testPolicyBundle(tenantA, 7, g.now.Add(-time.Hour), g.now.Add(time.Hour)), defaultTestArchive(t)))
		if err := g.call(t); !errors.Is(err, ErrDependency) {
			t.Fatalf("unwritable floor = %v, want 503", err)
		}
	})
}

// TestFetchRefusesRedirectAndHTTP (spec §2): the source URL must be https; a redirect from
// the control plane is never followed (the plaintext target is never reached) and nothing
// is admitted.
func TestFetchRefusesRedirectAndHTTP(t *testing.T) {
	ctl := newFakeControl(t)
	client := ctl.pki.client(t)
	base := HTTPBundleSourceConfig{Client: client, TenantID: tenantA, BundleID: testBundleID, CacheDir: t.TempDir()}
	for name, u := range map[string]string{
		"http":            strings.Replace(ctl.url(), "https://", "http://", 1),
		"no scheme":       strings.TrimPrefix(ctl.url(), "https://"),
		"query":           ctl.url() + "?x=1",
		"userinfo":        strings.Replace(ctl.url(), "https://", "https://u:p@", 1),
		"wrong path":      ctl.srv.URL + "/v1/other",
		"empty":           "",
		"fragment":        ctl.url() + "#x",
		"host only":       "https:///v1/policy-bundles",
		"ftp":             strings.Replace(ctl.url(), "https://", "ftp://", 1),
		"http upper":      strings.Replace(ctl.url(), "https://", "HTTP://", 1),
		"scheme-relative": "//" + strings.TrimPrefix(ctl.url(), "https://"),
	} {
		cfg := base
		cfg.BaseURL = u
		if _, err := NewHTTPBundleSource(cfg); err == nil {
			t.Fatalf("%s source URL %q accepted", name, u)
		}
	}
	for _, ok := range []string{ctl.srv.URL, ctl.srv.URL + "/", ctl.url(), ctl.url() + "/"} {
		cfg := base
		cfg.BaseURL = ok
		src, err := NewHTTPBundleSource(cfg)
		if err != nil || src.base != ctl.url() {
			t.Fatalf("source URL %q = %v (base %q)", ok, err, src.base)
		}
	}
	permissive := *client
	permissive.CheckRedirect = nil
	cfg := base
	cfg.BaseURL, cfg.Client = ctl.url(), &permissive
	if _, err := NewHTTPBundleSource(cfg); err == nil {
		t.Fatal("a client that follows redirects accepted")
	}

	signer := newBundleSigner(t)
	clock := &testClock{now: time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC)}
	l := newLoader(t, ctl, signer, t.TempDir(), clock)
	ctl.set(signedFor(t, signer, testPolicyBundle(tenantA, 1, clock.Now().Add(-time.Hour), clock.Now().Add(time.Hour)), defaultTestArchive(t)))
	ctl.setMode("redirect")
	before := metricValue(t, loaderMetrics.fetches.WithLabelValues("refused"))
	if err := l.allow(t); !errors.Is(err, ErrDependency) {
		t.Fatalf("redirected fetch = %v, want 503", err)
	}
	if ctl.redirects.Load() != 0 {
		t.Fatal("the redirect target was reached")
	}
	if got := metricValue(t, loaderMetrics.fetches.WithLabelValues("refused")); got != before+1 {
		t.Fatalf("refused fetches = %v, want %v", got, before+1)
	}
}

// TestFetchOversizeArchive (spec §2): an archive over MaxArchiveBytes is refused on the
// compressed bytes before decoding, whether declared (Content-Length) or streamed; a torn
// fetch (artifacts of different versions) is never combined.
func TestFetchOversizeArchive(t *testing.T) {
	for _, mode := range []string{"oversize", "oversize-chunked", "torn"} {
		t.Run(mode, func(t *testing.T) {
			ctl := newFakeControl(t)
			signer := newBundleSigner(t)
			clock := &testClock{now: time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC)}
			l := newLoader(t, ctl, signer, t.TempDir(), clock)
			ctl.set(signedFor(t, signer, testPolicyBundle(tenantA, 1, clock.Now().Add(-time.Hour), clock.Now().Add(time.Hour)), defaultTestArchive(t)))
			ctl.setMode(mode)
			if _, err := l.src.fetch(context.Background()); err == nil {
				t.Fatal("fetch accepted")
			} else if mode != "torn" && !errors.Is(err, errBundleFetchRefused) {
				t.Fatalf("fetch = %v, want refused", err)
			}
			refetch(l.src)
			if err := l.allow(t); !errors.Is(err, ErrDependency) {
				t.Fatalf("guard = %v, want 503 (nothing verified to fall back to)", err)
			}
		})
	}
}

// TestFetchFailureServesVerifiedCacheUntilExpiry (spec §2): with the control plane down the
// last verified copy is served (from memory, and after a restart from the cache directory,
// re-verified) until its signed expires_at, then 412 bundle_stale; with nothing verified it
// is 503; an authoritative 404 is bundle_missing with no fallback; a fetched copy that fails
// verification is denied, never replaced by the cache; fetches are rate-limited.
func TestFetchFailureServesVerifiedCacheUntilExpiry(t *testing.T) {
	ctl := newFakeControl(t)
	signer := newBundleSigner(t)
	start := time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC)
	clock := &testClock{now: start}
	dir := t.TempDir()
	l := newLoader(t, ctl, signer, dir, clock)
	good := signedFor(t, signer, testPolicyBundle(tenantA, 1, start.Add(-time.Hour), start.Add(time.Hour)), defaultTestArchive(t))
	ctl.set(good)
	if err := l.allow(t); err != nil {
		t.Fatalf("fresh = %v", err)
	}
	for _, name := range []string{tenantA + ".json", tenantA + ".json.sig", tenantA + ".tar.zst"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("verified copy not cached: %v", err)
		}
	}
	// Rate limit: within the refresh interval nothing is fetched again.
	hits := ctl.hits.Load()
	for i := 0; i < 5; i++ {
		if err := l.allow(t); err != nil {
			t.Fatal(err)
		}
	}
	if ctl.hits.Load() != hits {
		t.Fatalf("fetched within the refresh interval: %d requests", ctl.hits.Load()-hits)
	}

	ctl.setMode("down")
	clock.Advance(11 * time.Second)
	if err := l.allow(t); err != nil {
		t.Fatalf("cached copy with control down = %v", err)
	}
	if metricValue(t, loaderMetrics.cacheAge) < 10 {
		t.Fatalf("cache age = %v", metricValue(t, loaderMetrics.cacheAge))
	}
	restarted := newLoader(t, ctl, signer, dir, clock)
	if err := restarted.allow(t); err != nil {
		t.Fatalf("restart with control down, disk cache = %v", err)
	}
	clock.Advance(time.Hour)
	wantPrecondition(t, l.allow(t), reasonBundleStale)
	wantPrecondition(t, restarted.allow(t), reasonBundleStale)

	// A tampered disk cache is re-verified and denied, never trusted.
	tampered := newLoader(t, ctl, signer, dir, &testClock{now: start})
	if err := os.WriteFile(filepath.Join(dir, tenantA+".tar.zst"), []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantDenied(t, tampered.allow(t), reasonDigestMismatch)

	// Nothing verified and the control plane down: 503.
	empty := newLoader(t, ctl, signer, t.TempDir(), &testClock{now: start})
	if err := empty.allow(t); !errors.Is(err, ErrDependency) {
		t.Fatalf("no cache, control down = %v, want 503", err)
	}

	// 404 is authoritative: bundle_missing even though a verified copy exists.
	fresh := newLoader(t, ctl, signer, t.TempDir(), &testClock{now: start})
	ctl.set(good)
	if err := fresh.allow(t); err != nil {
		t.Fatal(err)
	}
	ctl.setMode("missing")
	refetch(fresh.src)
	wantPrecondition(t, fresh.allow(t), reasonBundleMissing)

	// A fetched bundle that fails verification is denied, not swapped for the cached one.
	other := newBundleSigner(t)
	ctl.set(signedFor(t, other, testPolicyBundle(tenantA, 2, start.Add(-time.Hour), start.Add(time.Hour)), defaultTestArchive(t)))
	refetch(fresh.src)
	wantDenied(t, fresh.allow(t), reasonBundleSignature)

	// A source never serves another tenant.
	if _, err := fresh.src.Load(context.Background(), tenantB); !errors.Is(err, ErrBundleMissing) {
		t.Fatalf("foreign tenant load = %v", err)
	}
}

// TestBundlePolicyDecisionAnded (spec §2 step 9): data.entharness.bundle.allow is ANDed
// with every existing check: a platform allow plus a bundle false/undefined/non-boolean is
// 403 bundle_policy_denied before any side effect (audited); a bundle allow never overrides
// a platform deny; the bundle policy sees the platform authorization input.
func TestBundlePolicyDecisionAnded(t *testing.T) {
	g := newUnitGuard(t)
	on := newHybridHarness(t, true)
	if err := RegisterBundleGuard(g.guard); err != nil {
		t.Fatal(err)
	}
	merge := func() int {
		return post(t, on.gw, invocation(envelopeDoc("github.pr.merge", "staging", "RISK_LEVEL_V1_LOW"), 1, mergeArgs, false)).Code
	}
	g.now = time.Now().UTC()
	version := 0
	publish := func(source string) {
		version++
		archive := policyArchive(t, map[string]string{testPolicyPath: source})
		g.src.set(signedFor(t, g.signer, testPolicyBundle(tenantA, version, g.now.Add(-time.Hour), g.now.Add(time.Hour)), archive))
	}
	publish(bundleAllowPolicy)
	before := on.sideEffects()
	if code := merge(); code != 200 || on.sideEffects() != before+2 {
		t.Fatalf("bundle allow: %d", code)
	}
	for name, source := range map[string]string{
		"false":       "package entharness.bundle\n\nallow := false\n",
		"undefined":   "package entharness.bundle\n\nother := true\n",
		"non-boolean": "package entharness.bundle\n\nallow := \"true\"\n",
		"other pkg":   "package agentguard.notbundle\n\nallow := true\n",
		"input-bound": "package entharness.bundle\n\nallow if input.capability == \"payments.refund.execute\"\n",
		"conflict":    "package entharness.bundle\n\nallow := true if input.capability != \"\"\nallow := false if input.purpose != \"\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			publish(source)
			before, records := on.sideEffects(), len(on.recorder.outcomes())
			rec := post(t, on.gw, invocation(envelopeDoc("github.pr.merge", "staging", "RISK_LEVEL_V1_LOW"), 1, mergeArgs, false))
			assertErrorV1(t, rec, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
			if on.sideEffects() != before {
				t.Fatal("denied bundle policy reached execute")
			}
			if got := on.recorder.outcomes()[records:]; len(got) != 1 || got[0] != outcomeDenied+":"+reasonPolicyDenied {
				t.Fatalf("audit = %v", got)
			}
		})
	}
	// The input is the platform authorization document: a rule on capability allows.
	publish("package entharness.bundle\n\nallow if input.capability == \"github.pr.merge\"\n")
	if code := merge(); code != 200 {
		t.Fatalf("input-bound allow: %d", code)
	}
	// A bundle allow never overrides a platform deny (deny-overrides).
	deny := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), denyAllPlatformPolicy())
	resetHybridHooks()
	if err := RegisterHybridPack(func(context.Context) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if err := RegisterBundleGuard(g.guard); err != nil {
		t.Fatal(err)
	}
	publish(bundleAllowPolicy)
	rec := post(t, deny.gw, invocation(envelopeDoc("github.pr.merge", "staging", "RISK_LEVEL_V1_LOW"), 1, mergeArgs, false))
	assertErrorV1(t, rec, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if deny.sideEffects() != 0 {
		t.Fatal("bundle allow overrode a platform deny")
	}
}

// TestBundleEnvInvalid503 (spec failure row): any missing or invalid TOOLGW_BUNDLE_* or
// HYBRID_* setting installs nothing, so every privileged call is 503 before any side effect;
// the complete environment installs the guard over the mTLS HTTPBundleSource.
func TestBundleEnvInvalid503(t *testing.T) {
	ctl := newFakeControl(t)
	signer := newBundleSigner(t)
	keyFile := filepath.Join(t.TempDir(), "cosign.pub")
	if err := os.WriteFile(keyFile, signer.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	garbage := filepath.Join(t.TempDir(), "garbage.pem")
	if err := os.WriteFile(garbage, []byte("not pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	valid := ctl.env(t, dir, keyFile)
	with := func(k, v string) map[string]string {
		env := map[string]string{}
		for key, value := range valid {
			env[key] = value
		}
		if v == "<unset>" {
			delete(env, k)
		} else {
			env[k] = v
		}
		return env
	}
	cases := map[string]map[string]string{
		"no source URL":         with("TOOLGW_BUNDLE_SOURCE_URL", "<unset>"),
		"http source URL":       with("TOOLGW_BUNDLE_SOURCE_URL", strings.Replace(ctl.url(), "https://", "http://", 1)),
		"source URL wrong path": with("TOOLGW_BUNDLE_SOURCE_URL", ctl.srv.URL+"/v1/kill/snapshot"),
		"no bundle id":          with("TOOLGW_BUNDLE_ID", "<unset>"),
		"bundle id not v7":      with("TOOLGW_BUNDLE_ID", "01999999-0000-4000-8000-00000000b001"),
		"no tenant":             with("HYBRID_TENANT_ID", "<unset>"),
		"tenant not a UUIDv7":   with("HYBRID_TENANT_ID", "01999999-0000-4000-8000-000000000001"),
		"no client cert":        with("HYBRID_MTLS_CERT_FILE", "<unset>"),
		"relative CA":           with("HYBRID_MTLS_CA_FILE", "ca.crt"),
		"missing key file":      with("HYBRID_MTLS_KEY_FILE", filepath.Join(dir, "absent.key")),
		"garbage client cert":   with("HYBRID_MTLS_CERT_FILE", garbage),
		"max validity 30m":      with("TOOLGW_BUNDLE_MAX_VALIDITY", "30m"),
		"max validity 721h":     with("TOOLGW_BUNDLE_MAX_VALIDITY", "721h"),
		"max validity garbage":  with("TOOLGW_BUNDLE_MAX_VALIDITY", "72"),
		"refresh 5s":            with("TOOLGW_BUNDLE_REFRESH", "5s"),
		"refresh 11m":           with("TOOLGW_BUNDLE_REFRESH", "11m"),
		"refresh garbage":       with("TOOLGW_BUNDLE_REFRESH", "soon"),
		"relative dir":          with("TOOLGW_BUNDLE_DIR", "bundles"),
		"unclean dir":           with("TOOLGW_BUNDLE_DIR", dir+"/../x"),
		"no key files":          with("TOOLGW_BUNDLE_PUBLIC_KEY_FILES", "<unset>"),
		"garbage key file":      with("TOOLGW_BUNDLE_PUBLIC_KEY_FILES", garbage),
	}
	ctl.set(signedFor(t, signer, testPolicyBundle(tenantA, 1, time.Now().Add(-time.Hour), time.Now().Add(time.Hour)), defaultTestArchive(t)))
	for name, env := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHybridHarness(t, true)
			if err := InstallBundleGuardFromEnv(func(k string) string { return env[k] }); err == nil {
				t.Fatal("invalid environment accepted")
			}
			if _, ok := currentHybrid().guard.(denyClosedBundleGuard); !ok {
				t.Fatalf("invalid environment installed %T", currentHybrid().guard)
			}
			rec := post(t, h.gw, invocation(envelopeDoc("github.pr.merge", "staging", "RISK_LEVEL_V1_LOW"), 1, mergeArgs, false))
			assertErrorV1(t, rec, 503, "ERROR_CODE_V1_UNAVAILABLE")
			if h.sideEffects() != 0 {
				t.Fatal("deny-closed default reached execute")
			}
		})
	}
	h := newHybridHarness(t, true)
	if err := InstallBundleGuardFromEnv(func(k string) string { return valid[k] }); err != nil {
		t.Fatalf("valid environment = %v", err)
	}
	guard, ok := currentHybrid().guard.(*SignedBundleGuard)
	if !ok {
		t.Fatalf("installed %T", currentHybrid().guard)
	}
	if _, ok = guard.source.(*HTTPBundleSource); !ok || guard.maxValidity != DefaultBundleMaxValidity || guard.source.(*HTTPBundleSource).refresh != DefaultBundleRefresh {
		t.Fatalf("installed source %T maxValidity %s", guard.source, guard.maxValidity)
	}
	if rec := post(t, h.gw, invocation(envelopeDoc("github.pr.merge", "staging", "RISK_LEVEL_V1_LOW"), 1, mergeArgs, false)); rec.Code != 200 {
		t.Fatalf("valid environment, signed bundle over mTLS: %d %s", rec.Code, rec.Body.String())
	}
}

func bundleCtx(t testing.TB, tenant string) context.Context {
	t.Helper()
	ctx, err := tenancyCtx(tenant)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

// metricValue reads one counter or gauge child without prometheus/testutil (whose diff
// dependency is not in go.mod).
func metricValue(t testing.TB, c prometheus.Metric) float64 {
	t.Helper()
	var m dto.Metric
	if err := c.Write(&m); err != nil {
		t.Fatal(err)
	}
	if m.Counter != nil {
		return m.GetCounter().GetValue()
	}
	return m.GetGauge().GetValue()
}

// TestBundleLoaderMetricsRegister: the four spec metrics register once on a process registry
// and carry no tenant label.
func TestBundleLoaderMetricsRegister(t *testing.T) {
	reg := newRegistry()
	if err := RegisterBundleLoaderMetrics(reg); err != nil {
		t.Fatal(err)
	}
	if err := RegisterBundleLoaderMetrics(reg); err == nil {
		t.Fatal("double registration accepted")
	}
	if err := RegisterBundleLoaderMetrics(nil); err == nil {
		t.Fatal("nil registry accepted")
	}
	loaderMetrics.load(nil)
	loaderMetrics.fetch("ok")
	loaderMetrics.killFetches.WithLabelValues("stored").Inc()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, f := range families {
		names[f.GetName()] = true
		for _, m := range f.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() != "result" || strings.Contains(l.GetValue(), tenantA) {
					t.Fatalf("%s carries label %s=%s", f.GetName(), l.GetName(), l.GetValue())
				}
			}
		}
	}
	for _, want := range []string{"toolgw_bundle_loads_total", "toolgw_bundle_fetch_total", "toolgw_bundle_cache_age_seconds", "toolgw_kill_fetch_total", "toolgw_kill_snapshot_age_seconds"} {
		if !names[want] {
			t.Fatalf("%s not registered (have %v)", want, names)
		}
	}
}

// TestBundleCacheAgeCountsFromLastSuccessfulFetch: toolgw_bundle_cache_age_seconds is the time since the
// control plane last answered (the served copy was last confirmed current), not since the bundle last changed, and it
// returns to 0 when the control plane answers again.
func TestBundleCacheAgeCountsFromLastSuccessfulFetch(t *testing.T) {
	ctl := newFakeControl(t)
	signer := newBundleSigner(t)
	start := time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC)
	clock := &testClock{now: start}
	l := newLoader(t, ctl, signer, t.TempDir(), clock)
	good := signedFor(t, signer, testPolicyBundle(tenantA, 1, start.Add(-time.Hour), start.Add(time.Hour)), defaultTestArchive(t))
	ctl.set(good)
	if err := l.allow(t); err != nil {
		t.Fatalf("fresh = %v", err)
	}
	clock.Advance(30 * time.Minute) // the same bundle stays verified while the control plane keeps answering
	if err := l.allow(t); err != nil {
		t.Fatalf("unchanged bundle = %v", err)
	}
	ctl.setMode("down")
	clock.Advance(11 * time.Second)
	if err := l.allow(t); err != nil {
		t.Fatalf("cached copy with control down = %v", err)
	}
	if got := metricValue(t, loaderMetrics.cacheAge); got < 10 || got > 12 {
		t.Fatalf("cache age = %v, want about 11 (the time since the last answer, not since the bundle changed)", got)
	}
	ctl.set(good)
	clock.Advance(11 * time.Second)
	if err := l.allow(t); err != nil {
		t.Fatalf("control back = %v", err)
	}
	if got := metricValue(t, loaderMetrics.cacheAge); got != 0 {
		t.Fatalf("cache age after the control plane answered = %v, want 0", got)
	}
}

func tenancyCtx(tenant string) (context.Context, error) {
	return tenancy.WithTenant(context.Background(), tenant)
}

func newRegistry() *prometheus.Registry { return prometheus.NewRegistry() }

// denyAllPlatformPolicy is a platform authz bundle that denies every call.
func denyAllPlatformPolicy() *policy.Evaluator {
	return policy.New("test-deny-all", map[string]string{"authz.rego": "package platform.authz\n\nimport rego.v1\n\ndecision := {\"outcome\": \"deny\", \"reasons\": [\"test_deny\"], \"obligations\": []}\n"})
}
