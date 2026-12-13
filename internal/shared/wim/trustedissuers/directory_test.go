package trustedissuers

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/idp/oidc/jwks"
	"github.com/pingalert/agent-guard/internal/shared/wim"
	"github.com/prometheus/client_golang/prometheus"
)

// Unit tests of the trusted-issuer directory. The snapshot is set through install
// (rows built with add, as Refresh does after its read); every JWKS is served by an httptest
// TLS server whose certificate names example.com, reached through the Dial seam (or, for the
// egress guard, the resolve seam). Keys are generated per run. No network.

const (
	tenantT  = "01999999-0000-7000-8000-0000000000a1"
	agentA   = "01999999-0000-7000-8000-0000000000b1"
	agentB   = "01999999-0000-7000-8000-0000000000b2"
	regR     = "01999999-0000-7000-8000-0000000000c1"
	regR2    = "01999999-0000-7000-8000-0000000000c2"
	issuerR  = "https://idp.example.com"
	issuerR2 = "https://idp2.example.com"
	subjectA = "repo:acme/app:ref:refs/heads/main"
)

// clock is the directory's Now seam, safe for concurrent use.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)} }

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// route is one path of the JWKS server: its document or status, a request counter and an
// optional block (the handler signals entered, then waits for release).
type route struct {
	mu       sync.Mutex
	doc      []byte
	status   int
	location string
	count    int
	block    chan struct{}
	entered  chan struct{}
}

func (r *route) set(doc []byte, status int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.doc, r.status = doc, status
}

func (r *route) hits() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.count
}

// blockNext makes the next requests wait until release is closed; entered gets one value per
// request that reached the handler.
func (r *route) blockNext() (release func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.block, r.entered = make(chan struct{}), make(chan struct{}, 64)
	ch := r.block
	var once sync.Once
	return func() { once.Do(func() { close(ch) }) }
}

type jwksServer struct {
	srv    *httptest.Server
	roots  *x509.CertPool
	mu     sync.Mutex
	routes map[string]*route
	total  atomic.Int64
}

func (s *jwksServer) route(path string) *route {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.routes[path]
	if !ok {
		r = &route{status: http.StatusNotFound}
		s.routes[path] = r
	}
	return r
}

func (s *jwksServer) handle(w http.ResponseWriter, req *http.Request) {
	s.total.Add(1)
	r := s.route(req.URL.Path)
	r.mu.Lock()
	r.count++
	block, entered, doc, status, location := r.block, r.entered, r.doc, r.status, r.location
	r.mu.Unlock()
	if block != nil {
		entered <- struct{}{}
		<-block
	}
	if location != "" {
		w.Header().Set("Location", location)
	}
	if status == 0 {
		status = http.StatusOK
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(doc)
}

// newServer starts a TLS JWKS server; tlsConfig (optional) replaces its TLS settings before start.
func newServer(t *testing.T, tlsConfig *tls.Config) *jwksServer {
	t.Helper()
	s := &jwksServer{routes: map[string]*route{}}
	s.srv = httptest.NewUnstartedServer(http.HandlerFunc(s.handle))
	if tlsConfig != nil {
		s.srv.TLS = tlsConfig
	}
	s.srv.StartTLS()
	t.Cleanup(s.srv.Close)
	s.roots = x509.NewCertPool()
	s.roots.AddCert(s.srv.Certificate())
	return s
}

func (s *jwksServer) dial(ctx context.Context, network, _ string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, s.srv.Listener.Addr().String())
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// ecDoc is a JWKS document with one fresh P-256 key per kid.
func ecDoc(t *testing.T, kids ...string) []byte {
	t.Helper()
	keys := []map[string]string{}
	for _, kid := range kids {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		x, y := make([]byte, 32), make([]byte, 32)
		key.X.FillBytes(x)
		key.Y.FillBytes(y)
		keys = append(keys, map[string]string{"kty": "EC", "crv": "P-256", "use": "sig", "kid": kid, "x": b64(x), "y": b64(y)})
	}
	raw, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func registration(id, issuer, uri string) wim.TrustedIssuer {
	return wim.TrustedIssuer{ID: id, TenantID: tenantT, Issuer: issuer, Audience: "tool-gw:" + tenantT, JWKSURI: uri, AgentClaim: "sub",
		MaxLifetime: 900 * time.Second}
}

type row struct {
	reg      wim.TrustedIssuer
	subjects string
}

func rowOf(reg wim.TrustedIssuer) row {
	return row{reg: reg, subjects: `{"` + subjectA + `": "` + agentA + `"}`}
}

// snapshotOf builds a snapshot with add, as read does.
func snapshotOf(d *Directory, rows ...row) (*snapshot, error) {
	next := &snapshot{byPair: map[pair]wim.TrustedIssuer{}, byID: map[string]wim.TrustedIssuer{}, loadedAt: d.now()}
	for _, r := range rows {
		if err := d.add(context.Background(), next, r.reg, r.subjects); err != nil {
			return nil, err
		}
	}
	return next, nil
}

func install(t *testing.T, d *Directory, rows ...row) {
	t.Helper()
	next, err := snapshotOf(d, rows...)
	if err != nil {
		t.Fatal(err)
	}
	d.install(next)
}

func newDirectory(t *testing.T, cfg Config) (*Directory, *prometheus.Registry) {
	t.Helper()
	registry := prometheus.NewRegistry()
	cfg.DB, cfg.Registerer = &sql.DB{}, registry
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return d, registry
}

// metric reads one series (label value "" for an unlabelled gauge); ok is false when it is missing.
func metric(t *testing.T, registry *prometheus.Registry, name, label string) (float64, bool) {
	t.Helper()
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		for _, m := range family.GetMetric() {
			if label != "" && (len(m.GetLabel()) != 1 || m.GetLabel()[0].GetValue() != label) {
				continue
			}
			if m.GetCounter() != nil {
				return m.GetCounter().GetValue(), true
			}
			return m.GetGauge().GetValue(), true
		}
	}
	return 0, false
}

func fetchCount(t *testing.T, registry *prometheus.Registry, result string) float64 {
	t.Helper()
	v, ok := metric(t, registry, "wim_trusted_issuer_jwks_fetch_total", result)
	if !ok {
		t.Fatalf("fetch series %s missing", result)
	}
	return v
}

// TestDirectoryLookupAndStaleness: hits, misses, no snapshot, the MaxDirectoryAge bound and the
// agent check of Active.
func TestDirectoryLookupAndStaleness(t *testing.T) {
	clk := newClock()
	d, _ := newDirectory(t, Config{Now: clk.Now})
	if _, err := d.Lookup(issuerR, "tool-gw:"+tenantT); !errors.Is(err, wim.ErrIssuerUnavailable) {
		t.Fatalf("Lookup with no snapshot = %v, want issuer_unavailable", err)
	}
	if d.Active(regR, agentA) {
		t.Fatal("Active with no snapshot")
	}
	install(t, d, rowOf(registration(regR, issuerR, "https://example.com/r")))
	reg, err := d.Lookup(issuerR, "tool-gw:"+tenantT)
	if err != nil || reg.ID != regR || reg.TenantID != tenantT || reg.Subjects[subjectA] != agentA {
		t.Fatalf("Lookup hit = %+v %v", reg, err)
	}
	if _, err = d.Lookup(issuerR, "tool-gw:other"); !errors.Is(err, wim.ErrWrongIssuer) {
		t.Fatalf("Lookup miss = %v, want wrong_issuer", err)
	}
	if !d.Active(regR, agentA) {
		t.Fatal("Active(R, A) is false for the mapped agent")
	}
	if d.Active(regR, agentB) {
		t.Fatal("Active(R, B) is true for an agent the registration does not map")
	}
	if d.Active(regR2, agentA) {
		t.Fatal("Active of an unknown registration is true")
	}
	clk.Add(MaxDirectoryAge - time.Second)
	if _, err = d.Lookup(issuerR, "tool-gw:"+tenantT); err != nil || !d.Active(regR, agentA) {
		t.Fatalf("one second before MaxDirectoryAge: Lookup %v, Active %t", err, d.Active(regR, agentA))
	}
	clk.Add(time.Second)
	if _, err = d.Lookup(issuerR, "tool-gw:"+tenantT); !errors.Is(err, wim.ErrIssuerUnavailable) {
		t.Fatalf("Lookup at MaxDirectoryAge = %v, want issuer_unavailable", err)
	}
	if d.Active(regR, agentA) {
		t.Fatal("Active at MaxDirectoryAge is true")
	}
}

// TestKeysCacheAndRefresh: fetch counts and outcomes at each clock step.
func TestKeysCacheAndRefresh(t *testing.T) {
	clk := newClock()
	s := newServer(t, nil)
	r := s.route("/r")
	r.set(ecDoc(t, "k1"), http.StatusOK)
	d, _ := newDirectory(t, Config{Now: clk.Now, RootCAs: s.roots, Dial: s.dial})
	reg := registration(regR, issuerR, "https://example.com/r")

	set, err := d.Keys(reg, "k1")
	if err != nil || !set.Has("k1") || r.hits() != 1 {
		t.Fatalf("first Keys = %v (hits %d), want one fetch", err, r.hits())
	}
	clk.Add(10 * time.Second)
	if set, err = d.Keys(reg, "k1"); err != nil || !set.Has("k1") || r.hits() != 1 {
		t.Fatalf("Keys within JWKSTTL = %v (hits %d), want no fetch", err, r.hits())
	}
	// An unknown kid within JWKSMinRefresh of the last attempt: no fetch, the old set.
	if set, err = d.Keys(reg, "k9"); err != nil || !set.Has("k1") || r.hits() != 1 {
		t.Fatalf("unknown kid within JWKSMinRefresh = %v (hits %d), want the old set and no fetch", err, r.hits())
	}
	// After JWKSMinRefresh: one fetch.
	clk.Add(JWKSMinRefresh)
	if set, err = d.Keys(reg, "k9"); err != nil || !set.Has("k1") || r.hits() != 2 {
		t.Fatalf("unknown kid after JWKSMinRefresh = %v (hits %d), want one fetch", err, r.hits())
	}
	// The IdP rotates to key set 2: after JWKSTTL the rotated set is fetched.
	r.set(ecDoc(t, "k2"), http.StatusOK)
	clk.Add(JWKSTTL)
	if set, err = d.Keys(reg, "k1"); err != nil || !set.Has("k2") || r.hits() != 3 {
		t.Fatalf("Keys after JWKSTTL = %v (hits %d, has k2 %t), want the rotated set fetched", err, r.hits(), set.Has("k2"))
	}
	fetchedAt := clk.Now()
	// The server fails: the stale set is used until JWKSMaxAge, then issuer_unavailable.
	r.set([]byte(`{}`), http.StatusInternalServerError)
	clk.Add(JWKSTTL + time.Second)
	if set, err = d.Keys(reg, "k2"); err != nil || !set.Has("k2") || r.hits() != 4 {
		t.Fatalf("Keys with the server at 500 = %v (hits %d), want the stale set", err, r.hits())
	}
	clk.Add(fetchedAt.Add(JWKSMaxAge - time.Second).Sub(clk.Now()))
	if set, err = d.Keys(reg, "k2"); err != nil || !set.Has("k2") || r.hits() != 5 {
		t.Fatalf("Keys one second before JWKSMaxAge = %v (hits %d), want the stale set", err, r.hits())
	}
	clk.Add(time.Second)
	if _, err = d.Keys(reg, "k2"); !errors.Is(err, wim.ErrIssuerUnavailable) {
		t.Fatalf("Keys at JWKSMaxAge = %v, want issuer_unavailable", err)
	}

	// A registration whose first fetch failed: issuer_unavailable, and no new fetch within JWKSMinRefresh.
	r2 := s.route("/r2")
	r2.set([]byte(`{}`), http.StatusInternalServerError)
	reg2 := registration(regR2, issuerR2, "https://example.com/r2")
	if _, err = d.Keys(reg2, "k1"); !errors.Is(err, wim.ErrIssuerUnavailable) || r2.hits() != 1 {
		t.Fatalf("first fetch failing = %v (hits %d), want issuer_unavailable after one fetch", err, r2.hits())
	}
	clk.Add(JWKSMinRefresh - time.Second)
	if _, err = d.Keys(reg2, "k1"); !errors.Is(err, wim.ErrIssuerUnavailable) || r2.hits() != 1 {
		t.Fatalf("again within JWKSMinRefresh = %v (hits %d), want issuer_unavailable and no fetch", err, r2.hits())
	}
}

// selfSignedConfig is a TLS server configuration with a certificate for example.com that no
// test trusts.
func selfSignedConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "example.com"}, DNSNames: []string{"example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

// TestFetchRefusals: every response or URL the fetch must refuse, each counted, and each
// transport failure keeping the earlier set.
func TestFetchRefusals(t *testing.T) {
	clk := newClock()
	s := newServer(t, nil)
	good := ecDoc(t, "k1")
	s.route("/k").set(good, http.StatusOK)
	s.route("/500").set(good, http.StatusInternalServerError)
	s.route("/404").set(good, http.StatusNotFound)
	redirect := s.route("/redir")
	redirect.set(nil, http.StatusFound)
	redirect.location = "/second"
	second := s.route("/second")
	second.set(good, http.StatusOK)
	// A valid document padded with whitespace to exactly MaxJWKSBytes + 1 bytes.
	s.route("/big").set(append(append([]byte{}, good...), bytes.Repeat([]byte(" "), MaxJWKSBytes+1-len(good))...), http.StatusOK)
	kids := make([]string, 33)
	for i := range kids {
		kids[i] = fmt.Sprintf("k%02d", i)
	}
	s.route("/many").set(ecDoc(t, kids...), http.StatusOK)

	d, registry := newDirectory(t, Config{Now: clk.Now, RootCAs: s.roots, Dial: s.dial})
	for _, path := range []string{"/500", "/404", "/redir", "/big", "/many"} {
		if _, err := d.fetch("https://example.com" + path); err == nil || errors.Is(err, errRefused) {
			t.Fatalf("fetch %s = %v, want a failure", path, err)
		}
	}
	if second.hits() != 0 {
		t.Fatalf("the redirect was followed (%d requests)", second.hits())
	}
	if got := fetchCount(t, registry, "failed"); got != 5 {
		t.Fatalf("failed fetches = %v, want 5", got)
	}
	before := s.total.Load()
	for _, uri := range []string{"http://example.com/k", "https://example.com/k?x=1", "https://u@example.com/k", "https://localhost/k"} {
		if _, err := d.fetch(uri); !errors.Is(err, errRefused) {
			t.Fatalf("fetch %s = %v, want refused", uri, err)
		}
	}
	if s.total.Load() != before {
		t.Fatalf("a refused URL reached the server (%d requests)", s.total.Load()-before)
	}
	if got := fetchCount(t, registry, "refused"); got != 4 {
		t.Fatalf("refused fetches = %v, want 4", got)
	}
	if got := fetchCount(t, registry, "ok"); got != 0 {
		t.Fatalf("ok fetches = %v, want 0", got)
	}

	// Transport and body failures: each counted failed, the earlier set still returned (inside JWKSMaxAge).
	release := make(chan struct{})
	slow := newServer(t, nil)
	slow.route("/k").set(good, http.StatusOK)
	slowRoute := slow.route("/k")
	slowRoute.mu.Lock()
	slowRoute.block, slowRoute.entered = release, make(chan struct{}, 8)
	slowRoute.mu.Unlock()
	t.Cleanup(func() { close(release) }) // runs before the servers close
	selfSigned := newServer(t, selfSignedConfig(t))
	selfSigned.route("/k").set(good, http.StatusOK)
	tls11 := newServer(t, &tls.Config{MinVersion: tls.VersionTLS11, MaxVersion: tls.VersionTLS11})
	tls11.route("/k").set(good, http.StatusOK)

	var target atomic.Pointer[jwksServer]
	target.Store(s)
	stale, staleRegistry := newDirectory(t, Config{Now: clk.Now, RootCAs: s.roots,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return target.Load().dial(ctx, network, addr)
		}})
	stale.fetchTimeout = 200 * time.Millisecond
	reg := registration(regR, issuerR, "https://example.com/k")
	if set, err := stale.Keys(reg, "k1"); err != nil || !set.Has("k1") {
		t.Fatalf("first Keys = %v", err)
	}
	cases := []struct {
		name   string
		server *jwksServer
		setup  func()
	}{
		{"a handler blocking past the fetch timeout", slow, nil},
		{"a self-signed certificate", selfSigned, nil},
		{"a TLS 1.1 server", tls11, nil},
		{"a non-JSON body", s, func() { s.route("/k").set([]byte("not json"), http.StatusOK) }},
	}
	for i, tc := range cases {
		if tc.setup != nil {
			tc.setup()
		}
		target.Store(tc.server)
		clk.Add(JWKSMinRefresh)
		set, err := stale.Keys(reg, "unknown")
		if err != nil || !set.Has("k1") {
			t.Fatalf("%s: Keys = %v, want the earlier set", tc.name, err)
		}
		if got := fetchCount(t, staleRegistry, "failed"); got != float64(i+1) {
			t.Fatalf("%s: failed fetches = %v, want %d", tc.name, got, i+1)
		}
		if got := fetchCount(t, staleRegistry, "ok"); got != 1 {
			t.Fatalf("%s: ok fetches = %v, want 1 (the first)", tc.name, got)
		}
	}
	if slowRoute.hits() != 1 {
		t.Fatalf("the slow handler saw %d requests, want 1", slowRoute.hits())
	}
}

// TestKeysConcurrentSlowFetch: a fetch in flight never delays a fresh cached kid or another
// registration, and concurrent unknown-kid callers cause one fetch.
func TestKeysConcurrentSlowFetch(t *testing.T) {
	clk := newClock()
	s := newServer(t, nil)
	r := s.route("/r")
	r.set(ecDoc(t, "k1"), http.StatusOK)
	r2 := s.route("/r2")
	r2.set(ecDoc(t, "k1"), http.StatusOK)
	d, _ := newDirectory(t, Config{Now: clk.Now, RootCAs: s.roots, Dial: s.dial})
	reg := registration(regR, issuerR, "https://example.com/r")
	reg2 := registration(regR2, issuerR2, "https://example.com/r2")
	if _, err := d.Keys(reg, "k1"); err != nil || r.hits() != 1 {
		t.Fatalf("first Keys = %v (hits %d)", err, r.hits())
	}
	release := r.blockNext()
	t.Cleanup(release)
	clk.Add(JWKSMinRefresh)

	type result struct {
		set jwks.Set
		err error
	}
	first := make(chan result, 1)
	go func() {
		set, err := d.Keys(reg, "unknown-1")
		first <- result{set, err}
	}()
	select {
	case <-r.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the unknown-kid fetch never reached the handler")
	}

	start := time.Now()
	set, err := d.Keys(reg, "k1")
	if elapsed := time.Since(start); err != nil || !set.Has("k1") || elapsed > 100*time.Millisecond {
		t.Fatalf("a fresh cached kid during a blocked fetch = %v after %s, want the set within 100ms", err, elapsed)
	}

	const waiters = 8
	results := make(chan result, waiters)
	for range waiters {
		go func() {
			set, err := d.Keys(reg, "unknown-2")
			results <- result{set, err}
		}()
	}

	start = time.Now()
	other, err := d.Keys(reg2, "k1")
	if elapsed := time.Since(start); err != nil || !other.Has("k1") || elapsed > time.Second {
		t.Fatalf("another registration during a blocked fetch = %v after %s, want its set within 1s", err, elapsed)
	}

	release()
	deadline := time.After(10 * time.Second)
	for i := 0; i < waiters+1; i++ {
		var got result
		select {
		case got = <-first:
		case got = <-results:
		case <-deadline:
			t.Fatalf("only %d of %d callers returned", i, waiters+1)
		}
		if got.err != nil || !got.set.Has("k1") {
			t.Fatalf("a waiting caller = %v, want the set", got.err)
		}
	}
	if r.hits() != 2 {
		t.Fatalf("registration R's handler counted %d requests, want 2 (one more for every concurrent unknown kid)", r.hits())
	}
}

// syncBuffer is a log sink safe for concurrent writes.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestDirectoryMetrics: every series exists from New, the age and registration gauges follow
// the snapshot, and log lines carry registration ids only.
func TestDirectoryMetrics(t *testing.T) {
	clk := newClock()
	s := newServer(t, nil)
	s.route("/fails").set([]byte(`{}`), http.StatusInternalServerError)
	logs := &syncBuffer{}
	d, registry := newDirectory(t, Config{Now: clk.Now, RootCAs: s.roots, Dial: s.dial, Logger: slog.New(slog.NewJSONHandler(logs, nil))})
	for _, series := range []struct {
		name, label string
		want        float64
	}{
		{"wim_trusted_issuer_directory_refresh_total", "ok", 0},
		{"wim_trusted_issuer_directory_refresh_total", "failed", 0},
		{"wim_trusted_issuer_jwks_fetch_total", "ok", 0},
		{"wim_trusted_issuer_jwks_fetch_total", "failed", 0},
		{"wim_trusted_issuer_jwks_fetch_total", "refused", 0},
		{"wim_trusted_issuer_directory_registrations", "", 0},
		{"wim_trusted_issuer_directory_age_seconds", "", -1},
	} {
		got, ok := metric(t, registry, series.name, series.label)
		if !ok || got != series.want {
			t.Fatalf("%s{%s} = %v (present %t), want %v", series.name, series.label, got, ok, series.want)
		}
	}

	plainHTTP := rowOf(registration(regR2, issuerR2, "http://plain.example.com/keys"))
	install(t, d, rowOf(registration(regR, issuerR, "https://example.com/fails")), plainHTTP)
	clk.Add(2 * time.Second)
	if age, _ := metric(t, registry, "wim_trusted_issuer_directory_age_seconds", ""); age < 0 || age > 5 {
		t.Fatalf("age after a snapshot = %v, want small", age)
	}
	if n, _ := metric(t, registry, "wim_trusted_issuer_directory_registrations", ""); n != 1 {
		t.Fatalf("registrations = %v, want 1 (the http row is skipped)", n)
	}
	if _, err := d.Keys(registration(regR, issuerR, "https://example.com/fails"), "k1"); !errors.Is(err, wim.ErrIssuerUnavailable) {
		t.Fatalf("Keys of a failing JWKS = %v", err)
	}

	out := logs.String()
	for _, want := range []string{"wim.trusted_issuer_skipped", "wim.trusted_issuer_jwks_failed", regR, regR2} {
		if !strings.Contains(out, want) {
			t.Fatalf("logs lack %q:\n%s", want, out)
		}
	}
	for _, leak := range []string{"http://", "https://", "example.com", subjectA, agentA, `"sub"`, "jwks_uri"} {
		if strings.Contains(out, leak) {
			t.Fatalf("logs carry %q:\n%s", leak, out)
		}
	}
}

// TestDirectoryConcurrent: snapshots are replaced while Lookup, Active and Keys run (the -race
// Exact Command runs it under the race detector).
func TestDirectoryConcurrent(t *testing.T) {
	clk := newClock()
	s := newServer(t, nil)
	s.route("/r").set(ecDoc(t, "k1"), http.StatusOK)
	s.route("/r2").set(ecDoc(t, "k1"), http.StatusOK)
	d, _ := newDirectory(t, Config{Now: clk.Now, RootCAs: s.roots, Dial: s.dial})
	regA := rowOf(registration(regR, issuerR, "https://example.com/r"))
	regB := rowOf(registration(regR2, issuerR2, "https://example.com/r2"))
	install(t, d, regA)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			rows := []row{regA}
			if i%2 == 0 {
				rows = append(rows, regB)
			}
			next, err := snapshotOf(d, rows...)
			if err != nil {
				t.Error(err)
				return
			}
			d.install(next)
			time.Sleep(time.Millisecond)
		}
	}()
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				for _, reg := range []wim.TrustedIssuer{regA.reg, regB.reg} {
					if got, err := d.Lookup(reg.Issuer, reg.Audience); err == nil && got.ID != reg.ID {
						t.Errorf("Lookup returned %s for %s", got.ID, reg.ID)
					}
					_ = d.Active(reg.ID, agentA)
					if _, err := d.Keys(reg, "k1"); err != nil && !errors.Is(err, wim.ErrIssuerUnavailable) {
						t.Errorf("Keys: %v", err)
					}
				}
			}
		}()
	}
	time.Sleep(200 * time.Millisecond)
	close(stop)
	wg.Wait()
	if _, err := d.Lookup(issuerR, "tool-gw:"+tenantT); err != nil {
		t.Fatalf("Lookup after the run = %v", err)
	}
}

// TestFetchEgressGuard: the guarded dialer refuses loopback and metadata addresses after
// resolution, and the client never uses a proxy.
func TestFetchEgressGuard(t *testing.T) {
	s := newServer(t, nil)
	k := s.route("/k")
	k.set(ecDoc(t, "k1"), http.StatusOK)
	for _, target := range []string{s.srv.Listener.Addr().String(), "169.254.169.254:443"} {
		d, registry := newDirectory(t, Config{RootCAs: s.roots})
		d.fetchTimeout = time.Second
		d.resolve = func(string) string { return target }
		if _, err := d.fetch("https://example.com/k"); !errors.Is(err, errRefused) {
			t.Fatalf("fetch resolved to %s = %v, want refused", target, err)
		}
		if got := fetchCount(t, registry, "refused"); got != 1 {
			t.Fatalf("fetch resolved to %s: refused = %v, want 1", target, got)
		}
	}
	if k.hits() != 0 {
		t.Fatalf("the handler was hit %d times", k.hits())
	}
	d, _ := newDirectory(t, Config{})
	allow, err := guardFor("https://example.com/k")
	if err != nil {
		t.Fatal(err)
	}
	transport, ok := d.client(allow).Transport.(*http.Transport)
	if !ok || transport.Proxy != nil {
		t.Fatalf("client transport %T has a proxy", d.client(allow).Transport)
	}
}
