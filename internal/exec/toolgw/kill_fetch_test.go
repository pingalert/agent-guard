package toolgw

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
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

	"github.com/pingalert/agent-guard/internal/shared/kill"
)

// unit tests for data-plane kill snapshot delivery: the fetcher
// verifies every response for the bound tenant before it writes the poller's fallback file.

// killControl serves GET /v1/kill/snapshot over mutual TLS with whatever body is set.
type killControl struct {
	mu        sync.Mutex
	body      []byte
	status    int
	redirects atomic.Int64
	pki       *testPKI
	srv       *httptest.Server
	plain     *httptest.Server
}

func newKillControl(t testing.TB) *killControl {
	t.Helper()
	c := &killControl{pki: newTestPKI(t), status: http.StatusOK}
	c.plain = httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { c.redirects.Add(1) }))
	t.Cleanup(c.plain.Close)
	c.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		body, status := c.body, c.status
		c.mu.Unlock()
		if r.URL.Path != "/v1/kill/snapshot" || len(r.TLS.PeerCertificates) == 0 {
			http.NotFound(w, r)
			return
		}
		if status == http.StatusFound {
			http.Redirect(w, r, c.plain.URL+r.URL.Path, http.StatusFound)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	c.srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: c.pki.pool,
		Certificates: []tls.Certificate{c.pki.server}}
	c.srv.StartTLS()
	t.Cleanup(c.srv.Close)
	return c
}

func (c *killControl) serve(status int, body []byte) {
	c.mu.Lock()
	c.status, c.body = status, body
	c.mu.Unlock()
}

func (c *killControl) url() string { return c.srv.URL + "/v1/kill/snapshot" }

// encodedSnapshot is the fabric's current signed snapshot for tenant, as Valkey holds it.
func encodedSnapshot(t testing.TB, f *killFabric, tenant string) []byte {
	t.Helper()
	snap, err := f.publisher.Current(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := kill.Encode(snap)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestKillFetchVerifiesBeforeWrite (spec §2): a verified snapshot for the bound
// tenant is written to {fallback}/{tenant}.json; a snapshot signed by another key, for
// another tenant, tampered, malformed, empty, oversized, a non-200 answer and a redirect are
// all discarded (counted) and leave the last verified file untouched; the configuration
// fails closed.
func TestKillFetchVerifiesBeforeWrite(t *testing.T) {
	ctl := newKillControl(t)
	f := newKillFabric(t)
	verifier := mustVerifier(t, f)
	dir := t.TempDir()
	sink := mustFiles(t, dir)
	fetcher, err := NewKillFetcher(KillFetcherConfig{Client: ctl.pki.client(t), URL: ctl.url(), TenantID: tenantA, Verifier: verifier,
		Sink: sink, Interval: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	bare, err := NewKillFetcher(KillFetcherConfig{Client: ctl.pki.client(t), URL: ctl.srv.URL, TenantID: tenantA, Verifier: verifier,
		Sink: sink, Interval: time.Second})
	if err != nil || bare.url != ctl.url() {
		t.Fatalf("bare control endpoint = %v (url %v)", err, bare)
	}
	file := filepath.Join(dir, tenantA+".json")
	good := encodedSnapshot(t, f, tenantA)
	ctl.serve(http.StatusOK, good)
	if err = fetcher.FetchOnce(context.Background()); err != nil {
		t.Fatalf("verified snapshot = %v", err)
	}
	if raw, _ := os.ReadFile(file); !bytes.Equal(raw, good) {
		t.Fatal("verified snapshot not written byte-identical")
	}

	// Another key: same shape, signed by a key the verifier does not hold.
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherSigner, err := kill.NewSigner(f.keyID, otherKey)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := f.publisher.Current(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	snap.Version++
	forged, err := otherSigner.Sign(snap)
	if err != nil {
		t.Fatal(err)
	}
	forgedRaw, _ := kill.Encode(forged)
	tampered := bytes.Replace(good, []byte(`"version":`), []byte(`"version":9`), 1)
	before := metricValue(t, loaderMetrics.killFetches.WithLabelValues("unverifiable"))
	discarded := map[string]struct {
		status int
		body   []byte
	}{
		"other key":     {http.StatusOK, forgedRaw},
		"other tenant":  {http.StatusOK, encodedSnapshot(t, f, tenantB)},
		"tampered":      {http.StatusOK, tampered},
		"garbage":       {http.StatusOK, []byte("not a snapshot")},
		"empty":         {http.StatusOK, nil},
		"trailing data": {http.StatusOK, append(bytes.Clone(good), []byte(" {}")...)},
		"oversized":     {http.StatusOK, make([]byte, maxKillFetchBytes+1)},
		"unavailable":   {http.StatusServiceUnavailable, good},
		"not found":     {http.StatusNotFound, good},
		"redirect":      {http.StatusFound, nil},
	}
	for name, c := range discarded {
		t.Run(name, func(t *testing.T) {
			ctl.serve(c.status, c.body)
			if err := fetcher.FetchOnce(context.Background()); err == nil {
				t.Fatal("discarded response reported success")
			}
			if raw, _ := os.ReadFile(file); !bytes.Equal(raw, good) {
				t.Fatal("an unverified response replaced the verified file")
			}
		})
	}
	if ctl.redirects.Load() != 0 {
		t.Fatal("the redirect target was reached")
	}
	if got := metricValue(t, loaderMetrics.killFetches.WithLabelValues("unverifiable")); got < before+5 {
		t.Fatalf("unverifiable fetches counted %v, want >= %v", got, before+5)
	}

	for name, cfg := range map[string]KillFetcherConfig{
		"http":          {Client: ctl.pki.client(t), URL: strings.Replace(ctl.url(), "https://", "http://", 1), TenantID: tenantA, Verifier: verifier, Sink: sink, Interval: time.Second},
		"wrong path":    {Client: ctl.pki.client(t), URL: ctl.srv.URL + "/v1/kill", TenantID: tenantA, Verifier: verifier, Sink: sink, Interval: time.Second},
		"query":         {Client: ctl.pki.client(t), URL: ctl.url() + "?tenant=" + tenantB, TenantID: tenantA, Verifier: verifier, Sink: sink, Interval: time.Second},
		"no client":     {URL: ctl.url(), TenantID: tenantA, Verifier: verifier, Sink: sink, Interval: time.Second},
		"bad tenant":    {Client: ctl.pki.client(t), URL: ctl.url(), TenantID: "tenant-a", Verifier: verifier, Sink: sink, Interval: time.Second},
		"no verifier":   {Client: ctl.pki.client(t), URL: ctl.url(), TenantID: tenantA, Sink: sink, Interval: time.Second},
		"no sink":       {Client: ctl.pki.client(t), URL: ctl.url(), TenantID: tenantA, Verifier: verifier, Interval: time.Second},
		"zero interval": {Client: ctl.pki.client(t), URL: ctl.url(), TenantID: tenantA, Verifier: verifier, Sink: sink},
		"interval 31s":  {Client: ctl.pki.client(t), URL: ctl.url(), TenantID: tenantA, Verifier: verifier, Sink: sink, Interval: 31 * time.Second},
	} {
		if _, err := NewKillFetcher(cfg); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

// TestKillFetcherFromEnv: the fetcher starts only with agp.tools on and
// TOOLGW_KILL_SOURCE_URL set; its interval is TTL/3; any invalid setting starts nothing.
func TestKillFetcherFromEnv(t *testing.T) {
	ctl := newKillControl(t)
	f := newKillFabric(t)
	keyFile := filepath.Join(t.TempDir(), "kill.pem")
	if err := os.WriteFile(keyFile, f.pubPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	valid := map[string]string{"AGP_TOOLS_ENABLED": "true", "TOOLGW_KILL_SOURCE_URL": ctl.url(), "TOOLGW_KILL_KEY_ID": f.keyID,
		"TOOLGW_KILL_PUBLIC_KEY_FILE": keyFile, "TOOLGW_KILL_FALLBACK_DIR": t.TempDir(), "TOOLGW_KILL_TTL_SECONDS": "6", "HYBRID_TENANT_ID": tenantA}
	for k, v := range ctl.pki.files(t) {
		valid[k] = v
	}
	env := func(over map[string]string) func(string) string {
		return func(k string) string {
			if v, ok := over[k]; ok {
				return v
			}
			return valid[k]
		}
	}
	fetcher, err := killFetcherFromEnv(env(nil))
	if err != nil || fetcher == nil || fetcher.interval != 2*time.Second || fetcher.tenantID != tenantA {
		t.Fatalf("valid env = %+v, %v", fetcher, err)
	}
	ctl.serve(http.StatusOK, encodedSnapshot(t, f, tenantA))
	if err = fetcher.FetchOnce(context.Background()); err != nil {
		t.Fatalf("env-built fetcher = %v", err)
	}
	for name, over := range map[string]map[string]string{"pack off": {"AGP_TOOLS_ENABLED": ""}, "no source": {"TOOLGW_KILL_SOURCE_URL": ""}} {
		if got, err := killFetcherFromEnv(env(over)); got != nil || err != nil {
			t.Fatalf("%s = %v, %v; want nothing", name, got, err)
		}
	}
	for name, over := range map[string]map[string]string{
		"http source":  {"TOOLGW_KILL_SOURCE_URL": strings.Replace(ctl.url(), "https://", "http://", 1)},
		"no key id":    {"TOOLGW_KILL_KEY_ID": ""},
		"no key file":  {"TOOLGW_KILL_PUBLIC_KEY_FILE": ""},
		"bad key file": {"TOOLGW_KILL_PUBLIC_KEY_FILE": valid["HYBRID_MTLS_CERT_FILE"]},
		"relative dir": {"TOOLGW_KILL_FALLBACK_DIR": "kill"},
		"ttl 0":        {"TOOLGW_KILL_TTL_SECONDS": "0"},
		"ttl 31":       {"TOOLGW_KILL_TTL_SECONDS": "31"},
		"no tenant":    {"HYBRID_TENANT_ID": ""},
		"no mTLS cert": {"HYBRID_MTLS_CERT_FILE": ""},
		"missing CA":   {"HYBRID_MTLS_CA_FILE": filepath.Join(t.TempDir(), "absent")},
	} {
		if got, err := killFetcherFromEnv(env(over)); got != nil || err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

// TestKillSnapshotAgeGauge: toolgw_kill_snapshot_age_seconds is now minus the issued_at of the newest
// snapshot the fetcher verified and stored. It keeps growing while fetches fail, and an unverifiable response
// does not move it.
func TestKillSnapshotAgeGauge(t *testing.T) {
	ctl := newKillControl(t)
	f := newKillFabric(t)
	fetcher, err := NewKillFetcher(KillFetcherConfig{Client: ctl.pki.client(t), URL: ctl.url(), TenantID: tenantA, Verifier: mustVerifier(t, f),
		Sink: mustFiles(t, t.TempDir()), Interval: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	prevIssued, prevNow := lastKillIssued.Load(), killNow
	t.Cleanup(func() { lastKillIssued.Store(prevIssued); killNow = prevNow })
	lastKillIssued.Store(0)
	if got := metricValue(t, loaderMetrics.killSnapshotAge); got != 0 {
		t.Fatalf("age before any snapshot = %v, want 0", got)
	}
	snap, err := f.publisher.Current(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := kill.Encode(snap)
	if err != nil {
		t.Fatal(err)
	}
	ctl.serve(http.StatusOK, raw)
	killNow = func() time.Time { return snap.IssuedAt.Add(17 * time.Second) }
	if err = fetcher.FetchOnce(context.Background()); err != nil {
		t.Fatalf("verified snapshot = %v", err)
	}
	if got := metricValue(t, loaderMetrics.killSnapshotAge); got < 16.9 || got > 17.1 {
		t.Fatalf("age after a stored snapshot = %v, want 17", got)
	}
	ctl.serve(http.StatusInternalServerError, nil)
	killNow = func() time.Time { return snap.IssuedAt.Add(47 * time.Second) }
	if err = fetcher.FetchOnce(context.Background()); err == nil {
		t.Fatal("a failing fetch returned nil")
	}
	if got := metricValue(t, loaderMetrics.killSnapshotAge); got < 46.9 || got > 47.1 {
		t.Fatalf("age while fetches fail = %v, want 47", got)
	}
	ctl.serve(http.StatusOK, []byte("not a snapshot"))
	if err = fetcher.FetchOnce(context.Background()); err == nil {
		t.Fatal("an unverifiable response returned nil")
	}
	if got := metricValue(t, loaderMetrics.killSnapshotAge); got < 46.9 || got > 47.1 {
		t.Fatalf("age after an unverifiable response = %v, want 47", got)
	}
}
