//go:build integration

package main

// mount test for the two data-plane routes this change adds
// (bundle.NewFetchHandler, kill.NewSnapshotHandler): the control API's real data-plane mTLS
// listener (dataplaneTLSConfig, dataplaneGuard with the revocation list and the agp.hybrid
// check, dataplaneMux with the per-entry packs) composed by mountDataplane over PostgreSQL
// 18.6 as the RLS-bound app role, Valkey 9.1.2 holding the signed kill snapshot, and an object
// store that enforces the tenant key prefix. companion: the listener is package main. The
// data-plane listener has no session or RBAC: its "401" is a revoked or absent certificate,
// its "403" a certificate for another tenant (byte-identical 404), and its pack-off rows are
// agp.hybrid (both routes) and agp.tools (snapshot route) off for the certificate's tenant.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	exechybrid "github.com/pingalert/agent-guard/internal/exec/hybrid"
	"github.com/pingalert/agent-guard/internal/modules/governance/bundle"
	policybundle "github.com/pingalert/agent-guard/internal/shared/bundle"
	"github.com/pingalert/agent-guard/internal/shared/entitlement"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

const (
	bdTenantC  = "01900000-0000-7000-8000-00000000000c" // no packs at all
	bdTenantD  = "01900000-0000-7000-8000-00000000000d" // both packs, no snapshot published
	bdBundleID = "01900000-0000-7000-8000-00000000b0b1"
	bdKillKey  = "kill-c4-mount"
)

// prefixStore is an ObjectStore whose reads require the full tenants/<tenant>/ key, like the
// S3 store (the bug class; C1's itObjects double does not enforce it).
type prefixStore struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (p *prefixStore) Put(ref object.ObjectRef, body []byte) error {
	key, err := object.TenantKey(ref.TenantID, ref.Key)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.m[key] = bytes.Clone(body)
	return nil
}

func (p *prefixStore) Get(tenantID, key string) (object.ObjectRef, []byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	body, ok := p.m[key]
	if !ok || !strings.HasPrefix(key, "tenants/"+tenantID+"/") {
		return object.ObjectRef{}, nil, object.ErrNotFound
	}
	return object.ObjectRef{TenantID: tenantID, Key: key}, bytes.Clone(body), nil
}

type bundleLis struct {
	ca                                     *testCA
	srv                                    *httptest.Server
	revFile                                string
	handlers                               map[string]http.Handler
	guard                                  dataplaneGuard
	mu                                     sync.Mutex
	clock                                  time.Time
	manifest, signature, archive, snapshot []byte
	bundlePub, killPub                     []byte
	valkey                                 *kill.ValkeyStore
}

func (b *bundleLis) now() time.Time { b.mu.Lock(); defer b.mu.Unlock(); return b.clock }

func newBundleListener(t *testing.T) *bundleLis {
	t.Helper()
	admin, _, app := cxPostgres(t)
	requireHybrid0012(t, admin)
	enablePacks(t, admin, tenantA, packAgpHybrid, packAgpTools)
	enablePacks(t, admin, tenantB, packAgpHybrid) // agp.tools off
	enablePacks(t, admin, bdTenantD, packAgpHybrid, packAgpTools)
	addr, password := startValkey(t)
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "cursor-key")
	if err := os.WriteFile(keyFile, []byte(strings.Repeat("k", 48)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONTROL_API_HYBRID_CURSOR_KEY_FILE", keyFile)
	b := &bundleLis{ca: newTestCA(t), revFile: filepath.Join(dir, "revocations.json"), clock: time.Now(), handlers: map[string]http.Handler{}}
	b.writeRevocations(t, nil, nil)
	objects := &prefixStore{m: map[string][]byte{}}
	d := &deps{cfg: config{environment: "ci", valkeyAddr: addr, valkeyPassword: password}, db: app, objects: objects,
		ents: entitlement.NewPostgres(app, nil, nil, allInstall()), install: allInstall(), metrics: newCompositionMetrics(),
		temporal: &temporalDeps{schedules: &hybridSchedules{}, taskQueue: "platform-workflows"}}
	if err := mountDataplane(d, b.handlers); err != nil {
		t.Fatal(err)
	}
	b.publishBundle(t, app, objects)
	b.storeSnapshot(t, addr, password)
	b.guard = dataplaneGuard{td: spiffeid.RequireTrustDomainFromString(dpTrustDomain), revoked: newRevocationList(b.revFile, time.Hour, b.now),
		ents: d.ents, refusals: d.metrics.dpRefusals}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(b.ca.pem)
	serverCert, _ := b.ca.issueLeaf(t, "control-api", true)
	b.srv = httptest.NewUnstartedServer(dataplaneMux(b.guard, b.handlers))
	b.srv.TLS = dataplaneTLSConfig(pool, serverCert, b.guard)
	b.srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	b.srv.StartTLS()
	t.Cleanup(b.srv.Close)
	return b
}

func (b *bundleLis) writeRevocations(t *testing.T, serials, planes []string) {
	t.Helper()
	if err := os.WriteFile(b.revFile, []byte(revocationJSON(b.now(), serials, planes)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// publishBundle publishes one signed bundle version for tenant A through the module.
func (b *bundleLis) publishBundle(t *testing.T, app *sql.DB, objects object.ObjectStore) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // generated per test; never committed
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	b.bundlePub = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	b.archive = []byte("c4 mount archive bytes")
	sum := sha256.Sum256(b.archive)
	now := time.Now().UTC().Truncate(time.Second)
	b.manifest, err = policybundle.PolicyBundleV1{TenantID: tenantA, BundleID: bdBundleID, Version: 1, Digest: "sha256:" + hex.EncodeToString(sum[:]),
		NotBefore: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Entitlements: []string{"agp.hybrid"},
		PolicyPaths: []string{"governance/tools.rego"}}.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(b.manifest)
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	b.signature = []byte(base64.StdEncoding.EncodeToString(sig) + "\n")
	svc := bundle.NewService(app, bundle.WithPack(func(context.Context) bool { return true }), bundle.WithObjects(objects),
		bundle.WithSecrets(secrets.NewLocalStub(map[string][]byte{bundle.SecretPrefix + "c4-mount": b.bundlePub})))
	ctx, _ := tenancy.WithTenant(context.Background(), tenantA)
	ctx = bundle.WithActor(ctx, bundle.Actor{PrincipalID: principalA, Role: "admin", RequestID: "01900000-0000-7000-8000-00000000e0c4",
		TraceID: "0af7651916cd43dd8448eb211c80319c", SpanID: "b7ad6b7169203331", IdempotencyKey: "c4-mount-" + "publish" /* built at run time */, Environment: "ci"})
	enc := base64.StdEncoding.EncodeToString
	m, s, k, a := enc(b.manifest), enc(b.signature), "c4-mount", enc(b.archive)
	if _, err = svc.Publish(ctx, bundle.PublishInput{Manifest: &m, Signature: &s, SigningKeyID: &k, Archive: &a}); err != nil {
		t.Fatalf("publish: %v", err)
	}
}

// storeSnapshot writes tenant A's signed kill snapshot to Valkey kill:{tenant}.
func (b *bundleLis) storeSnapshot(t *testing.T, addr, password string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	b.killPub = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	signer, err := kill.NewSigner(bdKillKey, key)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := signer.Sign(kill.KillSnapshotV1{TenantID: tenantA, Version: 1, IssuedAt: time.Now().UTC(), TTLSeconds: 30})
	if err != nil {
		t.Fatal(err)
	}
	if b.snapshot, err = kill.Encode(snap); err != nil {
		t.Fatal(err)
	}
	if b.valkey, err = kill.NewValkeyStore(addr, password); err != nil {
		t.Fatal(err)
	}
	if err = b.valkey.Store(context.Background(), tenantA, b.snapshot); err != nil {
		t.Fatal(err)
	}
}

// client is the data plane's real mTLS client (hybrid.NewMTLSClient) for tenant/dp.
func (b *bundleLis) client(t *testing.T, tenant, dp string) (*http.Client, *x509.Certificate) {
	t.Helper()
	cert, leaf := b.ca.issue(t, dpCN(tenant, dp))
	key, err := x509.MarshalECPrivateKey(cert.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	c, err := exechybrid.NewMTLSClient(exechybrid.ClientCertificate{
		Cert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}),
		Key:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: key}), CACert: b.ca.pem}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return c, leaf
}

type dpResponse struct {
	status int
	body   []byte
	header http.Header
	err    error
}

func (b *bundleLis) get(c *http.Client, path string) dpResponse {
	resp, err := c.Get(b.srv.URL + path)
	if err != nil {
		return dpResponse{err: err}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return dpResponse{status: resp.StatusCode, body: body, header: resp.Header}
}

// notFoundBody is a 404 body without its per-request id.
func notFoundBody(t *testing.T, r dpResponse) string {
	t.Helper()
	if r.err != nil || r.status != http.StatusNotFound {
		t.Fatalf("got %d %v %s, want 404", r.status, r.err, r.body)
	}
	var m map[string]any
	if err := json.Unmarshal(r.body, &m); err != nil {
		t.Fatal(err)
	}
	delete(m, "request_id")
	raw, _ := json.Marshal(m)
	return string(raw)
}

// TestDataplaneBundleAndKillMount: happy path for both routes over real mTLS; a
// foreign tenant's certificate, agp.hybrid off and agp.tools off are the data-plane 404;
// a revoked data plane is 401 on a kept-alive connection and refused at the handshake; no
// certificate is refused; no snapshot is 503; without the composed handlers both routes are
// 503 (the unmount check).
func TestDataplaneBundleAndKillMount(t *testing.T) {
	b := newBundleListener(t)
	base := "/v1/policy-bundles/" + bdBundleID + "/current/"
	clientA, _ := b.client(t, tenantA, "dp-a")
	msum := sha256.Sum256(b.manifest)
	for artifact, want := range map[string][]byte{"manifest": b.manifest, "signature": b.signature, "archive": b.archive} {
		r := b.get(clientA, base+artifact)
		if r.err != nil || r.status != 200 || !bytes.Equal(r.body, want) || r.header.Get("ETag") != `"`+hex.EncodeToString(msum[:])+`"` ||
			r.header.Get("X-Bundle-Version") != "1" {
			t.Fatalf("%s: %d %v %q %v", artifact, r.status, r.err, r.body, r.header)
		}
	}
	if _, err := policybundle.Verify(b.manifest, b.get(clientA, base+"signature").body, b.bundlePub); err != nil {
		t.Fatalf("fetched bundle does not verify: %v", err)
	}
	snap := b.get(clientA, "/v1/kill/snapshot")
	if snap.err != nil || snap.status != 200 || !bytes.Equal(snap.body, b.snapshot) {
		t.Fatalf("snapshot: %d %v %q", snap.status, snap.err, snap.body)
	}
	pub, _ := kill.ParsePublicKeyPEM(b.killPub)
	verifier, _ := kill.NewVerifier(map[string]*ecdsa.PublicKey{bdKillKey: pub})
	if _, err := verifier.Verify(snap.body, tenantA); err != nil {
		t.Fatalf("delivered snapshot does not verify: %v", err)
	}

	unknown := notFoundBody(t, b.get(clientA, "/v1/policy-bundles/01900000-0000-7000-8000-00000000b0ff/current/manifest"))
	clientB, _ := b.client(t, tenantB, "dp-b")
	clientC, _ := b.client(t, bdTenantC, "dp-c")
	for name, r := range map[string]dpResponse{
		"foreign tenant (403 row)":      b.get(clientB, base+"manifest"),
		"agp.tools off (snapshot)":      b.get(clientB, "/v1/kill/snapshot"),
		"agp.hybrid off (bundle fetch)": b.get(clientC, base+"archive"),
		"agp.hybrid off (snapshot)":     b.get(clientC, "/v1/kill/snapshot"),
	} {
		if got := notFoundBody(t, r); got != unknown {
			t.Fatalf("%s: %s, want the unknown-bundle 404 %s", name, got, unknown)
		}
	}
	// No snapshot published for a tenant with both packs: 503.
	clientD, _ := b.client(t, bdTenantD, "dp-d")
	if r := b.get(clientD, "/v1/kill/snapshot"); r.err != nil || r.status != http.StatusServiceUnavailable {
		t.Fatalf("no snapshot = %d %v", r.status, r.err)
	}
	if r := b.get(clientA, "/v1/kill/snapshot?x=1"); r.status != http.StatusBadRequest {
		t.Fatalf("query = %d", r.status)
	}

	// No client certificate: refused at the handshake.
	noCert := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: func() *x509.CertPool {
		p := x509.NewCertPool()
		p.AppendCertsFromPEM(b.ca.pem)
		return p
	}(), MinVersion: tls.VersionTLS13}}}
	if r := b.get(noCert, base+"manifest"); r.err == nil && r.status == 200 {
		t.Fatal("no client certificate was served")
	}
	// Revocation: the kept-alive connection gets 401 per request; a new one is refused.
	b.writeRevocations(t, nil, []string{"dp-a"})
	b.mu.Lock()
	b.clock = b.clock.Add(revocationReloadPeriod + time.Second)
	b.mu.Unlock()
	for _, path := range []string{base + "manifest", "/v1/kill/snapshot"} {
		if r := b.get(clientA, path); r.err == nil && r.status != http.StatusUnauthorized {
			t.Fatalf("revoked kept-alive %s = %d", path, r.status)
		}
	}
	fresh, _ := b.client(t, tenantA, "dp-a")
	if r := b.get(fresh, base+"manifest"); r.err == nil {
		t.Fatalf("revoked data plane completed a handshake: %d", r.status)
	}
	b.writeRevocations(t, nil, nil)
	b.mu.Lock()
	b.clock = b.clock.Add(revocationReloadPeriod + time.Second)
	b.mu.Unlock()

	// Unmount check: the same listener without the two composed handlers answers 503.
	unmounted := httptest.NewUnstartedServer(dataplaneMux(b.guard, map[string]http.Handler{}))
	unmounted.TLS = b.srv.TLS
	unmounted.Config.ErrorLog = log.New(io.Discard, "", 0)
	unmounted.StartTLS()
	defer unmounted.Close()
	clientA2, _ := b.client(t, tenantA, "dp-a2")
	for _, path := range []string{base + "manifest", "/v1/kill/snapshot"} {
		resp, err := clientA2.Get(unmounted.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("unmounted %s = %d, want 503", path, resp.StatusCode)
		}
	}
}

// TestDataplaneKillSnapshotPublished: with the kill publisher composed
// (newKillComposition) and its heartbeat running, the data-plane snapshot route serves each
// entitled tenant's freshly published snapshot over real mTLS, from the publisher's own Valkey
// store (the deps carry no CONTROL_API_VALKEY_ADDR); each body verifies only for its own
// tenant, and B (agp.tools off) and C (no packs) get the byte-identical data-plane 404 although
// the heartbeat published their snapshots too.
func TestDataplaneKillSnapshotPublished(t *testing.T) {
	admin, _, app := cxPostgres(t)
	seedKillTenants(t, admin, tenantA, tenantB, bdTenantC, bdTenantD)
	enablePacks(t, admin, tenantA, packAgpHybrid, packAgpTools)
	enablePacks(t, admin, tenantB, packAgpHybrid) // agp.tools off
	enablePacks(t, admin, bdTenantD, packAgpHybrid, packAgpTools)
	addr, password := startValkey(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // generated per test; never committed
	if err != nil {
		t.Fatal(err)
	}
	signer, err := kill.NewSigner(bdKillKey, key)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := kill.NewVerifier(map[string]*ecdsa.PublicKey{bdKillKey: &key.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	resolved, install, err := resolveInstall(allInstall(), false, envMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	kc, err := newKillComposition(killConfig{enabled: true, keyID: bdKillKey, fallbackDir: t.TempDir(), ttl: 3 * time.Second, signer: signer, verifier: verifier},
		app, resolved, config{valkeyAddr: addr, valkeyPassword: password}.valkeyClient, nil)
	if err != nil || kc == nil {
		t.Fatalf("kill composition = %v %v", kc, err)
	}
	hb := &boot{}
	startKillHeartbeat(hb, kc.pub.RunHeartbeat)
	t.Cleanup(hb.close)

	dir := t.TempDir()
	b := &bundleLis{ca: newTestCA(t), revFile: filepath.Join(dir, "revocations.json"), clock: time.Now(), handlers: map[string]http.Handler{}}
	b.writeRevocations(t, nil, nil)
	d := &deps{cfg: config{environment: "ci"}, kill: kc, ents: entitlement.NewPostgres(app, nil, nil, install), install: install, metrics: newCompositionMetrics()}
	if err := mountDataplane(d, b.handlers); err != nil {
		t.Fatal(err)
	}
	b.guard = dataplaneGuard{td: spiffeid.RequireTrustDomainFromString(dpTrustDomain), revoked: newRevocationList(b.revFile, time.Hour, b.now),
		ents: d.ents, refusals: d.metrics.dpRefusals}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(b.ca.pem)
	serverCert, _ := b.ca.issueLeaf(t, "control-api", true)
	b.srv = httptest.NewUnstartedServer(dataplaneMux(b.guard, b.handlers))
	b.srv.TLS = dataplaneTLSConfig(pool, serverCert, b.guard)
	b.srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	b.srv.StartTLS()
	t.Cleanup(b.srv.Close)

	for _, tc := range []struct{ tenant, other, dp string }{{tenantA, bdTenantD, "dp-a"}, {bdTenantD, tenantA, "dp-d"}} {
		c, _ := b.client(t, tc.tenant, tc.dp)
		deadline := time.Now().Add(10 * time.Second)
		var r dpResponse
		for {
			if r = b.get(c, "/v1/kill/snapshot"); r.err == nil && r.status == http.StatusOK {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: snapshot never served: %d %v %s", tc.tenant, r.status, r.err, r.body)
			}
			time.Sleep(200 * time.Millisecond)
		}
		snap, err := verifier.Verify(r.body, tc.tenant)
		if err != nil || snap.TenantID != tc.tenant || snap.KeyID != bdKillKey || snap.TTLSeconds != 3 {
			t.Fatalf("%s: served snapshot = %+v %v", tc.tenant, snap, err)
		}
		if _, err := verifier.Verify(r.body, tc.other); err == nil {
			t.Fatalf("%s's snapshot verified for %s", tc.tenant, tc.other)
		}
	}
	// B and C were published by the heartbeat too, yet the pack gate answers the data-plane 404,
	// byte-identical to an unknown route.
	for _, tenant := range []string{tenantB, bdTenantC} {
		if _, err := kc.primary.Fetch(context.Background(), tenant); err != nil {
			t.Fatalf("%s: heartbeat did not publish: %v", tenant, err)
		}
	}
	clientA, _ := b.client(t, tenantA, "dp-a-404")
	unknown := notFoundBody(t, b.get(clientA, "/v1/kill/unknown"))
	clientB, _ := b.client(t, tenantB, "dp-b")
	clientC, _ := b.client(t, bdTenantC, "dp-c")
	for name, c := range map[string]*http.Client{"agp.tools off": clientB, "no packs": clientC} {
		if got := notFoundBody(t, b.get(c, "/v1/kill/snapshot")); got != unknown {
			t.Fatalf("%s: %s, want the data-plane 404 %s", name, got, unknown)
		}
	}
}
