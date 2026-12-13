//go:build integration

package main

// end to end: the data plane's real mTLS clients (internal/exec/hybrid
// HTTPWorkPuller and HTTPHeartbeatPusher, built by NewMTLSClient) against the control API's
// real data-plane listener (dataplaneTLSConfig, dataplaneGuard with the revocation list and
// the agp.hybrid check, dataplaneMux) serving the mounted hybrid handler over PostgreSQL 18.6
// as the RLS-bound app role. test-only companion: the listener is package main, so this
// cannot live in internal/modules/governance/hybrid.

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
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

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	exechybrid "github.com/pingalert/agent-guard/internal/exec/hybrid"
	"github.com/pingalert/agent-guard/internal/modules/governance/hybrid"
	"github.com/pingalert/agent-guard/internal/shared/entitlement"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

const (
	hyPlane   = "edge-eu-1"
	hyDigestA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	hyDigestB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	hyItem1   = "01920000-0000-7000-8000-000000000001"
	hyItem2   = "01920000-0000-7000-8000-000000000002"
	hyItem3   = "01920000-0000-7000-8000-000000000003"
)

type hybridLis struct {
	admin, app *sql.DB
	svc        *hybrid.Service
	ca         *testCA
	srv        *httptest.Server
	revFile    string
	mu         sync.Mutex
	clock      time.Time
}

func (h *hybridLis) now() time.Time { h.mu.Lock(); defer h.mu.Unlock(); return h.clock }

func (h *hybridLis) advance(d time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.clock = h.clock.Add(d)
}

func newHybridListener(t *testing.T) *hybridLis {
	t.Helper()
	admin, _, app := cxPostgres(t)
	requireHybrid0012(t, admin)
	for _, tenant := range []string{tenantA, tenantB} {
		enablePacks(t, admin, tenant, packAgpHybrid)
	}
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "cursor-key")
	if err := os.WriteFile(keyFile, []byte(strings.Repeat("k", 48)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONTROL_API_HYBRID_CURSOR_KEY_FILE", keyFile)
	h := &hybridLis{admin: admin, app: app, ca: newTestCA(t), revFile: filepath.Join(dir, "revocations.json"), clock: time.Now()}
	h.writeRevocations(t, nil, nil)
	d := &deps{cfg: config{environment: "ci"}, db: app, ents: entitlement.NewPostgres(app, nil, nil, allInstall()), install: allInstall(),
		metrics: newCompositionMetrics(), temporal: &temporalDeps{schedules: &hybridSchedules{}, taskQueue: "platform-workflows"}}
	forgetHybridOnCleanup(t, d)
	handlers := map[string]http.Handler{}
	if err := mountDataplane(d, handlers); err != nil {
		t.Fatal(err)
	}
	hc, err := d.hybrid()
	if err != nil {
		t.Fatal(err)
	}
	h.svc = hc.svc
	guard := dataplaneGuard{td: spiffeid.RequireTrustDomainFromString(dpTrustDomain), revoked: newRevocationList(h.revFile, time.Hour, h.now),
		ents: d.ents, refusals: d.metrics.dpRefusals}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(h.ca.pem)
	serverCert, _ := h.ca.issueLeaf(t, "control-api", true)
	h.srv = httptest.NewUnstartedServer(dataplaneMux(guard, handlers))
	h.srv.TLS = dataplaneTLSConfig(pool, serverCert, guard)
	h.srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	h.srv.StartTLS()
	t.Cleanup(h.srv.Close)
	return h
}

// requireHybrid0012 asserts the embedded runner applied governance 0012_hybrid_dataplanes
// (registered); there is no direct-apply path.
func requireHybrid0012(t *testing.T, admin *sql.DB) {
	t.Helper()
	var governance int
	if err := admin.QueryRow(`SELECT coalesce(max(version), 0) FROM platform_migration_ledger WHERE module = 'governance'`).Scan(&governance); err != nil {
		t.Fatal(err)
	}
	if governance < 12 {
		t.Fatalf("governance at %d, want >= 12 (0012_hybrid_dataplanes applied by the runner)", governance)
	}
}

func (h *hybridLis) writeRevocations(t *testing.T, serials, planes []string) {
	t.Helper()
	if err := os.WriteFile(h.revFile, []byte(revocationJSON(h.now(), serials, planes)), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (h *hybridLis) register(t *testing.T, tenant, dp string) {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	ctx = hybrid.WithActor(ctx, hybrid.Actor{PrincipalID: principalA, Role: "admin", PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER,
		RequestID: "01900000-0000-7000-8000-00000000e0a1", TraceID: "0af7651916cd43dd8448eb211c80319c", SpanID: "b7ad6b7169203331",
		IdempotencyKey: "reg-" + dp, Environment: "ci"})
	if _, err := h.svc.Register(ctx, hybrid.RegisterInput{DataplaneID: dp, DisplayName: "Edge " + dp}); err != nil {
		t.Fatalf("register %s/%s: %v", tenant, dp, err)
	}
}

func (h *hybridLis) enqueue(t *testing.T, tenant, dp string, ids ...string) {
	t.Helper()
	ctx, _ := tenancy.WithTenant(context.Background(), tenant)
	tx, err := h.app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if err = hybrid.Enqueue(ctx, tx, hybrid.WorkItem{ID: id, TenantID: tenant, DataplaneID: dp, Capability: "crm.contacts.lookup",
			Environment: "hybrid-dp", IssuedAt: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// client is the data plane's real mTLS client for a certificate naming tenant/dp.
func (h *hybridLis) client(t *testing.T, tenant, dp string) (*http.Client, *x509.Certificate) {
	t.Helper()
	cert, leaf := h.ca.issue(t, dpCN(tenant, dp))
	key, err := x509.MarshalECPrivateKey(cert.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	c, err := exechybrid.NewMTLSClient(exechybrid.ClientCertificate{
		Cert:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}),
		Key:    pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: key}),
		CACert: h.ca.pem,
	}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return c, leaf
}

func (h *hybridLis) puller(c *http.Client, tenant, dp string) *exechybrid.HTTPWorkPuller {
	return &exechybrid.HTTPWorkPuller{Client: c, Endpoint: h.srv.URL + "/v1/hybrid/work-pull", TenantID: tenant, DataplaneID: dp}
}

func (h *hybridLis) pusher(c *http.Client) *exechybrid.HTTPHeartbeatPusher {
	return &exechybrid.HTTPHeartbeatPusher{Client: c, Endpoint: h.srv.URL + "/v1/hybrid/heartbeat"}
}

func ids(items []exechybrid.WorkItem) []string {
	out := []string{}
	for _, it := range items {
		out = append(out, it.ID)
	}
	return out
}

// TestHybridClientEndToEnd: a registered data plane pulls its queued work with the real hybrid
// client over the data-plane mTLS listener (cursor advancing, new work delivered) and reports
// heartbeats that the control plane records; a certificate for another tenant or an unknown
// data plane, or a body naming a tenant the certificate does not carry, gets 404 and nothing.
func TestHybridClientEndToEnd(t *testing.T) {
	h := newHybridListener(t)
	ctx := context.Background()
	h.register(t, tenantA, hyPlane)
	h.enqueue(t, tenantA, hyPlane, hyItem1, hyItem2)
	c, _ := h.client(t, tenantA, hyPlane)
	p := h.puller(c, tenantA, hyPlane)
	items, err := p.Pull(ctx)
	if err != nil || strings.Join(ids(items), ",") != hyItem1+","+hyItem2 || items[0].Capability != "crm.contacts.lookup" || items[0].Environment != "hybrid-dp" {
		t.Fatalf("first pull %+v %v", items, err)
	}
	if items, err = p.Pull(ctx); err != nil || len(items) != 0 {
		t.Fatalf("drained pull %+v %v", items, err)
	}
	// The empty pull answered the empty cursor (m6: the next pass restarts at the
	// head, so producer items below a cursor are never lost): newly queued work is delivered on
	// that pass, together with the at-least-once re-delivery of the earlier items, which carry
	// no descriptor or lease (the data plane deduplicates by id).
	h.enqueue(t, tenantA, hyPlane, hyItem3)
	if items, err = p.Pull(ctx); err != nil || strings.Join(ids(items), ",") != hyItem1+","+hyItem2+","+hyItem3 ||
		items[2].Descriptor != nil || items[2].ExpiresAt != nil || items[2].PayloadRef != "" {
		t.Fatalf("after enqueue %+v %v", items, err)
	}
	sent := time.Now().UTC()
	hb := exechybrid.Heartbeat{DataplaneID: hyPlane, SentAt: sent, BundleDigest: hyDigestA, KillSnapshotDigest: hyDigestB}
	if err := h.pusher(c).Push(ctx, hb); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	var last time.Time
	var bundle, kill string
	if err := h.admin.QueryRow(`SELECT last_heartbeat_at, bundle_digest, kill_snapshot_digest FROM hybrid_dataplanes WHERE tenant_id = $1 AND dataplane_id = $2`,
		tenantA, hyPlane).Scan(&last, &bundle, &kill); err != nil || bundle != hyDigestA || kill != hyDigestB || time.Since(last) > time.Minute {
		t.Fatalf("recorded %v %q %q %v", last, bundle, kill, err)
	}
	// A client retry of the same heartbeat is a replay (204, no write), never 429.
	if err := h.pusher(c).Push(ctx, hb); err != nil {
		t.Fatalf("heartbeat retry: %v", err)
	}
	// Foreign identities: tenant B's certificate for the same data-plane id, an unknown data
	// plane, and a body tenant the certificate does not carry.
	for name, pull := range map[string]*exechybrid.HTTPWorkPuller{
		"other tenant's certificate": h.puller(must(h.client(t, tenantB, hyPlane)), tenantB, hyPlane),
		"unknown data plane":         h.puller(must(h.client(t, tenantA, "unknown-1")), tenantA, "unknown-1"),
		"body tenant differs":        h.puller(c, tenantB, hyPlane),
	} {
		if items, err := pull.Pull(ctx); err == nil || !strings.Contains(err.Error(), "status 404") || len(items) != 0 {
			t.Fatalf("%s: %v %v", name, items, err)
		}
	}
	hbB := exechybrid.Heartbeat{DataplaneID: hyPlane, SentAt: time.Now().UTC(), BundleDigest: hyDigestB, KillSnapshotDigest: hyDigestB}
	if err := h.pusher(must(h.client(t, tenantB, hyPlane))).Push(ctx, hbB); err == nil || !strings.Contains(err.Error(), "status 404") {
		t.Fatalf("other tenant heartbeat: %v", err)
	}
	if n := countRows(t, h.admin, `SELECT count(*) FROM hybrid_dataplanes WHERE bundle_digest = $1`, hyDigestB); n != 0 {
		t.Fatal("a foreign heartbeat was recorded")
	}
}

// TestRevokedDataplaneRefused: once the data plane is on the revocation list, a new connection
// is refused at the handshake (the client reports ErrMTLSRequired) and a kept-alive connection
// is refused per request; a revoked certificate serial is refused too; nothing is recorded.
func TestRevokedDataplaneRefused(t *testing.T) {
	h := newHybridListener(t)
	ctx := context.Background()
	h.register(t, tenantA, hyPlane)
	h.register(t, tenantA, "edge-eu-2")
	h.enqueue(t, tenantA, hyPlane, hyItem1)
	kept, _ := h.client(t, tenantA, hyPlane)
	if items, err := h.puller(kept, tenantA, hyPlane).Pull(ctx); err != nil || len(items) != 1 {
		t.Fatalf("before revocation %+v %v", items, err)
	}
	other, otherLeaf := h.client(t, tenantA, "edge-eu-2")
	h.writeRevocations(t, []string{otherLeaf.SerialNumber.Text(16)}, []string{hyPlane})
	h.advance(revocationReloadPeriod + time.Second)
	// Kept-alive connection: refused per request.
	if _, err := h.puller(kept, tenantA, hyPlane).Pull(ctx); err == nil || !strings.Contains(err.Error(), "status 401") {
		t.Fatalf("kept-alive revoked pull: %v", err)
	}
	// New connections: refused at the handshake.
	fresh, _ := h.client(t, tenantA, hyPlane)
	if _, err := h.puller(fresh, tenantA, hyPlane).Pull(ctx); !errors.Is(err, exechybrid.ErrMTLSRequired) {
		t.Fatalf("revoked data plane handshake: %v", err)
	}
	hb := exechybrid.Heartbeat{DataplaneID: "edge-eu-2", SentAt: time.Now().UTC(), BundleDigest: hyDigestA, KillSnapshotDigest: hyDigestB}
	if err := h.pusher(other).Push(ctx, hb); !errors.Is(err, exechybrid.ErrMTLSRequired) {
		t.Fatalf("revoked serial heartbeat: %v", err)
	}
	if n := countRows(t, h.admin, `SELECT count(*) FROM hybrid_dataplanes WHERE last_heartbeat_at IS NOT NULL`); n != 0 {
		t.Fatal("a revoked data plane's heartbeat was recorded")
	}
	if n := countRows(t, h.admin, `SELECT count(*) FROM hybrid_requests WHERE route = 'work-pull'`); n != 1 {
		t.Fatalf("work-pull records %d (only the pre-revocation pull)", n)
	}
}

func must(c *http.Client, _ *x509.Certificate) *http.Client { return c }

func countRows(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestHybridRegistryMount: the registry is mounted on the human listener behind the full
// chain (authenticate -> bridge -> Pack agp.hybrid -> service guard -> CSRF), actor-bridged with
// the principal type: unauthenticated 401; a reviewer (no entitlement.manage) 403; an admin
// registers (201), lists (200) and retires (200) with audit and outbox rows; a tenant without
// agp.hybrid gets 404 for every registry route.
func TestHybridRegistryMount(t *testing.T) {
	fx := newCompFx(t, false)
	requireHybrid0012(t, fx.admin)
	body := `{"dataplane_id":"edge-eu-1","display_name":"EU edge"}`
	if r := fx.call(t, http.MethodPost, "/v1/hybrid/dataplanes", body, "", "", "reg-1"); r.code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated: %+v", r)
	}
	if r := fx.call(t, http.MethodPost, "/v1/hybrid/dataplanes", body, sessReviewer, csrfR, "reg-1"); r.code != http.StatusForbidden {
		t.Fatalf("reviewer: %+v", r)
	}
	if r := fx.call(t, http.MethodPost, "/v1/hybrid/dataplanes", body, sessionA, "", "reg-1"); r.code != http.StatusForbidden {
		t.Fatalf("missing CSRF: %+v", r)
	}
	r := fx.call(t, http.MethodPost, "/v1/hybrid/dataplanes", body, sessionA, csrfA, "reg-1")
	if r.code != http.StatusCreated || !strings.Contains(r.body, `"dataplane_id":"edge-eu-1"`) || !strings.Contains(r.body, `"state":"active"`) {
		t.Fatalf("admin register: %+v", r)
	}
	if r := fx.call(t, http.MethodGet, "/v1/hybrid/dataplanes", "", sessionA, "", ""); r.code != http.StatusOK || !strings.Contains(r.body, `"edge-eu-1"`) {
		t.Fatalf("admin list: %+v", r)
	}
	if r := fx.call(t, http.MethodPost, "/v1/hybrid/dataplanes/edge-eu-1/retire", "", sessionA, csrfA, "ret-1"); r.code != http.StatusOK || !strings.Contains(r.body, `"state":"retired"`) {
		t.Fatalf("admin retire: %+v", r)
	}
	if n := countRows(t, fx.admin, `SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND event_type LIKE 'agp.hybrid.dataplane.%'`, tenantA); n != 2 {
		t.Fatalf("outbox events %d", n)
	}
	for _, rt := range []struct{ method, path, body, key string }{
		{http.MethodPost, "/v1/hybrid/dataplanes", body, "reg-b"}, {http.MethodGet, "/v1/hybrid/dataplanes", "", ""},
		{http.MethodPost, "/v1/hybrid/dataplanes/edge-eu-1/retire", "", "ret-b"},
	} {
		csrf := ""
		if rt.method != http.MethodGet {
			csrf = csrfB
		}
		if r := fx.call(t, rt.method, rt.path, rt.body, sessB, csrf, rt.key); r.code != http.StatusNotFound {
			t.Fatalf("pack off %s %s: %+v", rt.method, rt.path, r)
		}
	}
}
