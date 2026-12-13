//go:build integration

package hybrid

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/exec/temporal/hybridretention"
	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// over PostgreSQL 18.6 with the real embedded per-module runner (governance
// 0012_hybrid_dataplanes registered), connected as the RLS-bound tenancy_app role. The end-to-end run with the real hybrid client
// over the control API's data-plane mTLS listener is cmd/control-api's
// hybrid_dataplane_integration_test.go (the listener is package main).

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

type pgFixture struct{ admin, app *sql.DB }

func hexOf(t *testing.T, n int) string {
	t.Helper()
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(buf)
}

func startPostgres(t *testing.T) *pgFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	password, appPassword := hexOf(t, 18), hexOf(t, 18)
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "p5-hybrid-handlers-pg-" + hexOf(t, 4), Image: postgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "hybrid"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second),
	}, Started: true})
	if container != nil {
		t.Cleanup(func() { _ = container.Terminate(context.Background()) })
	}
	if err != nil {
		t.Fatal(err)
	}
	host, err := container.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	mapped, err := container.MappedPort(ctx, "5432/tcp")
	if err != nil {
		t.Fatal(err)
	}
	dsn := func(user, pass string) string {
		u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, pass), Host: net.JoinHostPort(host, mapped.Port()), Path: "/hybrid"}
		u.RawQuery = "sslmode=disable"
		return u.String()
	}
	fx := &pgFixture{}
	if fx.admin, err = sql.Open("postgres", dsn("postgres", password)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fx.admin.Close() })
	deadline := time.Now().Add(20 * time.Second)
	for err = fx.admin.PingContext(ctx); err != nil && time.Now().Before(deadline); err = fx.admin.PingContext(ctx) {
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err = (migrate.Runner{DB: fx.admin, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		t.Fatal(err)
	}
	requireHybrid0012(t, fx.admin)
	for _, stmt := range []string{"ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword), "GRANT CONNECT ON DATABASE hybrid TO tenancy_app"} {
		if _, err = fx.admin.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	if fx.app, err = sql.Open("postgres", dsn("tenancy_app", appPassword)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fx.app.Close() })
	return fx
}

// requireHybrid0012 asserts the embedded runner applied governance 0012_hybrid_dataplanes
// (registered in the merge round); there is no direct-apply path any more.
func requireHybrid0012(t *testing.T, admin *sql.DB) {
	t.Helper()
	var version int
	if err := admin.QueryRow(`SELECT coalesce(max(version), 0) FROM platform_migration_ledger WHERE module = 'governance'`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version < 12 {
		t.Fatalf("governance at %d, want >= 12 (0012_hybrid_dataplanes applied by the runner)", version)
	}
}

func count(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

type recordingRetention struct {
	mu    sync.Mutex
	calls []ensureCall
	fail  error
}

func (r *recordingRetention) Ensure(_ context.Context, tenant, dataplane string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, ensureCall{tenant, dataplane})
	return r.fail
}

type itFx struct {
	*pgFixture
	svc       *Service
	clock     *fakeClock
	retention *recordingRetention
	registry  http.Handler
	dataplane http.Handler
}

func newIT(t *testing.T) *itFx {
	t.Helper()
	fx := &itFx{pgFixture: startPostgres(t), clock: &fakeClock{now: time.Now().UTC().Truncate(time.Second)}, retention: &recordingRetention{}}
	fx.svc = NewService(fx.app, WithPack(func(context.Context) bool { return true }), WithClock(fx.clock.Now),
		WithSecrets(secrets.NewLocalStub(map[string][]byte{CursorKeySecret: cursorKey})), WithRetention(fx.retention), WithConfig(DefaultConfig()))
	fx.registry, fx.dataplane = NewRegistryHandler(fx.svc), NewDataplaneHandler(fx.svc)
	return fx
}

func (fx *itFx) register(t *testing.T, tenant, dp string) {
	t.Helper()
	key := "reg-" + dp
	if r := call(fx.registry, adminCtx(t, tenant, key), http.MethodPost, "/v1/hybrid/dataplanes", `{"dataplane_id":"`+dp+`","display_name":"Edge `+dp+`"}`, key); r.code != http.StatusCreated {
		t.Fatalf("register %s/%s: %+v", tenant, dp, r)
	}
}

func (fx *itFx) enqueue(t *testing.T, tenant, dp string, ids ...string) {
	t.Helper()
	fx.enqueueAt(t, tenant, dp, fx.clock.Now(), ids...)
}

func (fx *itFx) enqueueAt(t *testing.T, tenant, dp string, issued time.Time, ids ...string) {
	t.Helper()
	ctx, _ := tenancy.WithTenant(context.Background(), tenant)
	tx, err := fx.app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if err = Enqueue(ctx, tx, WorkItem{ID: id, TenantID: tenant, DataplaneID: dp, Capability: "crm.contacts.lookup", Environment: "hybrid-dp",
			IssuedAt: issued, PayloadRef: "tenants/" + tenant + "/hybrid/" + id + ".json"}); err != nil {
			t.Fatalf("enqueue %s: %v", id, err)
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func (fx *itFx) pull(t *testing.T, tenant, dp, bodyTenant, bodyDP, cursor string) resp {
	t.Helper()
	return call(fx.dataplane, dpCtx(t, tenant, dp), http.MethodPost, "/v1/hybrid/work-pull", pullBody(bodyTenant, bodyDP, cursor), bodyDP+":"+cursor)
}

func (fx *itFx) retire(t *testing.T, tenant, dp string) {
	t.Helper()
	if r := call(fx.registry, adminCtx(t, tenant, "ret-"+dp), http.MethodPost, "/v1/hybrid/dataplanes/"+dp+"/retire", "", "ret-"+dp); r.code != http.StatusOK {
		t.Fatalf("retire: %+v", r)
	}
}

// TestWorkPullIdentityBinding: over Postgres and RLS, a body tenant or data plane that differs
// from the certificate identity, an unknown data plane, a retired one and another tenant's are
// one byte-identical 404, and nothing is recorded for them.
func TestWorkPullIdentityBinding(t *testing.T) {
	fx := newIT(t)
	fx.register(t, tenantA, planeA)
	fx.register(t, tenantA, "retired-1")
	fx.register(t, tenantA, "sibling-1")
	fx.register(t, tenantB, planeB)
	fx.retire(t, tenantA, "retired-1")
	fx.enqueue(t, tenantA, planeA, itemID(1))
	fx.enqueue(t, tenantA, "sibling-1", itemID(7))
	var bodies []string
	for name, r := range map[string]resp{
		"body tenant differs":   fx.pull(t, tenantA, planeA, tenantB, planeA, ""),
		"body plane differs":    fx.pull(t, tenantA, planeA, tenantA, planeB, ""),
		"body names a sibling":  fx.pull(t, tenantA, planeA, tenantA, "sibling-1", ""),
		"unknown":               fx.pull(t, tenantA, "unknown-1", tenantA, "unknown-1", ""),
		"retired":               fx.pull(t, tenantA, "retired-1", tenantA, "retired-1", ""),
		"other tenant's plane":  fx.pull(t, tenantB, planeA, tenantB, planeA, ""),
		"tenant A for B plane":  fx.pull(t, tenantA, planeB, tenantA, planeB, ""),
		"no certificate ident.": call(fx.dataplane, context.Background(), http.MethodPost, "/v1/hybrid/work-pull", pullBody(tenantA, planeA, ""), planeA+":"),
	} {
		if r.code != http.StatusNotFound {
			t.Fatalf("%s: %+v", name, r)
		}
		bodies = append(bodies, stripID(r.body))
	}
	for _, b := range bodies[1:] {
		if b != bodies[0] {
			t.Fatalf("404 bodies differ:\n%s\n%s", bodies[0], b)
		}
	}
	if n := count(t, fx.admin, `SELECT count(*) FROM hybrid_requests WHERE route = 'work-pull'`); n != 0 {
		t.Fatalf("refused pulls recorded %d requests", n)
	}
	r := fx.pull(t, tenantA, planeA, tenantA, planeA, "")
	if items, _ := decodePull(t, r.body); r.code != http.StatusOK || len(items) != 1 || items[0]["id"] != itemID(1) {
		t.Fatalf("own pull: %+v", r)
	}
}

// TestHeartbeatIdentityBinding: a heartbeat for a data plane other than the certificate's, an
// unknown, a retired or another tenant's data plane is one byte-identical 404 and writes nothing.
func TestHeartbeatIdentityBinding(t *testing.T) {
	fx := newIT(t)
	fx.register(t, tenantA, planeA)
	fx.register(t, tenantA, "retired-1")
	fx.register(t, tenantA, "sibling-1")
	fx.register(t, tenantB, planeB)
	fx.retire(t, tenantA, "retired-1")
	at := fx.clock.Now()
	var bodies []string
	for name, r := range map[string]resp{
		"body plane differs":   call(fx.dataplane, dpCtx(t, tenantA, planeA), http.MethodPost, "/v1/hybrid/heartbeat", hbBody(planeB, at, digestA, digestB), hbKey(planeB, at)),
		"body names a sibling": call(fx.dataplane, dpCtx(t, tenantA, planeA), http.MethodPost, "/v1/hybrid/heartbeat", hbBody("sibling-1", at, digestA, digestB), hbKey("sibling-1", at)),
		"unknown":              call(fx.dataplane, dpCtx(t, tenantA, "unknown-1"), http.MethodPost, "/v1/hybrid/heartbeat", hbBody("unknown-1", at, digestA, digestB), hbKey("unknown-1", at)),
		"retired":              call(fx.dataplane, dpCtx(t, tenantA, "retired-1"), http.MethodPost, "/v1/hybrid/heartbeat", hbBody("retired-1", at, digestA, digestB), hbKey("retired-1", at)),
		"other tenant's plane": call(fx.dataplane, dpCtx(t, tenantA, planeB), http.MethodPost, "/v1/hybrid/heartbeat", hbBody(planeB, at, digestA, digestB), hbKey(planeB, at)),
	} {
		if r.code != http.StatusNotFound {
			t.Fatalf("%s: %+v", name, r)
		}
		bodies = append(bodies, stripID(r.body))
	}
	for _, b := range bodies[1:] {
		if b != bodies[0] {
			t.Fatalf("404 bodies differ:\n%s\n%s", bodies[0], b)
		}
	}
	if n := count(t, fx.admin, `SELECT count(*) FROM hybrid_dataplanes WHERE last_heartbeat_at IS NOT NULL`); n != 0 {
		t.Fatalf("refused heartbeats wrote %d rows", n)
	}
	if r := call(fx.dataplane, dpCtx(t, tenantB, planeB), http.MethodPost, "/v1/hybrid/heartbeat", hbBody(planeB, at, digestA, digestB), hbKey(planeB, at)); r.code != http.StatusNoContent {
		t.Fatalf("own heartbeat: %+v", r)
	}
	if n := count(t, fx.admin, `SELECT count(*) FROM hybrid_dataplanes WHERE tenant_id = $1 AND dataplane_id = $2 AND bundle_digest = $3 AND kill_snapshot_digest = $4`,
		tenantB, planeB, digestA, digestB); n != 1 {
		t.Fatal("heartbeat did not record the digests")
	}
}

// TestWorkPullReplay: the same key and body is served from a fresh read every time (an item
// enqueued in between appears); the same key with a different body is 409; one hash-only
// request record per key and no response column exists.
func TestWorkPullReplay(t *testing.T) {
	fx := newIT(t)
	fx.register(t, tenantA, planeA)
	fx.enqueue(t, tenantA, planeA, itemID(1))
	first, _ := decodePull(t, fx.pull(t, tenantA, planeA, tenantA, planeA, "").body)
	fx.enqueue(t, tenantA, planeA, itemID(2))
	again, _ := decodePull(t, fx.pull(t, tenantA, planeA, tenantA, planeA, "").body)
	if len(first) != 1 || len(again) != 2 || again[1]["id"] != itemID(2) {
		t.Fatalf("replay must re-read: first %v again %v", first, again)
	}
	_, next := decodePull(t, fx.pull(t, tenantA, planeA, tenantA, planeA, "").body)
	if r := call(fx.dataplane, dpCtx(t, tenantA, planeA), http.MethodPost, "/v1/hybrid/work-pull", pullBody(tenantA, planeA, next), planeA+":"); r.code != http.StatusConflict {
		t.Fatalf("same key, different body: %+v", r)
	}
	if n := count(t, fx.admin, `SELECT count(*) FROM hybrid_requests WHERE tenant_id = $1 AND route = 'work-pull'`, tenantA); n != 1 {
		t.Fatalf("request records %d", n)
	}
	if n := count(t, fx.admin, `SELECT count(*) FROM information_schema.columns WHERE table_name = 'hybrid_requests'`); n != 5 {
		t.Fatalf("hybrid_requests has %d columns (hash-only records: 5)", n)
	}
	// Pulls never delete items (at-least-once).
	if n := count(t, fx.admin, `SELECT count(*) FROM hybrid_work_items`); n != 2 {
		t.Fatalf("items %d", n)
	}
}

// TestEmptyPullThenEnqueueDelivers (N1-1): an empty pull answers the empty cursor (the next pass
// restarts at the head, m6); after an enqueue the same key and body (a retry of
// that pull) delivers the new item.
func TestEmptyPullThenEnqueueDelivers(t *testing.T) {
	fx := newIT(t)
	fx.register(t, tenantA, planeA)
	fx.enqueue(t, tenantA, planeA, itemID(1))
	_, cursor := decodePull(t, fx.pull(t, tenantA, planeA, tenantA, planeA, "").body)
	items, next := decodePull(t, fx.pull(t, tenantA, planeA, tenantA, planeA, cursor).body)
	if len(items) != 0 || next != "" {
		t.Fatalf("empty pull: %v %q", items, next)
	}
	fx.enqueue(t, tenantA, planeA, itemID(2))
	items, next = decodePull(t, fx.pull(t, tenantA, planeA, tenantA, planeA, cursor).body)
	if len(items) != 1 || items[0]["id"] != itemID(2) || next == cursor {
		t.Fatalf("same key and body after enqueue: %v %q", items, next)
	}
}

// TestHeartbeatReplay: an accepted heartbeat records liveness; the same key and body inside the
// rate window is 204 with no write; a different body under the key is 409; a new key inside
// the window is 429.
func TestHeartbeatReplay(t *testing.T) {
	fx := newIT(t)
	fx.register(t, tenantA, planeA)
	ctx := dpCtx(t, tenantA, planeA)
	at := fx.clock.Now()
	post := func(sent time.Time, bundle string) int {
		return call(fx.dataplane, ctx, http.MethodPost, "/v1/hybrid/heartbeat", hbBody(planeA, sent, bundle, digestB), hbKey(planeA, sent)).code
	}
	if code := post(at, digestA); code != http.StatusNoContent {
		t.Fatalf("first = %d", code)
	}
	var recorded time.Time
	if err := fx.admin.QueryRow(`SELECT last_heartbeat_at FROM hybrid_dataplanes WHERE dataplane_id = $1`, planeA).Scan(&recorded); err != nil {
		t.Fatal(err)
	}
	fx.clock.advance(2 * time.Second)
	if code := post(at, digestA); code != http.StatusNoContent {
		t.Fatalf("replay = %d", code)
	}
	var after time.Time
	if err := fx.admin.QueryRow(`SELECT last_heartbeat_at FROM hybrid_dataplanes WHERE dataplane_id = $1`, planeA).Scan(&after); err != nil || !after.Equal(recorded) {
		t.Fatalf("replay wrote: %v -> %v (%v)", recorded, after, err)
	}
	if code := post(at, "sha256:"+strings.Repeat("c", 64)); code != http.StatusConflict {
		t.Fatalf("conflict = %d", code)
	}
	if code := post(at.Add(time.Second), digestA); code != http.StatusTooManyRequests {
		t.Fatalf("new key in window = %d", code)
	}
	if n := count(t, fx.admin, `SELECT count(*) FROM hybrid_requests WHERE route = 'heartbeat'`); n != 1 {
		t.Fatalf("heartbeat records %d", n)
	}
	fx.clock.advance(10 * time.Second)
	if code := post(at.Add(12*time.Second), digestA); code != http.StatusNoContent {
		t.Fatalf("after interval = %d", code)
	}
}

// TestPruneDeletesOnlyExpired: Prune deletes, in one tenant-bound transaction, only that data
// plane's items older than HYBRID_WORK_RETENTION and its request records (pulls, heartbeats,
// its registration) older than 24h; other data planes and tenants are untouched.
func TestPruneDeletesOnlyExpired(t *testing.T) {
	fx := newIT(t)
	now := fx.clock.Now()
	for _, p := range []struct{ tenant, dp string }{{tenantA, planeA}, {tenantA, planeB}, {tenantB, planeA}} {
		fx.register(t, p.tenant, p.dp)
		fx.enqueueAt(t, p.tenant, p.dp, now.Add(-8*24*time.Hour), itemID(len(p.dp)+map[string]int{tenantA: 100, tenantB: 200}[p.tenant]+map[string]int{planeA: 0, planeB: 50}[p.dp]))
		fx.enqueueAt(t, p.tenant, p.dp, now.Add(-time.Hour), itemID(len(p.dp)+map[string]int{tenantA: 1000, tenantB: 2000}[p.tenant]+map[string]int{planeA: 0, planeB: 50}[p.dp]))
		call(fx.dataplane, dpCtx(t, p.tenant, p.dp), http.MethodPost, "/v1/hybrid/work-pull", pullBody(p.tenant, p.dp, ""), p.dp+":")
	}
	// Age every request record but one fresh pull record per data plane.
	if _, err := fx.admin.Exec(`UPDATE hybrid_requests SET created_at = now() - interval '25 hours'`); err != nil {
		t.Fatal(err)
	}
	for _, p := range []struct{ tenant, dp string }{{tenantA, planeA}, {tenantA, planeB}, {tenantB, planeA}} {
		call(fx.dataplane, dpCtx(t, p.tenant, p.dp), http.MethodPost, "/v1/hybrid/work-pull", pullBody(p.tenant, p.dp, ""), p.dp+":fresh")
	}
	before := func(tenant, dp string) (int, int) {
		return count(t, fx.admin, `SELECT count(*) FROM hybrid_work_items WHERE tenant_id = $1 AND dataplane_id = $2`, tenant, dp),
			count(t, fx.admin, `SELECT count(*) FROM hybrid_requests WHERE tenant_id = $1 AND (left(idempotency_key, $3) = $2 || ':' OR route = 'register')`, tenant, dp, len(dp)+1)
	}
	ctx, _ := tenancy.WithTenant(context.Background(), tenantA)
	items, requests, err := fx.svc.Prune(ctx, tenantA, planeA, time.Now().UTC())
	if err != nil || items != 1 || requests != 2 {
		t.Fatalf("prune = %d items, %d requests, %v (want 1, 2: the old pull and the registration)", items, requests, err)
	}
	if i, _ := before(tenantA, planeA); i != 1 {
		t.Fatalf("tenant A plane A items left %d", i)
	}
	if n := count(t, fx.admin, `SELECT count(*) FROM hybrid_requests WHERE tenant_id = $1 AND idempotency_key = $2`, tenantA, planeA+":fresh"); n != 1 {
		t.Fatal("fresh request record pruned")
	}
	if n := count(t, fx.admin, `SELECT count(*) FROM hybrid_requests WHERE tenant_id = $1 AND idempotency_key = 'reg-`+planeB+`'`, tenantA); n != 1 {
		t.Fatal("other data plane's registration record pruned")
	}
	for _, p := range []struct{ tenant, dp string }{{tenantA, planeB}, {tenantB, planeA}} {
		if n := count(t, fx.admin, `SELECT count(*) FROM hybrid_work_items WHERE tenant_id = $1 AND dataplane_id = $2`, p.tenant, p.dp); n != 2 {
			t.Fatalf("%s/%s items %d", p.tenant, p.dp, n)
		}
		if n := count(t, fx.admin, `SELECT count(*) FROM hybrid_requests WHERE tenant_id = $1 AND left(idempotency_key, $3) = $2 || ':'`, p.tenant, p.dp, len(p.dp)+1); n != 2 {
			t.Fatalf("%s/%s request records %d", p.tenant, p.dp, n)
		}
	}
	// The prune is tenant-bound: a context for another tenant is refused before any query.
	ctxB, _ := tenancy.WithTenant(context.Background(), tenantB)
	if _, _, err := fx.svc.Prune(ctxB, tenantA, planeA, time.Now()); !errors.Is(err, hybridretention.ErrInvalid) {
		t.Fatalf("foreign context prune: %v", err)
	}
	// Idempotent.
	if items, requests, err = fx.svc.Prune(ctx, tenantA, planeA, time.Now().UTC()); err != nil || items != 0 || requests != 0 {
		t.Fatalf("second prune %d %d %v", items, requests, err)
	}
}

// TestRetireKeepsRetentionSchedule: registration ensures the schedule once and records
// retention_ensured_at; retiring the data plane removes no schedule (the port has no delete,
// and no further call is made) and leaves the record; the next run still prunes the retired
// data plane's expired rows.
func TestRetireKeepsRetentionSchedule(t *testing.T) {
	fx := newIT(t)
	fx.register(t, tenantA, planeA)
	if len(fx.retention.calls) != 1 || fx.retention.calls[0] != (ensureCall{tenantA, planeA}) {
		t.Fatalf("ensure calls %+v", fx.retention.calls)
	}
	if n := count(t, fx.admin, `SELECT count(*) FROM hybrid_dataplanes WHERE dataplane_id = $1 AND retention_ensured_at IS NOT NULL`, planeA); n != 1 {
		t.Fatal("retention_ensured_at not recorded")
	}
	fx.enqueueAt(t, tenantA, planeA, fx.clock.Now().Add(-8*24*time.Hour), itemID(1))
	fx.enqueueAt(t, tenantA, planeA, fx.clock.Now(), itemID(2))
	fx.retire(t, tenantA, planeA)
	if len(fx.retention.calls) != 1 {
		t.Fatalf("retire touched the schedule: %+v", fx.retention.calls)
	}
	if n := count(t, fx.admin, `SELECT count(*) FROM hybrid_dataplanes WHERE dataplane_id = $1 AND state = 'retired' AND retention_ensured_at IS NOT NULL`, planeA); n != 1 {
		t.Fatal("retired data plane lost its retention record")
	}
	ctx, _ := tenancy.WithTenant(context.Background(), tenantA)
	if items, _, err := fx.svc.Prune(ctx, tenantA, planeA, time.Now().UTC()); err != nil || items != 1 {
		t.Fatalf("prune of retired plane = %d, %v", items, err)
	}
	if n := count(t, fx.admin, `SELECT count(*) FROM hybrid_work_items WHERE dataplane_id = $1`, planeA); n != 1 {
		t.Fatalf("items left %d", n)
	}
}

// TestRetentionEnsureFailureSelfHealsPostgres: a failed ensure leaves retention_ensured_at NULL
// and the 201 unchanged; the data plane's next accepted heartbeat retries and records it.
func TestRetentionEnsureFailureSelfHealsPostgres(t *testing.T) {
	fx := newIT(t)
	fx.retention.fail = errors.New("temporal unavailable")
	fx.register(t, tenantA, planeA)
	if n := count(t, fx.admin, `SELECT count(*) FROM hybrid_dataplanes WHERE retention_ensured_at IS NULL`); n != 1 {
		t.Fatal("failed ensure recorded")
	}
	fx.retention.fail = nil
	at := fx.clock.Now()
	if r := call(fx.dataplane, dpCtx(t, tenantA, planeA), http.MethodPost, "/v1/hybrid/heartbeat", hbBody(planeA, at, digestA, digestB), hbKey(planeA, at)); r.code != http.StatusNoContent {
		t.Fatalf("heartbeat: %+v", r)
	}
	if len(fx.retention.calls) != 2 || count(t, fx.admin, `SELECT count(*) FROM hybrid_dataplanes WHERE retention_ensured_at IS NOT NULL`) != 1 {
		t.Fatalf("heartbeat did not self-heal: %+v", fx.retention.calls)
	}
}

// TestRegistryPostgres: registration and retire write one audit row and one outbox event each
// (retiring twice emits once); another tenant cannot see or retire the row (RLS); the app role
// cannot change display_name, delete a data plane or truncate.
func TestRegistryPostgres(t *testing.T) {
	fx := newIT(t)
	fx.register(t, tenantA, planeA)
	fx.retire(t, tenantA, planeA)
	fx.retire(t, tenantA, planeA)
	for _, ev := range []string{eventRegistered, eventRetired} {
		if n := count(t, fx.admin, `SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND event_type = $2`, tenantA, ev); n != 1 {
			t.Fatalf("%s events %d", ev, n)
		}
	}
	for _, action := range []string{actionRegister, actionRetire} {
		if n := count(t, fx.admin, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = $2`, tenantA, action); n != 1 {
			t.Fatalf("%s audits %d", action, n)
		}
	}
	if r := call(fx.registry, adminCtx(t, tenantB, "rb"), http.MethodPost, "/v1/hybrid/dataplanes/"+planeA+"/retire", "", "rb"); r.code != http.StatusNotFound {
		t.Fatalf("cross-tenant retire: %+v", r)
	}
	if r := call(fx.registry, adminCtx(t, tenantB, ""), http.MethodGet, "/v1/hybrid/dataplanes", "", ""); r.code != http.StatusOK || strings.Contains(r.body, planeA) {
		t.Fatalf("cross-tenant list: %+v", r)
	}
	ctx, _ := tenancy.WithTenant(context.Background(), tenantA)
	for _, stmt := range []string{
		`UPDATE hybrid_dataplanes SET display_name = 'x'`, `DELETE FROM hybrid_dataplanes`, `TRUNCATE hybrid_work_items`, `UPDATE hybrid_work_items SET capability = 'a.b'`,
	} {
		tx, err := fx.app.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err = tenancy.BindTx(ctx, tx); err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(stmt)
		_ = tx.Rollback()
		var pqErr *pq.Error
		if !errors.As(err, &pqErr) || pqErr.Code != "42501" {
			t.Fatalf("%s: %v (want insufficient_privilege)", stmt, err)
		}
	}
	// Agents and services cannot register.
	r := call(fx.registry, actorCtx(t, tenantA, "admin", platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, "ag"), http.MethodPost, "/v1/hybrid/dataplanes",
		`{"dataplane_id":"agent-1","display_name":"x"}`, "ag")
	if r.code != http.StatusForbidden || count(t, fx.admin, `SELECT count(*) FROM hybrid_dataplanes WHERE dataplane_id = 'agent-1'`) != 0 {
		t.Fatalf("agent registration: %+v", r)
	}
}

// TestEnqueuePostgres: Enqueue writes one row in the caller's transaction for an active data
// plane; an unknown or retired data plane is ErrNotFound; an invalid item writes nothing; a
// transaction bound to another tenant is refused.
func TestEnqueuePostgres(t *testing.T) {
	fx := newIT(t)
	fx.register(t, tenantA, planeA)
	fx.register(t, tenantA, "retired-1")
	fx.retire(t, tenantA, "retired-1")
	ctx, _ := tenancy.WithTenant(context.Background(), tenantA)
	try := func(bindCtx context.Context, item WorkItem) error {
		tx, err := fx.app.BeginTx(bindCtx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if err = tenancy.BindTx(bindCtx, tx); err != nil {
			t.Fatal(err)
		}
		if err = Enqueue(ctx, tx, item); err != nil {
			return err
		}
		return tx.Commit()
	}
	good := WorkItem{ID: itemID(1), TenantID: tenantA, DataplaneID: planeA, Capability: "crm.contacts.lookup", Environment: "hybrid-dp", IssuedAt: time.Now()}
	if err := try(ctx, good); err != nil {
		t.Fatal(err)
	}
	for name, item := range map[string]WorkItem{
		"unknown": {ID: itemID(2), TenantID: tenantA, DataplaneID: "unknown-1", Capability: "a.b", Environment: "ci", IssuedAt: time.Now()},
		"retired": {ID: itemID(3), TenantID: tenantA, DataplaneID: "retired-1", Capability: "a.b", Environment: "ci", IssuedAt: time.Now()},
	} {
		if err := try(ctx, item); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	bad := good
	bad.ID, bad.PayloadRef = itemID(4), "tenants/"+tenantB+"/x"
	if err := try(ctx, bad); !errors.Is(err, ErrInvalid) {
		t.Fatalf("foreign payload ref: %v", err)
	}
	ctxB, _ := tenancy.WithTenant(context.Background(), tenantB)
	other := good
	other.ID = itemID(5)
	if err := try(ctxB, other); err == nil {
		t.Fatal("transaction bound to another tenant accepted the item")
	}
	if n := count(t, fx.admin, `SELECT count(*) FROM hybrid_work_items`); n != 1 {
		t.Fatalf("items %d", n)
	}
}
