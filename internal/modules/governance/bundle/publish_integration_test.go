//go:build integration

package bundle

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// publisher over PostgreSQL 18.6 with the real embedded per-module runner
// (governance 0011_policy_bundle), connected as the RLS-bound tenancy_app role.
// test-only companion of publish_test.go.

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

type pgFixture struct{ admin, app *sql.DB }

func startPostgres(t *testing.T) *pgFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	hexOf := func(n int) string {
		buf := make([]byte, n)
		if _, err := rand.Read(buf); err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(buf)
	}
	password, appPassword := hexOf(18), hexOf(18)
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "p5-policy-bundle-pg-" + hexOf(4), Image: postgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "bundles"},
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
		u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, pass), Host: net.JoinHostPort(host, mapped.Port()), Path: "/bundles"}
		q := u.Query()
		q.Set("sslmode", "disable")
		u.RawQuery = q.Encode()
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
	for _, stmt := range []string{"ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword), "GRANT CONNECT ON DATABASE bundles TO tenancy_app"} {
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

func count(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestPublishPolicyBundlePostgres: publish verifies then stores archive, manifest and
// signature under the tenant prefix with the row, audit and outbox in one transaction;
// idempotent replay returns the original (also after the window closed), a different body
// under the same key is 409; a version not newer than the latest is 409 (no rollback); a
// stale bundle is 412 and stores nothing; another tenant's read is a byte-identical 404;
// published rows are immutable; pack off is 404.
func TestPublishPolicyBundlePostgres(t *testing.T) {
	fx := startPostgres(t)
	var governance int
	if err := fx.admin.QueryRow(`SELECT max(version) FROM platform_migration_ledger WHERE module = 'governance'`).Scan(&governance); err != nil || governance < 11 {
		t.Fatalf("governance version %d (%v), want >= 11 (0011_policy_bundle)", governance, err)
	}
	trusted := newSigner(t)
	objects := &spyObjects{}
	now := clock
	svc := NewService(fx.app, WithPack(func(context.Context) bool { return true }), WithClock(func() time.Time { return now }),
		WithObjects(objects), WithSecrets(secrets.NewLocalStub(map[string][]byte{SecretPrefix + "bundle-2026a": trusted.pem})))
	h := NewHandler(svc)
	post := func(key string, in input) *httpResult {
		return result(t, call(t, h, actorCtx(t, tenantA, "admin", key), http.MethodPost, "/v1/policy-bundles", in.body()))
	}

	v1 := signedInput(t, trusted, tenantA, 1)
	first := post("pub-v1", v1)
	if first.status != 201 || first.body["version"] != float64(1) || first.body["object_key"] != "bundles/"+tenantA+"/"+bundleID+"/1.tar.zst" {
		t.Fatalf("publish v1: %d %v", first.status, first.body)
	}
	for key, want := range map[string][]byte{"1.tar.zst": v1.archive, "1.json": v1.manifest, "1.json.sig": v1.signature} {
		_, got, err := objects.Get(tenantA, "bundles/"+tenantA+"/"+bundleID+"/"+key)
		if err != nil || string(got) != string(want) {
			t.Fatalf("object %s not stored verbatim under the tenant prefix: %v", key, err)
		}
	}
	// Row, audit and outbox share one transaction; the payload is redacted.
	var rowXmin, auditXmin, outboxXmin, payload, eventType string
	if err := fx.admin.QueryRow(`SELECT r.xmin::text, a.xmin::text, o.xmin::text, a.payload_redacted::text, o.event_type
		FROM policy_bundles r
		JOIN outbox_events o ON o.tenant_id = r.tenant_id AND o.idempotency_key = r.idempotency_key
		JOIN audit_events a ON a.tenant_id = r.tenant_id AND a.action = $2 AND a.xmin = o.xmin
		WHERE r.id = $1`, first.body["id"], actionPublish).Scan(&rowXmin, &auditXmin, &outboxXmin, &payload, &eventType); err != nil {
		t.Fatalf("atomicity lookup: %v", err)
	}
	if rowXmin != auditXmin || rowXmin != outboxXmin || eventType != eventPublished {
		t.Fatalf("transaction split row=%s audit=%s outbox=%s type=%s", rowXmin, auditXmin, outboxXmin, eventType)
	}
	sig := strings.TrimSpace(string(v1.signature))
	for _, leak := range []string{tenantA, adminID, sig, "PUBLIC KEY", "governance/tools.rego"} {
		if strings.Contains(payload, leak) {
			t.Fatalf("audit payload not redacted (%q): %s", leak, payload)
		}
	}
	if !strings.Contains(payload, "envelope_sha256") || !strings.Contains(payload, "request_sha256") {
		t.Fatalf("audit payload not bound: %s", payload)
	}

	// True replay: the original, nothing new written.
	if again := post("pub-v1", v1); again.status != 201 || again.body["id"] != first.body["id"] || again.raw != first.raw {
		t.Fatalf("replay: %d %s", again.status, again.raw)
	}
	// Same key, different body: 409.
	v2 := signedInput(t, trusted, tenantA, 2)
	if conflict := post("pub-v1", v2); conflict.status != 409 {
		t.Fatalf("key reuse with another body: %d", conflict.status)
	}
	// Rollback to a version that is not newer: 409, and nothing is overwritten.
	v1b := signedInput(t, trusted, tenantA, 1)
	v1b.archive = []byte("different v1 archive")
	v1b.manifest = manifestFor(t, tenantA, 1, v1b.archive, clock.Add(-time.Hour), clock.Add(time.Hour))
	v1b.signature = trusted.sign(t, v1b.manifest)
	if rollback := post("pub-v1-again", v1b); rollback.status != 409 {
		t.Fatalf("republish v1: %d", rollback.status)
	}
	if _, got, _ := objects.Get(tenantA, "bundles/"+tenantA+"/"+bundleID+"/1.tar.zst"); string(got) != string(v1.archive) {
		t.Fatal("a refused rollback overwrote the published archive")
	}
	if next := post("pub-v2", v2); next.status != 201 || next.body["version"] != float64(2) {
		t.Fatalf("publish v2: %d %v", next.status, next.body)
	}
	// Stale (validly signed, expired): 412 bundle_stale, nothing stored.
	stale := input{archive: []byte("stale archive"), keyID: "bundle-2026a"}
	stale.manifest = manifestFor(t, tenantA, 3, stale.archive, clock.Add(-48*time.Hour), clock.Add(-time.Second))
	stale.signature = trusted.sign(t, stale.manifest)
	before := objects.count()
	if rec := call(t, h, actorCtx(t, tenantA, "admin", "pub-stale"), http.MethodPost, "/v1/policy-bundles", stale.body()); rec.Code != 412 ||
		!strings.Contains(rec.Body.String(), ReasonStale) || objects.count() != before {
		t.Fatalf("stale publish: %d %s", rec.Code, rec.Body.String())
	}
	// Replay after the window closed still returns the original (the replay check runs
	// before the staleness check).
	now = clock.Add(48 * time.Hour)
	if late := post("pub-v2", v2); late.status != 201 || late.body["version"] != float64(2) {
		t.Fatalf("replay after expiry: %d %v", late.status, late.body)
	}
	now = clock

	if n := count(t, fx.admin, `SELECT count(*) FROM policy_bundles WHERE tenant_id = $1`, tenantA); n != 2 {
		t.Fatalf("rows = %d, want 2", n)
	}
	if n := count(t, fx.admin, `SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND event_type = $2`, tenantA, eventPublished); n != 2 {
		t.Fatalf("events = %d, want 2", n)
	}

	// Reads: own tenant 200; another tenant's read of the same bundle is byte-identical to
	// a missing version.
	path := "/v1/policy-bundles/" + bundleID + "/versions/1"
	if own := call(t, h, actorCtx(t, tenantA, "admin", "r1"), http.MethodGet, path, nil); own.Code != 200 || !strings.Contains(own.Body.String(), `"digest":"sha256:`) {
		t.Fatalf("own read: %d %s", own.Code, own.Body.String())
	}
	foreign := call(t, h, actorCtx(t, tenantB, "admin", "r2"), http.MethodGet, path, nil)
	missing := call(t, h, actorCtx(t, tenantB, "admin", "r3"), http.MethodGet, "/v1/policy-bundles/"+bundleID+"/versions/99", nil)
	if foreign.Code != 404 || foreign.Body.String() != missing.Body.String() {
		t.Fatalf("cross-tenant read: %d %q vs %q", foreign.Code, foreign.Body.String(), missing.Body.String())
	}
	// Published rows are immutable, even for the owner role.
	if _, err := fx.admin.Exec(`UPDATE policy_bundles SET expires_at = expires_at + interval '1 year'`); err == nil {
		t.Fatal("policy_bundles accepted an UPDATE")
	}
	if _, err := fx.admin.Exec(`DELETE FROM policy_bundles`); err == nil {
		t.Fatal("policy_bundles accepted a DELETE")
	}
	// The application role cannot see rows without a tenant binding (forced RLS).
	if n := count(t, fx.app, `SELECT count(*) FROM policy_bundles`); n != 0 {
		t.Fatalf("unbound app role sees %d rows", n)
	}
	// Pack off: 404 for a path that exists.
	offSvc := NewService(fx.app, WithSecrets(secrets.NewLocalStub(map[string][]byte{"x": []byte("y")})))
	if rec := call(t, NewHandler(offSvc), actorCtx(t, tenantA, "admin", "r4"), http.MethodGet, path, nil); rec.Code != 404 {
		t.Fatalf("pack off read: %d", rec.Code)
	}
}

type httpResult struct {
	status int
	raw    string
	body   map[string]any
}

func result(t *testing.T, rec interface {
	Result() *http.Response
}) *httpResult {
	t.Helper()
	resp := rec.Result()
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	out := &httpResult{status: resp.StatusCode, raw: string(raw)}
	_ = json.Unmarshal([]byte(out.raw), &out.body)
	return out
}
