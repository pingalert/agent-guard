//go:build integration

package autonomy

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/entitlement"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	_ "github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const (
	pgImage     = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"
	otherTenant = "01999999-0000-7000-8000-000000000002"
)

// entitlementStore starts Postgres with the shared tenancy/entitlement/audit/outbox
// migrations and returns the real P0 entitlement store over a NOBYPASSRLS role, with
// agp.autonomy.l4 installed as licensed-and-enableable per tenant.
func entitlementStore(t *testing.T) *entitlement.Store {
	t.Helper()
	ctx := context.Background()
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Image: pgImage, ExposedPorts: []string{"5432/tcp"}, Env: map[string]string{"POSTGRES_PASSWORD": "test-only", "POSTGRES_DB": "autonomy"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(3 * time.Minute),
	}, Started: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Terminate(context.Background()) })
	host, err := c.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	port, err := c.MappedPort(ctx, "5432/tcp")
	if err != nil {
		t.Fatal(err)
	}
	open := func(user string) *sql.DB {
		u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, "test-only"), Host: net.JoinHostPort(host, port.Port()), Path: "/autonomy", RawQuery: "sslmode=disable"}
		db, err := sql.Open("postgres", u.String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	admin := open("postgres")
	deadline := time.Now().Add(60 * time.Second)
	for err = admin.PingContext(ctx); err != nil && time.Now().Before(deadline); err = admin.PingContext(ctx) {
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		t.Fatal("postgres readiness:", err)
	}
	for _, name := range []string{"0001_tenancy", "0002_roles_entitlements", "0003_audit_events", "0004_outbox", "0005_entitlement_revision"} {
		data, err := os.ReadFile("../../../../migrations/" + name + ".up.sql")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(string(data)); err != nil {
			t.Fatalf("migration %s: %v", name, err)
		}
	}
	for _, stmt := range []string{"ALTER ROLE tenancy_app LOGIN PASSWORD 'test-only'", "GRANT CONNECT ON DATABASE autonomy TO tenancy_app"} {
		if _, err := admin.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{testTenant, otherTenant} {
		if _, err := admin.Exec("INSERT INTO organizations (id, name, tenant_id) VALUES ($1, 'fixture', $1)", id); err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec("INSERT INTO tenants (id, organization_id, slug, state, tenant_id) VALUES ($1,$1,'fixture','active',$1)", id); err != nil {
			t.Fatal(err)
		}
	}
	app := open("tenancy_app")
	var super, bypass bool
	if err := app.QueryRow("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user").Scan(&super, &bypass); err != nil || super || bypass {
		t.Fatalf("app role must be NOBYPASSRLS: %v", err)
	}
	return entitlement.NewPostgres(app, audit.AuditWriter{}, events.OutboxWriter{}, kernel.Entitlements{PackID: kernel.PackEnabled})
}

// packGate is the composition-root adapter: the route exists only when agp.autonomy.l4 is
// enabled for the request's tenant; any store error fails closed to the same 404.
func packGate(store *entitlement.Store) func(context.Context) bool {
	return func(ctx context.Context) bool {
		state, err := store.State(ctx, PackID)
		return err == nil && state == kernel.PackEnabled
	}
}

func mutation(key string) entitlement.VerifiedMutation {
	return entitlement.VerifiedMutation{Role: "admin", PrincipalID: testPrincipal, RequestID: testRequest,
		TraceID: "11111111111111111111111111111111", SpanID: "2222222222222222", IdempotencyKey: key}
}

// TestPackOffAutonomy404 (integration "pack-off returns 404"): against the real P0
// entitlement store (Postgres, RLS, NOBYPASSRLS role), GET /api/v1/policy/autonomy-pack is a
// 404 identical in status, headers and body (modulo request_id) to an unknown path of a
// tenant whose pack is on, while agp.autonomy.l4 is off,
// is served only to the tenant that enabled it, and returns to 404 when the pack is turned
// off again. The served definition is the pack's table and its HITL/maker-checker controls.
func TestPackOffAutonomy404(t *testing.T) {
	store := entitlementStore(t)
	pack := mustPack(t)
	srv := httptest.NewServer(tenantActor(NewHandler(pack, packGate(store))))
	t.Cleanup(srv.Close)

	type reply struct {
		code    int
		body    string
		headers string
	}
	get := func(path, tenant string) reply {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		req.Header.Set("X-Test-Tenant", tenant)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		header := resp.Header.Clone()
		header.Del("Date")
		header.Del("Content-Length")
		return reply{resp.StatusCode, string(body), fmt.Sprint(header)}
	}
	// same compares two 404s: status, headers and body (request_id aside) must match.
	same := func(label string, got, want reply) {
		t.Helper()
		if got.code != 404 || want.code != 404 || got.headers != want.headers || stripRequestID(t, got.body) != stripRequestID(t, want.body) {
			t.Fatalf("%s: %d %s %s\nvs unknown-path %d %s %s", label, got.code, got.headers, got.body, want.code, want.headers, want.body)
		}
	}

	// Before any entitlement row both tenants are off.
	offA, offB := get(Route, testTenant), get(Route, otherTenant)

	ctxA, _ := tenancy.WithTenant(context.Background(), testTenant)
	if err := store.Set(ctxA, mutation("autonomy-enable-a"), PackID, kernel.PackEnabled); err != nil {
		t.Fatal(err)
	}
	// Reference: an unknown path for a tenant whose pack is ON (the route-mismatch 404).
	unknown := get("/api/v1/policy/not-a-pack", testTenant)
	same("tenant A before enable", offA, unknown)
	same("tenant B before enable", offB, unknown)

	ok := get(Route, testTenant)
	if ok.code != 200 {
		t.Fatalf("enabled tenant: %d %s", ok.code, ok.body)
	}
	var served Definition
	if err := json.Unmarshal([]byte(ok.body), &served); err != nil || !reflect.DeepEqual(served, pack.Definition()) {
		t.Fatalf("served definition %s (%v)", ok.body, err)
	}
	if served.Controls.MakerChecker.ClearedByLabel || served.Controls.MakerChecker.ClearedByHITL || served.Controls.HITL.RequiredForLabel != L3 {
		t.Fatalf("served controls %+v", served.Controls)
	}
	same("tenant B while A enabled", get(Route, otherTenant), unknown) // another tenant's entitlement never leaks
	same("tenant B unknown path", get("/api/v1/policy/not-a-pack", otherTenant), unknown)

	if err := store.Set(ctxA, mutation("autonomy-disable-a"), PackID, kernel.PackOff); err != nil {
		t.Fatal(err)
	}
	same("tenant A after disable", get(Route, testTenant), unknown)

	// Install-level off (pack not installed) is the same 404 even with a tenant row.
	notInstalled := entitlement.NewPostgres(nil, audit.AuditWriter{}, events.OutboxWriter{}, kernel.Entitlements{})
	h := tenantActor(NewHandler(pack, packGate(notInstalled)))
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, Route, nil)
	req.Header.Set("X-Test-Tenant", testTenant)
	h.ServeHTTP(rec, req)
	if rec.Code != 404 {
		t.Fatalf("not installed: %d", rec.Code)
	}
}

// tenantActor stands in for the composition root's auth middleware.
func tenantActor(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, err := tenancy.WithTenant(r.Context(), r.Header.Get("X-Test-Tenant"))
		if err != nil {
			next.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r.WithContext(WithActor(ctx, Actor{PrincipalID: testPrincipal, Role: "operator", RequestID: testRequest})))
	})
}
