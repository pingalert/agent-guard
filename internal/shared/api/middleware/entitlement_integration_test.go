//go:build integration

package middleware_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/api/middleware"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/entitlement"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	"google.golang.org/protobuf/types/known/structpb"
)

const pgImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"
const tenantA = "01999999-0000-7000-8000-000000000001"
const tenantB = "01999999-0000-7000-8000-000000000002"

type pack struct{}

func (pack) ID() kernel.PackID             { return "quality" }
func (pack) Dependencies() []kernel.PackID { return nil }
func (pack) Register(r *kernel.Registration) {
	r.Routes = append(r.Routes, "/quality")
	r.Workloads = append(r.Workloads, kernel.Workload{Name: "quality-worker"})
}

func fixture(t *testing.T) (*entitlement.Store, *sql.DB) {
	t.Helper()
	ctx := context.Background()
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Image: pgImage, ExposedPorts: []string{"5432/tcp"}, Env: map[string]string{"POSTGRES_PASSWORD": "test-only", "POSTGRES_DB": "entitlements"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithStartupTimeout(90 * time.Second),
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
		u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, "test-only"), Host: net.JoinHostPort(host, port.Port()), Path: "/entitlements", RawQuery: "sslmode=disable"}
		db, err := sql.Open("postgres", u.String())
		if err != nil {
			t.Fatal(err)
		}
		return db
	}
	admin := open("postgres")
	t.Cleanup(func() { _ = admin.Close() })
	deadline := time.Now().Add(30 * time.Second)
	for {
		err = admin.PingContext(ctx)
		if err == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		t.Fatal("postgres readiness failed:", err)
	}
	for _, path := range []string{"../../../../migrations/0001_tenancy.up.sql", "../../../../migrations/0002_roles_entitlements.up.sql", "../../../../migrations/0003_audit_events.up.sql", "../../../../migrations/0004_outbox.up.sql", "../../../../migrations/0005_entitlement_revision.up.sql"} {
		if strings.Contains(path, "0005_") {
			if _, err := admin.Exec("INSERT INTO entitlements (tenant_id,pack_id,state) VALUES ($1,'legacy-upgrade','off')", tenantA); err != nil {
				t.Fatal("pre-upgrade row:", err)
			}
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(string(data)); err != nil {
			t.Fatal("migration failed:", err)
		}
	}
	if _, err := admin.Exec("ALTER ROLE tenancy_app LOGIN PASSWORD 'test-only'"); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec("GRANT CONNECT ON DATABASE entitlements TO tenancy_app"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{tenantA, tenantB} {
		if _, err := admin.Exec("INSERT INTO organizations (id, name, tenant_id) VALUES ($1, 'fixture', $1)", id); err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec("INSERT INTO tenants (id, organization_id, slug, state, tenant_id) VALUES ($1,$1,'fixture','active',$1)", id); err != nil {
			t.Fatal(err)
		}
	}
	app := open("tenancy_app")
	t.Cleanup(func() { _ = app.Close() })
	var super, bypass bool
	if err := app.QueryRow("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user").Scan(&super, &bypass); err != nil || super || bypass {
		t.Fatalf("app must be NOBYPASSRLS: %v", err)
	}
	store := entitlement.NewPostgres(app, audit.AuditWriter{}, events.OutboxWriter{}, kernel.Entitlements{"quality": kernel.PackEnabled})
	return store, app
}

func scoped(t *testing.T, id string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}
func verified(key string) entitlement.VerifiedMutation {
	return entitlement.VerifiedMutation{Role: "admin", PrincipalID: "01999999-0000-7000-8000-000000000010", RequestID: "01999999-0000-7000-8000-000000000011", TraceID: "11111111111111111111111111111111", SpanID: "2222222222222222", IdempotencyKey: key}
}
func response(h http.Handler, ctx context.Context) int {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/quality", nil).WithContext(ctx))
	return rec.Code
}

func TestPackOffReturns404(t *testing.T) {
	s, app := fixture(t)
	ctxA, ctxB := scoped(t, tenantA), scoped(t, tenantB)
	h := middleware.Pack(s, "quality", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	for _, ctx := range []context.Context{ctxA, ctxB} {
		if got := response(h, ctx); got != 404 {
			t.Fatalf("off pack status %d", got)
		}
	}
	missing := httptest.NewRecorder()
	h.ServeHTTP(missing, httptest.NewRequest("GET", "/quality", nil).WithContext(ctxA))
	parsed, err := contracts.ParseErrorJSON(missing.Body.Bytes())
	if err != nil || parsed.GetCode().String() != "ERROR_CODE_V1_NOT_FOUND" {
		t.Fatalf("off pack ErrorV1: %v %s", err, missing.Body.String())
	}
	if got := response(h, context.Background()); got != 401 {
		t.Fatalf("missing verified scope: %d", got)
	}
	if got := response(middleware.Pack(s, "unregistered", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })), ctxA); got != 404 {
		t.Fatalf("absent pack status %d", got)
	}
	if err := s.Set(ctxB, verified("b-enable"), "quality", kernel.PackEnabled); err != nil {
		t.Fatal(err)
	}
	if got := response(h, ctxA); got != 404 {
		t.Fatalf("foreign tenant saw pack: %d", got)
	}
	if got := response(h, ctxB); got != 200 {
		t.Fatalf("owner tenant status %d", got)
	}
	ownerCalls, protectedCalls := 0, 0
	foreignResource := middleware.PackResource(s, "quality", func(context.Context, *http.Request) (string, error) {
		ownerCalls++
		return tenantB, nil
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { protectedCalls++; w.WriteHeader(200) }))
	off := httptest.NewRecorder()
	foreignResource.ServeHTTP(off, httptest.NewRequest("GET", "/quality", nil).WithContext(ctxA))
	if off.Code != 404 || ownerCalls != 0 {
		t.Fatalf("off pack called owner: status=%d calls=%d", off.Code, ownerCalls)
	}
	if err := s.Set(ctxA, verified("a-enable"), "quality", kernel.PackEnabled); err != nil {
		t.Fatal(err)
	}
	foreign := httptest.NewRecorder()
	foreignResource.ServeHTTP(foreign, httptest.NewRequest("GET", "/quality", nil).WithContext(ctxA))
	if foreign.Code != 404 || ownerCalls != 1 || protectedCalls != 0 || strings.Contains(foreign.Body.String(), tenantB) {
		t.Fatalf("foreign resource dispatched/leaked: status=%d owner=%d protected=%d", foreign.Code, ownerCalls, protectedCalls)
	}
	offError, err := contracts.ParseErrorJSON(off.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	foreignError, err := contracts.ParseErrorJSON(foreign.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if offError.GetCode() != foreignError.GetCode() || offError.GetMessage() != foreignError.GetMessage() {
		t.Fatal("foreign and off resource responses differ")
	}
	if err := s.Set(ctxA, verified("a-off"), "quality", kernel.PackOff); err != nil {
		t.Fatal(err)
	}
	if got := response(h, ctxA); got != 404 {
		t.Fatalf("pack off after foreign probe: %d", got)
	}
	state, err := s.State(ctxA, "quality")
	if err != nil || state != kernel.PackOff {
		t.Fatalf("foreign row visible: %s %v", state, err)
	}
	tx, err := app.BeginTx(ctxA, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(ctxA, tx); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := tx.QueryRowContext(ctxA, "SELECT count(*) FROM entitlements WHERE tenant_id = $1", tenantB).Scan(&count); err != nil || count != 0 {
		t.Fatalf("RLS exposed foreign row: %d %v", count, err)
	}
	_, err = tx.ExecContext(ctxA, "INSERT INTO entitlements (tenant_id,pack_id,state) VALUES ($1,'quality','enabled')", tenantB)
	var pgErr *pq.Error
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("foreign INSERT bypassed RLS: %v", err)
	}
	var unscoped int
	if err := app.QueryRowContext(ctxA, "SELECT count(*) FROM entitlements").Scan(&unscoped); err != nil || unscoped != 0 {
		t.Fatalf("unscoped SELECT exposed rows: %d %v", unscoped, err)
	}
	_, err = app.ExecContext(ctxA, "INSERT INTO entitlements (tenant_id,pack_id,state) VALUES ($1,'unscoped','enabled')", tenantA)
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("unscoped INSERT bypassed RLS: %v", err)
	}
}

func TestEntitlementFlipRemovesRoutesAndWorkloads(t *testing.T) {
	s, app := fixture(t)
	ctx := scoped(t, tenantA)
	h := middleware.Pack(s, "quality", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	operator := verified("operator")
	operator.Role = "operator"
	if err := s.Set(ctx, operator, "quality", kernel.PackEnabled); !errors.Is(err, entitlement.ErrForbidden) {
		t.Fatalf("operator enabled pack: %v", err)
	}
	if err := s.Set(ctx, verified("licensed"), "quality", kernel.PackLicensed); err != nil {
		t.Fatal(err)
	}
	if got := response(h, ctx); got != 404 {
		t.Fatalf("licensed pack status %d", got)
	}
	if err := s.Set(ctx, verified("enabled"), "quality", kernel.PackEnabled); err != nil {
		t.Fatal(err)
	}
	for _, install := range []kernel.PackState{kernel.PackOff, kernel.PackLicensed} {
		restricted := entitlement.NewPostgres(app, nil, nil, kernel.Entitlements{"quality": install})
		state, err := restricted.State(ctx, "quality")
		if err != nil || state != install {
			t.Fatalf("install %s, tenant enabled effective state=%s err=%v", install, state, err)
		}
		route := middleware.PackResource(restricted, "quality", func(context.Context, *http.Request) (string, error) { return tenantA, nil }, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
		if got := response(route, ctx); got != 404 {
			t.Fatalf("install %s, tenant enabled: status %d", install, got)
		}
		resolution, err := restricted.Resolve(ctx, []kernel.Pack{pack{}})
		if err != nil || len(resolution.Routes) != 0 || len(resolution.DesiredWorkloads) != 0 {
			t.Fatalf("install %s scheduled pack: %+v %v", install, resolution, err)
		}
		blockedMutation := middleware.SetPack(restricted, "quality", func(context.Context) (entitlement.VerifiedMutation, bool) { return verified("blocked"), true })
		blocked := httptest.NewRecorder()
		blockedMutation.ServeHTTP(blocked, httptest.NewRequest("PUT", "/quality", strings.NewReader(`{"state":"enabled"}`)).WithContext(ctx))
		if blocked.Code != 404 {
			t.Fatalf("install %s allowed mutation HTTP %d", install, blocked.Code)
		}
	}
	missingInstall := entitlement.NewPostgres(app, nil, nil, nil)
	if state, err := missingInstall.State(ctx, "quality"); err != nil || state != kernel.PackOff {
		t.Fatalf("missing install allowed tenant row: %s %v", state, err)
	}
	if got := response(h, ctx); got != 200 {
		t.Fatalf("enabled pack status %d", got)
	}
	resolution, err := s.Resolve(ctx, []kernel.Pack{pack{}})
	if err != nil || len(resolution.DesiredWorkloads) != 1 {
		t.Fatalf("enabled workload: %+v %v", resolution, err)
	}
	if err := s.Set(ctx, verified("off"), "quality", kernel.PackOff); err != nil {
		t.Fatal(err)
	}
	if got := response(h, ctx); got != 404 {
		t.Fatalf("flipped pack status %d", got)
	}
	resolution, err = s.Resolve(ctx, []kernel.Pack{pack{}})
	if err != nil || len(resolution.DesiredWorkloads) != 0 || len(resolution.Routes) != 0 {
		t.Fatalf("off workload/routes: %+v %v", resolution, err)
	}
	if err := entitlement.NewPostgres(app, nil, events.OutboxWriter{}, kernel.Entitlements{"quality": kernel.PackEnabled}).Set(ctx, verified("nil-audit"), "quality", kernel.PackEnabled); !errors.Is(err, entitlement.ErrUnavailable) {
		t.Fatalf("nil audit allowed mutation: %v", err)
	}
	mutation := middleware.SetPack(entitlement.NewPostgres(app, nil, events.OutboxWriter{}, kernel.Entitlements{"quality": kernel.PackEnabled}), "quality", func(context.Context) (entitlement.VerifiedMutation, bool) { return verified("missing-audit"), true })
	rec := httptest.NewRecorder()
	mutation.ServeHTTP(rec, httptest.NewRequest("PUT", "/quality", strings.NewReader(`{"state":"enabled"}`)).WithContext(ctx))
	if rec.Code != 503 {
		t.Fatalf("missing audit HTTP status %d", rec.Code)
	}
	failing := entitlement.NewPostgres(app, entitlement.AuditFunc(func(context.Context, *sql.Tx, audit.Event) (audit.Event, error) {
		return audit.Event{}, errors.New("private audit failure")
	}), events.OutboxWriter{}, kernel.Entitlements{"quality": kernel.PackEnabled})
	if err := failing.Set(ctx, verified("audit-fail"), "quality", kernel.PackEnabled); !errors.Is(err, entitlement.ErrUnavailable) || strings.Contains(err.Error(), "private") {
		t.Fatalf("failed audit allowed/leaked mutation: %v", err)
	}
	if err := s.Set(ctx, verified("unknown"), "unregistered", kernel.PackEnabled); !errors.Is(err, entitlement.ErrForbidden) {
		t.Fatalf("unknown pack enabled: %v", err)
	}
	if got := response(h, ctx); got != 404 {
		t.Fatalf("audit failure enabled pack: %d", got)
	}
	strict := s
	strictHandler := middleware.SetPack(strict, "quality", func(context.Context) (entitlement.VerifiedMutation, bool) { return verified("handler-valid"), true })
	unknownRole := middleware.SetPack(strict, "quality", func(context.Context) (entitlement.VerifiedMutation, bool) {
		m := verified("bad-role")
		m.Role = "publisher"
		return m, true
	})
	denied := httptest.NewRecorder()
	unknownRole.ServeHTTP(denied, httptest.NewRequest("PUT", "/quality", strings.NewReader(`{"state":"enabled"}`)).WithContext(ctx))
	if denied.Code != 403 {
		t.Fatalf("unknown role status=%d", denied.Code)
	}
	unknownPack := middleware.SetPack(strict, "unregistered", func(context.Context) (entitlement.VerifiedMutation, bool) { return verified("unknown-pack"), true })
	if got := response(unknownPack, ctx); got != 404 {
		t.Fatalf("unknown pack mutation status %d", got)
	}
	for _, tc := range []struct {
		body   string
		status int
		code   string
	}{
		{`{"state":"enabled"}{"state":"off"}`, 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{`{"state":"enabled","unknown":1}`, 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{`{"state":"bogus"}`, 412, "ERROR_CODE_V1_FAILED_PRECONDITION"},
	} {
		rec := httptest.NewRecorder()
		strictHandler.ServeHTTP(rec, httptest.NewRequest("PUT", "/quality", strings.NewReader(tc.body)).WithContext(ctx))
		parsed, err := contracts.ParseErrorJSON(rec.Body.Bytes())
		if err != nil || rec.Code != tc.status || parsed.GetCode().String() != tc.code {
			t.Fatalf("body=%s status=%d error=%v payload=%s", tc.body, rec.Code, err, rec.Body.String())
		}
		state, err := s.State(ctx, "quality")
		if err != nil || state != kernel.PackOff {
			t.Fatalf("invalid body changed row: %s %v", state, err)
		}
	}
	whitespace := httptest.NewRecorder()
	strictHandler.ServeHTTP(whitespace, httptest.NewRequest("PUT", "/quality", strings.NewReader("{\"state\":\"enabled\"} \n \t")).WithContext(ctx))
	if whitespace.Code != 204 {
		t.Fatalf("whitespace body status=%d", whitespace.Code)
	}
}

// A writer failure after the UPSERT must never leave either state or an audit behind.
func TestEntitlementTransactionalAuditAndOutbox(t *testing.T) {
	s, db := fixture(t)
	ctx := scoped(t, tenantA)
	counts := func(wantState string, wantAudit, wantOutbox int) {
		t.Helper()
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err := tenancy.BindTx(ctx, tx); err != nil {
			t.Fatal(err)
		}
		var state string
		if err := tx.QueryRowContext(ctx, "SELECT state FROM entitlements WHERE pack_id='quality'").Scan(&state); err != nil && !(errors.Is(err, sql.ErrNoRows) && wantState == "") {
			t.Fatal(err)
		}
		if state != wantState {
			t.Fatalf("state %q want %q", state, wantState)
		}
		for _, item := range []struct {
			table string
			want  int
		}{{"audit_events", wantAudit}, {"outbox_events", wantOutbox}} {
			var got int
			if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM "+item.table).Scan(&got); err != nil || got != item.want {
				t.Fatalf("%s count %d want %d: %v", item.table, got, item.want, err)
			}
		}
	}
	brokenAudit := entitlement.NewPostgres(db, entitlement.AuditFunc(func(context.Context, *sql.Tx, audit.Event) (audit.Event, error) {
		return audit.Event{}, errors.New("private")
	}), events.OutboxWriter{}, kernel.Entitlements{"quality": kernel.PackEnabled})
	var absentAudit *audit.AuditWriter
	if err := entitlement.NewPostgres(db, absentAudit, events.OutboxWriter{}, kernel.Entitlements{"quality": kernel.PackEnabled}).Set(ctx, verified("typed-nil-audit"), "quality", kernel.PackEnabled); !errors.Is(err, entitlement.ErrUnavailable) {
		t.Fatalf("typed nil audit: %v", err)
	}
	var absentOutbox *events.OutboxWriter
	if err := entitlement.NewPostgres(db, audit.AuditWriter{}, absentOutbox, kernel.Entitlements{"quality": kernel.PackEnabled}).Set(ctx, verified("typed-nil-outbox"), "quality", kernel.PackEnabled); !errors.Is(err, entitlement.ErrUnavailable) {
		t.Fatalf("typed nil outbox: %v", err)
	}
	counts("", 0, 0)
	badPack := kernel.PackID("quality\x00invalid")
	dbFailure := entitlement.NewPostgres(db, audit.AuditWriter{}, events.OutboxWriter{}, kernel.Entitlements{badPack: kernel.PackEnabled})
	if err := dbFailure.Set(ctx, verified("db-fail"), badPack, kernel.PackEnabled); !errors.Is(err, entitlement.ErrUnavailable) {
		t.Fatalf("database failure allowed mutation: %v", err)
	}
	counts("", 0, 0)
	if err := brokenAudit.Set(ctx, verified("broken-audit"), "quality", kernel.PackEnabled); !errors.Is(err, entitlement.ErrUnavailable) {
		t.Fatalf("audit failure: %v", err)
	}
	counts("", 0, 0)
	ignored := entitlement.NewPostgres(db, entitlement.AuditFunc(func(ctx context.Context, tx *sql.Tx, e audit.Event) (audit.Event, error) {
		_, _ = tx.ExecContext(ctx, "INSERT INTO audit_events (id) VALUES ('not-a-uuid')")
		return e, nil
	}), events.OutboxWriter{}, kernel.Entitlements{"quality": kernel.PackEnabled})
	if err := ignored.Set(ctx, verified("ignored-failure"), "quality", kernel.PackEnabled); !errors.Is(err, entitlement.ErrUnavailable) {
		t.Fatalf("ignored failed audit allowed commit: %v", err)
	}
	counts("", 0, 0)
	brokenOutbox := entitlement.NewPostgres(db, audit.AuditWriter{}, entitlement.OutboxFunc(func(context.Context, *sql.Tx, *platformv1.PlatformCloudEventV1) error { return errors.New("private") }), kernel.Entitlements{"quality": kernel.PackEnabled})
	if err := brokenOutbox.Set(ctx, verified("broken-outbox"), "quality", kernel.PackEnabled); !errors.Is(err, entitlement.ErrUnavailable) {
		t.Fatalf("outbox failure: %v", err)
	}
	counts("", 0, 0)
	if err := s.Set(ctx, verified("first"), "quality", kernel.PackEnabled); err != nil {
		t.Fatal(err)
	}
	counts("enabled", 1, 1)
	if err := s.Set(ctx, verified("first"), "quality", kernel.PackEnabled); err != nil {
		t.Fatalf("replay: %v", err)
	}
	counts("enabled", 1, 1)
	if err := s.Set(ctx, verified("first"), "quality", kernel.PackOff); !errors.Is(err, entitlement.ErrConflict) {
		t.Fatalf("conflict: %v", err)
	}
	counts("enabled", 1, 1)
	if err := s.Set(ctx, verified("second"), "quality", kernel.PackOff); err != nil {
		t.Fatal(err)
	}
	counts("off", 2, 2)
	if err := s.Set(ctx, verified("first"), "quality", kernel.PackEnabled); !errors.Is(err, entitlement.ErrConflict) {
		t.Fatalf("stale replay reported success after later state flip: %v", err)
	}
	var payload []byte
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRowContext(ctx, "SELECT payload FROM outbox_events WHERE idempotency_key='first'").Scan(&payload); err != nil {
		t.Fatal(err)
	}
	event, err := contracts.ParseCloudEventJSON(payload)
	if err != nil {
		t.Fatal(err)
	}
	if event.Source != "urn:pingalert:agentguard:entitlement" || event.Type != "platform.entitlement.changed" || event.Tenantid != tenantA || event.Traceparent != "00-11111111111111111111111111111111-2222222222222222-01" {
		t.Fatalf("bad event: %+v", event)
	}
	data, _ := json.Marshal(event.Data.AsMap())
	if string(data) != `{"pack":"quality","revision":"1","state":"enabled"}` {
		t.Fatalf("event data: %s", data)
	}
	var actor, action, resource, policyBundle string
	var auditPayload []byte
	if err := tx.QueryRowContext(ctx, "SELECT actor, action, resource, policy_bundle, payload_redacted FROM audit_events ORDER BY sequence LIMIT 1").Scan(&actor, &action, &resource, &policyBundle, &auditPayload); err != nil || actor == verified("first").PrincipalID || action != "entitlement.set" || resource != "quality" || policyBundle != rbac.BundleID() || string(auditPayload) != `{"pack":"quality","revision":"1","state":"enabled"}` {
		t.Fatalf("audit fields: %s %s %s %v", actor, action, resource, err)
	}
	var nextActor string
	if err := tx.QueryRowContext(ctx, "SELECT actor FROM audit_events ORDER BY sequence DESC LIMIT 1").Scan(&nextActor); err != nil || nextActor != actor {
		t.Fatalf("unstable actor pseudonym: %v", err)
	}
	b := scoped(t, tenantB)
	other, err := db.BeginTx(b, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Rollback()
	if err := tenancy.BindTx(b, other); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"entitlements", "audit_events", "outbox_events"} {
		var n int
		if err := other.QueryRowContext(b, "SELECT count(*) FROM "+table).Scan(&n); err != nil || n != 0 {
			t.Fatalf("tenant B %s count %d %v", table, n, err)
		}
	}
	if err := other.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := s.Set(b, verified("first"), "quality", kernel.PackEnabled); err != nil {
		t.Fatalf("tenant B same scoped key: %v", err)
	}
	bs, err := s.State(b, "quality")
	if err != nil || bs != kernel.PackEnabled {
		t.Fatalf("tenant B state: %s %v", bs, err)
	}
	verifyB, err := db.BeginTx(b, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer verifyB.Rollback()
	if err := tenancy.BindTx(b, verifyB); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"entitlements", "audit_events", "outbox_events"} {
		var n int
		if err := verifyB.QueryRowContext(b, "SELECT count(*) FROM "+table).Scan(&n); err != nil || n != 1 {
			t.Fatalf("tenant B %s count %d %v", table, n, err)
		}
	}
	if err := entitlement.NewPostgres(db, audit.AuditWriter{}, nil, kernel.Entitlements{"quality": kernel.PackEnabled}).Set(ctx, verified("nil-outbox"), "quality", kernel.PackEnabled); !errors.Is(err, entitlement.ErrUnavailable) {
		t.Fatalf("nil outbox: %v", err)
	}
	counts("off", 2, 2)
	bad := verified("unsafe")
	bad.PrincipalID = tenantB
	bad.TraceID = "00000000000000000000000000000000"
	if err := s.Set(ctx, bad, "quality", kernel.PackEnabled); !errors.Is(err, entitlement.ErrForbidden) {
		t.Fatalf("invalid trace: %v", err)
	}
	bad = verified("unsafe")
	bad.IdempotencyKey = "tenant=" + tenantB + " secret=unsafe"
	if err := s.Set(ctx, bad, "quality", kernel.PackEnabled); !errors.Is(err, entitlement.ErrForbidden) {
		t.Fatalf("invalid idempotency: %v", err)
	}
	counts("off", 2, 2)
}

func TestEntitlementRejectsNoOpWriters(t *testing.T) {
	real, db := fixture(t)
	ctx := scoped(t, tenantA)
	assertRows := func(state string, audits, outbox int) {
		t.Helper()
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err := tenancy.BindTx(ctx, tx); err != nil {
			t.Fatal(err)
		}
		var got string
		err = tx.QueryRowContext(ctx, "SELECT state FROM entitlements WHERE pack_id='quality'").Scan(&got)
		if state == "" && errors.Is(err, sql.ErrNoRows) {
			err = nil
		}
		if err != nil || got != state {
			t.Fatalf("state got=%q expected=%q err=%v", got, state, err)
		}
		for _, check := range []struct {
			table string
			want  int
		}{{"audit_events", audits}, {"outbox_events", outbox}} {
			var count int
			if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM "+check.table).Scan(&count); err != nil || count != check.want {
				t.Fatalf("%s got=%d expected=%d err=%v", check.table, count, check.want, err)
			}
		}
	}
	noAudit := entitlement.NewPostgres(db, entitlement.AuditFunc(func(_ context.Context, _ *sql.Tx, e audit.Event) (audit.Event, error) { return e, nil }), events.OutboxWriter{}, kernel.Entitlements{"quality": kernel.PackEnabled})
	if err := noAudit.Set(ctx, verified("no-op-audit"), "quality", kernel.PackEnabled); !errors.Is(err, entitlement.ErrUnavailable) {
		t.Fatalf("no-op audit committed: %v", err)
	}
	assertRows("", 0, 0)
	noBoth := entitlement.NewPostgres(db, entitlement.AuditFunc(func(_ context.Context, _ *sql.Tx, e audit.Event) (audit.Event, error) { return e, nil }), entitlement.OutboxFunc(func(context.Context, *sql.Tx, *platformv1.PlatformCloudEventV1) error { return nil }), kernel.Entitlements{"quality": kernel.PackEnabled})
	if err := noBoth.Set(ctx, verified("no-op-both"), "quality", kernel.PackEnabled); !errors.Is(err, entitlement.ErrUnavailable) {
		t.Fatalf("both no-op writers committed: %v", err)
	}
	assertRows("", 0, 0)
	noOutbox := entitlement.NewPostgres(db, audit.AuditWriter{}, entitlement.OutboxFunc(func(context.Context, *sql.Tx, *platformv1.PlatformCloudEventV1) error { return nil }), kernel.Entitlements{"quality": kernel.PackEnabled})
	if err := noOutbox.Set(ctx, verified("no-op-outbox"), "quality", kernel.PackEnabled); !errors.Is(err, entitlement.ErrUnavailable) {
		t.Fatalf("no-op outbox committed: %v", err)
	}
	assertRows("", 0, 0)
	wrongEvent := entitlement.NewPostgres(db, audit.AuditWriter{}, entitlement.OutboxFunc(func(ctx context.Context, tx *sql.Tx, e *platformv1.PlatformCloudEventV1) error {
		e.Data.Fields["revision"] = structpb.NewStringValue("999")
		return (events.OutboxWriter{}).AddTx(ctx, tx, e)
	}), kernel.Entitlements{"quality": kernel.PackEnabled})
	if err := wrongEvent.Set(ctx, verified("mismatched-event"), "quality", kernel.PackEnabled); !errors.Is(err, entitlement.ErrUnavailable) {
		t.Fatalf("mismatched event committed: %v", err)
	}
	assertRows("", 0, 0)
	if err := real.Set(ctx, verified("seed"), "quality", kernel.PackOff); err != nil {
		t.Fatal(err)
	}
	assertRows("off", 1, 1)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	var existingID string
	if err := tx.QueryRowContext(ctx, "SELECT id FROM audit_events LIMIT 1").Scan(&existingID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	staleAudit := entitlement.NewPostgres(db, entitlement.AuditFunc(func(_ context.Context, _ *sql.Tx, e audit.Event) (audit.Event, error) {
		e.ID = existingID
		return e, nil
	}), events.OutboxWriter{}, kernel.Entitlements{"quality": kernel.PackEnabled})
	if err := staleAudit.Set(ctx, verified("stale-audit-id"), "quality", kernel.PackEnabled); !errors.Is(err, entitlement.ErrUnavailable) {
		t.Fatalf("pre-existing audit ID committed: %v", err)
	}
	assertRows("off", 1, 1)
}

func TestEntitlementABAReplayConflicts(t *testing.T) {
	s, db := fixture(t)
	ctx := scoped(t, tenantA)
	for _, step := range []struct {
		key   string
		state kernel.PackState
	}{{"A", kernel.PackEnabled}, {"B", kernel.PackOff}, {"C", kernel.PackEnabled}} {
		if err := s.Set(ctx, verified(step.key), "quality", step.state); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Set(ctx, verified("A"), "quality", kernel.PackEnabled); !errors.Is(err, entitlement.ErrConflict) {
		t.Fatalf("ABA accepted stale replay: %v", err)
	}
	if err := s.Set(ctx, verified("C"), "quality", kernel.PackEnabled); err != nil {
		t.Fatalf("current key replay failed: %v", err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	var revision int64
	if err := tx.QueryRowContext(ctx, "SELECT revision FROM entitlements WHERE pack_id='quality'").Scan(&revision); err != nil || revision != 3 {
		t.Fatalf("revision got %d want 3: %v", revision, err)
	}
	for _, step := range []struct{ key, revision string }{{"A", "1"}, {"B", "2"}, {"C", "3"}} {
		var got string
		if err := tx.QueryRowContext(ctx, "SELECT payload->'data'->>'revision' FROM outbox_events WHERE idempotency_key=$1", step.key).Scan(&got); err != nil || got != step.revision {
			t.Fatalf("%s revision %q want %q: %v", step.key, got, step.revision, err)
		}
	}
	var audits, outbox int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM audit_events WHERE payload_redacted->>'revision' IS NOT NULL").Scan(&audits); err != nil || audits != 3 {
		t.Fatalf("revisioned audits: %d %v", audits, err)
	}
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM outbox_events").Scan(&outbox); err != nil || outbox != 3 {
		t.Fatalf("outbox count: %d %v", outbox, err)
	}
}

func TestEntitlementIdempotencyKeyOwnedByEventType(t *testing.T) {
	s, db := fixture(t)
	ctx := scoped(t, tenantA)
	if err := s.Set(ctx, verified("original"), "quality", kernel.PackEnabled); err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if _, err := (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{Actor: "publisher", Action: "other.create", Resource: "quality", Outcome: "allowed"}); err != nil {
		t.Fatal(err)
	}
	data, err := structpb.NewStruct(map[string]any{"pack": "quality", "state": "enabled", "revision": "1"})
	if err != nil {
		t.Fatal(err)
	}
	event := &platformv1.PlatformCloudEventV1{
		Specversion: "1.0", Id: "01999999-0000-7000-8000-000000000099", Tenantid: tenantA,
		Source: "urn:pingalert:agentguard:other", Type: "platform.other.created", Subject: "quality",
		Time: "2026-09-27T00:00:00Z", Datacontenttype: "application/json",
		Dataschema: "https://schemas.agentguard.pingalert.io/v1/other.json", Idempotencykey: "collision",
		Traceparent: "00-11111111111111111111111111111111-2222222222222222-01", Data: data,
	}
	if err := (events.OutboxWriter{}).AddTx(ctx, tx, event); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := s.Set(ctx, verified("collision"), "quality", kernel.PackEnabled); !errors.Is(err, entitlement.ErrConflict) {
		t.Fatalf("foreign event idempotency key reused as entitlement success: %v", err)
	}
	check, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer check.Rollback()
	if err := tenancy.BindTx(ctx, check); err != nil {
		t.Fatal(err)
	}
	var changed, outbox int
	if err := check.QueryRowContext(ctx, "SELECT count(*) FROM audit_events WHERE action='entitlement.set'").Scan(&changed); err != nil || changed != 1 {
		t.Fatalf("duplicate entitlement audit: %d %v", changed, err)
	}
	if err := check.QueryRowContext(ctx, "SELECT count(*) FROM outbox_events").Scan(&outbox); err != nil || outbox != 2 {
		t.Fatalf("unexpected outbox count: %d %v", outbox, err)
	}
}

func TestEntitlementRevisionUpgrade(t *testing.T) {
	_, db := fixture(t)
	ctx := scoped(t, tenantA)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	var revision int64
	if err := tx.QueryRowContext(ctx, "SELECT revision FROM entitlements WHERE pack_id='legacy-upgrade'").Scan(&revision); err != nil || revision != 0 {
		t.Fatalf("legacy row migration: revision=%d err=%v", revision, err)
	}
	var isSuper, bypass bool
	if err := tx.QueryRowContext(ctx, "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname=current_user").Scan(&isSuper, &bypass); err != nil || isSuper || bypass {
		t.Fatalf("migration changed app RLS role: %v", err)
	}
}

// packDefaultStores builds two stores over the fixture database with the same install
// (quality enabled, studio licensed, legacy off): one with entitlement.MissingRowEnabled
// and one without.
func packDefaultStores(app *sql.DB) (withFlag, without *entitlement.Store) {
	install := kernel.Entitlements{"quality": kernel.PackEnabled, "studio": kernel.PackLicensed, "legacy": kernel.PackOff}
	withFlag = entitlement.NewPostgres(app, audit.AuditWriter{}, events.OutboxWriter{}, install, entitlement.MissingRowEnabled())
	without = entitlement.NewPostgres(app, audit.AuditWriter{}, events.OutboxWriter{}, install)
	return withFlag, without
}

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
}

// TestPackDefaultEnabledReadsMissingRow (F2): with MissingRowEnabled a tenant without a row
// for an installed pack reads it as enabled (licensed for a licensed install); an explicit off
// row stays 404; install-level off and an unknown pack stay off; no tenant stays an error.
func TestPackDefaultEnabledReadsMissingRow(t *testing.T) {
	_, app := fixture(t)
	s, _ := packDefaultStores(app)
	ctxA, ctxB := scoped(t, tenantA), scoped(t, tenantB)
	t.Run("missing", func(t *testing.T) {
		if state, err := s.State(ctxB, "quality"); err != nil || state != kernel.PackEnabled {
			t.Fatalf("missing row = %q %v, want enabled", state, err)
		}
		if got := response(middleware.Pack(s, "quality", okHandler()), ctxB); got != 200 {
			t.Fatalf("missing row through the pack gate = %d, want 200", got)
		}
	})
	t.Run("explicit_off", func(t *testing.T) {
		if err := s.Set(ctxA, verified("pd-a-off"), "quality", kernel.PackOff); err != nil {
			t.Fatal(err)
		}
		if state, err := s.State(ctxA, "quality"); err != nil || state != kernel.PackOff {
			t.Fatalf("explicit off row = %q %v, want off", state, err)
		}
		if got := response(middleware.Pack(s, "quality", okHandler()), ctxA); got != 404 {
			t.Fatalf("explicit off row through the pack gate = %d, want 404", got)
		}
	})
	t.Run("install_off", func(t *testing.T) {
		if state, err := s.State(ctxB, "legacy"); err != nil || state != kernel.PackOff {
			t.Fatalf("install-level off = %q %v, want off", state, err)
		}
	})
	t.Run("licensed", func(t *testing.T) {
		if state, err := s.State(ctxB, "studio"); err != nil || state != kernel.PackLicensed {
			t.Fatalf("licensed install, missing row = %q %v, want licensed", state, err)
		}
	})
	t.Run("unknown_pack", func(t *testing.T) {
		if state, err := s.State(ctxB, "unregistered"); err != nil || state != kernel.PackOff {
			t.Fatalf("unknown pack = %q %v, want off", state, err)
		}
	})
	t.Run("missing_tenant", func(t *testing.T) {
		if state, err := s.State(context.Background(), "quality"); !errors.Is(err, tenancy.ErrTenantContextRequired) || state != kernel.PackOff {
			t.Fatalf("no tenant = %q %v", state, err)
		}
	})
}

// TestPackDefaultUnsetFailsClosed (F3): without the option a missing row stays off (404), and
// the option never changes an explicit enabled row.
func TestPackDefaultUnsetFailsClosed(t *testing.T) {
	_, app := fixture(t)
	withFlag, s := packDefaultStores(app)
	ctxA, ctxB := scoped(t, tenantA), scoped(t, tenantB)
	for _, id := range []kernel.PackID{"quality", "studio", "legacy", "unregistered"} {
		if state, err := s.State(ctxB, id); err != nil || state != kernel.PackOff {
			t.Fatalf("%s without the option, missing row = %q %v, want off", id, state, err)
		}
	}
	if got := response(middleware.Pack(s, "quality", okHandler()), ctxB); got != 404 {
		t.Fatalf("missing row without the option = %d, want 404", got)
	}
	if err := s.Set(ctxA, verified("pd-unset-a-on"), "quality", kernel.PackEnabled); err != nil {
		t.Fatal(err)
	}
	for _, store := range []*entitlement.Store{s, withFlag} {
		if state, err := store.State(ctxA, "quality"); err != nil || state != kernel.PackEnabled {
			t.Fatalf("explicit enabled row = %q %v", state, err)
		}
	}
}
