package tenancy

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/testkit/rlsprobe"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

const (
	tenantA       = "01999999-0000-7000-8000-000000000001"
	tenantB       = "01999999-0000-7000-8000-000000000002"
	orgA          = "01999999-0000-7000-8000-0000000000a1"
	orgB          = "01999999-0000-7000-8000-0000000000b2"
	missingTenant = "01999999-0000-7000-8000-0000000000ff"
	slugA         = "slug-a"
	slugB         = "slug-b"
)

type pgFixture struct {
	admin         *sql.DB
	app           *sql.DB
	store         *PostgresStore
	handler       http.Handler
	container     testcontainers.Container
	adminPassword string
}

var (
	fixtureOnce sync.Once
	fixture     *pgFixture
	fixtureErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	closeFixture(fixture)
	os.Exit(code)
}

func closeFixture(fx *pgFixture) {
	if fx == nil {
		return
	}
	if fx.app != nil {
		_ = fx.app.Close()
	}
	if fx.admin != nil {
		_ = fx.admin.Close()
	}
	if fx.container != nil {
		_ = fx.container.Terminate(context.Background())
	}
}

func TestCrossTenantGETReturns404(t *testing.T) {
	fx := mustFixture(t)
	owner := getTenant(t, fx.handler, tenantA, tenantA)
	if owner.Code != http.StatusOK {
		t.Fatalf("owner GET status = %d body = %s", owner.Code, owner.Body.String())
	}
	var own struct {
		ID             string `json:"id"`
		OrganizationID string `json:"organization_id"`
		Slug           string `json:"slug"`
		State          string `json:"state"`
	}
	if err := json.Unmarshal(owner.Body.Bytes(), &own); err != nil {
		t.Fatal(err)
	}
	if own.ID != tenantA || own.OrganizationID != orgA || own.Slug != slugA || own.State != "active" {
		t.Fatalf("owner resource = %+v", own)
	}
	if strings.Contains(owner.Body.String(), tenantB) || strings.Contains(owner.Body.String(), slugB) {
		t.Fatal("owner response contains the other tenant")
	}
	foreign := getTenant(t, fx.handler, tenantA, tenantB)
	absent := getTenant(t, fx.handler, tenantA, missingTenant)
	assertSameNotFound(t, foreign, absent, tenantB, slugB)
	unauth := httptest.NewRecorder()
	fx.handler.ServeHTTP(unauth, httptest.NewRequest(http.MethodGet, "/v1/tenants/"+tenantB, nil))
	if unauth.Code != http.StatusUnauthorized || unauth.Code == http.StatusForbidden || unauth.Code == http.StatusNotFound {
		t.Fatalf("missing context status = %d, want 401", unauth.Code)
	}
}

func TestCrossTenantTimingEnvelope(t *testing.T) {
	fx := mustFixture(t)
	const rounds = 9
	for i := 0; i < 3; i++ {
		_ = getTenant(t, fx.handler, tenantA, tenantB)
		_ = getTenant(t, fx.handler, tenantA, missingTenant)
	}
	foreign := make([]time.Duration, 0, rounds)
	absent := make([]time.Duration, 0, rounds)
	var foreignBody, absentBody *httptest.ResponseRecorder
	for i := 0; i < rounds; i++ {
		started := time.Now()
		foreignBody = getTenant(t, fx.handler, tenantA, tenantB)
		foreign = append(foreign, time.Since(started))
		started = time.Now()
		absentBody = getTenant(t, fx.handler, tenantA, missingTenant)
		absent = append(absent, time.Since(started))
	}
	assertSameNotFound(t, foreignBody, absentBody, tenantB, slugB)
	foreignMedian := median(foreign)
	absentMedian := median(absent)
	faster, slower := foreignMedian, absentMedian
	if faster > slower {
		faster, slower = slower, faster
	}
	if faster <= 0 || slower > faster*4 {
		t.Fatalf("cross-tenant timing envelope leaked existence: foreign median %s absent median %s", foreignMedian, absentMedian)
	}
}

func TestAppRoleOwnWritesAndForeignWrites(t *testing.T) {
	fx, err := startFixtureWithSeed(false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFixture(fx)
	ctx := context.Background()
	for _, table := range []string{"organizations", "tenants"} {
		var owner string
		if err := fx.admin.QueryRowContext(ctx, "SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = $1::regclass", table).Scan(&owner); err != nil {
			t.Fatal(err)
		}
		if owner == "tenancy_app" {
			t.Fatalf("app role owns %s", table)
		}
		var canDelete, canReassign bool
		if err := fx.app.QueryRowContext(ctx, "SELECT has_table_privilege(current_user, $1, 'DELETE'), has_column_privilege(current_user, $1, 'tenant_id', 'UPDATE')", table).Scan(&canDelete, &canReassign); err != nil {
			t.Fatal(err)
		}
		if canDelete || canReassign {
			t.Fatalf("app role has excessive %s privilege: delete=%v tenant_id_update=%v", table, canDelete, canReassign)
		}
	}
	for _, row := range []struct{ tenant, org, slug string }{
		{tenantA, orgA, slugA}, {tenantB, orgB, slugB},
	} {
		err := withAppTenant(ctx, fx.app, row.tenant, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, "INSERT INTO organizations (id, name, tenant_id) VALUES ($1, 'own', $2)", row.org, row.tenant); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO tenants (id, organization_id, slug, state, tenant_id) VALUES ($1, $2, $3, 'active', $1)", row.tenant, row.org, row.slug); err != nil {
				return err
			}
			var orgs, tenants int
			if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM organizations WHERE id = $1", row.org).Scan(&orgs); err != nil {
				return err
			}
			if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM tenants WHERE id = $1", row.tenant).Scan(&tenants); err != nil {
				return err
			}
			if orgs != 1 || tenants != 1 {
				t.Fatalf("own app writes not visible: organizations=%d tenants=%d", orgs, tenants)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("own app write: %v", err)
		}
	}
	assertForeignWriteDenied(t, fx.app, tenantA, orgB, missingTenant)
	// each foreign UPDATE is checked against an owner row it matches, with an UPDATE
	// that is legal for the owner (affects one row, rolled back), so tenant A's zero rows are RLS.
	// The state change is a lifecycle-legal one (active -> suspended, migration 0006), although this
	// fixture applies only 0001.
	dbs := rlsprobe.TenantDBs{App: fx.app, Admin: fx.admin}
	rlsprobe.AssertTenantUpdateIsolated(t, dbs, tenantB, tenantA, rlsprobe.TenantUpdate{Table: "organizations",
		Count: "SELECT count(*) FROM organizations WHERE id = $1 AND name = 'own'", Update: "UPDATE organizations SET name = 'changed' WHERE id = $1 AND name = 'own'",
		CountArgs: []any{orgB}})
	rlsprobe.AssertTenantUpdateIsolated(t, dbs, tenantB, tenantA, rlsprobe.TenantUpdate{Table: "tenants",
		Count: "SELECT count(*) FROM tenants WHERE id = $1 AND state = 'active'", Update: "UPDATE tenants SET state = 'suspended' WHERE id = $1 AND state = 'active'",
		CountArgs: []any{tenantB}})
	if _, err := fx.app.ExecContext(ctx, "INSERT INTO organizations (id, name, tenant_id) VALUES ('01999999-0000-7000-8000-0000000000c1', 'missing', $1)", tenantA); err == nil {
		t.Fatal("INSERT without tenant context succeeded")
	}
	if _, err := fx.app.ExecContext(ctx, "INSERT INTO tenants (id, organization_id, slug, state, tenant_id) VALUES ($1, $2, 'missing', 'active', $1)", missingTenant, orgB); err == nil {
		t.Fatal("tenant INSERT without tenant context succeeded")
	}
	result, err := fx.app.ExecContext(ctx, "UPDATE organizations SET name = 'missing' WHERE id = $1", orgA)
	if err != nil {
		t.Fatal(err)
	}
	if count, err := result.RowsAffected(); err != nil || count != 0 {
		t.Fatalf("UPDATE without tenant context affected %d rows: %v", count, err)
	}
	result, err = fx.app.ExecContext(ctx, "UPDATE tenants SET state = 'missing' WHERE id = $1", tenantA)
	if err != nil {
		t.Fatal(err)
	}
	if count, err := result.RowsAffected(); err != nil || count != 0 {
		t.Fatalf("tenant UPDATE without tenant context affected %d rows: %v", count, err)
	}
}

func assertForeignWriteDenied(t *testing.T, db *sql.DB, actor, foreignOrg, newTenant string) {
	t.Helper()
	ctx := context.Background()
	for _, query := range []string{
		"INSERT INTO organizations (id, name, tenant_id) VALUES ('01999999-0000-7000-8000-0000000000c2', 'foreign', '" + tenantB + "')",
		"INSERT INTO tenants (id, organization_id, slug, state, tenant_id) VALUES ('" + newTenant + "', '" + foreignOrg + "', 'foreign', 'active', '" + newTenant + "')",
	} {
		err := withAppTenant(ctx, db, actor, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, query)
			return err
		})
		var pgErr *pq.Error
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" || !strings.Contains(pgErr.Message, "row-level security policy") {
			t.Fatalf("foreign INSERT must fail RLS (42501), got %v", err)
		}
	}
}

func TestAppRoleForeignInsertsFailRLS(t *testing.T) {
	fx, err := startFixture()
	if err != nil {
		t.Fatal(err)
	}
	defer closeFixture(fx)
	assertForeignWriteDenied(t, fx.app, tenantA, orgB, missingTenant)
}

func TestRLSDisabledMutationIsDetected(t *testing.T) {
	fx, err := startFixture()
	if err != nil {
		t.Fatal(err)
	}
	defer closeFixture(fx)
	ctx := context.Background()
	insert := func() error {
		return withAppTenant(ctx, fx.app, tenantA, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "INSERT INTO organizations (id, name, tenant_id) VALUES ('01999999-0000-7000-8000-0000000000c3', 'foreign', $1)", tenantB)
			return err
		})
	}
	var pgErr *pq.Error
	if err := insert(); !errors.As(err, &pgErr) || pgErr.Code != "42501" || !strings.Contains(pgErr.Message, "row-level security policy") {
		t.Fatalf("intact policy did not reject foreign write via RLS: %v", err)
	}
	if _, err := fx.admin.Exec("ALTER TABLE organizations DISABLE ROW LEVEL SECURITY"); err != nil {
		t.Fatal(err)
	}
	if err := insert(); err != nil {
		t.Fatalf("RLS-disabled mutation did not defeat foreign INSERT assertion: %v", err)
	}
}

func TestRLSRoleCannotSelectOtherTenant(t *testing.T) {
	fx := mustFixture(t)
	ctx := context.Background()
	err := withAppTenant(ctx, fx.app, tenantA, func(tx *sql.Tx) error {
		var role string
		var super, bypass bool
		if err := tx.QueryRowContext(ctx, "SELECT current_user, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user").Scan(&role, &super, &bypass); err != nil {
			return err
		}
		if role != "tenancy_app" || super || bypass {
			t.Fatalf("RLS query used privileged role %q super=%v bypass=%v", role, super, bypass)
		}
		var own, foreign, total int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM tenants WHERE id = $1", tenantA).Scan(&own); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM tenants WHERE id = $1", tenantB).Scan(&foreign); err != nil {
			t.Fatalf("cross-tenant SELECT returned an error leak: %v", err)
		}
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM tenants").Scan(&total); err != nil {
			return err
		}
		if own != 1 || foreign != 0 || total != 1 {
			t.Fatalf("tenant SELECT own=%d foreign=%d total=%d, want 1,0,1", own, foreign, total)
		}
		var orgOwn, orgForeign int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM organizations WHERE id = $1", orgA).Scan(&orgOwn); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM organizations WHERE id = $1", orgB).Scan(&orgForeign); err != nil {
			t.Fatalf("cross-tenant organization SELECT returned an error leak: %v", err)
		}
		if orgOwn != 1 || orgForeign != 0 {
			t.Fatalf("organization SELECT own=%d foreign=%d, want 1,0", orgOwn, orgForeign)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var nullable string
	if err := fx.admin.QueryRowContext(ctx, "SELECT is_nullable FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'tenants' AND column_name = 'tenant_id'").Scan(&nullable); err != nil {
		t.Fatal(err)
	}
	if nullable != "NO" {
		t.Fatalf("tenants.tenant_id nullable = %s", nullable)
	}
	if err := fx.admin.QueryRowContext(ctx, "SELECT is_nullable FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'organizations' AND column_name = 'tenant_id'").Scan(&nullable); err != nil {
		t.Fatal(err)
	}
	if nullable != "NO" {
		t.Fatalf("organizations.tenant_id nullable = %s", nullable)
	}
	var rls, force bool
	if err := fx.admin.QueryRowContext(ctx, "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = 'tenants'").Scan(&rls, &force); err != nil {
		t.Fatal(err)
	}
	if !rls || !force {
		t.Fatalf("tenants RLS enabled=%v forced=%v", rls, force)
	}
	if err := fx.admin.QueryRowContext(ctx, "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = 'organizations'").Scan(&rls, &force); err != nil {
		t.Fatal(err)
	}
	if !rls || !force {
		t.Fatalf("organizations RLS enabled=%v forced=%v", rls, force)
	}
	if _, err := fx.admin.ExecContext(ctx, "INSERT INTO tenants (id, organization_id, slug, state, tenant_id) VALUES ($1, $2, 'mismatch', 'active', $3)", missingTenant, orgA, tenantA); err == nil {
		t.Fatal("tenant row accepted a tenant_id that is not its id")
	}
	fx.app.Close()
	fx.admin.Close()
	fx.app = nil
	fx.admin = nil
	admin := openAdmin(t, fx)
	defer admin.Close()
	if _, err := admin.Exec("REVOKE ALL PRIVILEGES ON DATABASE tenancy FROM tenancy_app"); err != nil {
		t.Fatal(err)
	}
	if err := execSQLFile(admin, "../../../migrations/0001_tenancy.down.sql"); err != nil {
		t.Fatal(err)
	}
	var table sql.NullString
	if err := admin.QueryRowContext(ctx, "SELECT to_regclass('public.tenants')").Scan(&table); err != nil {
		t.Fatal(err)
	}
	if table.Valid {
		t.Fatalf("down migration left %s", table.String)
	}
}

func getTenant(t *testing.T, handler http.Handler, actor, id string) *httptest.ResponseRecorder {
	t.Helper()
	ctx, err := WithTenant(context.Background(), actor)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/tenants/"+id, nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func assertSameNotFound(t *testing.T, foreign, absent *httptest.ResponseRecorder, leaked ...string) {
	t.Helper()
	if foreign.Code == http.StatusForbidden || absent.Code == http.StatusForbidden {
		t.Fatalf("cross-tenant GET returned 403 foreign=%d absent=%d", foreign.Code, absent.Code)
	}
	if foreign.Code != http.StatusNotFound || absent.Code != http.StatusNotFound {
		t.Fatalf("status foreign=%d absent=%d, want 404/404", foreign.Code, absent.Code)
	}
	foreignErr, err := contracts.ParseErrorJSON(foreign.Body.Bytes())
	if err != nil {
		t.Fatalf("foreign error: %v body=%s", err, foreign.Body.String())
	}
	absentErr, err := contracts.ParseErrorJSON(absent.Body.Bytes())
	if err != nil {
		t.Fatalf("absent error: %v body=%s", err, absent.Body.String())
	}
	if foreignErr.GetCode().String() != "ERROR_CODE_V1_NOT_FOUND" || absentErr.GetCode().String() != "ERROR_CODE_V1_NOT_FOUND" {
		t.Fatalf("codes %s %s", foreignErr.GetCode(), absentErr.GetCode())
	}
	if foreignErr.GetMessage() != absentErr.GetMessage() || foreignErr.GetMessage() != "not found" {
		t.Fatalf("messages %q %q", foreignErr.GetMessage(), absentErr.GetMessage())
	}
	if foreign.Header().Get("Cache-Control") != "no-store" || absent.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("not-found responses are cacheable")
	}
	combined := foreign.Body.String() + absent.Body.String()
	for _, secret := range leaked {
		if strings.Contains(combined, secret) {
			t.Fatalf("response leaked %s", secret)
		}
	}
}

func median(values []time.Duration) time.Duration {
	sorted := append([]time.Duration(nil), values...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	return sorted[len(sorted)/2]
}

func mustFixture(t *testing.T) *pgFixture {
	t.Helper()
	fixtureOnce.Do(func() {
		fixture, fixtureErr = startFixture()
	})
	if fixtureErr != nil {
		t.Fatal(fixtureErr)
	}
	return fixture
}

func startFixture() (*pgFixture, error) {
	return startFixtureWithSeed(true)
}

func startFixtureWithSeed(seed bool) (*pgFixture, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	password, err := randomHex(18)
	if err != nil {
		return nil, err
	}
	appPassword, err := randomHex(18)
	if err != nil {
		return nil, err
	}
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        postgresImage,
			ExposedPorts: []string{"5432/tcp"},
			Env: map[string]string{
				"POSTGRES_USER":     "postgres",
				"POSTGRES_PASSWORD": password,
				"POSTGRES_DB":       "tenancy",
			},
			WaitingFor: wait.ForLog("database system is ready to accept connections").WithStartupTimeout(90 * time.Second),
		},
		Started: true,
	})
	if err != nil {
		return nil, err
	}
	fx := &pgFixture{container: container}
	host, err := container.Host(ctx)
	if err != nil {
		return fx, err
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	mapped, err := container.MappedPort(ctx, "5432/tcp")
	if err != nil {
		return fx, err
	}
	fx.adminPassword = password
	admin, err := sql.Open("postgres", postgresDSN(host, mapped.Port(), "postgres", password, "tenancy"))
	if err != nil {
		return fx, err
	}
	fx.admin = admin
	deadline := time.Now().Add(20 * time.Second)
	for {
		err = admin.PingContext(ctx)
		if err == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		return fx, err
	}
	if err = execSQLFile(admin, "../../../migrations/0001_tenancy.up.sql"); err != nil {
		return fx, err
	}
	if _, err = admin.Exec("ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword)); err != nil {
		return fx, err
	}
	if _, err = admin.Exec("GRANT CONNECT ON DATABASE tenancy TO tenancy_app"); err != nil {
		return fx, err
	}
	if seed {
		if _, err = admin.Exec(`INSERT INTO organizations (id, name, tenant_id) VALUES ($1, 'org-a', $2), ($3, 'org-b', $4)`, orgA, tenantA, orgB, tenantB); err != nil {
			return fx, err
		}
		if _, err = admin.Exec(`INSERT INTO tenants (id, organization_id, slug, state, tenant_id) VALUES ($1, $2, $3, 'active', $1), ($4, $5, $6, 'active', $4)`, tenantA, orgA, slugA, tenantB, orgB, slugB); err != nil {
			return fx, err
		}
	}
	app, err := sql.Open("postgres", postgresDSN(host, mapped.Port(), "tenancy_app", appPassword, "tenancy"))
	if err != nil {
		return fx, err
	}
	fx.app = app
	if err = app.PingContext(ctx); err != nil {
		return fx, err
	}
	store, err := NewPostgres(app, TopologyPooled)
	if err != nil {
		return fx, err
	}
	fx.store = store
	fx.handler = NewHandler(store)
	return fx, nil
}

func fixtureEndpoint(ctx context.Context, fx *pgFixture) (string, string, string, error) {
	if fx == nil || fx.container == nil {
		return "", "", "", errors.New("fixture unavailable")
	}
	host, err := fx.container.Host(ctx)
	if err != nil {
		return "", "", "", err
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	mapped, err := fx.container.MappedPort(ctx, "5432/tcp")
	if err != nil {
		return "", "", "", err
	}
	return host, mapped.Port(), fx.adminPassword, nil
}

func openAdmin(t *testing.T, fx *pgFixture) *sql.DB {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	host, port, password, err := fixtureEndpoint(ctx, fx)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := sql.Open("postgres", postgresDSN(host, port, "postgres", password, "tenancy"))
	if err != nil {
		t.Fatal(err)
	}
	if err = admin.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
	return admin
}

func TestFixtureEndpointUsesItsOwnPassword(t *testing.T) {
	fx, err := startFixtureWithSeed(false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeFixture(fx) })
	admin := openAdmin(t, fx)
	t.Cleanup(func() { admin.Close() })
	if err := admin.PingContext(context.Background()); err != nil {
		t.Fatalf("ephemeral fixture admin authentication failed: %v", err)
	}
}

func execSQLFile(db *sql.DB, path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for _, statement := range strings.Split(string(raw), ";") {
		statement = strings.TrimSpace(statement)
		if statement == "" {
			continue
		}
		if _, err = db.Exec(statement); err != nil {
			return err
		}
	}
	return nil
}

func postgresDSN(host, port, user, password, database string) string {
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port), Path: "/" + database}
	q := u.Query()
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	return u.String()
}

func withAppTenant(ctx context.Context, db *sql.DB, tenant string, run func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "SELECT set_config('app.tenant_id', $1, true)", tenant); err != nil {
		return err
	}
	if err = run(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
