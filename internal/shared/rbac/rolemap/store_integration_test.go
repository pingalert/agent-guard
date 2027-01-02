//go:build integration

package rolemap

// Console P0-3: PostgresStore against Postgres 18.6 as tenancy_app, on a database migrated by the embedded
// runner (shared 0031). Fixture pattern of internal/shared/rbac/binding/covers_integration_test.go; every wait is
// bounded (container start 90 s, ping 20 s, each test's context 60 s).

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"net"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

type pgFixture struct {
	admin     *sql.DB
	app       *sql.DB
	container testcontainers.Container
}

var (
	fixtureOnce sync.Once
	fixture     *pgFixture
	fixtureErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if fixture != nil {
		if fixture.app != nil {
			_ = fixture.app.Close()
		}
		if fixture.admin != nil {
			_ = fixture.admin.Close()
		}
		if fixture.container != nil {
			_ = fixture.container.Terminate(context.Background())
		}
	}
	os.Exit(code)
}

func mustFixture(t *testing.T) *pgFixture {
	t.Helper()
	fixtureOnce.Do(func() { fixture, fixtureErr = startFixture() })
	if fixtureErr != nil {
		t.Fatal(fixtureErr)
	}
	return fixture
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func postgresDSN(host, port, user, password, database string) string {
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port), Path: "/" + database}
	q := u.Query()
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	return u.String()
}

func startFixture() (*pgFixture, error) {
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
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Image: postgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "rolemaps"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second)}, Started: true})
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
	if fx.admin, err = sql.Open("postgres", postgresDSN(host, mapped.Port(), "postgres", password, "rolemaps")); err != nil {
		return fx, err
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		err = fx.admin.PingContext(ctx)
		if err == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		return fx, err
	}
	if err = (migrate.Runner{DB: fx.admin, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		return fx, err
	}
	if _, err = fx.admin.Exec("ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword)); err != nil {
		return fx, err
	}
	if _, err = fx.admin.Exec("GRANT CONNECT ON DATABASE rolemaps TO tenancy_app"); err != nil {
		return fx, err
	}
	if fx.app, err = sql.Open("postgres", postgresDSN(host, mapped.Port(), "tenancy_app", appPassword, "rolemaps")); err != nil {
		return fx, err
	}
	return fx, fx.app.PingContext(ctx)
}

func newID(t *testing.T) string {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func testCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// pqCode is the SQLSTATE of err, or "".
func pqCode(err error) string {
	var pe *pq.Error
	if errors.As(err, &pe) {
		return string(pe.Code)
	}
	return ""
}

func (fx *pgFixture) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := fx.admin.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

var adminDoc = Document{Groups: map[string]string{"admins": "admin", "ops": "operator"}, Precedence: []string{"admin", "operator"}}

// withoutChangeGuard turns governance 0054's role_mappings_change_guard (a change_request row needs its
// approved role_mapping change request) off until the test ends; this package's tests run one at a time.
func withoutChangeGuard(t *testing.T, fx *pgFixture) {
	t.Helper()
	if _, err := fx.admin.Exec(`ALTER TABLE role_mappings DISABLE TRIGGER role_mappings_change_guard`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fx.admin.Exec(`ALTER TABLE role_mappings ENABLE TRIGGER role_mappings_change_guard`); err != nil {
			t.Errorf("re-enable the change guard: %v", err)
		}
	})
}

func TestAppendConflictOnStaleRevision(t *testing.T) {
	fx, ctx := mustFixture(t), testCtx(t)
	withoutChangeGuard(t, fx) // the store's own rules for change_request rows, without change requests
	s, tenant, actor, change := NewPostgresStore(fx.app, ""), newID(t), newID(t), newID(t)
	if ok, err := s.SeedIfEmpty(ctx, tenant, adminDoc); !ok || err != nil {
		t.Fatalf("seed: %v %v", ok, err)
	}
	next := Document{Groups: map[string]string{"admins": "admin", "ops": "auditor"}}
	r, err := s.Append(ctx, tenant, next, SourceChangeRequest, &change, &actor, 1)
	if err != nil || r.Revision != 2 || r.Source != SourceChangeRequest || *r.ChangeID != change || *r.CreatedBy != actor {
		t.Fatalf("append: %+v %v", r, err)
	}
	if want, _ := next.Digest(); r.Digest != want {
		t.Fatalf("digest %s, want %s", r.Digest, want)
	}
	for _, expect := range []int64{1, 5} {
		if _, err := s.Append(ctx, tenant, next, SourceSetup, nil, &actor, expect); !errors.Is(err, ErrConflict) {
			t.Fatalf("expect %d: %v, want ErrConflict", expect, err)
		}
	}
	if n := fx.count(t, "SELECT count(*) FROM role_mappings WHERE tenant_id = $1", tenant); n != 2 {
		t.Fatalf("%d rows after the conflicts, want 2", n)
	}
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.Append(ctx, tenant, adminDoc, SourceSetup, nil, &actor, 2)
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	won, conflicts := 0, 0
	for err := range results {
		switch {
		case err == nil:
			won++
		case errors.Is(err, ErrConflict):
			conflicts++
		default:
			t.Fatalf("concurrent append: %v", err)
		}
	}
	if won != 1 || conflicts != 7 {
		t.Fatalf("concurrent appends: %d won, %d conflicts", won, conflicts)
	}
	if _, err := s.Append(ctx, tenant, Document{Groups: map[string]string{"ops": "operator"}}, SourceSetup, nil, &actor, 3); !errors.Is(err, ErrNoAdmin) {
		t.Fatalf("append without admin: %v", err)
	}
	// A change id already applied (23505 on role_mappings_change_once) is a conflict, not an outage.
	if _, err := s.Append(ctx, tenant, adminDoc, SourceChangeRequest, &change, &actor, 3); !errors.Is(err, ErrConflict) {
		t.Fatalf("append with a change id already applied: %v, want ErrConflict", err)
	}
	if n := fx.count(t, "SELECT count(*) FROM role_mappings WHERE tenant_id = $1", tenant); n != 3 {
		t.Fatalf("%d rows at the end, want 3", n)
	}
}

func TestSeedIfEmptySeedsOnceOnly(t *testing.T) {
	fx, ctx := mustFixture(t), testCtx(t)
	s, tenant := NewPostgresStore(fx.app, ""), newID(t)
	audited := func(tenant string) int {
		return fx.count(t, "SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'role_mapping.seeded' AND actor = 'system:control-api'", tenant)
	}
	if ok, err := s.SeedIfEmpty(ctx, tenant, adminDoc); !ok || err != nil {
		t.Fatalf("first seed: %v %v", ok, err)
	}
	r, found, err := s.Latest(ctx, tenant)
	if err != nil || !found || r.Revision != 1 || r.Source != SourceSeed || r.ChangeID != nil || r.CreatedBy != nil {
		t.Fatalf("seeded row: %+v %v %v", r, found, err)
	}
	if n := audited(tenant); n != 1 {
		t.Fatalf("%d seed audit rows, want 1", n)
	}
	if ok, err := s.SeedIfEmpty(ctx, tenant, adminDoc); ok || err != nil {
		t.Fatalf("second seed: %v %v", ok, err)
	}
	if n, a := fx.count(t, "SELECT count(*) FROM role_mappings WHERE tenant_id = $1", tenant), audited(tenant); n != 1 || a != 1 {
		t.Fatalf("after the second seed: %d rows, %d audit rows", n, a)
	}
	setupTenant, actor := newID(t), newID(t)
	if _, err := s.Append(ctx, setupTenant, adminDoc, SourceSetup, nil, &actor, 0); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.SeedIfEmpty(ctx, setupTenant, adminDoc); ok || err != nil || audited(setupTenant) != 0 {
		t.Fatalf("seed over a setup row: %v %v", ok, err)
	}
	fresh := newID(t)
	var wg sync.WaitGroup
	results := make(chan bool, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := s.SeedIfEmpty(ctx, fresh, adminDoc)
			if err != nil {
				t.Errorf("concurrent seed: %v", err)
			}
			results <- ok
		}()
	}
	wg.Wait()
	close(results)
	seeded := 0
	for ok := range results {
		if ok {
			seeded++
		}
	}
	if seeded != 1 || audited(fresh) != 1 {
		t.Fatalf("concurrent seeds: %d true, %d audit rows", seeded, audited(fresh))
	}
}

func TestRLSIsolatesTenants(t *testing.T) {
	fx, ctx := mustFixture(t), testCtx(t)
	s, a, b := NewPostgresStore(fx.app, ""), newID(t), newID(t)
	if ok, err := s.SeedIfEmpty(ctx, a, adminDoc); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if _, found, err := s.Latest(ctx, b); found || err != nil {
		t.Fatalf("tenant B sees a row: %v %v", found, err)
	}
	if h, err := s.History(ctx, b, 10, 0); err != nil || len(h) != 0 {
		t.Fatalf("tenant B history: %v %v", h, err)
	}
	if ok, err := s.SeedIfEmpty(ctx, b, adminDoc); !ok || err != nil {
		t.Fatal(ok, err)
	}
	bctx, err := tenancy.WithTenant(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := fx.app.BeginTx(bctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(bctx, tx); err != nil {
		t.Fatal(err)
	}
	var n int
	if err = tx.QueryRowContext(bctx, "SELECT count(*) FROM role_mappings").Scan(&n); err != nil || n != 1 {
		t.Fatalf("bound to B: %d rows (%v), want 1", n, err)
	}
	if _, err = tx.ExecContext(bctx, `INSERT INTO role_mappings (tenant_id, revision, document, digest, source, created_by)
		VALUES ($1, 1, '{}', repeat('a', 64), 'setup', $2)`, newID(t), newID(t)); pqCode(err) != "42501" {
		t.Fatalf("a row of another tenant while bound to B: %v, want 42501 (the policy's WITH CHECK)", err)
	}
	_ = tx.Rollback()
	if err = fx.app.QueryRowContext(ctx, "SELECT count(*) FROM role_mappings").Scan(&n); err != nil || n != 0 {
		t.Fatalf("unbound: %d rows (%v), want 0", n, err)
	}
}

func TestHistoryPagesBeforeRevision(t *testing.T) {
	fx, ctx := mustFixture(t), testCtx(t)
	s, tenant, actor := NewPostgresStore(fx.app, ""), newID(t), newID(t)
	if ok, err := s.SeedIfEmpty(ctx, tenant, adminDoc); !ok || err != nil {
		t.Fatal(ok, err)
	}
	for expect := int64(1); expect < 5; expect++ {
		if _, err := s.Append(ctx, tenant, adminDoc, SourceSetup, nil, &actor, expect); err != nil {
			t.Fatal(err)
		}
	}
	page := func(limit int, before int64) []int64 {
		t.Helper()
		h, err := s.History(ctx, tenant, limit, before)
		if err != nil {
			t.Fatal(err)
		}
		out := []int64{}
		for _, r := range h {
			out = append(out, r.Revision)
		}
		return out
	}
	for _, tc := range []struct {
		limit  int
		before int64
		want   []int64
	}{{2, 0, []int64{5, 4}}, {2, 4, []int64{3, 2}}, {2, 2, []int64{1}}} {
		if got := page(tc.limit, tc.before); len(got) != len(tc.want) || (len(got) > 0 && (got[0] != tc.want[0] || got[len(got)-1] != tc.want[len(tc.want)-1])) {
			t.Fatalf("History(%d, %d) = %v, want %v", tc.limit, tc.before, got, tc.want)
		}
	}
	for _, bad := range []struct {
		limit  int
		before int64
	}{{0, 0}, {101, 0}, {10, -1}} {
		if _, err := s.History(ctx, tenant, bad.limit, bad.before); !errors.Is(err, ErrInvalid) {
			t.Fatalf("History(%d, %d): %v", bad.limit, bad.before, err)
		}
	}
	h, err := s.History(ctx, tenant, 100, 0)
	if err != nil || len(h) != 5 {
		t.Fatal(len(h), err)
	}
	seed, last := h[4], h[0]
	if seed.ChangeID != nil || seed.CreatedBy != nil || seed.Source != SourceSeed || seed.CreatedAt.Location() != time.UTC ||
		last.CreatedBy == nil || *last.CreatedBy != actor || last.Document.Groups["ops"] != "operator" || last.Document.Precedence[0] != "admin" {
		t.Fatalf("round trip: seed %+v last %+v", seed, last)
	}
}

// boundTx runs fn in a transaction of tenancy_app bound to tenant, and commits when commit is set.
func (fx *pgFixture) boundTx(t *testing.T, ctx context.Context, tenant string, commit bool, fn func(tctx context.Context, tx *sql.Tx)) {
	t.Helper()
	tctx, err := tenancy.WithTenant(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := fx.app.BeginTx(tctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(tctx, tx); err != nil {
		t.Fatal(err)
	}
	fn(tctx, tx)
	if commit {
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
}

// TestAppendTxInCallerTransaction: the AppendTx of Tasks 4 and 5 (PostgresStore and Cache, the install's bootstrap
// group, never the caller's) writes in the caller's transaction, refuses a seed and a transaction of another tenant,
// and applies the lockout guard with the cache's group.
func TestAppendTxInCallerTransaction(t *testing.T) {
	fx, ctx := mustFixture(t), testCtx(t)
	tenant, other, actor := newID(t), newID(t), newID(t)
	store := NewPostgresStore(fx.app, "")
	cache := NewCache(store, "", CacheTTL, nil)
	rows := func(tenant string) int {
		return fx.count(t, "SELECT count(*) FROM role_mappings WHERE tenant_id = $1", tenant)
	}
	write := func(commit bool) {
		t.Helper()
		fx.boundTx(t, ctx, tenant, commit, func(tctx context.Context, tx *sql.Tx) {
			if r, err := store.AppendTx(tctx, tx, tenant, adminDoc, SourceSetup, nil, &actor, 0, time.Now()); err != nil || r.Revision != 1 {
				t.Fatalf("AppendTx: %+v %v", r, err)
			}
		})
	}
	write(false)
	if n := rows(tenant); n != 0 {
		t.Fatalf("%d rows after a rollback", n)
	}
	write(true)
	if n := fx.count(t, "SELECT count(*) FROM role_mappings WHERE tenant_id = $1 AND source = 'setup'", tenant); n != 1 {
		t.Fatalf("%d rows after a commit", n)
	}
	fx.boundTx(t, ctx, other, true, func(tctx context.Context, tx *sql.Tx) {
		if _, err := cache.AppendTx(tctx, tx, other, adminDoc, SourceSeed, nil, nil, 0, time.Now()); !errors.Is(err, ErrInvalid) {
			t.Fatalf("AppendTx of a seed: %v, want ErrInvalid", err)
		}
		if _, err := cache.AppendTx(tctx, tx, tenant, adminDoc, SourceSetup, nil, &actor, 1, time.Now()); !errors.Is(err, ErrInvalid) {
			t.Fatalf("AppendTx for another tenant than the transaction's: %v, want ErrInvalid", err)
		}
		if _, err := cache.AppendTx(tctx, tx, other, Document{Groups: map[string]string{"ops": "operator"}}, SourceSetup, nil, &actor, 0, time.Now()); !errors.Is(err, ErrNoAdmin) {
			t.Fatalf("Cache.AppendTx without admin and no bootstrap group: %v, want ErrNoAdmin", err)
		}
	})
	if a, b := rows(tenant), rows(other); a != 1 || b != 0 {
		t.Fatalf("rows after the refused writes: %d and %d, want 1 and 0", a, b)
	}
}
