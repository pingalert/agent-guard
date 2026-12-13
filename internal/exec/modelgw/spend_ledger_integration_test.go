//go:build integration

package modelgw

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// The spend ledger against real Postgres 18.6 and Valkey 9.1.2.

// Same immutable Postgres reference as internal/shared/migrate and internal/exec/runtime.
const postgresImageModelgw = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

type spendPG struct {
	app   *sql.DB // tenancy_app: no superuser, no BYPASSRLS
	admin *sql.DB // the migration owner
}

// spendPostgres starts a private Postgres with every migration applied by the owner and returns a tenancy_app and an
// owner connection.
func spendPostgres(t *testing.T) spendPG {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	suffix := uniqueSuffix(t)
	password, appPassword := "modelgw-pg-owner-"+suffix, "modelgw-pg-app-"+suffix
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "modelgw-it-pg-" + suffix, Image: postgresImageModelgw, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "spend"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second),
	}, Started: true})
	if err != nil {
		t.Fatalf("postgres fixture failed (detail withheld): %T", err)
	}
	t.Cleanup(func() { _ = c.Terminate(context.Background()) })
	host, err := c.Host(ctx)
	if err != nil {
		t.Fatal("fixture host unavailable")
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	port, err := c.MappedPort(ctx, "5432/tcp")
	if err != nil {
		t.Fatal("fixture port unavailable")
	}
	dsn := func(user, pass string) string {
		u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, pass), Host: net.JoinHostPort(host, port.Port()), Path: "/spend"}
		u.RawQuery = "sslmode=disable"
		return u.String()
	}
	admin, err := sql.Open("postgres", dsn("postgres", password))
	if err != nil {
		t.Fatal("fixture connection unavailable")
	}
	t.Cleanup(func() { _ = admin.Close() })
	deadline := time.Now().Add(20 * time.Second)
	for admin.PingContext(ctx) != nil {
		if time.Now().After(deadline) {
			t.Fatal("fixture not ready after 20s")
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err := (migrate.Runner{DB: admin, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.ExecContext(ctx, "ALTER ROLE tenancy_app WITH LOGIN PASSWORD "+pq.QuoteLiteral(appPassword)); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.ExecContext(ctx, "GRANT CONNECT ON DATABASE spend TO tenancy_app"); err != nil {
		t.Fatal(err)
	}
	app, err := sql.Open("postgres", dsn("tenancy_app", appPassword))
	if err != nil {
		t.Fatal("fixture connection unavailable")
	}
	t.Cleanup(func() { _ = app.Close() })
	if err := app.PingContext(ctx); err != nil {
		t.Fatal("tenancy_app cannot connect")
	}
	return spendPG{app: app, admin: admin}
}

func newTenant(t *testing.T) (string, context.Context) {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := tenancy.WithTenant(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return id, ctx
}

func newEntry(t *testing.T, kind string, micros, limit int64) spendEntry {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	return spendEntry{id: id, kind: kind, micros: micros, limit: limit}
}

// adminBalance reads a tenant's balance and its ledger's entry count and sum as the owner (RLS bypassed).
func adminBalance(t *testing.T, admin *sql.DB, tenantID string) (Balance, int64, int64) {
	t.Helper()
	var b Balance
	err := admin.QueryRow("SELECT spent_micros, revision FROM model_spend_balances WHERE tenant_id = $1", tenantID).Scan(&b.Micros, &b.Revision)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
	var count, sum int64
	if err := admin.QueryRow("SELECT count(*), coalesce(sum(micros), 0) FROM model_spend_ledger WHERE tenant_id = $1", tenantID).
		Scan(&count, &sum); err != nil {
		t.Fatal(err)
	}
	return b, count, sum
}

// cacheGet reads one key of the spend cache directly; ok is false for a missing key.
func cacheGet(t *testing.T, cache *ValkeyBudget, key string) (string, bool) {
	t.Helper()
	v, err := cache.client.Do(context.Background(), "GET", key)
	if err != nil {
		t.Fatal(err)
	}
	return v.Str, !v.Null
}

func cacheDel(t *testing.T, cache *ValkeyBudget, keys ...string) {
	t.Helper()
	if _, err := cache.client.Do(context.Background(), append([]string{"DEL"}, keys...)...); err != nil {
		t.Fatal(err)
	}
}

func wantCached(t *testing.T, cache *ValkeyBudget, tenantID, micros, revision string) {
	t.Helper()
	if got, ok := cacheGet(t, cache, BudgetKey(cache.namespace, tenantID)); !ok || got != micros {
		t.Fatalf("cached spend = %q (present %v), want %q", got, ok, micros)
	}
	if got, ok := cacheGet(t, cache, BudgetRevisionKey(cache.namespace, tenantID)); !ok || got != revision {
		t.Fatalf("cached revision = %q (present %v), want %q", got, ok, revision)
	}
}

func newLedger(t *testing.T, db *sql.DB, cache *ValkeyBudget, reg prometheus.Registerer, logs slog.Handler) *LedgerBudget {
	t.Helper()
	l, err := NewLedgerBudget(LedgerOptions{DB: db, Cache: cache, Registerer: reg, LogHandler: logs})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// TestSpendStoreDebits (S3): the store applies an entry once, recognises a true replay, refuses a replay
// with other content, reports a refusal over the limit as exceeded, and works only with the tenant bound.
func TestSpendStoreDebits(t *testing.T) {
	pg := spendPostgres(t)
	store := postgresSpendLedger{db: pg.app}
	tenant, ctx := newTenant(t)
	first := newEntry(t, entryReserve, 600, 1000)
	if got, err := store.Debit(ctx, tenant, first); err != nil || got != (Balance{600, 1}) {
		t.Fatalf("first reserve = %+v, %v; want {600 1}", got, err) // only a bound tenant may write
	}
	if got, err := store.Debit(ctx, tenant, first); err != nil || got != (Balance{600, 1}) {
		t.Fatalf("replayed reserve = %+v, %v; want {600 1}", got, err)
	}
	if _, count, _ := adminBalance(t, pg.admin, tenant); count != 1 {
		t.Fatalf("ledger rows after a replay = %d, want 1", count)
	}
	changed := first
	changed.micros = 601
	if _, err := store.Debit(ctx, tenant, changed); !errors.Is(err, ErrBudgetUnavailable) {
		t.Fatalf("same id, other amount = %v, want ErrBudgetUnavailable", err)
	}
	if b, count, _ := adminBalance(t, pg.admin, tenant); b != (Balance{600, 1}) || count != 1 {
		t.Fatalf("after a conflicting replay: %+v with %d rows", b, count)
	}
	if _, err := store.Debit(ctx, tenant, newEntry(t, entryReserve, 500, 1000)); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("reserve over the limit = %v, want ErrBudgetExceeded", err)
	}
	if got, err := store.Debit(ctx, tenant, newEntry(t, entryAdjust, -100, 0)); err != nil || got != (Balance{500, 2}) {
		t.Fatalf("adjust -100 = %+v, %v; want {500 2}", got, err)
	}
	if got, err := store.Balance(ctx, tenant); err != nil || got != (Balance{500, 2}) {
		t.Fatalf("Balance = %+v, %v; want {500 2}", got, err)
	}
	fresh, freshCtx := newTenant(t)
	if got, err := store.Balance(freshCtx, fresh); err != nil || got != (Balance{}) {
		t.Fatalf("fresh tenant Balance = %+v, %v; want {0 0}", got, err)
	}
	if _, _, sum := adminBalance(t, pg.admin, tenant); sum != 500 {
		t.Fatalf("ledger sum = %d, want 500", sum)
	}
}

// TestSpendStoreConcurrency (M1, F2): concurrent reservations of one tenant are decided atomically in Postgres, and
// another tenant's limit is its own.
func TestSpendStoreConcurrency(t *testing.T) {
	pg := spendPostgres(t)
	cache := modelgwValkey(t)
	ledger := newLedger(t, pg.app, cache, prometheus.NewRegistry(), nil)
	tenantA, ctxA := newTenant(t)
	var wg sync.WaitGroup
	results := make(chan error, 20)
	start := make(chan struct{})
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := ledger.Reserve(ctxA, tenantA, 100, 1000)
			results <- err
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	okCount, exceeded := 0, 0
	for err := range results {
		switch {
		case err == nil:
			okCount++
		case errors.Is(err, ErrBudgetExceeded):
			exceeded++
		default:
			t.Fatalf("concurrent reserve = %v", err)
		}
	}
	if okCount != 10 || exceeded != 10 {
		t.Fatalf("concurrent reserves: %d ok, %d exceeded; want 10 and 10", okCount, exceeded)
	}
	if b, count, sum := adminBalance(t, pg.admin, tenantA); b != (Balance{1000, 10}) || count != 10 || sum != 1000 {
		t.Fatalf("balance %+v, %d entries summing %d; want {1000 10}, 10, 1000", b, count, sum)
	}
	if spent, err := ledger.Spent(ctxA, tenantA); err != nil || spent != 1000 {
		t.Fatalf("Spent = %d, %v; want 1000", spent, err)
	}
	wantCached(t, cache, tenantA, "1000", "10")
	tenantB, ctxB := newTenant(t)
	if _, err := ledger.Reserve(ctxB, tenantB, 100, 1000); err != nil {
		t.Fatalf("tenant B reserve while A is at its limit = %v", err)
	}
	if got, err := (postgresSpendLedger{db: pg.app}).Balance(ctxB, tenantB); err != nil || got != (Balance{100, 1}) {
		t.Fatalf("tenant B Balance = %+v, %v; want {100 1}", got, err)
	}
}

// TestSpendLedgerLockBound (L1, F27): a debit waiting on a held balance row gives up within ledgerTimeout and writes
// nothing.
func TestSpendLedgerLockBound(t *testing.T) {
	pg := spendPostgres(t)
	ledger := newLedger(t, pg.app, modelgwValkey(t), nil, nil)
	tenant, ctx := newTenant(t)
	if _, err := ledger.Reserve(ctx, tenant, 100, 1000); err != nil {
		t.Fatal(err)
	}
	hold, err := pg.admin.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	released := false
	release := func() {
		if !released {
			released = true
			_ = hold.Rollback()
		}
	}
	t.Cleanup(release)
	var locked string
	if err := hold.QueryRow("SELECT tenant_id::text FROM model_spend_balances WHERE tenant_id = $1 FOR UPDATE", tenant).Scan(&locked); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	started := time.Now()
	go func() {
		_, err := ledger.Reserve(ctx, tenant, 100, 1000)
		done <- err
	}()
	select {
	case err := <-done:
		elapsed := time.Since(started)
		if !errors.Is(err, ErrBudgetUnavailable) {
			t.Fatalf("Reserve on a held row = %v, want ErrBudgetUnavailable", err)
		}
		if elapsed > ledgerTimeout+time.Second {
			t.Fatalf("Reserve on a held row took %v, want at most %v", elapsed, ledgerTimeout+time.Second)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Reserve on a held row did not return within 10s")
	}
	release()
	if _, count, _ := adminBalance(t, pg.admin, tenant); count != 1 {
		t.Fatalf("entries after the timed-out reserve = %d, want 1", count)
	}
}

// TestSpendStoreTenancy (F15): a context bound to B can neither debit nor read A.
func TestSpendStoreTenancy(t *testing.T) {
	pg := spendPostgres(t)
	store := postgresSpendLedger{db: pg.app}
	tenantA, ctxA := newTenant(t)
	tenantB, ctxB := newTenant(t)
	if _, err := store.Debit(ctxA, tenantA, newEntry(t, entryReserve, 100, 1000)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Debit(ctxB, tenantA, newEntry(t, entryReserve, 100, 1000)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bound to B, Debit for A = %v, want ErrNotFound", err)
	}
	if _, err := store.Balance(ctxB, tenantA); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bound to B, Balance for A = %v, want ErrNotFound", err)
	}
	if b, count, _ := adminBalance(t, pg.admin, tenantA); b != (Balance{100, 1}) || count != 1 {
		t.Fatalf("A after B's attempts: %+v with %d entries", b, count)
	}
	if got, err := store.Balance(ctxB, tenantB); err != nil || got != (Balance{}) {
		t.Fatalf("B's own Balance = %+v, %v; want {0 0}", got, err)
	}
	if _, count, _ := adminBalance(t, pg.admin, tenantB); count != 0 {
		t.Fatalf("B has %d entries", count)
	}
}

// TestSpendCacheRevisions (K1, K2): the cache keeps the newest revision and serves no value without a revision.
func TestSpendCacheRevisions(t *testing.T) {
	cache := modelgwValkey(t)
	tenant, _ := newTenant(t)
	ctx := context.Background()
	store := func(micros, revision int64, want bool) {
		t.Helper()
		if got, err := cache.storeBalance(ctx, tenant, Balance{micros, revision}); err != nil || got != want {
			t.Fatalf("storeBalance{%d,%d} = %v, %v; want %v", micros, revision, got, err, want)
		}
	}
	store(100, 5, true)
	wantCached(t, cache, tenant, "100", "5")
	store(90, 4, false)
	wantCached(t, cache, tenant, "100", "5")
	store(120, 6, true)
	store(120, 6, false)
	if got, ok, err := cache.cachedSpent(ctx, tenant); err != nil || !ok || got != 120 {
		t.Fatalf("cachedSpent = %d, %v, %v; want 120, true", got, ok, err)
	}
	cacheDel(t, cache, BudgetRevisionKey(cache.namespace, tenant))
	if got, ok, err := cache.cachedSpent(ctx, tenant); err != nil || ok {
		t.Fatalf("cachedSpent without a revision = %d, %v, %v; want a miss", got, ok, err)
	}
	cacheDel(t, cache, BudgetKey(cache.namespace, tenant))
	if got, ok, err := cache.cachedSpent(ctx, tenant); err != nil || ok {
		t.Fatalf("cachedSpent of nothing = %d, %v, %v; want a miss", got, ok, err)
	}
}

// TestSpendValkeyLoss (F1, F10): spend survives a lost cache, which Spent rebuilds from the ledger.
func TestSpendValkeyLoss(t *testing.T) {
	pg := spendPostgres(t)
	cache := modelgwValkey(t)
	ledger := newLedger(t, pg.app, cache, nil, nil)
	tenant, ctx := newTenant(t)
	if _, err := ledger.Reserve(ctx, tenant, 600, 1000); err != nil {
		t.Fatal(err)
	}
	keys := []string{BudgetKey(cache.namespace, tenant), BudgetRevisionKey(cache.namespace, tenant)}
	cacheDel(t, cache, keys...)
	if spent, err := ledger.Spent(ctx, tenant); err != nil || spent != 600 {
		t.Fatalf("Spent after the cache was lost = %d, %v; want 600", spent, err)
	}
	wantCached(t, cache, tenant, "600", "1")
	cacheDel(t, cache, keys...)
	if _, err := ledger.Reserve(ctx, tenant, 500, 1000); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("reserve over the limit after the cache was lost = %v, want ErrBudgetExceeded", err)
	}
}

// TestSpendValkeyDown (F9): with Valkey unreachable every reservation is still decided in Postgres.
func TestSpendValkeyDown(t *testing.T) {
	pg := spendPostgres(t)
	cache, err := NewValkeyBudget("127.0.0.1:1", "x", "it:down:")
	if err != nil {
		t.Fatal(err)
	}
	reg := prometheus.NewRegistry()
	ledger := newLedger(t, pg.app, cache, reg, nil)
	tenant, ctx := newTenant(t)
	if _, err := ledger.Reserve(ctx, tenant, 600, 1000); err != nil {
		t.Fatalf("reserve with Valkey down = %v", err)
	}
	if _, err := ledger.Reserve(ctx, tenant, 500, 1000); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("reserve over the limit with Valkey down = %v, want ErrBudgetExceeded", err)
	}
	if err := ledger.Adjust(ctx, tenant, -600); err != nil {
		t.Fatalf("adjust with Valkey down = %v", err)
	}
	if spent, err := ledger.Spent(ctx, tenant); err != nil || spent != 0 {
		t.Fatalf("Spent with Valkey down = %d, %v; want 0 from Postgres", spent, err)
	}
	if failed := series(t, reg, "modelgw_budget_cache_total")["write/failed"]; failed < 1 {
		t.Fatalf("cache{write,failed} = %v, want at least 1", failed)
	}
}

// TestSpendPostgresDown (F8, F29): with the ledger unreachable a reservation fails closed, each attempt logs its cause
// without the tenant, and Spent is served from the cache only when it holds the value.
func TestSpendPostgresDown(t *testing.T) {
	db, err := sql.Open("postgres", "postgres://nobody@127.0.0.1:1/none?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	cache := modelgwValkey(t)
	var logs bytes.Buffer
	ledger := newLedger(t, db, cache, nil, slog.NewTextHandler(&logs, nil))
	tenant, ctx := newTenant(t)
	if _, err := ledger.Reserve(ctx, tenant, 100, 1000); !errors.Is(err, ErrBudgetUnavailable) {
		t.Fatalf("Reserve with Postgres down = %v, want ErrBudgetUnavailable", err)
	}
	for _, key := range []string{BudgetKey(cache.namespace, tenant), BudgetRevisionKey(cache.namespace, tenant)} {
		if v, ok := cacheGet(t, cache, key); ok {
			t.Fatalf("%s cached %q with Postgres down", key, v)
		}
	}
	var failed []string
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		if strings.Contains(line, "modelgw.budget_ledger_failed") {
			failed = append(failed, line)
		}
	}
	if len(failed) != 2 {
		t.Fatalf("modelgw.budget_ledger_failed lines = %d, want 2 (one per attempt): %q", len(failed), logs.String())
	}
	for _, line := range failed {
		if !strings.Contains(line, "op=begin") || !strings.Contains(line, "sqlstate=none") {
			t.Fatalf("log line %q: want op=begin and sqlstate=none", line)
		}
	}
	if strings.Contains(logs.String(), tenant) {
		t.Fatal("the ledger failure log holds the tenant id")
	}
	if _, err := cache.storeBalance(context.Background(), tenant, Balance{700, 3}); err != nil {
		t.Fatal(err)
	}
	if spent, err := ledger.Spent(ctx, tenant); err != nil || spent != 700 {
		t.Fatalf("Spent from the cache with Postgres down = %d, %v; want 700", spent, err)
	}
	if _, err := ledger.Reserve(ctx, tenant, 100, 1000); !errors.Is(err, ErrBudgetUnavailable) {
		t.Fatalf("Reserve with Postgres down and a warm cache = %v, want ErrBudgetUnavailable", err)
	}
}
