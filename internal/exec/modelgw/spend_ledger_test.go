package modelgw

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/prometheus/client_golang/prometheus"
)

// The LedgerBudget unit tests. Two fakes share one journal: the store stands for Postgres (the source of
// truth) and the cache for Valkey (the write-through cache).

type fakeSpendResult struct {
	balance Balance
	err     error
}

type fakeJournal struct {
	mu      sync.Mutex
	entries []string
}

func (j *fakeJournal) add(s string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.entries = append(j.entries, s)
}

func (j *fakeJournal) list() []string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return append([]string(nil), j.entries...)
}

// fakeSpendStore answers from a queue per method (the last result repeats; an empty queue is a zero balance). It
// records every entry and the context's error at the call, and answers ErrBudgetUnavailable on a done context.
type fakeSpendStore struct {
	mu           sync.Mutex
	journal      *fakeJournal
	debitQueue   []fakeSpendResult
	balanceQueue []fakeSpendResult
	debits       []spendEntry
	debitCtxErrs []error
	balanceCalls int
}

func next(queue *[]fakeSpendResult) fakeSpendResult {
	if len(*queue) == 0 {
		return fakeSpendResult{}
	}
	r := (*queue)[0]
	if len(*queue) > 1 {
		*queue = (*queue)[1:]
	}
	return r
}

func (s *fakeSpendStore) Debit(ctx context.Context, _ string, e spendEntry) (Balance, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.journal.add("store:debit")
	s.debits = append(s.debits, e)
	s.debitCtxErrs = append(s.debitCtxErrs, ctx.Err())
	if ctx.Err() != nil {
		return Balance{}, ErrBudgetUnavailable
	}
	r := next(&s.debitQueue)
	return r.balance, r.err
}

func (s *fakeSpendStore) Balance(ctx context.Context, _ string) (Balance, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.journal.add("store:balance")
	s.balanceCalls++
	if ctx.Err() != nil {
		return Balance{}, ErrBudgetUnavailable
	}
	r := next(&s.balanceQueue)
	return r.balance, r.err
}

func (s *fakeSpendStore) calls() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.debits), s.balanceCalls
}

// fakeSpendCache has a programmable value and errors. In blocking mode storeBalance waits until its context is done.
type fakeSpendCache struct {
	mu       sync.Mutex
	journal  *fakeJournal
	value    int64
	hit      bool
	readErr  error
	storeErr error
	stale    bool
	block    bool
	stores   []Balance
	reads    int
}

func (c *fakeSpendCache) storeBalance(ctx context.Context, _ string, b Balance) (bool, error) {
	c.journal.add("cache:store")
	c.mu.Lock()
	block := c.block
	c.mu.Unlock()
	if block {
		<-ctx.Done()
		return false, ctx.Err()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.storeErr != nil {
		return false, c.storeErr
	}
	c.stores = append(c.stores, b)
	return !c.stale, nil
}

func (c *fakeSpendCache) cachedSpent(context.Context, string) (int64, bool, error) {
	c.journal.add("cache:read")
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reads++
	if c.readErr != nil {
		return 0, false, c.readErr
	}
	return c.value, c.hit, nil
}

func (c *fakeSpendCache) stored() []Balance {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]Balance(nil), c.stores...)
}

type ledgerCase struct {
	ledger  *LedgerBudget
	store   *fakeSpendStore
	cache   *fakeSpendCache
	journal *fakeJournal
	reg     *prometheus.Registry
	logs    *bytes.Buffer
	ids     int
}

func newLedgerCase(t *testing.T) *ledgerCase {
	t.Helper()
	reg := prometheus.NewRegistry()
	m, err := newLedgerMetrics(reg)
	if err != nil {
		t.Fatal(err)
	}
	journal := &fakeJournal{}
	c := &ledgerCase{store: &fakeSpendStore{journal: journal}, cache: &fakeSpendCache{journal: journal}, journal: journal,
		reg: reg, logs: &bytes.Buffer{}}
	c.ledger = &LedgerBudget{store: c.store, cache: c.cache, logger: slog.New(slog.NewTextHandler(c.logs, nil)), metrics: m,
		newID: func() (string, error) {
			c.ids++
			return "01999999-2000-7000-8000-0000000001" + string(rune('a'+c.ids%26)) + "0", nil
		}}
	return c
}

func tenantCtx(t *testing.T, tenantID string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenantID)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

// series reads every series of one counter family as "label1/label2" -> value.
func series(t *testing.T, reg *prometheus.Registry, name string) map[string]float64 {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for _, f := range families {
		if f.GetName() != name {
			continue
		}
		for _, m := range f.GetMetric() {
			labels := make([]string, 0, 2)
			for _, l := range m.GetLabel() {
				labels = append(labels, l.GetValue())
			}
			out[strings.Join(labels, "/")] = m.GetCounter().GetValue()
		}
	}
	return out
}

// TestSpendBudgetWriteOrder (B1): Postgres commits first, then the committed balance is written to the cache.
func TestSpendBudgetWriteOrder(t *testing.T) {
	c := newLedgerCase(t)
	ctx := tenantCtx(t, tenantA)
	c.store.debitQueue = []fakeSpendResult{{balance: Balance{Micros: 600, Revision: 1}}, {balance: Balance{Micros: 550, Revision: 2}}}
	total, err := c.ledger.Reserve(ctx, tenantA, 600, 1000)
	if err != nil || total != 600 {
		t.Fatalf("Reserve = %d, %v; want 600, nil", total, err)
	}
	if err := c.ledger.Adjust(ctx, tenantA, -50); err != nil {
		t.Fatalf("Adjust = %v", err)
	}
	if got, want := c.journal.list(), []string{"store:debit", "cache:store", "store:debit", "cache:store"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("journal = %v, want %v", got, want)
	}
	if got, want := c.cache.stored(), []Balance{{600, 1}, {550, 2}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("cached = %v, want %v", got, want)
	}
	if e := c.store.debits[0]; e.kind != entryReserve || e.micros != 600 || e.limit != 1000 {
		t.Fatalf("reserve entry = %+v", e)
	}
	if e := c.store.debits[1]; e.kind != entryAdjust || e.micros != -50 || e.limit != 0 {
		t.Fatalf("adjust entry = %+v", e)
	}
	if got := series(t, c.reg, "modelgw_budget_ledger_writes_total"); got["reserve/ok"] != 1 || got["adjust/ok"] != 1 {
		t.Fatalf("ledger writes = %v", got)
	}
	if got := series(t, c.reg, "modelgw_budget_cache_total"); got["write/ok"] != 2 {
		t.Fatalf("cache = %v", got)
	}
}

// TestSpendBudgetRetryReusesEntry (B2, B4): an unavailable store is retried once with the same entry.
func TestSpendBudgetRetryReusesEntry(t *testing.T) {
	c := newLedgerCase(t)
	c.store.debitQueue = []fakeSpendResult{{err: ErrBudgetUnavailable}, {balance: Balance{Micros: 100, Revision: 1}}}
	total, err := c.ledger.Reserve(tenantCtx(t, tenantA), tenantA, 100, 1000)
	if err != nil || total != 100 {
		t.Fatalf("Reserve = %d, %v; want 100, nil", total, err)
	}
	if len(c.store.debits) != 2 {
		t.Fatalf("Debit calls = %d, want 2", len(c.store.debits))
	}
	if c.store.debits[0] != c.store.debits[1] {
		t.Fatalf("retry entry %+v differs from first %+v", c.store.debits[1], c.store.debits[0])
	}
	if c.ids != 1 {
		t.Fatalf("entry ids minted = %d, want 1", c.ids)
	}
	if got := c.cache.stored(); len(got) != 1 {
		t.Fatalf("cache writes = %v, want 1", got)
	}
}

// TestSpendBudgetRefusalNotRetried (B3): a refusal and a foreign tenant from the store are final.
func TestSpendBudgetRefusalNotRetried(t *testing.T) {
	for _, final := range []error{ErrBudgetExceeded, ErrNotFound} {
		c := newLedgerCase(t)
		c.store.debitQueue = []fakeSpendResult{{err: final}, {balance: Balance{Micros: 1, Revision: 1}}}
		if _, err := c.ledger.Reserve(tenantCtx(t, tenantA), tenantA, 100, 1000); !errors.Is(err, final) {
			t.Fatalf("Reserve = %v, want %v", err, final)
		}
		if len(c.store.debits) != 1 {
			t.Fatalf("%v: Debit calls = %d, want 1", final, len(c.store.debits))
		}
		if got := c.cache.stored(); len(got) != 0 {
			t.Fatalf("%v: cached %v", final, got)
		}
	}
}

// TestSpendBudgetFailsClosed (B9, B11): with the store unavailable nothing is reserved and Spent is not zero.
func TestSpendBudgetFailsClosed(t *testing.T) {
	c := newLedgerCase(t)
	ctx := tenantCtx(t, tenantA)
	c.store.debitQueue = []fakeSpendResult{{err: ErrBudgetUnavailable}}
	c.store.balanceQueue = []fakeSpendResult{{err: ErrBudgetUnavailable}}
	if _, err := c.ledger.Reserve(ctx, tenantA, 100, 1000); !errors.Is(err, ErrBudgetUnavailable) {
		t.Fatalf("Reserve = %v, want ErrBudgetUnavailable", err)
	}
	if len(c.store.debits) != 2 {
		t.Fatalf("Debit calls = %d, want 2", len(c.store.debits))
	}
	if got := c.cache.stored(); len(got) != 0 {
		t.Fatalf("cached %v with the store down", got)
	}
	if _, err := c.ledger.Spent(ctx, tenantA); !errors.Is(err, ErrBudgetUnavailable) {
		t.Fatalf("Spent on a miss = %v, want ErrBudgetUnavailable", err)
	}
	c.cache.readErr = errors.New("valkey down")
	if _, err := c.ledger.Spent(ctx, tenantA); !errors.Is(err, ErrBudgetUnavailable) {
		t.Fatalf("Spent on a cache error = %v, want ErrBudgetUnavailable", err)
	}
	if got := series(t, c.reg, "modelgw_budget_ledger_writes_total"); got["reserve/failed"] != 1 {
		t.Fatalf("ledger writes = %v", got)
	}
}

// TestSpendBudgetCacheFailureTolerated (B5, B15): a failing or silent cache never fails or stalls a debit.
func TestSpendBudgetCacheFailureTolerated(t *testing.T) {
	c := newLedgerCase(t)
	c.store.debitQueue = []fakeSpendResult{{balance: Balance{Micros: 700, Revision: 2}}}
	c.cache.storeErr = errors.New("valkey down")
	total, err := c.ledger.Reserve(tenantCtx(t, tenantA), tenantA, 100, 1000)
	if err != nil || total != 700 {
		t.Fatalf("Reserve with a failing cache = %d, %v; want 700, nil", total, err)
	}
	if got := series(t, c.reg, "modelgw_budget_cache_total"); got["write/failed"] != 1 {
		t.Fatalf("cache = %v", got)
	}
	logs := c.logs.String()
	if !strings.Contains(logs, "modelgw.budget_cache_failed") || strings.Contains(logs, tenantA) {
		t.Fatalf("log = %q: want modelgw.budget_cache_failed without the tenant id", logs)
	}

	blocking := newLedgerCase(t)
	blocking.store.debitQueue = []fakeSpendResult{{balance: Balance{Micros: 800, Revision: 3}}}
	blocking.cache.block = true
	type result struct {
		total int64
		err   error
	}
	done := make(chan result, 1)
	ctx := tenantCtx(t, tenantA)
	go func() {
		total, err := blocking.ledger.Reserve(ctx, tenantA, 100, 1000)
		done <- result{total, err}
	}()
	select {
	case r := <-done:
		if r.err != nil || r.total != 800 {
			t.Fatalf("Reserve with a silent cache = %d, %v; want 800, nil", r.total, r.err)
		}
	case <-time.After(time.Second):
		t.Fatal("Reserve did not return within 1s with a cache that does not answer")
	}
}

// TestSpendBudgetReadThrough (B7, B8): Spent serves a hit, and on a miss or a cache error reads the ledger and writes
// it back.
func TestSpendBudgetReadThrough(t *testing.T) {
	c := newLedgerCase(t)
	ctx := tenantCtx(t, tenantA)
	c.cache.value, c.cache.hit = 42, true
	if got, err := c.ledger.Spent(ctx, tenantA); err != nil || got != 42 {
		t.Fatalf("Spent on a hit = %d, %v", got, err)
	}
	if _, balances := c.store.calls(); balances != 0 {
		t.Fatalf("Balance calls on a hit = %d", balances)
	}

	c.cache.value, c.cache.hit = 0, false
	c.store.balanceQueue = []fakeSpendResult{{balance: Balance{Micros: 300, Revision: 3}}}
	if got, err := c.ledger.Spent(ctx, tenantA); err != nil || got != 300 {
		t.Fatalf("Spent on a miss = %d, %v; want 300 from the ledger", got, err)
	}
	if _, balances := c.store.calls(); balances != 1 {
		t.Fatalf("Balance calls on a miss = %d, want 1", balances)
	}
	if got, want := c.cache.stored(), []Balance{{300, 3}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("cached after a miss = %v, want %v", got, want)
	}

	c.cache.readErr = errors.New("valkey down")
	if got, err := c.ledger.Spent(ctx, tenantA); err != nil || got != 300 {
		t.Fatalf("Spent on a cache error = %d, %v; want 300", got, err)
	}
	c.cache.readErr = nil

	c.store.balanceQueue = []fakeSpendResult{{balance: Balance{}}}
	if got, err := c.ledger.Spent(ctx, tenantA); err != nil || got != 0 {
		t.Fatalf("Spent of a fresh tenant = %d, %v", got, err)
	}
	if got := c.cache.stored(); len(got) != 2 {
		t.Fatalf("cached = %v: revision 0 must not be cached", got)
	}
	if got := series(t, c.reg, "modelgw_budget_cache_total"); got["read/hit"] != 1 || got["read/miss"] != 2 || got["read/failed"] != 1 {
		t.Fatalf("cache reads = %v", got)
	}
}

// TestSpendBudgetAdjustOutlivesCaller (B6): a settlement or release is written after the caller has gone.
func TestSpendBudgetAdjustOutlivesCaller(t *testing.T) {
	c := newLedgerCase(t)
	ctx, cancel := context.WithCancel(tenantCtx(t, tenantA))
	cancel()
	c.store.debitQueue = []fakeSpendResult{{balance: Balance{Micros: 95, Revision: 2}}}
	if err := c.ledger.Adjust(ctx, tenantA, -5); err != nil {
		t.Fatalf("Adjust with a cancelled context = %v", err)
	}
	if len(c.store.debits) != 1 || c.store.debitCtxErrs[0] != nil {
		t.Fatalf("Adjust reached the store %d times, context errors %v", len(c.store.debits), c.store.debitCtxErrs)
	}
	if _, err := c.ledger.Reserve(ctx, tenantA, 100, 1000); !errors.Is(err, ErrBudgetUnavailable) {
		t.Fatalf("Reserve with a cancelled context = %v, want ErrBudgetUnavailable", err)
	}
	if len(c.store.debits) != 2 {
		t.Fatalf("Reserve with a cancelled context made %d calls, want 1", len(c.store.debits)-1)
	}
}

// TestSpendBudgetInputChecks (B10, B14): bad input, a foreign tenant and a missing scope never reach the store or the
// cache.
func TestSpendBudgetInputChecks(t *testing.T) {
	c := newLedgerCase(t)
	c.cache.value, c.cache.hit = 42, true // A's spend, served on a hit
	ctxA, ctxB := tenantCtx(t, tenantA), tenantCtx(t, tenantB)
	none := context.Background()
	check := func(name string, err, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Fatalf("%s = %v, want %v", name, err, want)
		}
	}
	for _, ctx := range []context.Context{ctxA, none} {
		_, err := c.ledger.Reserve(ctx, "not-a-tenant", 100, 1000)
		check("Reserve non-canonical", err, ErrNotFound)
		check("Adjust non-canonical", c.ledger.Adjust(ctx, "not-a-tenant", 5), ErrNotFound)
		_, err = c.ledger.Spent(ctx, "not-a-tenant")
		check("Spent non-canonical", err, ErrNotFound)
	}
	_, err := c.ledger.Spent(ctxB, tenantA)
	check("Spent foreign tenant", err, ErrNotFound)
	_, err = c.ledger.Reserve(ctxB, tenantA, 100, 1000)
	check("Reserve foreign tenant", err, ErrNotFound)
	check("Adjust foreign tenant", c.ledger.Adjust(ctxB, tenantA, 5), ErrNotFound)
	_, err = c.ledger.Spent(none, tenantA)
	check("Spent no scope", err, ErrUnauthenticated)
	_, err = c.ledger.Reserve(none, tenantA, 100, 1000)
	check("Reserve no scope", err, ErrUnauthenticated)
	check("Adjust no scope", c.ledger.Adjust(none, tenantA, 5), ErrUnauthenticated)
	_, err = c.ledger.Reserve(ctxA, tenantA, 0, 1000)
	check("Reserve micros 0", err, ErrInvalidRequest)
	_, err = c.ledger.Reserve(ctxA, tenantA, 100, 0)
	check("Reserve limit 0", err, ErrBudgetExceeded)
	check("Adjust 0", c.ledger.Adjust(ctxA, tenantA, 0), nil)
	if got := c.journal.list(); len(got) != 0 {
		t.Fatalf("store or cache called: %v", got)
	}

	db, err := sql.Open("postgres", "postgres://nobody@127.0.0.1:1/none?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cache, err := NewValkeyBudget("127.0.0.1:1", "x", "unit:")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewLedgerBudget(LedgerOptions{Cache: cache}); err == nil {
		t.Fatal("NewLedgerBudget without a database succeeded")
	}
	if _, err := NewLedgerBudget(LedgerOptions{DB: db}); err == nil {
		t.Fatal("NewLedgerBudget without a cache succeeded")
	}
}

// TestSpendBudgetMetricSeries (B12, B13): every spend series exists at 0 from composition.
func TestSpendBudgetMetricSeries(t *testing.T) {
	db, err := sql.Open("postgres", "postgres://nobody@127.0.0.1:1/none?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cache, err := NewValkeyBudget("127.0.0.1:1", "x", "unit:")
	if err != nil {
		t.Fatal(err)
	}
	reg := prometheus.NewRegistry()
	if _, err := NewLedgerBudget(LedgerOptions{DB: db, Cache: cache, Registerer: reg}); err != nil {
		t.Fatal(err)
	}
	want := map[string]float64{}
	for _, k := range LedgerKinds {
		for _, r := range LedgerResults {
			want[k+"/"+r] = 0
		}
	}
	if got := series(t, reg, "modelgw_budget_ledger_writes_total"); len(want) != 6 || !reflect.DeepEqual(got, want) {
		t.Fatalf("ledger write series = %v, want %v", got, want)
	}
	want = map[string]float64{}
	for _, s := range CacheSeries {
		want[s[0]+"/"+s[1]] = 0
	}
	if got := series(t, reg, "modelgw_budget_cache_total"); len(want) != 6 || !reflect.DeepEqual(got, want) {
		t.Fatalf("cache series = %v, want %v", got, want)
	}
}
