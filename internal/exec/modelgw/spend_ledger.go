package modelgw

// The model gateway's durable spend. Postgres model_spend_ledger (shared migration 22) is the source of
// truth: every reservation and every settlement or release is one immutable entry, and the trigger model_spend_apply
// moves the tenant's model_spend_balances row in the same transaction, refusing a reservation that would pass the
// limit under that row's lock. Valkey is a write-through cache of the committed balance (budget.go): it is written
// after the commit, compare-and-set on the balance revision, and read only by Spent. No decision reads the cache.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"github.com/prometheus/client_golang/prometheus"
)

// Ledger entry kinds the gateway writes. A third kind, correction, is written only by the migration owner (an
// operator under change control); the migration's restrictive policy refuses it to tenancy_app.
const (
	entryReserve = "reserve"
	entryAdjust  = "adjust"
)

// sqlStateLimitReached is raised by model_spend_apply (shared migration 22) for a reservation over its limit.
const sqlStateLimitReached = "EHM01"

const (
	// ledgerTimeout bounds one debit (both attempts), a wait on a held balance row included; cacheTimeout bounds one
	// cache write, so a Valkey that does not answer adds at most that to each ledger write.
	ledgerTimeout = 3 * time.Second
	cacheTimeout  = 250 * time.Millisecond
)

const (
	insertBalanceSQL = `INSERT INTO model_spend_balances (tenant_id) VALUES ($1) ON CONFLICT (tenant_id) DO NOTHING`
	insertEntrySQL   = `INSERT INTO model_spend_ledger (tenant_id, id, kind, micros, limit_micros) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (tenant_id, id) DO NOTHING`
	readBalanceSQL   = `SELECT spent_micros, revision FROM model_spend_balances WHERE tenant_id = $1`
	readEntrySQL     = `SELECT kind, micros FROM model_spend_ledger WHERE tenant_id = $1 AND id = $2`
)

// Balance is a tenant's committed spend and the revision of its balance row (one more for every applied entry).
type Balance struct {
	Micros   int64
	Revision int64
}

// spendEntry is one ledger write. id is minted once per logical write and reused by its retry.
type spendEntry struct {
	id     string
	kind   string
	micros int64
	limit  int64 // reserve only
}

// spendStore is the source of truth (postgresSpendLedger in production).
type spendStore interface {
	Debit(ctx context.Context, tenantID string, e spendEntry) (Balance, error)
	Balance(ctx context.Context, tenantID string) (Balance, error)
}

// spendCache is the write-through cache (*ValkeyBudget in production).
type spendCache interface {
	storeBalance(ctx context.Context, tenantID string, b Balance) (bool, error)
	cachedSpent(ctx context.Context, tenantID string) (int64, bool, error)
}

// LedgerOptions configures NewLedgerBudget. DB and Cache are required.
type LedgerOptions struct {
	DB         *sql.DB
	Cache      *ValkeyBudget
	Registerer prometheus.Registerer
	LogHandler slog.Handler
}

// LedgerBudget is the Budget control-api composes: Postgres decides, Valkey caches.
type LedgerBudget struct {
	store   spendStore
	cache   spendCache
	logger  *slog.Logger
	metrics *ledgerMetrics
	newID   func() (string, error)
}

var _ Budget = (*LedgerBudget)(nil)

// NewLedgerBudget builds the ledger budget over the tenancy_app database and the shared-client spend cache.
func NewLedgerBudget(opts LedgerOptions) (*LedgerBudget, error) {
	if opts.DB == nil || opts.Cache == nil {
		return nil, errors.New("modelgw: the spend ledger needs a database and a cache")
	}
	m, err := newLedgerMetrics(opts.Registerer)
	if err != nil {
		return nil, err
	}
	handler := opts.LogHandler
	if handler == nil {
		handler = slog.Default().Handler()
	}
	logger := slog.New(NewRedactingHandler(handler))
	return &LedgerBudget{store: postgresSpendLedger{db: opts.DB, logger: logger}, cache: opts.Cache, logger: logger,
		metrics: m, newID: types.NewUUIDv7}, nil
}

// boundTo refuses a tenant other than the context's scope, before any cache or store call: a context bound to one
// tenant never reads or writes another's spend, even on a cache hit. No scope is ErrUnauthenticated.
func boundTo(ctx context.Context, tenantID string) error {
	bound, ok := tenancy.FromContext(ctx)
	if !ok {
		return ErrUnauthenticated
	}
	if bound.TenantID != tenantID {
		return ErrNotFound
	}
	return nil
}

// Reserve debits micros as one reserve entry, refused with ErrBudgetExceeded (nothing written) when the committed
// spend plus micros would pass limit. It returns the new committed spend.
func (l *LedgerBudget) Reserve(ctx context.Context, tenantID string, micros, limit int64) (int64, error) {
	if !canonicalTenant.MatchString(tenantID) {
		return 0, ErrNotFound
	}
	if err := boundTo(ctx, tenantID); err != nil {
		return 0, err
	}
	if micros <= 0 {
		return 0, fmt.Errorf("%w: reservation must be positive", ErrInvalidRequest)
	}
	if limit <= 0 {
		return 0, ErrBudgetExceeded
	}
	balance, err := l.debit(ctx, tenantID, entryReserve, micros, limit)
	if err != nil {
		return 0, err
	}
	return balance.Micros, nil
}

// Adjust writes one adjust entry (a settlement or a release). It is never refused for the limit. The provider has
// already answered, or failed, so the entry is written even when the caller has gone.
func (l *LedgerBudget) Adjust(ctx context.Context, tenantID string, delta int64) error {
	if !canonicalTenant.MatchString(tenantID) {
		return ErrNotFound
	}
	if err := boundTo(ctx, tenantID); err != nil {
		return err
	}
	if delta == 0 {
		return nil
	}
	_, err := l.debit(context.WithoutCancel(ctx), tenantID, entryAdjust, delta, 0)
	return err
}

// Spent reads the cache and falls back to the ledger on a miss or a cache failure, writing the ledger's balance back
// (the rebuild after a Valkey loss).
func (l *LedgerBudget) Spent(ctx context.Context, tenantID string) (int64, error) {
	if !canonicalTenant.MatchString(tenantID) {
		return 0, ErrNotFound
	}
	if err := boundTo(ctx, tenantID); err != nil {
		return 0, err
	}
	micros, ok, err := l.cache.cachedSpent(ctx, tenantID)
	switch {
	case err == nil && ok:
		l.metrics.countCache("read", "hit")
		return micros, nil
	case err == nil:
		l.metrics.countCache("read", "miss")
	default:
		l.metrics.countCache("read", "failed")
	}
	stored, err := l.store.Balance(ctx, tenantID)
	if err != nil {
		return 0, ErrBudgetUnavailable // the ledger did not answer
	}
	if stored.Revision > 0 {
		l.cacheWrite(ctx, tenantID, stored)
	}
	return stored.Micros, nil
}

// debit writes one entry to Postgres, then caches the committed balance. The entry id is minted once and the single
// retry reuses it, so a commit whose reply was lost is recognised as applied and never debits twice. Only an
// unavailable store is retried: a refusal, a foreign tenant and a missing scope are final.
func (l *LedgerBudget) debit(ctx context.Context, tenantID, kind string, micros, limit int64) (Balance, error) {
	id, err := l.newID()
	if err != nil {
		l.metrics.countLedger(kind, ledgerFailed)
		return Balance{}, ErrBudgetUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, ledgerTimeout)
	defer cancel()
	entry := spendEntry{id: id, kind: kind, micros: micros, limit: limit}
	balance, err := l.store.Debit(ctx, tenantID, entry)
	if errors.Is(err, ErrBudgetUnavailable) && ctx.Err() == nil {
		balance, err = l.store.Debit(ctx, tenantID, entry) // the same entry id: a lost commit reply is not applied twice
	}
	l.metrics.countLedger(kind, ledgerResult(err))
	if err != nil {
		return Balance{}, err
	}
	l.cacheWrite(ctx, tenantID, balance)
	return balance, nil
}

// cacheWrite is the write-through of a committed balance. Valkey is a cache: a failed write is logged and counted
// and never fails the debit; the next write or read repairs the key. It reports whether the cache answered.
func (l *LedgerBudget) cacheWrite(ctx context.Context, tenantID string, b Balance) bool {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cacheTimeout)
	defer cancel()
	stored, err := l.cache.storeBalance(cctx, tenantID, b)
	switch {
	case err != nil:
		l.metrics.countCache("write", "failed")
		l.logger.WarnContext(ctx, "modelgw.budget_cache_failed", "revision", b.Revision)
		return false
	case !stored:
		l.metrics.countCache("write", "stale")
	default:
		l.metrics.countCache("write", "ok")
	}
	return true
}

// postgresSpendLedger is the ledger over tenancy_app, bound to the context's tenant under FORCE RLS. A nil logger
// (the store's own tests) logs nothing.
type postgresSpendLedger struct {
	db     *sql.DB
	logger *slog.Logger
}

// fail logs why a ledger operation failed and returns ErrBudgetUnavailable. The line carries the operation and the
// SQLSTATE only: no tenant id, no amount and no driver error text (a pq message can quote a key).
func (p postgresSpendLedger) fail(ctx context.Context, op string, err error) error {
	state := "none"
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		state = string(pqErr.Code)
	}
	if p.logger != nil {
		p.logger.WarnContext(ctx, "modelgw.budget_ledger_failed", "op", op, "sqlstate", state)
	}
	return ErrBudgetUnavailable
}

func (p postgresSpendLedger) begin(ctx context.Context, tenantID string, readOnly bool) (*sql.Tx, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return nil, ErrUnauthenticated
	}
	if scope.TenantID != tenantID {
		return nil, ErrNotFound
	}
	if p.db == nil {
		return nil, p.fail(ctx, "begin", nil)
	}
	tx, err := p.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: readOnly})
	if err != nil {
		return nil, p.fail(ctx, "begin", err)
	}
	if err = tenancy.BindTx(ctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, p.fail(ctx, "bind", err)
	}
	return tx, nil
}

// Debit creates the tenant's balance row when missing, inserts the entry (the trigger applies it under the row lock
// and refuses a reservation over its limit with EHM01) and reads the committed balance. An entry already present
// with the same kind and amount is a replay: it is not applied again.
func (p postgresSpendLedger) Debit(ctx context.Context, tenantID string, e spendEntry) (Balance, error) {
	tx, err := p.begin(ctx, tenantID, false)
	if err != nil {
		return Balance{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err = tx.ExecContext(ctx, insertBalanceSQL, tenantID); err != nil {
		return Balance{}, p.fail(ctx, "balance_row", err)
	}
	var limit sql.NullInt64
	if e.kind == entryReserve {
		limit = sql.NullInt64{Int64: e.limit, Valid: true}
	}
	res, err := tx.ExecContext(ctx, insertEntrySQL, tenantID, e.id, e.kind, e.micros, limit)
	if err != nil {
		var pqErr *pq.Error
		if errors.As(err, &pqErr) && string(pqErr.Code) == sqlStateLimitReached {
			return Balance{}, ErrBudgetExceeded
		}
		return Balance{}, p.fail(ctx, "entry", err)
	}
	inserted, err := res.RowsAffected()
	if err != nil {
		return Balance{}, p.fail(ctx, "entry", err)
	}
	if inserted == 0 && !p.replayed(ctx, tx, tenantID, e) {
		return Balance{}, p.fail(ctx, "replay", nil)
	}
	var b Balance
	if err = tx.QueryRowContext(ctx, readBalanceSQL, tenantID).Scan(&b.Micros, &b.Revision); err != nil {
		return Balance{}, p.fail(ctx, "read", err)
	}
	if err = tx.Commit(); err != nil {
		return Balance{}, p.fail(ctx, "commit", err)
	}
	return b, nil
}

// replayed reports whether the entry is already in the ledger with the same kind and amount.
func (p postgresSpendLedger) replayed(ctx context.Context, tx *sql.Tx, tenantID string, e spendEntry) bool {
	var kind string
	var micros int64
	err := tx.QueryRowContext(ctx, readEntrySQL, tenantID, e.id).Scan(&kind, &micros)
	return err == nil && kind == e.kind && micros == e.micros
}

// Balance reads the committed balance; a tenant that never spent is zero at revision 0.
func (p postgresSpendLedger) Balance(ctx context.Context, tenantID string) (Balance, error) {
	tx, err := p.begin(ctx, tenantID, true)
	if err != nil {
		return Balance{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var b Balance
	err = tx.QueryRowContext(ctx, readBalanceSQL, tenantID).Scan(&b.Micros, &b.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		return Balance{}, nil
	}
	if err != nil {
		return Balance{}, p.fail(ctx, "read", err)
	}
	return b, nil
}

const (
	ledgerOK       = "ok"
	ledgerExceeded = "exceeded"
	ledgerFailed   = "failed"
)

// LedgerKinds, LedgerResults and CacheSeries are the fixed label sets of the spend metrics (tenant-free).
var (
	LedgerKinds   = []string{entryReserve, entryAdjust}
	LedgerResults = []string{ledgerOK, ledgerExceeded, ledgerFailed}
	CacheSeries   = [][2]string{{"write", "ok"}, {"write", "stale"}, {"write", "failed"}, {"read", "hit"}, {"read", "miss"}, {"read", "failed"}}
)

func ledgerResult(err error) string {
	switch {
	case err == nil:
		return ledgerOK
	case errors.Is(err, ErrBudgetExceeded):
		return ledgerExceeded
	default:
		return ledgerFailed
	}
}

type ledgerMetrics struct {
	writes *prometheus.CounterVec
	cache  *prometheus.CounterVec
}

// newLedgerMetrics registers modelgw_budget_ledger_writes_total{kind,result} and modelgw_budget_cache_total{op,result},
// every series at 0. A nil registerer disables them.
func newLedgerMetrics(reg prometheus.Registerer) (*ledgerMetrics, error) {
	if reg == nil {
		return nil, nil
	}
	m := &ledgerMetrics{
		writes: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "modelgw_budget_ledger_writes_total",
			Help: "Model spend ledger writes by kind and result."}, []string{"kind", "result"}),
		cache: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "modelgw_budget_cache_total",
			Help: "Model spend cache operations by op and result."}, []string{"op", "result"}),
	}
	for _, kind := range LedgerKinds {
		for _, result := range LedgerResults {
			m.writes.WithLabelValues(kind, result)
		}
	}
	for _, s := range CacheSeries {
		m.cache.WithLabelValues(s[0], s[1])
	}
	for _, c := range []prometheus.Collector{m.writes, m.cache} {
		if err := reg.Register(c); err != nil {
			return nil, fmt.Errorf("modelgw: register spend metrics: %w", err)
		}
	}
	return m, nil
}

func (m *ledgerMetrics) countLedger(k, r string) {
	if m == nil {
		return
	}
	m.writes.WithLabelValues(k, r).Inc()
}

func (m *ledgerMetrics) countCache(op, r string) {
	if m == nil {
		return
	}
	m.cache.WithLabelValues(op, r).Inc()
}
