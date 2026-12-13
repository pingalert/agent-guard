package kafka

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// Reasons are the closed vocabulary of the ledger's reason column. No broker text, address,
// credential or payload is ever stored.
const (
	ReasonBrokerUnavailable = "broker_unavailable"
	ReasonOutboxRowMissing  = "outbox_row_missing"
	ReasonInvalidEvent      = "invalid_event"
	ReasonRecordTooLarge    = "record_too_large"
)

// ErrLedgerUnavailable is any failure to read or record a delivery decision.
var ErrLedgerUnavailable = errors.New("kafka: delivery ledger unavailable")

// Ledger is the per-sink delivery cursor of one tenant (the tenant is the context's scope).
type Ledger interface {
	// Discover records up to limit committed outbox events that have no delivery row yet
	// as pending and returns how many it added.
	Discover(ctx context.Context, limit int) (int, error)
	// Claim locks one due pending delivery, or returns nil when none is due.
	Claim(ctx context.Context) (*Claim, error)
	// Pending counts the tenant's unsettled deliveries.
	Pending(ctx context.Context) (int, error)
}

type settler interface {
	delivered(ctx context.Context) error
	skip(ctx context.Context, reason string) error
	retry(ctx context.Context, attempts int, delay time.Duration) error
	release()
}

// Claim is one locked pending delivery. Exactly one of Delivered, Skip or Retry records its
// outcome; Release always ends the claim (it is a no-op after a recorded outcome).
type Claim struct {
	OutboxID string
	Attempts int
	Payload  []byte // the committed outbox payload; nil when the outbox row is gone
	Found    bool   // false when the outbox row no longer exists

	s settler
}

func (c *Claim) Delivered(ctx context.Context) error           { return c.s.delivered(ctx) }
func (c *Claim) Skip(ctx context.Context, reason string) error { return c.s.skip(ctx, reason) }
func (c *Claim) Release()                                      { c.s.release() }
func (c *Claim) Retry(ctx context.Context, attempts int, delay time.Duration) error {
	return c.s.retry(ctx, attempts, delay)
}

// SQLLedger is the Postgres ledger (table outbox_sink_deliveries, sink 'kafka'). Every
// statement runs in a transaction bound to the context's tenant, as the application role
// under row-level security, at the default READ COMMITTED isolation: only committed outbox
// rows are visible. outbox_events is read with plain SELECTs and never written or locked.
type SQLLedger struct{ DB *sql.DB }

// begin opens a transaction bound to the context's tenant and returns that tenant. Row-level
// security confines the application role to the tenant; every statement below also names the
// tenant explicitly, so a connection that bypasses RLS by mistake still touches one tenant.
func (l SQLLedger) begin(ctx context.Context) (*sql.Tx, string, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return nil, "", tenancy.ErrTenantContextRequired
	}
	if l.DB == nil {
		return nil, "", ErrLedgerUnavailable
	}
	tx, err := l.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, "", ErrLedgerUnavailable
	}
	if err := tenancy.BindTx(ctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, "", ErrLedgerUnavailable
	}
	return tx, scope.TenantID, nil
}

func (l SQLLedger) Discover(ctx context.Context, limit int) (int, error) {
	if limit < 1 {
		limit = 1
	}
	tx, tenant, err := l.begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	// Every committed outbox event of the tenant is fanned out, whatever the HTTPS
	// publisher's own state for it (published_at, poisoned).
	result, err := tx.ExecContext(ctx, `INSERT INTO outbox_sink_deliveries (tenant_id, sink, outbox_id)
		SELECT o.tenant_id, 'kafka', o.id FROM outbox_events o
		WHERE o.tenant_id = $2::uuid AND NOT EXISTS (SELECT 1 FROM outbox_sink_deliveries d
			WHERE d.tenant_id = o.tenant_id AND d.sink = 'kafka' AND d.outbox_id = o.id)
		ORDER BY o.id LIMIT $1
		ON CONFLICT (tenant_id, sink, outbox_id) DO NOTHING`, limit, tenant)
	if err != nil {
		return 0, ErrLedgerUnavailable
	}
	added, err := result.RowsAffected()
	if err != nil {
		return 0, ErrLedgerUnavailable
	}
	if err := tx.Commit(); err != nil {
		return 0, ErrLedgerUnavailable
	}
	return int(added), nil
}

func (l SQLLedger) Pending(ctx context.Context) (int, error) {
	tx, tenant, err := l.begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM outbox_sink_deliveries WHERE tenant_id = $1::uuid AND sink = 'kafka' AND state = 'pending'", tenant).Scan(&n); err != nil {
		return 0, ErrLedgerUnavailable
	}
	return n, nil
}

func (l SQLLedger) Claim(ctx context.Context) (*Claim, error) {
	tx, tenant, err := l.begin(ctx)
	if err != nil {
		return nil, err
	}
	claim := &Claim{}
	// The row lock is on the pack's own table; a second relay skips the locked row.
	err = tx.QueryRowContext(ctx, `SELECT outbox_id::text, attempts FROM outbox_sink_deliveries
		WHERE tenant_id = $1::uuid AND sink = 'kafka' AND state = 'pending' AND available_at <= now()
		ORDER BY available_at, outbox_id LIMIT 1 FOR UPDATE SKIP LOCKED`, tenant).Scan(&claim.OutboxID, &claim.Attempts)
	if errors.Is(err, sql.ErrNoRows) {
		_ = tx.Rollback()
		return nil, nil
	}
	if err != nil {
		_ = tx.Rollback()
		return nil, ErrLedgerUnavailable
	}
	var payload string
	switch err := tx.QueryRowContext(ctx, "SELECT payload::text FROM outbox_events WHERE id = $1::uuid AND tenant_id = $2::uuid", claim.OutboxID, tenant).Scan(&payload); {
	case errors.Is(err, sql.ErrNoRows):
		// The canonical row is gone (see the spec's retention section): the relay skips it.
	case err != nil:
		_ = tx.Rollback()
		return nil, ErrLedgerUnavailable
	default:
		claim.Payload, claim.Found = []byte(payload), true
	}
	claim.s = &sqlSettler{tx: tx, tenant: tenant, id: claim.OutboxID}
	return claim, nil
}

type sqlSettler struct {
	tx     *sql.Tx
	tenant string
	id     string
	done   bool
}

// settle applies one compare-and-set on the claimed pending row and commits it.
func (s *sqlSettler) settle(ctx context.Context, query string, args ...any) error {
	if s.done {
		return ErrLedgerUnavailable
	}
	s.done = true
	result, err := s.tx.ExecContext(ctx, query, args...)
	if err != nil {
		_ = s.tx.Rollback()
		return ErrLedgerUnavailable
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		_ = s.tx.Rollback()
		return ErrLedgerUnavailable
	}
	if err := s.tx.Commit(); err != nil {
		return ErrLedgerUnavailable
	}
	return nil
}

func (s *sqlSettler) delivered(ctx context.Context) error {
	return s.settle(ctx, `UPDATE outbox_sink_deliveries SET state = 'delivered', settled_at = now(), reason = ''
		WHERE tenant_id = $2::uuid AND sink = 'kafka' AND outbox_id = $1::uuid AND state = 'pending'`, s.id, s.tenant)
}

func (s *sqlSettler) skip(ctx context.Context, reason string) error {
	return s.settle(ctx, `UPDATE outbox_sink_deliveries SET state = 'skipped', settled_at = now(), reason = $2
		WHERE tenant_id = $3::uuid AND sink = 'kafka' AND outbox_id = $1::uuid AND state = 'pending'`, s.id, reason, s.tenant)
}

func (s *sqlSettler) retry(ctx context.Context, attempts int, delay time.Duration) error {
	return s.settle(ctx, `UPDATE outbox_sink_deliveries SET attempts = $2, available_at = now() + make_interval(secs => $3), reason = 'broker_unavailable'
		WHERE tenant_id = $4::uuid AND sink = 'kafka' AND outbox_id = $1::uuid AND state = 'pending'`, s.id, attempts, delay.Seconds(), s.tenant)
}

func (s *sqlSettler) release() {
	if !s.done {
		s.done = true
		_ = s.tx.Rollback()
	}
}
