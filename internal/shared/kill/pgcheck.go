package kill

import (
	"context"
	"database/sql"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// DefaultReadTimeout bounds a PostgresChecker read whose Timeout is zero: from BeginTx
// through the last row. A read that cannot get a pooled connection or an answer in time is
// ErrUnavailable (503 at the point), never a wait without end.
const DefaultReadTimeout = 2 * time.Second

// PostgresChecker is control-api's Checker. It decides a subject against the live
// kill_records of the subject's tenant (shared migration 0008), the source of truth the publisher signs
// snapshots from, read in a read-only transaction of its own, bound to the tenant ctx
// carries, under tenant RLS. A kill is seen as soon as its engage commits and stops denying as soon as
// its re-enable commits: there is no snapshot TTL. It is for the points control-api serves (the model
// gateway, PeerCall creation, the runtime); the run start reads on its own transaction (TxChecker), and
// the gateways keep the signed snapshot (*Poller), which needs no Postgres. It reads the tenant's lifecycle
// entry with the kills (lifecycle.go), without a lock. It keeps no state, counts nothing and logs
// nothing.
type PostgresChecker struct {
	DB *sql.DB
	// Now is the clock a kill's expiry is judged by; nil is time.Now.
	Now func() time.Time
	// Timeout bounds the read, from BeginTx through the last row; zero is DefaultReadTimeout.
	Timeout time.Duration
}

var _ Checker = PostgresChecker{}

// TxChecker decides a subject on a transaction its owner opened and bound to the tenant ctx carries
//: the run start's own transaction, so a start reads its kills on the connection it already
// holds and never waits for a second one from the pool. It neither begins nor binds the transaction. It reads
// the tenant's lifecycle entry with the tenant row FOR SHARE, so no start commits after a suspend
// commits; the owner's transaction must therefore be read-write.
type TxChecker struct {
	Tx *sql.Tx
	// Now is the clock a kill's expiry is judged by; nil is time.Now.
	Now func() time.Time
}

var _ Checker = TxChecker{}

// liveRecords selects the tenant's kills that are neither re-enabled nor expired at $2. RLS binds the
// rows to the transaction's tenant; the query names the tenant too.
const liveRecords = "SELECT " + recordColumns + " FROM kill_records WHERE tenant_id = $1::uuid AND reenabled_at IS NULL " +
	"AND (expires_at IS NULL OR expires_at > $2) ORDER BY id"

// Check implements Checker. It decides only from the kills of subject.TenantID and returns
// ErrUnavailable, never a Decision, when there is no database, ctx binds no tenant or another one than
// the subject's, or the kills cannot be read within the timeout.
func (c PostgresChecker) Check(ctx context.Context, subject Subject) (Decision, error) {
	scope, ok := tenancy.FromContext(ctx)
	if c.DB == nil || !ok || subject.TenantID == "" || scope.TenantID != subject.TenantID {
		return Decision{}, ErrUnavailable
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = DefaultReadTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tx, err := c.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return Decision{}, ErrUnavailable
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return Decision{}, ErrUnavailable
	}
	return decideOn(ctx, tx, subject, c.Now, false)
}

// Check implements Checker on the owner's transaction. It returns ErrUnavailable, never a Decision,
// when there is no transaction, ctx binds no tenant or another one than the subject's, or the kills
// cannot be read.
func (c TxChecker) Check(ctx context.Context, subject Subject) (Decision, error) {
	scope, ok := tenancy.FromContext(ctx)
	if c.Tx == nil || !ok || subject.TenantID == "" || scope.TenantID != subject.TenantID {
		return Decision{}, ErrUnavailable
	}
	return decideOn(ctx, c.Tx, subject, c.Now, true)
}

// decideOn reads the tenant's lifecycle entry (lock: the tenant row FOR SHARE, so a concurrent
// suspend waits for tx) and its live kills on tx, and evaluates subject against them at clock's now (nil:
// time.Now). Any read or scan failure is ErrUnavailable.
func decideOn(ctx context.Context, tx *sql.Tx, subject Subject, clock func() time.Time, lock bool) (Decision, error) {
	now := time.Now
	if clock != nil {
		now = clock
	}
	at := now().UTC()
	lifecycle, err := lifecycleEntries(ctx, tx, subject.TenantID, lock)
	if err != nil {
		return Decision{}, ErrUnavailable
	}
	rows, err := tx.QueryContext(ctx, liveRecords, subject.TenantID, at)
	if err != nil {
		return Decision{}, ErrUnavailable
	}
	defer rows.Close()
	records := []KillRecord{}
	for rows.Next() {
		r, err := scanRecord(rows.Scan)
		if err != nil {
			return Decision{}, ErrUnavailable
		}
		records = append(records, r)
	}
	if rows.Err() != nil {
		return Decision{}, ErrUnavailable
	}
	return Evaluate(KillSnapshotV1{TenantID: subject.TenantID, Entries: append(records, lifecycle...)}, subject, at), nil
}
