package runtime

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// PostgresLeaseStore holds supervision leases in agent_runs (governance migration 0037) through the
// tenancy_app role. Claim and Renew run in a tenant-bound transaction, so RLS is the isolation
// boundary; Expired reads the install-wide list through the narrow SECURITY DEFINER function
// agent_run_leases_expired, which returns tenant and run ids only.
type PostgresLeaseStore struct {
	db *sql.DB
}

func NewPostgresLeaseStore(db *sql.DB) *PostgresLeaseStore {
	return &PostgresLeaseStore{db: db}
}

var _ LeaseStore = (*PostgresLeaseStore)(nil)

const (
	leaseClaim = `UPDATE agent_runs SET supervisor_id = $2, lease_epoch = lease_epoch + 1,
		lease_expires_at = now() + make_interval(secs => $3::double precision)
		WHERE id = $1 AND ended_at IS NULL AND NOT attached AND (supervisor_id IS NULL OR lease_expires_at < now())
		RETURNING lease_epoch`
	leaseRenew = `UPDATE agent_runs SET lease_expires_at = now() + make_interval(secs => $4::double precision)
		WHERE id = $1 AND supervisor_id = $2 AND lease_epoch = $3 AND ended_at IS NULL
		RETURNING ` + runColumns
	leaseExpired = `SELECT tenant_id, agent_run_id FROM agent_run_leases_expired($1)`
)

func (s *PostgresLeaseStore) begin(ctx context.Context) (*sql.Tx, error) {
	if _, ok := tenancy.FromContext(ctx); !ok {
		return nil, ErrUnauthenticated
	}
	if s == nil || s.db == nil {
		return nil, ErrUnavailable
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	if err = tenancy.BindTx(ctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, ErrUnavailable
	}
	return tx, nil
}

// Claim takes the lease of a live (running or taint_lost), non-attached run of the caller's tenant
// (LeaseStore).
func (s *PostgresLeaseStore) Claim(ctx context.Context, id types.AgentRunID, supervisor string, ttl time.Duration) (int64, error) {
	if !types.Valid(id) || !supervisorShape.MatchString(supervisor) || ttl <= 0 {
		return 0, ErrInvalid
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var epoch int64
	err = tx.QueryRowContext(ctx, leaseClaim, string(id), supervisor, ttl.Seconds()).Scan(&epoch)
	if errors.Is(err, sql.ErrNoRows) {
		// Not claimed: the run is invisible to this tenant (ErrNotFound), or it ended, is attached,
		// or another supervisor holds a live lease.
		if _, err = scanRun(tx.QueryRowContext(ctx, runSelect+` WHERE id = $1`, string(id))); err != nil {
			return 0, err
		}
		return 0, ErrPrecondition
	}
	if err != nil {
		return 0, ErrUnavailable
	}
	return epoch, commit(tx)
}

// Renew extends the lease supervisor holds at epoch on a run of the caller's tenant (LeaseStore).
func (s *PostgresLeaseStore) Renew(ctx context.Context, id types.AgentRunID, supervisor string, epoch int64, ttl time.Duration) (AgentRun, error) {
	if !types.Valid(id) || !supervisorShape.MatchString(supervisor) || epoch < 1 || ttl <= 0 {
		return AgentRun{}, ErrInvalid
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return AgentRun{}, err
	}
	defer tx.Rollback()
	run, err := scanRun(tx.QueryRowContext(ctx, leaseRenew, string(id), supervisor, epoch, ttl.Seconds()))
	if errors.Is(err, ErrNotFound) {
		// Not renewed: the run ended, another supervisor or epoch holds it, or it is invisible.
		if run, err = scanRun(tx.QueryRowContext(ctx, runSelect+` WHERE id = $1`, string(id))); err != nil {
			return AgentRun{}, err
		}
		if Live(run.State) {
			return AgentRun{}, ErrLeaseLost
		}
	} else if err != nil {
		return AgentRun{}, err
	}
	return run, commit(tx)
}

// Expired lists runs of every tenant whose lease expired (LeaseStore). It needs no tenant: the
// function returns ids only.
func (s *PostgresLeaseStore) Expired(ctx context.Context, limit int) ([]ExpiredRun, error) {
	if limit < 1 || limit > maxReclaimBatch {
		return nil, ErrInvalid
	}
	if s == nil || s.db == nil {
		return nil, ErrUnavailable
	}
	rows, err := s.db.QueryContext(ctx, leaseExpired, limit)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	var expired []ExpiredRun
	for rows.Next() {
		var e ExpiredRun
		if err = rows.Scan(&e.TenantID, &e.RunID); err != nil {
			return nil, ErrUnavailable
		}
		if !types.Valid(e.TenantID) || !types.Valid(e.RunID) {
			continue // not a platform id: never reclaimed
		}
		expired = append(expired, e)
	}
	if err = rows.Err(); err != nil {
		return nil, ErrUnavailable
	}
	return expired, nil
}
