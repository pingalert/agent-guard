package deprovision

// The cascade store over governance 0033 (principal_deprovision_cascades). Every statement runs
// in a tenant-bound transaction (tenancy.BindTx); FORCE RLS on app.tenant_id is the boundary.

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// sweepMinAge: the sweep leaves a cascade younger than this to its trigger's own run.
const sweepMinAge = 5 * time.Minute

// sweepBatch bounds one sweep run.
const sweepBatch = 50

// ErrInvalidRequest is a malformed cascade row or argument.
var ErrInvalidRequest = errors.New("deprovision: invalid cascade request")

// Request is the cascade row the deprovision transaction records for a user.
type Request struct {
	ID              string
	TenantID        string
	SCIMPrincipalID string
	// DeactivatedAt is principals.deactivated_at of the transition (the insert guard checks it).
	DeactivatedAt time.Time
	// LoginPrincipalID is "" when no login is recorded (NULL).
	LoginPrincipalID string
	SessionsRevoked  int
	CreatedAt        time.Time
}

func (r Request) valid() bool {
	return types.Valid(types.PrincipalID(r.ID)) && types.Valid(types.TenantID(r.TenantID)) && types.Valid(types.PrincipalID(r.SCIMPrincipalID)) &&
		(r.LoginPrincipalID == "" || types.Valid(types.PrincipalID(r.LoginPrincipalID))) && r.SessionsRevoked >= 0 &&
		!r.DeactivatedAt.IsZero() && !r.CreatedAt.IsZero()
}

// InsertTx records r, pending, in the caller's tenant-bound deprovision transaction (control-api's
// SCIM audit sink). A second insert for the same transition does nothing. The insert runs under a
// savepoint, so a refused insert leaves the caller's transaction usable and its error is the only
// thing that stops the deprovision: the caller must fail the whole transaction on any error.
func InsertTx(ctx context.Context, tx *sql.Tx, r Request) error {
	if tx == nil || !r.valid() {
		return ErrInvalidRequest
	}
	var login any
	if r.LoginPrincipalID != "" {
		login = r.LoginPrincipalID
	}
	if _, err := tx.ExecContext(ctx, `SAVEPOINT principal_deprovision_cascade`); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO principal_deprovision_cascades (id, tenant_id, scim_principal_id, deactivated_at,
		login_principal_id, sessions_revoked, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING`,
		r.ID, r.TenantID, r.SCIMPrincipalID, r.DeactivatedAt, login, r.SessionsRevoked, r.CreatedAt.UTC())
	if err != nil {
		if _, rerr := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT principal_deprovision_cascade`); rerr != nil {
			return errors.Join(err, rerr)
		}
		return err
	}
	_, err = tx.ExecContext(ctx, `RELEASE SAVEPOINT principal_deprovision_cascade`)
	return err
}

// Pending returns the pending cascade ids of one SCIM principal in the tenant, oldest first.
func Pending(ctx context.Context, db *sql.DB, tenantID, scimPrincipalID string) ([]string, error) {
	if !types.Valid(types.TenantID(tenantID)) || !types.Valid(types.PrincipalID(scimPrincipalID)) {
		return nil, ErrInvalidRequest
	}
	return readIDs(ctx, db, tenantID, `SELECT id::text FROM principal_deprovision_cascades
		WHERE scim_principal_id = $1 AND state = 'pending' ORDER BY created_at, id`, scimPrincipalID)
}

// pendingCascades is the sweep query: at most sweepBatch pending cascades created at or before
// before, least recently attempted first (a cascade that keeps failing does not starve newer ones).
func pendingCascades(ctx context.Context, db *sql.DB, tenantID string, before time.Time) ([]string, error) {
	return readIDs(ctx, db, tenantID, `SELECT id::text FROM principal_deprovision_cascades
		WHERE state = 'pending' AND created_at <= $1
		ORDER BY coalesce(last_attempt_at, created_at), id LIMIT $2`, before.UTC(), sweepBatch)
}

func readIDs(ctx context.Context, db *sql.DB, tenantID, query string, args ...any) ([]string, error) {
	if db == nil {
		return nil, errUnavailable
	}
	ctx, tx, err := bound(ctx, db, tenantID, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return ids, tx.Commit()
}

var errUnavailable = errors.New("deprovision: cascade store unavailable")

// bound opens a transaction bound to tenantID.
func bound(ctx context.Context, db *sql.DB, tenantID string, write bool) (context.Context, *sql.Tx, error) {
	ctx, err := tenancy.WithTenant(ctx, tenantID)
	if err != nil {
		return nil, nil, ErrInvalidRequest
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: !write})
	if err != nil {
		return nil, nil, err
	}
	if err = tenancy.BindTx(ctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, nil, err
	}
	return ctx, tx, nil
}

// cascadeRow is the locked row CompleteCascade and BeginCascade read.
type cascadeRow struct {
	state, scimPrincipalID string
	login                  sql.NullString
	deactivatedAt          time.Time
	sessionsRevoked        int
}

// lockCascade reads one row FOR UPDATE; sql.ErrNoRows when the tenant has none.
func lockCascade(ctx context.Context, tx *sql.Tx, id string) (cascadeRow, error) {
	var r cascadeRow
	err := tx.QueryRowContext(ctx, `SELECT state, scim_principal_id::text, login_principal_id::text, deactivated_at, sessions_revoked
		FROM principal_deprovision_cascades WHERE id = $1 FOR UPDATE`, id).
		Scan(&r.state, &r.scimPrincipalID, &r.login, &r.deactivatedAt, &r.sessionsRevoked)
	return r, err
}
