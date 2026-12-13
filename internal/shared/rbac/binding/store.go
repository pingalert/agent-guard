package binding

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/lib/pq"
)

// Every statement runs in a tenant-bound transaction (tenancy.BindTx, FORCE RLS) and also carries an explicit
// tenant_id predicate (or, for the insert, the tenant column) of the caller's tenant.

const selectColumns = `SELECT id::text, subject_kind, subject_id::text, role, scope_kind, scope_group_id::text, created_by::text,
	created_at, revoked_by::text, revoked_at FROM role_bindings`

// revokeQuery revokes a live binding of the bound tenant ($4, besides RLS); no row (unknown, foreign or already
// revoked) is ErrNotFound.
const revokeQuery = `UPDATE role_bindings SET revoked_by = $2::uuid, revoked_at = $3 WHERE id = $1::uuid AND tenant_id = $4::uuid AND revoked_at IS NULL
	RETURNING subject_kind, subject_id::text, role, scope_kind, scope_group_id::text, created_by::text, created_at`

type rowScanner interface{ Scan(...any) error }

// scanBinding reads one row of selectColumns; sql.ErrNoRows is ErrNotFound. Times are UTC.
func scanBinding(row rowScanner) (RoleBinding, error) {
	var (
		b         RoleBinding
		revokedBy sql.NullString
		revokedAt sql.NullTime
	)
	err := row.Scan(&b.ID, &b.Subject.Kind, &b.Subject.ID, &b.Role, &b.Scope.Kind, &b.Scope.OwnerGroupID, &b.CreatedBy, &b.CreatedAt,
		&revokedBy, &revokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return RoleBinding{}, ErrNotFound
	}
	if err != nil {
		return RoleBinding{}, err
	}
	b.CreatedAt = b.CreatedAt.UTC()
	b.State = StateActive
	if revokedAt.Valid {
		by, at := revokedBy.String, revokedAt.Time.UTC()
		b.State, b.RevokedBy, b.RevokedAt = StateRevoked, &by, &at
	}
	return b, nil
}

// requirePrincipal: the subject is an active SCIM user (principal) or group (group); the owner group an active
// SCIM group. Unknown, another tenant's (RLS and the predicate), the wrong kind or inactive is ErrInvalid.
func requirePrincipal(ctx context.Context, tx *sql.Tx, tenantID, id, wantKind string) error {
	var (
		kind   string
		active bool
	)
	err := tx.QueryRowContext(ctx, `SELECT kind, active FROM principals WHERE tenant_id = $1::uuid AND id = $2::uuid`, tenantID, id).Scan(&kind, &active)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrInvalid
	}
	if err != nil {
		return ErrUnavailable
	}
	if kind != wantKind || !active {
		return ErrInvalid
	}
	return nil
}

func insertBinding(ctx context.Context, tx *sql.Tx, tenantID string, b RoleBinding) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO role_bindings (id, tenant_id, subject_kind, subject_id, role, scope_kind, scope_group_id,
		created_by, created_at) VALUES ($1::uuid, $2::uuid, $3, $4::uuid, $5, $6, $7::uuid, $8::uuid, $9)`,
		b.ID, tenantID, b.Subject.Kind, b.Subject.ID, b.Role, b.Scope.Kind, b.Scope.OwnerGroupID, b.CreatedBy, b.CreatedAt)
	return err
}

// revokeBinding is the one-way revoke of a live binding; it returns the binding as revoked.
func revokeBinding(ctx context.Context, tx *sql.Tx, tenantID, id, by string, at time.Time) (RoleBinding, error) {
	b := RoleBinding{ID: id, State: StateRevoked, RevokedBy: &by, RevokedAt: &at}
	err := tx.QueryRowContext(ctx, revokeQuery, id, by, at, tenantID).Scan(&b.Subject.Kind, &b.Subject.ID, &b.Role, &b.Scope.Kind,
		&b.Scope.OwnerGroupID, &b.CreatedBy, &b.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return RoleBinding{}, ErrNotFound
	}
	if err != nil {
		return RoleBinding{}, err
	}
	b.CreatedAt = b.CreatedAt.UTC()
	return b, nil
}

func bindingByID(ctx context.Context, tx *sql.Tx, tenantID, id string) (RoleBinding, error) {
	return scanBinding(tx.QueryRowContext(ctx, selectColumns+` WHERE tenant_id = $1::uuid AND id = $2::uuid`, tenantID, id))
}

// listLive is one page of the tenant's live bindings ordered by id, after cursor; limit+1 rows are read so the
// caller can tell a full page.
func listLive(ctx context.Context, tx *sql.Tx, tenantID, cursor string, limit int) ([]RoleBinding, error) {
	rows, err := tx.QueryContext(ctx, selectColumns+` WHERE tenant_id = $1::uuid AND revoked_at IS NULL AND ($2 = '' OR id > $2::uuid)
		ORDER BY id LIMIT $3`, tenantID, cursor, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RoleBinding{}
	for rows.Next() {
		b, err := scanBinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// eventForKey returns the subject and request_sha256 of the outbox event committed under key, if any.
func eventForKey(ctx context.Context, tx *sql.Tx, key string) (subject, hash string, found bool, err error) {
	var gotHash sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT aggregate_id, payload->'data'->>'request_sha256' FROM outbox_events WHERE idempotency_key = $1`, key).
		Scan(&subject, &gotHash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	return subject, gotHash.String, true, nil
}

// storeErr keeps domain sentinels and hides every database detail: 23505 (a live duplicate) is ErrConflict,
// 23514 (a CHECK or the revoke trigger) and 23503 (a foreign key) are ErrInvalid, anything else ErrUnavailable.
func storeErr(err error) error {
	for _, known := range []error{ErrNotFound, ErrConflict, ErrInvalid, ErrForbidden, ErrUnauthenticated, ErrUnavailable} {
		if errors.Is(err, known) {
			return err
		}
	}
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		switch pqErr.Code {
		case "23505":
			return ErrConflict
		case "23514", "23503":
			return ErrInvalid
		}
	}
	return ErrUnavailable
}

func commit(tx *sql.Tx) error {
	if err := tx.Commit(); err != nil {
		return ErrUnavailable
	}
	return nil
}
