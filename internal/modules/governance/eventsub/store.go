package eventsub

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/lib/pq"
)

// Every query runs in a tenant-bound transaction (tenancy.BindTx): FORCE RLS on app.tenant_id is the only
// tenant filter, so no query takes a tenant predicate from the caller.

const selectColumns = `SELECT id::text, event_types, endpoint, secret_ref, format, state, created_by::text, created_at,
	deleted_at FROM event_subscriptions`

type rowScanner interface{ Scan(...any) error }

// scanSubscription reads one row; sql.ErrNoRows is ErrNotFound. Times are UTC.
func scanSubscription(row rowScanner) (Subscription, error) {
	var s Subscription
	var deleted sql.NullTime
	err := row.Scan(&s.ID, pq.Array(&s.EventTypes), &s.Endpoint, &s.SecretRef, &s.Format, &s.State, &s.CreatedBy, &s.CreatedAt, &deleted)
	if errors.Is(err, sql.ErrNoRows) {
		return Subscription{}, ErrNotFound
	}
	if err != nil {
		return Subscription{}, err
	}
	s.CreatedAt = s.CreatedAt.UTC()
	if deleted.Valid {
		at := deleted.Time.UTC()
		s.DeletedAt = &at
	}
	return s, nil
}

// query runs a selectColumns query and scans every row; it never returns a nil slice.
func query(ctx context.Context, tx *sql.Tx, q string, args ...any) ([]Subscription, error) {
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	subs := []Subscription{}
	for rows.Next() {
		s, err := scanSubscription(rows)
		if err != nil {
			return nil, err
		}
		subs = append(subs, s)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return subs, nil
}

func insertSubscription(ctx context.Context, tx *sql.Tx, tenantID string, s Subscription) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO event_subscriptions (id, tenant_id, event_types, endpoint, secret_ref, format, state,
		created_by, created_at) VALUES ($1, $2, $3, $4, $5, $6, 'active', $7, $8)`,
		s.ID, tenantID, pq.Array(s.EventTypes), s.Endpoint, s.SecretRef, s.Format, s.CreatedBy, s.CreatedAt)
	return err
}

func subscriptionByID(ctx context.Context, tx *sql.Tx, id string) (Subscription, error) {
	return scanSubscription(tx.QueryRowContext(ctx, selectColumns+` WHERE id = $1::uuid`, id))
}

// listActive is the tenant's active subscriptions, oldest first (at most MaxActivePerTenant exist).
func listActive(ctx context.Context, tx *sql.Tx) ([]Subscription, error) {
	return query(ctx, tx, selectColumns+` WHERE state = 'active' ORDER BY created_at, id LIMIT 100`)
}

// deleteSubscription is a compare-and-set active -> deleted; no row (unknown, foreign or already deleted)
// is ErrNotFound.
func deleteSubscription(ctx context.Context, tx *sql.Tx, id string, at time.Time) (Subscription, error) {
	return scanSubscription(tx.QueryRowContext(ctx, `UPDATE event_subscriptions SET state = 'deleted', deleted_at = $1
		WHERE id = $2::uuid AND state = 'active' RETURNING id::text, event_types, endpoint, secret_ref, format, state,
		created_by::text, created_at, deleted_at`, at, id))
}

// ActiveFor returns the active subscriptions of the transaction's tenant that name eventType, oldest
// first. tx must be bound to the event's tenant (tenancy.BindTx): the binding is also a predicate, so a
// BYPASSRLS connection cannot widen delivery; an unbound transaction reads nothing. This is the read
// delivery uses; it re-checks each row with ValidEndpoint and ValidSecretRef before sending. It
// does not consider the tenant's lifecycle state; delivery does.
func ActiveFor(ctx context.Context, tx *sql.Tx, eventType string) ([]Subscription, error) {
	subs, err := query(ctx, tx, selectColumns+` WHERE tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid AND state = 'active' AND $1 = ANY(event_types) ORDER BY created_at, id LIMIT 100`, eventType)
	if err != nil {
		return nil, storeErr(err)
	}
	return subs, nil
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
