package eventsub

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// The stream cursors (shared 0030). As delivery_store.go: every statement runs in a transaction bound to the
// tenant and also names the binding, so a connection that bypasses RLS still touches one tenant's rows.

// insertStreamCursor starts the stream of a new ocsf subscription at the tenant's audit head. Create calls
// it before its own audit row, so the stream starts at the audit head its creation read: its own creation row
// is sent, nothing committed before that read is, and a row another writer commits while the subscription is
// created may come before the creation row.
func insertStreamCursor(ctx context.Context, tx *sql.Tx, subscriptionID string) error {
	return exactlyOne(tx.ExecContext(ctx, `INSERT INTO audit_stream_cursors (tenant_id, subscription_id, start_sequence, cursor_sequence)
		SELECT `+boundTenant+`, $1::uuid, h.head, h.head FROM (SELECT coalesce(max(sequence), 0) AS head FROM audit_events
		WHERE tenant_id = `+boundTenant+`) h`, subscriptionID))
}

// dueStreamIDs lists the bound tenant's active, due streams of active ocsf subscriptions, longest waiting
// first (a deleted subscription's cursor is never listed, so deleted ones cannot crowd out live ones).
// claimStream decides: it re-reads the subscription and checks the tenant's lifecycle state.
func dueStreamIDs(ctx context.Context, tx *sql.Tx) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT c.subscription_id::text FROM audit_stream_cursors c
		JOIN event_subscriptions s ON s.tenant_id = c.tenant_id AND s.id = c.subscription_id
		WHERE c.tenant_id = `+boundTenant+` AND c.state = 'active' AND c.available_at <= now()
		AND s.state = 'active' AND s.format IN ('ocsf', 'sentinel', 'secops')
		ORDER BY c.available_at, c.subscription_id LIMIT 100`)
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
	return ids, rows.Err()
}

// claimStream locks stream id's cursor when it is active and due (a second publisher skips it) and reads
// its active ocsf subscription; anything else is not found.
func claimStream(ctx context.Context, tx *sql.Tx, id string) (streamBatch, bool, error) {
	var b streamBatch
	err := tx.QueryRowContext(ctx, `SELECT c.cursor_sequence, c.attempts, c.last_status, c.reason FROM audit_stream_cursors c
		WHERE c.tenant_id = `+boundTenant+` AND c.subscription_id = $1::uuid AND c.state = 'active' AND c.available_at <= now()
		AND EXISTS (SELECT 1 FROM tenants t WHERE t.id = c.tenant_id AND t.state = 'active')
		FOR UPDATE OF c SKIP LOCKED`, id).Scan(&b.cursor, &b.attempts, &b.lastStatus, &b.reason)
	if errors.Is(err, sql.ErrNoRows) {
		return streamBatch{}, false, nil
	}
	if err != nil {
		return streamBatch{}, false, err
	}
	sub, err := subscriptionForDelivery(ctx, tx, id)
	switch {
	case errors.Is(err, ErrNotFound):
		return streamBatch{}, false, nil
	case err != nil:
		return streamBatch{}, false, err
	case sub.State != StateActive || !streamFormat(sub.Format):
		return streamBatch{}, false, nil
	}
	b.sub = sub
	return b, true, nil
}

// streamWhere is the compare-and-set every stream write after the claim makes: the row is still active at
// the cursor and attempt count the caller read, so an outcome is recorded only for the take-up that
// produced it, and never over a resume.
const streamWhere = ` WHERE tenant_id = ` + boundTenant + ` AND subscription_id = $1::uuid AND state = 'active'
	AND cursor_sequence = $2 AND attempts = $3`

// leaseStreamRow counts a take-up before its send: attempts + 1, and the stream is not due again until
// delay has passed, whatever happens after the commit.
func leaseStreamRow(ctx context.Context, tx *sql.Tx, id string, cursor int64, attempts int, delay time.Duration) error {
	return exactlyOne(tx.ExecContext(ctx, `UPDATE audit_stream_cursors SET attempts = attempts + 1,
		available_at = now() + make_interval(secs => $4), updated_at = now()`+streamWhere, id, cursor, attempts, delay.Seconds()))
}

// advanceStream records a delivered batch: the cursor moves to its last row, the attempt count resets and
// the stream is due again at once.
func advanceStream(ctx context.Context, tx *sql.Tx, id string, cursor int64, attempts int, last int64, n, status int) error {
	return exactlyOne(tx.ExecContext(ctx, `UPDATE audit_stream_cursors SET cursor_sequence = $4, attempts = 0, last_status = $5,
		reason = '', batches_delivered = batches_delivered + 1, events_delivered = events_delivered + $6, available_at = now(),
		updated_at = now()`+streamWhere, id, cursor, attempts, last, status, n))
}

// retryStream records a retried attempt's status and reason; the lease already set when it is due again.
func retryStream(ctx context.Context, tx *sql.Tx, id string, cursor int64, attempts, status int, reason string) error {
	return exactlyOne(tx.ExecContext(ctx, `UPDATE audit_stream_cursors SET last_status = $4, reason = $5,
		updated_at = now()`+streamWhere, id, cursor, attempts, status, reason))
}

// haltStream stops the stream at its cursor with the final outcome (the dead letter).
func haltStream(ctx context.Context, tx *sql.Tx, id string, cursor int64, attempts, status int, reason string) error {
	return exactlyOne(tx.ExecContext(ctx, `UPDATE audit_stream_cursors SET state = 'halted', halted_at = now(), last_status = $4,
		reason = $5, updated_at = now()`+streamWhere, id, cursor, attempts, status, reason))
}

// streamStatus reads stream id of the bound tenant with the first audit row after its cursor.
func streamStatus(ctx context.Context, tx *sql.Tx, id string) (StreamStatus, error) {
	var s StreamStatus
	var available, updated time.Time
	var halted, oldest sql.NullTime
	var next sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT c.subscription_id::text, c.state, c.start_sequence, c.cursor_sequence, c.attempts,
		c.last_status, c.reason, c.batches_delivered, c.events_delivered, c.available_at, c.halted_at, c.updated_at,
		n.id::text, n.occurred_at
		FROM audit_stream_cursors c LEFT JOIN LATERAL (SELECT a.id, a.occurred_at FROM audit_events a
			WHERE a.tenant_id = c.tenant_id AND a.sequence > c.cursor_sequence ORDER BY a.sequence LIMIT 1) n ON true
		WHERE c.tenant_id = `+boundTenant+` AND c.subscription_id = $1::uuid`, id).
		Scan(&s.SubscriptionID, &s.State, &s.StartSequence, &s.CursorSequence, &s.Attempts, &s.LastStatus, &s.Reason,
			&s.BatchesDelivered, &s.EventsDelivered, &available, &halted, &updated, &next, &oldest)
	if errors.Is(err, sql.ErrNoRows) {
		return StreamStatus{}, ErrNotFound
	}
	if err != nil {
		return StreamStatus{}, err
	}
	s.UpdatedAt = updated.UTC()
	if s.State == StreamActive {
		at := available.UTC()
		s.NextAttemptAt = &at
	}
	if halted.Valid {
		at := halted.Time.UTC()
		s.HaltedAt = &at
	}
	if next.Valid && oldest.Valid {
		at := oldest.Time.UTC()
		s.NextEventID, s.OldestPendingAt = next.String, &at
	}
	return s, nil
}

// resumeTarget locks stream id and returns its state and the cursor a resume moves it to: the current
// cursor when fromEvent is "", else just before the bound tenant's audit row fromEvent, which must come after
// the stream's start and no later than the first row not yet delivered (a resume never skips a row).
// Anything else is ErrInvalid; no stream is ErrNotFound.
func resumeTarget(ctx context.Context, tx *sql.Tx, id, fromEvent string) (string, int64, error) {
	var state string
	var start, cursor int64
	err := tx.QueryRowContext(ctx, `SELECT state, start_sequence, cursor_sequence FROM audit_stream_cursors
		WHERE tenant_id = `+boundTenant+` AND subscription_id = $1::uuid FOR UPDATE`, id).Scan(&state, &start, &cursor)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, ErrNotFound
	}
	if err != nil || fromEvent == "" {
		return state, cursor, err
	}
	var target int64
	var skips bool
	err = tx.QueryRowContext(ctx, `SELECT a.sequence - 1, EXISTS (SELECT 1 FROM audit_events b WHERE b.tenant_id = a.tenant_id
		AND b.sequence > $2 AND b.sequence < a.sequence) FROM audit_events a
		WHERE a.tenant_id = `+boundTenant+` AND a.id = $1::uuid`, fromEvent, cursor).Scan(&target, &skips)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, ErrInvalid
	}
	if err != nil {
		return "", 0, err
	}
	if target < start || skips {
		return "", 0, ErrInvalid
	}
	return state, target, nil
}

// resumeStream sets stream id active at cursor, untried and due now.
func resumeStream(ctx context.Context, tx *sql.Tx, id string, cursor int64) error {
	return exactlyOne(tx.ExecContext(ctx, `UPDATE audit_stream_cursors SET cursor_sequence = $2, state = 'active',
		halted_at = NULL, attempts = 0, last_status = 0, reason = '', available_at = now(), updated_at = now()
		WHERE tenant_id = `+boundTenant+` AND subscription_id = $1::uuid`, id, cursor))
}
