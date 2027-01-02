package eventsub

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/lib/pq"
)

// The delivery log (governance 0044). Every statement here runs in a transaction bound to the tenant and
// also names the binding, so a connection that bypasses RLS still touches one tenant's rows. The routes'
// subscriptionByID and eventForKey (store.go) rely on RLS alone.

const boundTenant = `nullif(current_setting('app.tenant_id', true), '')::uuid`

// fanoutSQL marks up to $1 unmarked outbox events of the tenant, lowest id first, and queues one delivery
// per active subscription of the event's type created no later than the event (the UUIDv7 time of its
// id, a millisecond). Events older than every active subscription are never marked: no subscription can
// receive them, so a first start does not wade through the tenant's history and a tenant without
// subscriptions gets no marks. The id lower bound (the UUIDv7 prefix of that time's millisecond) is the
// same rule in a form the primary key index can use, so those older events are not walked either. It
// returns the number of events marked.
const fanoutSQL = `WITH since AS (
	SELECT min(e.created_at) AS at FROM event_subscriptions e
	WHERE e.tenant_id = ` + boundTenant + ` AND e.state = 'active'
), marked AS (
	INSERT INTO event_delivery_fanout (tenant_id, outbox_id)
	SELECT o.tenant_id, o.id FROM outbox_events o CROSS JOIN since
	WHERE o.tenant_id = ` + boundTenant + `
		AND o.id >= (lpad(to_hex(floor(extract(epoch FROM since.at) * 1000)::bigint), 12, '0') || '00000000000000000000')::uuid
		AND uuid_extract_timestamp(o.id) >= since.at
		AND NOT EXISTS (SELECT 1 FROM event_delivery_fanout f
		WHERE f.tenant_id = o.tenant_id AND f.outbox_id = o.id)
	ORDER BY o.id LIMIT $1
	ON CONFLICT DO NOTHING
	RETURNING outbox_id
), queued AS (
	INSERT INTO event_deliveries (id, tenant_id, subscription_id, outbox_id, event_type)
	SELECT uuidv7(), s.tenant_id, s.id, o.id, o.event_type FROM marked m
	JOIN outbox_events o ON o.id = m.outbox_id AND o.tenant_id = ` + boundTenant + `
	JOIN event_subscriptions s ON s.tenant_id = o.tenant_id AND s.state = 'active'
		AND o.event_type = ANY(s.event_types) AND uuid_extract_timestamp(o.id) >= s.created_at
	ORDER BY o.id, s.created_at, s.id
	ON CONFLICT DO NOTHING
	RETURNING 1
)
SELECT (SELECT count(*) FROM marked), (SELECT count(*) FROM queued)`

func fanoutEvents(ctx context.Context, tx *sql.Tx, limit int) (int, error) {
	var marked, queued int
	if err := tx.QueryRowContext(ctx, fanoutSQL, limit).Scan(&marked, &queued); err != nil {
		return 0, err
	}
	return marked, nil
}

// dueDelivery is one claimed pending delivery: Attempts, LastStatus and Reason as stored, its subscription
// (nil when gone) and its stored event (Found false when the outbox row is gone). Settled is set when the
// lease settled it dead at the ceiling instead.
type dueDelivery struct {
	ID, SubscriptionID, OutboxID, EventType, Reason string
	Attempts, LastStatus                            int
	Subscription                                    *Subscription
	Payload                                         []byte
	Found, Settled                                  bool
}

// claimDue locks the oldest due pending delivery of an active tenant whose subscription is not in skip,
// and reads its subscription and stored event; a second publisher skips the locked row.
func claimDue(ctx context.Context, tx *sql.Tx, skip []string) (dueDelivery, bool, error) {
	var due dueDelivery
	err := tx.QueryRowContext(ctx, `SELECT d.id::text, d.subscription_id::text, d.outbox_id::text, d.event_type, d.attempts,
		d.last_status, d.reason
		FROM event_deliveries d WHERE d.tenant_id = `+boundTenant+` AND d.state = 'pending' AND d.available_at <= now()
		AND d.subscription_id <> ALL($1::uuid[])
		AND EXISTS (SELECT 1 FROM tenants t WHERE t.id = d.tenant_id AND t.state = 'active')
		ORDER BY d.available_at, d.id LIMIT 1 FOR UPDATE OF d SKIP LOCKED`, pq.Array(skip)).
		Scan(&due.ID, &due.SubscriptionID, &due.OutboxID, &due.EventType, &due.Attempts, &due.LastStatus, &due.Reason)
	if errors.Is(err, sql.ErrNoRows) {
		return dueDelivery{}, false, nil
	}
	if err != nil {
		return dueDelivery{}, false, err
	}
	sub, err := subscriptionForDelivery(ctx, tx, due.SubscriptionID)
	switch {
	case errors.Is(err, ErrNotFound):
	case err != nil:
		return dueDelivery{}, false, err
	default:
		due.Subscription = &sub
	}
	var payload string
	err = tx.QueryRowContext(ctx, `SELECT payload::text FROM outbox_events WHERE id = $1::uuid AND tenant_id = `+boundTenant, due.OutboxID).
		Scan(&payload)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return dueDelivery{}, false, err
	default:
		due.Payload, due.Found = []byte(payload), true
	}
	return due, true, nil
}

// subscriptionForDelivery reads a delivery's subscription, active or deleted, in the bound tenant only.
func subscriptionForDelivery(ctx context.Context, tx *sql.Tx, id string) (Subscription, error) {
	return scanSubscription(tx.QueryRowContext(ctx, selectColumns+` WHERE id = $1::uuid AND tenant_id = `+boundTenant, id))
}

// leaseDelivery counts a take-up before its send: attempts + 1, and the delivery is not due again until
// delay has passed, whatever happens after the commit.
func leaseDelivery(ctx context.Context, tx *sql.Tx, id string, delay time.Duration) error {
	return exactlyOne(tx.ExecContext(ctx, `UPDATE event_deliveries SET attempts = attempts + 1,
		available_at = now() + make_interval(secs => $2) WHERE id = $1::uuid AND tenant_id = `+boundTenant+` AND state = 'pending'`,
		id, delay.Seconds()))
}

// settleDelivery ends a pending delivery delivered or dead: a compare-and-set on pending with the leased
// attempt count, so an outcome is recorded only for the take-up that produced it.
func settleDelivery(ctx context.Context, tx *sql.Tx, id string, leased, status int, state, reason string) error {
	return exactlyOne(tx.ExecContext(ctx, `UPDATE event_deliveries SET state = $3, last_status = $4, reason = $5,
		settled_at = now() WHERE id = $1::uuid AND tenant_id = `+boundTenant+` AND state = 'pending' AND attempts = $2`,
		id, leased, state, status, reason))
}

// retryDelivery records a retried attempt's status and reason; the lease already counted it and set when
// it is due again. The same compare-and-set as settleDelivery.
func retryDelivery(ctx context.Context, tx *sql.Tx, id string, leased, status int, reason string) error {
	return exactlyOne(tx.ExecContext(ctx, `UPDATE event_deliveries SET last_status = $3, reason = $4
		WHERE id = $1::uuid AND tenant_id = `+boundTenant+` AND state = 'pending' AND attempts = $2`, id, leased, status, reason))
}

func exactlyOne(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrConflict
	}
	return nil
}

// The ends of the log: every delivery id (a UUIDv7) lies between them.
const (
	beforeFirst = "00000000-0000-0000-0000-000000000000"
	afterLast   = "ffffffff-ffff-ffff-ffff-ffffffffffff"
)

// listDeliveries is one page of a subscription's delivery log. The index event_deliveries_by_subscription serves both
// orders. The statement is built from fixed text only; every value is an argument.
func listDeliveries(ctx context.Context, tx *sql.Tx, subscriptionID string, q DeliveryQuery, limit int) ([]Delivery, error) {
	after, beyond, order := beforeFirst, "id > $2::uuid", "id"
	if q.NewestFirst {
		after, beyond, order = afterLast, "id < $2::uuid", "id DESC"
	}
	if q.After != "" {
		after = q.After
	}
	args := []any{subscriptionID, after, limit}
	if q.State != "" {
		beyond += " AND state = $4"
		args = append(args, q.State)
	}
	rows, err := tx.QueryContext(ctx, `SELECT id::text, subscription_id::text, outbox_id::text, event_type,
		coalesce(replay_of::text, ''), state, attempts, last_status, reason, created_at, available_at, settled_at
		FROM event_deliveries WHERE tenant_id = `+boundTenant+` AND subscription_id = $1::uuid AND `+beyond+`
		ORDER BY `+order+` LIMIT $3`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Delivery{}
	for rows.Next() {
		var d Delivery
		var available time.Time
		var settled sql.NullTime
		if err := rows.Scan(&d.ID, &d.SubscriptionID, &d.EventID, &d.EventType, &d.ReplayOf, &d.State, &d.Attempts,
			&d.LastStatus, &d.Reason, &d.CreatedAt, &available, &settled); err != nil {
			return nil, err
		}
		d.CreatedAt = d.CreatedAt.UTC()
		if d.State == DeliveryPending {
			at := available.UTC()
			d.NextAttemptAt = &at
		}
		if settled.Valid {
			at := settled.Time.UTC()
			d.SettledAt = &at
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// replaySQL queues a new pending delivery for each settled first delivery of subscription $1 from the
// delivery id $2 on, lowest id first, at most $3, skipping any that already has a pending replay.
// Concurrent replays never queue two pending replays of one original: the partial unique index and ON
// CONFLICT DO NOTHING drop the second, so their counts sum to the candidates.
const replaySQL = `WITH candidates AS (
	SELECT d.id, d.tenant_id, d.subscription_id, d.outbox_id, d.event_type FROM event_deliveries d
	WHERE d.tenant_id = ` + boundTenant + ` AND d.subscription_id = $1::uuid AND d.replay_of IS NULL
		AND d.state <> 'pending' AND d.id >= $2::uuid
		AND NOT EXISTS (SELECT 1 FROM event_deliveries r WHERE r.tenant_id = d.tenant_id AND r.replay_of = d.id
			AND r.state = 'pending')
	ORDER BY d.id LIMIT $3
), queued AS (
	INSERT INTO event_deliveries (id, tenant_id, subscription_id, outbox_id, event_type, replay_of)
	SELECT uuidv7(), tenant_id, subscription_id, outbox_id, event_type, id FROM candidates ORDER BY id
	ON CONFLICT DO NOTHING
	RETURNING 1
)
SELECT count(*) FROM queued`

func queueReplays(ctx context.Context, tx *sql.Tx, subscriptionID, from string, limit int) (int, error) {
	var n int
	err := tx.QueryRowContext(ctx, replaySQL, subscriptionID, from, limit).Scan(&n)
	return n, err
}

// replayedForKey is the replay count recorded in the bound tenant's event committed under key.
func replayedForKey(ctx context.Context, tx *sql.Tx, key string) (string, error) {
	var n sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT payload->'data'->>'replayed' FROM outbox_events WHERE idempotency_key = $1
		AND tenant_id = `+boundTenant, key).Scan(&n)
	return n.String, err
}
