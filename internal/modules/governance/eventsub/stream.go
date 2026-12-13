package eventsub

// the continuous OCSF audit stream. A subscription with format ocsf names the one type
// archive.EventAuditRecorded and receives the tenant's audit chain from the head at its creation on, as
// signed batches of OCSF records (archive.OCSFRecordsFrom, export projection). outbox-publisher
// runs Stream for its tenant beside Cycle. For each due stream (shared 0030 audit_stream_cursors) it leases
// the next batch after the cursor, sends it outside any transaction and records the outcome: a 2xx moves the
// cursor past the batch; a failure that may pass later keeps the cursor and retries the same batch with
// DeliveryBackoff (ordered, at least once); a final failure, or the attempt ceiling, halts the stream at its
// cursor and writes the dead letter's audit row once. A halted stream sends nothing until the tenant resumes
// it (Service.ResumeStream). Nothing here audits a delivered batch: the stream reads the audit chain, and a
// row per batch would feed itself. Nothing logs or stores a secret, an endpoint or a receiver's text.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit/archive"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const (
	FormatOCSF = "ocsf"

	StreamActive = "active"
	StreamHalted = "halted"

	// streamRead is the most audit rows one batch reads; maxStreamBody bounds its signed body (a batch holds
	// at least one row whatever its size); streamRounds is the most batches one stream sends per cycle.
	streamRead      = 100
	maxStreamBody   = 1 << 20
	streamRounds    = 10
	streamUserAgent = "agent-guard-audit-stream/1"
)

// streamBatch is one leased batch: the cursor and attempt count it was leased at, the stored outcome of the
// last attempt, its subscription and the audit rows after the cursor. Settled is set when the lease halted
// the stream at the ceiling instead.
type streamBatch struct {
	cursor     int64
	attempts   int
	lastStatus int
	reason     string
	sub        Subscription
	items      []archive.TrailItem
	settled    bool
}

// Stream sends the due batches of the context's tenant's active ocsf streams, at most streamRounds per
// stream, and returns how many batches it took up. It stops at the first database failure.
func (d Deliverer) Stream(ctx context.Context) (int, error) {
	if _, ok := tenancy.FromContext(ctx); !ok {
		return 0, tenancy.ErrTenantContextRequired
	}
	if d.DB == nil || d.Client == nil || d.Secrets == nil || d.Egress == nil {
		return 0, ErrUnavailable
	}
	ids, err := d.dueStreams(ctx)
	if err != nil {
		return 0, err
	}
	taken := 0
	for _, id := range ids {
		for round := 0; round < streamRounds; round++ {
			if err := ctx.Err(); err != nil {
				return taken, err
			}
			worked, more, err := d.streamOnce(ctx, id)
			if err != nil {
				return taken, err
			}
			if worked {
				taken++
			}
			if !more {
				break
			}
		}
	}
	return taken, nil
}

func (d Deliverer) dueStreams(ctx context.Context) ([]string, error) {
	tx, err := d.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	ids, err := dueStreamIDs(ctx, tx)
	if err != nil {
		return nil, ErrUnavailable
	}
	return ids, commit(tx)
}

// streamOnce takes up the next batch of stream id. It reports whether it took one up and whether the
// stream may have more to send now (the batch was delivered). The same three steps as deliverOnce: the
// lease commits the take-up, the attempt runs outside any transaction, and the settle is a compare-and-set
// on the cursor and attempt count the lease recorded, so a resume in between wins and nothing is recorded.
func (d Deliverer) streamOnce(ctx context.Context, id string) (bool, bool, error) {
	scope, _ := tenancy.FromContext(ctx)
	b, found, err := d.leaseStream(ctx, scope.TenantID, id)
	if err != nil || !found || b.settled {
		return found, false, err
	}
	o, n := d.attemptStream(ctx, scope.TenantID, b)
	if o.retry && b.attempts >= d.maxAttempts() {
		o.retry, o.state = false, DeliveryDead // the dead letter: never retried silently forever
	}
	tx, err := d.begin(ctx)
	if err != nil {
		return true, false, err
	}
	defer tx.Rollback()
	switch {
	case o.state == DeliveryDelivered:
		err = advanceStream(ctx, tx, id, b.cursor, b.attempts, b.items[n-1].Sequence, n, o.status)
	case o.retry:
		err = retryStream(ctx, tx, id, b.cursor, b.attempts, o.status, o.reason)
	default:
		err = haltStream(ctx, tx, id, b.cursor, b.attempts, o.status, o.reason)
		if err == nil {
			err = deadLetterAudit(ctx, tx, scope.TenantID, archive.EventAuditRecorded, o.reason)
		}
	}
	if errors.Is(err, ErrConflict) {
		return true, false, nil // resumed or rewound since the lease: this outcome is not recorded
	}
	if err != nil {
		return true, false, ErrUnavailable
	}
	if err := commit(tx); err != nil {
		return true, false, err
	}
	return true, o.state == DeliveryDelivered, nil
}

// leaseStream locks the active, due cursor of stream id (SKIP LOCKED) with its active ocsf subscription,
// reads the next audit rows after the cursor, counts the take-up and moves the stream past the backoff,
// and commits. No row after the cursor is not found. A stream already taken up maxAttempts times (a settle
// failed after its last send) is halted here instead, with its last recorded reason (Settled true).
func (d Deliverer) leaseStream(ctx context.Context, tenant, id string) (streamBatch, bool, error) {
	tx, err := d.begin(ctx)
	if err != nil {
		return streamBatch{}, false, err
	}
	defer tx.Rollback()
	b, found, err := claimStream(ctx, tx, id)
	if err != nil {
		return streamBatch{}, false, ErrUnavailable
	}
	if !found {
		return streamBatch{}, false, nil
	}
	if b.items, err = archive.ChainItemsAfter(ctx, tx, tenant, b.cursor, streamRead); err != nil {
		return streamBatch{}, false, ErrUnavailable
	}
	if len(b.items) == 0 {
		return streamBatch{}, false, commit(tx) // caught up
	}
	if b.attempts >= d.maxAttempts() {
		reason := b.reason
		if reason == "" {
			reason = ReasonReceiverUnavailable // no outcome of the earlier take-ups was recorded
		}
		err = haltStream(ctx, tx, id, b.cursor, b.attempts, b.lastStatus, reason)
		if err == nil {
			err = deadLetterAudit(ctx, tx, tenant, archive.EventAuditRecorded, reason)
		}
		if err != nil {
			return streamBatch{}, false, ErrUnavailable
		}
		b.settled = true
		return b, true, commit(tx)
	}
	if err := leaseStreamRow(ctx, tx, id, b.cursor, b.attempts, d.backoff(b.attempts+1)); err != nil {
		return streamBatch{}, false, ErrUnavailable
	}
	b.attempts++
	return b, true, commit(tx)
}

// attemptStream re-checks the endpoint, maps the batch to OCSF records within maxStreamBody, resolves the
// secret, then signs and sends it, in that order: nothing is sent unless every check passes. It returns
// the outcome and how many rows the body holds.
func (d Deliverer) attemptStream(ctx context.Context, tenant string, b streamBatch) (outcome, int) {
	if !ValidEndpoint(d.Egress, b.sub.Endpoint) {
		return outcome{state: DeliveryDead, reason: ReasonEndpointRefused}, 0
	}
	records, err := archive.OCSFRecordsFrom(tenant, b.items)
	if err != nil {
		return outcome{state: DeliveryDead, reason: ReasonInvalidEvent}, 0
	}
	if sinkFormat(b.sub.Format) {
		return d.attemptSink(ctx, b.sub, records)
	}
	body, n, err := archive.BuildOCSFBody(records, maxStreamBody)
	if err != nil {
		return outcome{state: DeliveryDead, reason: ReasonInvalidEvent}, 0
	}
	secret, err := d.Secrets.Get(ctx, b.sub.SecretRef)
	if err != nil || len(secret) == 0 {
		return outcome{retry: true, reason: ReasonSecretUnavailable}, n
	}
	defer clear(secret)
	return classify(d.post(ctx, b.sub.Endpoint, secret, body)), n
}

// post makes one signed POST of a stream body within the attempt deadline and returns the status.
// Redirects are returned, never followed.
func (d Deliverer) post(ctx context.Context, endpoint string, secret, body []byte) (int, error) {
	nonce, err := d.nonce()
	if err != nil {
		return 0, err
	}
	ts := archive.HeaderValueTime(d.now())
	ctx, cancel := context.WithTimeout(ctx, d.timeout())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", streamUserAgent)
	req.Header.Set(archive.HeaderTimestamp, ts)
	req.Header.Set(archive.HeaderNonce, nonce)
	req.Header.Set(archive.HeaderSignature, archive.Sign(secret, ts, nonce, body))
	client := *d.Client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, nil
}

// StreamStatus is the state of one ocsf subscription's stream. NextEventID and OldestPendingAt name the
// first audit row not yet delivered (absent when caught up); NextAttemptAt is set while the stream is active and
// its subscription is not deleted.
type StreamStatus struct {
	SubscriptionID   string     `json:"subscription_id"`
	State            string     `json:"state"`
	StartSequence    int64      `json:"start_sequence"`
	CursorSequence   int64      `json:"cursor_sequence"`
	Attempts         int        `json:"attempts"`
	LastStatus       int        `json:"last_status"`
	Reason           string     `json:"reason"`
	BatchesDelivered int64      `json:"batches_delivered"`
	EventsDelivered  int64      `json:"events_delivered"`
	NextEventID      string     `json:"next_event_id,omitempty"`
	OldestPendingAt  *time.Time `json:"oldest_pending_at,omitempty"`
	NextAttemptAt    *time.Time `json:"next_attempt_at,omitempty"`
	HaltedAt         *time.Time `json:"halted_at,omitempty"`
	UpdatedAt        time.Time  `json:"updated_at"`
}
