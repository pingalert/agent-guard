package eventsub

// signed per-tenant webhook delivery. outbox-publisher runs a Deliverer for
// its tenant. Each Cycle fans the tenant's newly committed outbox events out into the delivery log
// (governance 0044) and sends the due deliveries: each body is the CloudEvent, signed with the
// subscription's secret (archive.Sign, X-Ent-* headers), POSTed to the endpoint after ValidEndpoint passes
// again (the publisher's secret provider resolves only ValidSecretRef names of its tenant). A delivery ends
// delivered or dead (the dead letter); a failure that may pass later is retried with backoff until the
// attempt ceiling. Each take-up is counted in its own transaction before the send and its outcome recorded
// in a second one after it, so no transaction or lock is held across a send. Nothing here logs or stores a
// secret, an endpoint or a receiver's text: only the closed reason vocabulary and the HTTP status.

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/adapters/siemsink"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/audit/archive"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/netutil"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	DeliveryPending   = "pending"
	DeliveryDelivered = "delivered"
	DeliveryDead      = "dead"

	// The reasons are governance 0044's closed vocabulary.
	ReasonReceiverUnavailable = "receiver_unavailable"
	ReasonReceiverRejected    = "receiver_rejected"
	ReasonRedirectRefused     = "redirect_refused"
	ReasonAddressRefused      = "address_refused"
	ReasonEndpointRefused     = "endpoint_refused"
	ReasonSecretUnavailable   = "secret_unavailable"
	ReasonSubscriptionDeleted = "subscription_deleted"
	ReasonOutboxRowMissing    = "outbox_row_missing"
	ReasonInvalidEvent        = "invalid_event"

	// DefaultMaxAttempts is the attempt ceiling: the delivery taken up this many times without success is
	// dead. With DeliveryBackoff the last attempt comes about five hours after the first.
	DefaultMaxAttempts = 12
	// HeaderDeliveryID names the delivery; a replay has a new one. It is not signed: receivers dedupe on
	// the signed CloudEvent's tenantid and idempotencykey.
	HeaderDeliveryID = "X-Ent-Delivery-Id"

	fanoutBatch       = 100
	fanoutRounds      = 5
	maxPerCycle       = 50
	sendTimeout       = 10 * time.Second
	deliveryUserAgent = "agent-guard-event-delivery/1"
	actionDeadLetter  = "agp.event_delivery.dead_letter"
)

// ErrAddressRefused: the webhook client refused to dial (a name or address outside netutil's rules,
// including a public name that resolves to a private address). outbox-publisher's dialer returns it; the
// delivery is dead at once.
var ErrAddressRefused = errors.New("delivery address refused")

// Delivery is one row of a subscription's delivery log.
type Delivery struct {
	ID             string     `json:"id"`
	SubscriptionID string     `json:"subscription_id"`
	EventID        string     `json:"event_id"`
	EventType      string     `json:"event_type"`
	ReplayOf       string     `json:"replay_of,omitempty"`
	State          string     `json:"state"`
	Attempts       int        `json:"attempts"`
	LastStatus     int        `json:"last_status"`
	Reason         string     `json:"reason"`
	CreatedAt      time.Time  `json:"created_at"`
	NextAttemptAt  *time.Time `json:"next_attempt_at,omitempty"`
	SettledAt      *time.Time `json:"settled_at,omitempty"`
}

// DeliveryBackoff is the delay before attempt number attempt+1: 30 s doubling, at most one hour.
func DeliveryBackoff(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	if attempt > 8 {
		return time.Hour
	}
	return min(30*time.Second<<(attempt-1), time.Hour)
}

// outcome is what one attempt decided: a final state with its reason, or a retry.
type outcome struct {
	state  string
	reason string
	status int
	retry  bool
}

// classify maps one POST's result to its outcome. A redirect, a refused address and any other 4xx are
// final; a transport error, 408, 429 and 5xx are retried.
func classify(status int, err error) outcome {
	switch {
	case err != nil && errors.Is(err, ErrAddressRefused):
		return outcome{state: DeliveryDead, reason: ReasonAddressRefused}
	case err != nil:
		return outcome{retry: true, reason: ReasonReceiverUnavailable}
	case status < 100 || status > 599:
		return outcome{state: DeliveryDead, reason: ReasonReceiverRejected}
	case status >= 200 && status < 300:
		return outcome{state: DeliveryDelivered, status: status}
	case status >= 300 && status < 400:
		return outcome{state: DeliveryDead, reason: ReasonRedirectRefused, status: status}
	case status == http.StatusRequestTimeout || status == http.StatusTooManyRequests || status >= 500:
		return outcome{retry: true, reason: ReasonReceiverUnavailable, status: status}
	default:
		return outcome{state: DeliveryDead, reason: ReasonReceiverRejected, status: status}
	}
}

// Deliverer sends the deliveries of the context's tenant. Client should refuse private addresses
// (outbox-publisher's webhook client); redirects are never followed whatever Client says.
type Deliverer struct {
	DB          *sql.DB
	Client      *http.Client
	Secrets     secrets.SecretProvider
	Egress      *netutil.AllowList
	Now         func() time.Time                // the signature timestamp; time.Now when nil
	Nonce       func() (string, error)          // 32 lowercase hex; crypto/rand when nil
	Backoff     func(attempt int) time.Duration // DeliveryBackoff when nil
	MaxAttempts int                             // DefaultMaxAttempts when not positive
	Timeout     time.Duration                   // the attempt deadline; sendTimeout when not positive
	Sinks       siemsink.Options                // the vendor sinks' token cache and authorities
}

// Cycle fans out the tenant's new outbox events (at most fanoutRounds batches) and then takes up at most
// maxPerCycle due deliveries. A subscription whose attempt ends in a retry is skipped for the rest of the
// cycle, so one failing receiver costs the cycle one attempt and the tenant's other subscriptions go on.
// It returns how many it took up and stops at the first database failure.
func (d Deliverer) Cycle(ctx context.Context) (int, error) {
	if _, ok := tenancy.FromContext(ctx); !ok {
		return 0, tenancy.ErrTenantContextRequired
	}
	if d.DB == nil || d.Client == nil || d.Secrets == nil || d.Egress == nil {
		return 0, ErrUnavailable // nothing is taken up: without an allow-list every delivery would end dead
	}
	for round := 0; round < fanoutRounds; round++ {
		marked, err := d.fanout(ctx)
		if err != nil {
			return 0, err
		}
		if marked < fanoutBatch {
			break
		}
	}
	taken := 0
	skip := []string{} // never nil: a nil array is NULL in SQL, and the claim would match nothing
	for taken < maxPerCycle {
		if err := ctx.Err(); err != nil {
			return taken, err
		}
		retried, worked, err := d.deliverOnce(ctx, skip)
		if err != nil {
			return taken, err
		}
		if !worked {
			break
		}
		taken++
		if retried != "" {
			skip = append(skip, retried)
		}
	}
	return taken, nil
}

// begin opens a transaction bound to the context's tenant.
func (d Deliverer) begin(ctx context.Context) (*sql.Tx, error) {
	tx, err := d.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	if err := tenancy.BindTx(ctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, ErrUnavailable
	}
	return tx, nil
}

func (d Deliverer) fanout(ctx context.Context) (int, error) {
	tx, err := d.begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	marked, err := fanoutEvents(ctx, tx, fanoutBatch)
	if err != nil {
		return 0, ErrUnavailable
	}
	return marked, commit(tx)
}

// deliverOnce takes up one due delivery not of a subscription in skip. It reports whether it took one up
// and, when the attempt ended in a retry, the subscription's id. Three steps:
//  1. the lease (lease): the take-up is counted and committed before anything is sent;
//  2. the attempt, outside any transaction: the checks, the secret and the signed send;
//  3. the settle, in a second transaction: a compare-and-set on the row still pending with the leased
//     count, and for a dead outcome its audit row, so the audit writer's per-tenant lock is taken after
//     the send, never across it.
//
// A failure in step 3 records no outcome: the row stays pending and counted and is not due again before
// its backoff, so it is never re-sent at once, and the tenant's other deliveries go on next cycle.
func (d Deliverer) deliverOnce(ctx context.Context, skip []string) (string, bool, error) {
	scope, _ := tenancy.FromContext(ctx)
	due, found, err := d.lease(ctx, scope.TenantID, skip)
	if err != nil || !found || due.Settled {
		return "", found, err
	}
	o := d.attempt(ctx, scope.TenantID, due)
	if o.retry && due.Attempts >= d.maxAttempts() {
		o.retry, o.state = false, DeliveryDead // the dead letter: never retried silently forever
	}
	tx, err := d.begin(ctx)
	if err != nil {
		return "", true, err
	}
	defer tx.Rollback()
	if o.retry {
		err = retryDelivery(ctx, tx, due.ID, due.Attempts, o.status, o.reason)
	} else {
		err = settleDelivery(ctx, tx, due.ID, due.Attempts, o.status, o.state, o.reason)
	}
	if err == nil && o.state == DeliveryDead {
		err = deadLetterAudit(ctx, tx, scope.TenantID, due.EventType, o.reason)
	}
	if err != nil {
		return "", true, ErrUnavailable
	}
	if err := commit(tx); err != nil {
		return "", true, err
	}
	if o.retry {
		return due.SubscriptionID, true, nil
	}
	return "", true, nil
}

// lease is step 1 of deliverOnce, in its own transaction: it locks the oldest due pending delivery
// (SKIP LOCKED), adds one to its attempts, moves it past the backoff, reads its subscription and stored
// event, and commits; the returned Attempts is the leased count. A delivery already taken up maxAttempts
// times (a settle failed after its last send) is settled dead here instead, with its last recorded reason,
// audited and never sent again (Settled true).
func (d Deliverer) lease(ctx context.Context, tenant string, skip []string) (dueDelivery, bool, error) {
	tx, err := d.begin(ctx)
	if err != nil {
		return dueDelivery{}, false, err
	}
	defer tx.Rollback()
	due, found, err := claimDue(ctx, tx, skip)
	if err != nil {
		return dueDelivery{}, false, ErrUnavailable
	}
	if !found {
		return dueDelivery{}, false, nil
	}
	if due.Attempts >= d.maxAttempts() {
		reason := due.Reason
		if reason == "" {
			reason = ReasonReceiverUnavailable // no outcome of the earlier take-ups was recorded
		}
		err = settleDelivery(ctx, tx, due.ID, due.Attempts, due.LastStatus, DeliveryDead, reason)
		if err == nil {
			err = deadLetterAudit(ctx, tx, tenant, due.EventType, reason)
		}
		if err != nil {
			return dueDelivery{}, false, ErrUnavailable
		}
		due.Settled = true
		return due, true, commit(tx)
	}
	due.Attempts++
	if err := leaseDelivery(ctx, tx, due.ID, d.backoff(due.Attempts)); err != nil {
		return dueDelivery{}, false, ErrUnavailable
	}
	return due, true, commit(tx)
}

// attempt re-checks the delivery against its subscription, the stored event and the allow-list, resolves
// the secret, then signs and sends it. The order is fixed: nothing is sent unless every check passes.
func (d Deliverer) attempt(ctx context.Context, tenant string, due dueDelivery) outcome {
	sub := due.Subscription
	if sub == nil {
		return outcome{state: DeliveryDead, reason: ReasonSubscriptionDeleted}
	}
	if sub.State != StateActive {
		return outcome{state: DeliveryDead, reason: ReasonSubscriptionDeleted}
	}
	if !due.Found {
		return outcome{state: DeliveryDead, reason: ReasonOutboxRowMissing}
	}
	event, err := parseStored(due.Payload, tenant, due.EventType)
	if err != nil {
		return outcome{state: DeliveryDead, reason: ReasonInvalidEvent}
	}
	if !ValidEndpoint(d.Egress, sub.Endpoint) {
		return outcome{state: DeliveryDead, reason: ReasonEndpointRefused}
	}
	secret, err := d.Secrets.Get(ctx, sub.SecretRef)
	if err != nil || len(secret) == 0 {
		return outcome{retry: true, reason: ReasonSecretUnavailable} // the operator may not have placed it yet
	}
	defer clear(secret)
	body, err := protojson.Marshal(event)
	if err != nil {
		return outcome{state: DeliveryDead, reason: ReasonInvalidEvent}
	}
	return classify(d.send(ctx, sub.Endpoint, due.ID, secret, body))
}

// parseStored reads a committed outbox payload: a valid CloudEvent of tenant and of the fanned-out type.
func parseStored(payload []byte, tenant, eventType string) (*platformv1.PlatformCloudEventV1, error) {
	var event platformv1.PlatformCloudEventV1
	if err := protojson.Unmarshal(payload, &event); err != nil {
		return nil, ErrInvalid
	}
	if event.Tenantid != tenant || event.Type != eventType {
		return nil, ErrInvalid
	}
	if _, err := contracts.ParseCloudEventJSON([]byte(protojson.MarshalOptions{EmitUnpopulated: true}.Format(&event))); err != nil {
		return nil, ErrInvalid
	}
	return &event, nil
}

// send makes one signed POST within the attempt deadline and returns the status. Redirects are returned,
// never followed.
func (d Deliverer) send(ctx context.Context, endpoint, deliveryID string, secret, body []byte) (int, error) {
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
	req.Header.Set("Content-Type", "application/cloudevents+json")
	req.Header.Set("User-Agent", deliveryUserAgent)
	req.Header.Set(HeaderDeliveryID, deliveryID)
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

// deadLetterAudit writes the dead letter's audit row in the settling transaction: the reason and the
// event type, never an id, an endpoint or a secret reference.
func deadLetterAudit(ctx context.Context, tx *sql.Tx, tenant, eventType, reason string) error {
	payload, err := json.Marshal(map[string]string{"reason": reason, "event_type": eventType})
	if err != nil {
		return err
	}
	_, err = (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{TenantID: tenant, Actor: "publisher",
		Action: actionDeadLetter, Resource: "event_delivery", Outcome: "failed", Payload: payload})
	return err
}

func (d Deliverer) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

func (d Deliverer) nonce() (string, error) {
	if d.Nonce != nil {
		return d.Nonce()
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func (d Deliverer) backoff(attempt int) time.Duration {
	if d.Backoff != nil {
		return d.Backoff(attempt)
	}
	return DeliveryBackoff(attempt)
}

func (d Deliverer) maxAttempts() int {
	if d.MaxAttempts > 0 {
		return d.MaxAttempts
	}
	return DefaultMaxAttempts
}

func (d Deliverer) timeout() time.Duration {
	if d.Timeout > 0 {
		return d.Timeout
	}
	return sendTimeout
}
