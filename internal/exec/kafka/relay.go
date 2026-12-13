package kafka

import (
	"context"
	"errors"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	defaultProduceTimeout = 5 * time.Second
	maxProduceTimeout     = 30 * time.Second
	maxBackoff            = 5 * time.Minute
)

var errRelayUnavailable = errors.New("kafka: relay unavailable")

// Relay fans the committed outbox events of one tenant (the context's scope) out to Kafka.
// It only reads outbox_events; its whole state is the ledger.
type Relay struct {
	Ledger      Ledger
	Producer    Producer
	TopicPrefix string
	Timeout     time.Duration // per produce; 5 s when unset, at most 30 s
	Metrics     *Metrics
}

// Backoff is the delay before retry number attempt: 1 s doubling, capped at five minutes.
// There is no attempt ceiling: a Kafka outage never drops an event.
func Backoff(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	if attempt > 9 {
		return maxBackoff
	}
	return time.Second << (attempt - 1)
}

// parseStored parses a committed outbox payload and checks it is a valid event of tenant.
func parseStored(payload []byte, tenant string) (*platformv1.PlatformCloudEventV1, error) {
	var event platformv1.PlatformCloudEventV1
	if err := protojson.Unmarshal(payload, &event); err != nil {
		return nil, ErrInvalidEvent
	}
	if event.Tenantid != tenant {
		return nil, ErrTenantMismatch
	}
	if _, err := contracts.ParseCloudEventJSON([]byte(protojson.MarshalOptions{EmitUnpopulated: true}.Format(&event))); err != nil {
		return nil, ErrInvalidEvent
	}
	return &event, nil
}

// DeliverOnce handles at most one due delivery and records its outcome. It reports whether a
// delivery was handled. ErrBrokerUnavailable means the delivery stays pending and was
// rescheduled; it is never recorded as delivered without the broker's acknowledgement.
func (r Relay) DeliverOnce(ctx context.Context) (bool, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return false, tenancy.ErrTenantContextRequired
	}
	if r.Ledger == nil || r.Producer == nil {
		return false, errRelayUnavailable
	}
	claim, err := r.Ledger.Claim(ctx)
	if err != nil {
		return false, err
	}
	if claim == nil {
		return false, nil
	}
	defer claim.Release()
	skip := func(reason string) (bool, error) {
		if err := claim.Skip(ctx, reason); err != nil {
			return true, err
		}
		r.Metrics.skip(reason)
		return true, nil
	}
	if !claim.Found {
		// The canonical row was removed before Kafka delivery: record it and move on.
		return skip(ReasonOutboxRowMissing)
	}
	event, err := parseStored(claim.Payload, scope.TenantID)
	if err != nil {
		return skip(ReasonInvalidEvent)
	}
	record, err := Encode(r.TopicPrefix, scope.TenantID, event)
	if err != nil {
		return skip(ReasonInvalidEvent)
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = defaultProduceTimeout
	}
	if timeout > maxProduceTimeout {
		timeout = maxProduceTimeout
	}
	produceCtx, cancel := context.WithTimeout(ctx, timeout)
	started := time.Now()
	err = r.Producer.Produce(produceCtx, record)
	cancel()
	r.Metrics.observe(time.Since(started))
	switch {
	case err == nil:
		if err := claim.Delivered(ctx); err != nil {
			// Not recorded: the row stays pending and is produced again (at-least-once).
			return true, err
		}
		r.Metrics.outcome("delivered")
		return true, nil
	case errors.Is(err, ErrRecordTooLarge):
		return skip(ReasonRecordTooLarge)
	default:
		attempts := claim.Attempts + 1
		if err := claim.Retry(ctx, attempts, Backoff(attempts)); err != nil {
			return true, err
		}
		r.Metrics.outcome("retry")
		return true, ErrBrokerUnavailable
	}
}

// Cycle discovers newly committed outbox events (batch at a time) and delivers every due
// one. It returns how many deliveries were settled (delivered or skipped) and stops at the
// first failure, so an outage costs one produce attempt per cycle.
func (r Relay) Cycle(ctx context.Context, batch int) (int, error) {
	if _, ok := tenancy.FromContext(ctx); !ok {
		return 0, tenancy.ErrTenantContextRequired
	}
	if r.Ledger == nil || r.Producer == nil {
		return 0, errRelayUnavailable
	}
	if batch < 1 {
		batch = 1
	}
	settled := 0
	finish := func(err error) (int, error) {
		if pending, pendingErr := r.Ledger.Pending(ctx); pendingErr == nil {
			r.Metrics.setPending(pending)
		}
		return settled, err
	}
	for {
		discovered, err := r.Ledger.Discover(ctx, batch)
		if err != nil {
			return finish(err)
		}
		for {
			if err := ctx.Err(); err != nil {
				return finish(err)
			}
			worked, err := r.DeliverOnce(ctx)
			if err != nil {
				return finish(err)
			}
			if !worked {
				break
			}
			settled++
		}
		if discovered < batch {
			return finish(nil)
		}
	}
}
