package events

import (
	"context"
	"database/sql"
	"errors"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"google.golang.org/protobuf/encoding/protojson"
)

var ErrPublishFailed = errors.New("outbox sink rejected event")

type Sink interface {
	Publish(context.Context, *platformv1.PlatformCloudEventV1) error
}
type SinkFunc func(context.Context, *platformv1.PlatformCloudEventV1) error

func (f SinkFunc) Publish(ctx context.Context, e *platformv1.PlatformCloudEventV1) error {
	return f(ctx, e)
}

type Publisher struct {
	DB          *sql.DB
	Sink        Sink
	SinkTimeout time.Duration
	MaxAttempts int
}

func publishAcknowledged(sinkErr, deadlineErr error) bool {
	return sinkErr == nil && deadlineErr == nil
}

// PollOnce locks one tenant-scoped row through sink acknowledgement and commits its outcome.
// A crash rolls the lock and status back; a restarted poller can deliver the same event again.
func (p Publisher) PollOnce(ctx context.Context) error {
	if p.DB == nil || p.Sink == nil {
		return errors.New("publisher unavailable")
	}
	if _, ok := tenancy.FromContext(ctx); !ok {
		return tenancy.ErrTenantContextRequired
	}
	limit := p.SinkTimeout
	if limit <= 0 || limit > 30*time.Second {
		limit = 5 * time.Second
	}
	ceiling := p.MaxAttempts
	if ceiling <= 0 {
		ceiling = 5
	}
	txCtx, cancel := context.WithTimeout(ctx, limit+5*time.Second)
	defer cancel()
	tx, err := p.DB.BeginTx(txCtx, nil)
	if err != nil {
		return errors.New("outbox transaction unavailable")
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(txCtx, tx); err != nil {
		return errors.New("outbox scope unavailable")
	}
	var id string
	var raw []byte
	var attempts int
	err = tx.QueryRowContext(txCtx, `SELECT id,payload,attempts FROM outbox_events
		WHERE published_at IS NULL AND NOT poisoned AND available_at <= now()
		ORDER BY available_at,id LIMIT 1 FOR UPDATE SKIP LOCKED`).Scan(&id, &raw, &attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return errors.New("outbox claim failed")
	}
	var event platformv1.PlatformCloudEventV1
	scope, _ := tenancy.FromContext(ctx)
	if err := protojson.Unmarshal(raw, &event); err != nil || event.Tenantid != scope.TenantID || validateEvent(&event) != nil {
		if _, err := (audit.AuditWriter{}).AppendTx(txCtx, tx, audit.Event{Actor: "publisher", Action: "outbox.quarantine", Resource: "event", Outcome: "failed"}); err != nil {
			return errors.New("outbox quarantine audit unavailable")
		}
		if _, err := tx.ExecContext(txCtx, "UPDATE outbox_events SET attempts=attempts+1,poisoned=true,last_error='invalid_event' WHERE id=$1", id); err != nil {
			return errors.New("outbox quarantine unavailable")
		}
		if err := tx.Commit(); err != nil {
			return errors.New("outbox quarantine unavailable")
		}
		return errors.New("invalid stored event")
	}
	sinkCtx, stop := context.WithTimeout(txCtx, limit)
	sinkErr := p.Sink.Publish(sinkCtx, &event)
	acknowledged := publishAcknowledged(sinkErr, sinkCtx.Err())
	stop()
	if acknowledged {
		if _, err := tx.ExecContext(txCtx, "UPDATE outbox_events SET published_at=now(),last_error='' WHERE id=$1", id); err != nil {
			return errors.New("outbox acknowledgement unavailable")
		}
		if err := tx.Commit(); err != nil {
			return errors.New("outbox acknowledgement unavailable")
		}
		return nil
	}
	attempts, delay, poison := retryOutcome(attempts, ceiling)
	if poison {
		if _, err := (audit.AuditWriter{}).AppendTx(txCtx, tx, audit.Event{Actor: "publisher", Action: "outbox.quarantine", Resource: "event", Outcome: "failed"}); err != nil {
			return errors.New("outbox quarantine audit unavailable")
		}
	}
	// Never persist the sink error: it may contain credentials, customer data, or a tenant ID.
	if _, err := tx.ExecContext(txCtx, `UPDATE outbox_events SET attempts=$2,available_at=now()+$3::interval,
		poisoned=$4,last_error='sink_rejected' WHERE id=$1`, id, attempts, delay.String(), poison); err != nil {
		return errors.New("outbox retry unavailable")
	}
	if err := tx.Commit(); err != nil {
		return errors.New("outbox retry unavailable")
	}
	return ErrPublishFailed
}
