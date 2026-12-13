package toolgw

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"google.golang.org/protobuf/types/known/structpb"
)

// Gateway execute retry path (owns the tool.retry CloudEvent;
// owns the webhook HMAC retry budget and does not emit tool.retry).
//
// An executor that failed WITHOUT performing its side effect may say so by wrapping
// ErrRetryable. The gateway then re-attempts the call, at most MaxExecuteAttempts times
// in total, and before every re-attempt it records one tool.retry PlatformCloudEventV1
// through the registered RetryEmitter. No emitter, or an emit failure, means no retry:
// the original error stands (503). Any other executor error is never retried, so the P3
// behavior is unchanged. The single pre-execute reservation covers every attempt; a
// retry is not a new invocation.

// ErrRetryable marks an executor error after which no side effect happened.
var ErrRetryable = errors.New("toolgw: retryable executor error")

// MaxExecuteAttempts bounds the gateway retry loop (first attempt included).
const MaxExecuteAttempts = 3

const (
	// EventRetry is the CloudEvent type named by the spec.
	EventRetry  = "tool.retry"
	actionRetry = "agp.tool.retry"
	retrySchema = "https://schemas.agentguard.pingalert.io/v1/tool-retry.json"
	outcomeRetr = "retrying"
)

// RetryEvent is one retry decision: Attempt failed retryably and NextAttempt follows.
type RetryEvent struct {
	Attempt     int
	NextAttempt int
	Call        Call
	Record      AuditRecord
}

// retryingExecutor wraps the registered executor for one invocation.
type retryingExecutor struct {
	inner   Executor
	emitter RetryEmitter
	record  AuditRecord
}

func withRetry(inner Executor, emitter RetryEmitter, rec AuditRecord) Executor {
	return retryingExecutor{inner: inner, emitter: emitter, record: rec}
}

func (r retryingExecutor) Execute(ctx context.Context, call Call) (Result, error) {
	for attempt := 1; ; attempt++ {
		result, err := r.inner.Execute(ctx, call)
		if err == nil || !errors.Is(err, ErrRetryable) || attempt >= MaxExecuteAttempts || ctx.Err() != nil {
			return result, err
		}
		if emitErr := r.emitter.Emit(ctx, RetryEvent{Attempt: attempt, NextAttempt: attempt + 1, Call: call, Record: r.record}); emitErr != nil {
			return Result{}, err
		}
	}
}

// retryKey is the event's own deterministic idempotency key: the envelope key digest
// (never the raw key) plus the attempt, so consumers dedupe each retry once.
func retryKey(rec AuditRecord, attempt int) string {
	return "toolgw.retry:" + keyDigest(rec.IdempotencyKey) + ":" + strconv.Itoa(attempt)
}

// RetryCloudEvent builds the tool.retry PlatformCloudEventV1. Data values are strings and
// never carry arguments, output, secrets or UUIDs.
func RetryCloudEvent(tenantID string, ev RetryEvent, id string, now time.Time) (*platformv1.PlatformCloudEventV1, error) {
	data, err := structpb.NewStruct(map[string]any{
		"capability": ev.Call.Capability, "tool_version": strconv.Itoa(ev.Call.ToolVersion), "environment": ev.Call.Environment,
		"attempt": strconv.Itoa(ev.Attempt), "next_attempt": strconv.Itoa(ev.NextAttempt),
		"max_attempts": strconv.Itoa(MaxExecuteAttempts), "envelope_sha256": ev.Record.EnvelopeSHA256,
	})
	if err != nil {
		return nil, err
	}
	return &platformv1.PlatformCloudEventV1{
		Specversion: "1.0", Id: id, Source: eventSource, Type: EventRetry, Subject: ev.Record.ActionID,
		Time: now.UTC().Format(time.RFC3339Nano), Datacontenttype: "application/json", Dataschema: retrySchema,
		Tenantid: tenantID, Idempotencykey: retryKey(ev.Record, ev.Attempt),
		Traceparent: "00-" + ev.Record.TraceID + "-" + ev.Record.SpanID + "-01", Data: data,
	}, nil
}

// PostgresRetryEmitter writes the redacted agp.tool.retry audit row and the tool.retry
// outbox event in one transaction (P0 outbox-requires-audit) in the tenant bound to ctx.
type PostgresRetryEmitter struct {
	DB     *sql.DB
	Audit  audit.AuditWriter
	Outbox events.OutboxWriter
}

func (p PostgresRetryEmitter) Emit(ctx context.Context, ev RetryEvent) error {
	scope, ok := tenancy.FromContext(ctx)
	if !ok || scope.TenantID != ev.Call.TenantID {
		return ErrDependency
	}
	recorder := PostgresRecorder{DB: p.DB, Audit: p.Audit, Outbox: p.Outbox}
	tx, err := recorder.begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	rec := ev.Record
	rec.Outcome, rec.Reason = outcomeRetr, "retry_attempt_"+strconv.Itoa(ev.Attempt)
	if err = recorder.appendAudit(ctx, tx, scope, rec, actionRetry); err != nil {
		return err
	}
	id, err := types.NewUUIDv7()
	if err != nil {
		return ErrDependency
	}
	event, err := RetryCloudEvent(scope.TenantID, ev, id, time.Now())
	if err != nil {
		return ErrDependency
	}
	if err = p.Outbox.AddTx(ctx, tx, event); err != nil {
		return ErrDependency
	}
	if err = tx.Commit(); err != nil {
		return ErrDependency
	}
	return nil
}
