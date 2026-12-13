package archive

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// ActionTrailExport is the audit action of every export attempt (spec name); the outbox
// CloudEvent type is EventTrailExport because the P0 type grammar forbids "_".
const (
	ActionTrailExport = "platform.audit.trail_export"
	EventTrailExport  = "platform.audit.trail-export"
)

// Ledger states (audit_trail_exports.state).
const (
	StatePending   = "pending"
	StateDelivered = "delivered"
	StateRejected  = "rejected"
	StateFailed    = "failed"
)

// Attempt results recorded in platform.audit.trail_export.
const (
	ResultDelivered = "delivered"
	ResultRejected  = "rejected"
	ResultRetrying  = "retrying"
	ResultFailed    = "failed"
	ResultReplayed  = "replayed"
	ResultConflict  = "conflict"
)

// staleExportLease lets a new caller take over a pending export whose owner crashed.
const staleExportLease = 10 * time.Minute

// ExportRecord is the idempotency ledger row of one (tenant, idempotency key).
type ExportRecord struct {
	TenantID        string
	IdempotencyKey  string
	ExportID        string
	DestinationKind string
	BodySHA256      string
	State           string
	Attempts        int
	ResponseStatus  int
}

// ExportAttempt is one audited export attempt (delivery, replay or conflict).
type ExportAttempt struct {
	ExportID        string
	IdempotencyKey  string
	DestinationKind string
	BodySHA256      string
	Result          string
	RetryCount      int
	HTTPStatus      int
}

// ExportLedger persists export idempotency and audits every attempt.
type ExportLedger interface {
	// Begin inserts a pending record or returns the existing one (existed=true). An export
	// still in progress under another caller is ErrConflict.
	Begin(ctx context.Context, rec ExportRecord) (ExportRecord, bool, error)
	// RecordAttempt writes platform.audit.trail_export (audit row + outbox event) and
	// advances the ledger state in one tenant-bound transaction.
	RecordAttempt(ctx context.Context, a ExportAttempt) error
}

// stateAfter maps an attempt result to the ledger state it sets (replay/conflict: none).
func stateAfter(result string) (string, bool) {
	switch result {
	case ResultDelivered:
		return StateDelivered, true
	case ResultRejected:
		return StateRejected, true
	case ResultFailed:
		return StateFailed, true
	case ResultRetrying:
		return StatePending, true
	}
	return "", false
}

// exportAuditRecord derives the redacted audit row and CloudEvent for one attempt. The
// tenant is the row's tenant_id; payload values are strings (audit_crypto.payload_safe).
func exportAuditRecord(scope tenancy.Scope, actor string, a ExportAttempt, requestID, traceID, spanID string) (audit.Event, *platformv1.PlatformCloudEventV1, error) {
	switch {
	case !exportIDPattern.MatchString(a.ExportID), !hexHash.MatchString(a.BodySHA256),
		a.DestinationKind != string(SinkHTTPS) && a.DestinationKind != string(SinkSplunkHEC), a.RetryCount < 0:
		return audit.Event{}, nil, ErrInvalid
	}
	switch a.Result {
	case ResultDelivered, ResultRejected, ResultRetrying, ResultFailed, ResultReplayed, ResultConflict:
	default:
		return audit.Event{}, nil, ErrInvalid
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	data := map[string]string{"export_id": a.ExportID, "destination_kind": a.DestinationKind, "body_digest": "sha256:" + a.BodySHA256,
		"result": a.Result, "retry_count": fmt.Sprint(a.RetryCount), "http_status": fmt.Sprint(a.HTTPStatus)}
	meta := callMeta{requestID: requestID, traceID: traceID, spanID: spanID}
	ce, err := cloudEvent(scope.TenantID, EventTrailExport, a.ExportID, a.ExportID, meta, now, data)
	if err != nil {
		return audit.Event{}, nil, err
	}
	ce.Idempotencykey = a.ExportID + ":" + ce.Id
	e := audit.Event{TenantID: scope.TenantID, OccurredAt: now, Actor: actor, Action: ActionTrailExport, Resource: "agent_trail",
		Outcome: a.Result, RequestID: requestID, TraceID: traceID, PolicyBundle: rbac.BundleID(), Payload: stringPayload(data)}
	return e, ce, nil
}

// PostgresExportLedger is the audit_trail_exports ledger (migration 0007).
type PostgresExportLedger struct{ DB *sql.DB }

func (p PostgresExportLedger) begin(ctx context.Context) (*sql.Tx, error) {
	if p.DB == nil {
		return nil, ErrUnavailable
	}
	tx, err := p.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	if err := tenancy.BindTx(ctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, ErrUnavailable
	}
	return tx, nil
}

func (p PostgresExportLedger) Begin(ctx context.Context, rec ExportRecord) (ExportRecord, bool, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok || scope.TenantID != rec.TenantID {
		return ExportRecord{}, false, ErrNotFound
	}
	tx, err := p.begin(ctx)
	if err != nil {
		return ExportRecord{}, false, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `INSERT INTO audit_trail_exports (tenant_id, idempotency_key, export_id, destination_kind, body_sha256, state)
        VALUES ($1,$2,$3,$4,$5,'pending') ON CONFLICT (tenant_id, idempotency_key) DO NOTHING`,
		rec.TenantID, rec.IdempotencyKey, rec.ExportID, rec.DestinationKind, rec.BodySHA256)
	if err != nil {
		return ExportRecord{}, false, ErrUnavailable
	}
	if n, _ := res.RowsAffected(); n == 1 {
		if err := tx.Commit(); err != nil {
			return ExportRecord{}, false, ErrUnavailable
		}
		rec.State = StatePending
		return rec, false, nil
	}
	var prior ExportRecord
	var updated time.Time
	err = tx.QueryRowContext(ctx, `SELECT tenant_id, idempotency_key, export_id, destination_kind, body_sha256, state, attempts, response_status, updated_at
        FROM audit_trail_exports WHERE tenant_id = $1 AND idempotency_key = $2 FOR UPDATE`, rec.TenantID, rec.IdempotencyKey).Scan(
		&prior.TenantID, &prior.IdempotencyKey, &prior.ExportID, &prior.DestinationKind, &prior.BodySHA256, &prior.State,
		&prior.Attempts, &prior.ResponseStatus, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return ExportRecord{}, false, ErrUnavailable
	}
	if err != nil {
		return ExportRecord{}, false, ErrUnavailable
	}
	if prior.State == StatePending && prior.BodySHA256 == rec.BodySHA256 && time.Since(updated) < staleExportLease {
		return ExportRecord{}, false, ErrConflict
	}
	if prior.State != StateDelivered && prior.BodySHA256 == rec.BodySHA256 {
		// Take over a failed, rejected or stale export under the same key (lease refresh).
		if _, err := tx.ExecContext(ctx, "UPDATE audit_trail_exports SET state = 'pending', updated_at = now() WHERE tenant_id = $1 AND idempotency_key = $2",
			rec.TenantID, rec.IdempotencyKey); err != nil {
			return ExportRecord{}, false, ErrUnavailable
		}
	}
	if err := tx.Commit(); err != nil {
		return ExportRecord{}, false, ErrUnavailable
	}
	return prior, true, nil
}

func (p PostgresExportLedger) RecordAttempt(ctx context.Context, a ExportAttempt) error {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return ErrUnauthenticated
	}
	_, principal, ok := audit.VerifiedIdentityFrom(ctx)
	if !ok {
		return ErrUnauthenticated
	}
	meta := callMetaFrom(ctx)
	e, ce, err := exportAuditRecord(scope, actorName(scope.TenantID, principal), a, meta.requestID, meta.traceID, meta.spanID)
	if err != nil {
		return err
	}
	tx, err := p.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if state, ok := stateAfter(a.Result); ok {
		res, err := tx.ExecContext(ctx, `UPDATE audit_trail_exports SET state = $3, attempts = greatest(attempts, $4), response_status = $5, updated_at = now()
            WHERE tenant_id = $1 AND idempotency_key = $2 AND export_id = $6`, scope.TenantID, a.IdempotencyKey, state, a.RetryCount+1, a.HTTPStatus, a.ExportID)
		if err != nil {
			return ErrUnavailable
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrUnavailable
		}
	}
	if err := appendAuditAndEvent(ctx, tx, e, ce); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return ErrUnavailable
	}
	return nil
}
