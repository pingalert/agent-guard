package archive

// SIEM export as a long-running audit-export operation. A tenant administrator
// starts an export of the tenant's audit chain in a time window to a Splunk HEC endpoint
// (POST /v1/audit/exports); the operation is a row of audit_siem_exports (shared migration 0023)
// that ExportWorker (exports_worker.go) delivers in batches through SIEMExporter, under a fenced
// lease, so any control-api replica can resume it. The HEC token and the HMAC signing secret are
// SecretProvider names under tenants/{tenant}/siem-export/, never values.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
)

const (
	ActionSIEMExportStart   = "platform.audit.siem_export_start"
	ActionSIEMExportFinish  = "platform.audit.siem_export_finish"
	EventSIEMExportStarted  = "platform.audit.siem-export-started"
	EventSIEMExportFinished = "platform.audit.siem-export-finished"

	// Operation states (audit_siem_exports.state).
	ExportQueued    = "queued"
	ExportRunning   = "running"
	ExportSucceeded = "succeeded"
	ExportFailed    = "failed"

	// Failure reasons (audit_siem_exports.failure_reason).
	ReasonEndpointNotAllowed = "endpoint_not_allowed"
	ReasonSecretUnavailable  = "secret_unavailable"
	ReasonDeliveryRejected   = "delivery_rejected"
	ReasonDeadlineExceeded   = "deadline_exceeded"
	ReasonTenantNotActive    = "tenant_not_active"

	// MaxActiveExports is the per-tenant cap of queued and running operations whose deadline is
	// ahead; shared 0023's insert trigger enforces it.
	MaxActiveExports = 3
	// MaxExportEvents bounds one operation; a window with more events ends succeeded and truncated.
	MaxExportEvents = 100000
	// DefaultExportBatch is the events per HEC request (at most MaxTrailItems).
	DefaultExportBatch = 500
	// MaxExportWindow bounds one operation's window.
	MaxExportWindow = 30 * day

	maxExportEndpoint = 2048
	exportListLimit   = 50

	// capabilityExportStart: naming an outbound destination for the tenant's audit chain is tenant
	// administration (as eventsub's writes); starting also needs AuditCapability.
	// inventories this call site (its I76).
	capabilityExportStart = rbac.EntitlementManage
)

var (
	// ErrEndpointNotAllowed is a 400 whose only ErrorV1 detail is endpoint_not_allowed.
	ErrEndpointNotAllowed = fmt.Errorf("%w: endpoint not allowed", ErrInvalid)
	// ErrExportLimit: the tenant already has MaxActiveExports queued or running operations.
	ErrExportLimit = errors.New("export limit reached")

	exportSecretName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
)

// StartInput is presence-checked; every field is required.
type StartInput struct {
	Kind           *string `json:"kind"`
	Endpoint       *string `json:"endpoint"`
	Index          *string `json:"index"`
	HECTokenSecret *string `json:"hec_token_secret"`
	SigningSecret  *string `json:"signing_secret"`
	From           *string `json:"from"`
	To             *string `json:"to"`
}

// ExportOperation is one SIEM export operation of the caller's tenant.
type ExportOperation struct {
	ID               string     `json:"id"`
	State            string     `json:"state"`
	Kind             string     `json:"kind"`
	Endpoint         string     `json:"endpoint"`
	Index            string     `json:"index"`
	HECTokenRef      string     `json:"hec_token_ref"`
	SigningSecretRef string     `json:"signing_secret_ref"`
	From             time.Time  `json:"from"`
	To               time.Time  `json:"to"`
	HeadSequence     int64      `json:"head_sequence"`
	CursorSequence   int64      `json:"cursor_sequence"`
	EventsExported   int64      `json:"events_exported"`
	BatchesDelivered int        `json:"batches_delivered"`
	Truncated        bool       `json:"truncated"`
	FailureReason    string     `json:"failure_reason,omitempty"`
	RequestedBy      string     `json:"requested_by"`
	CreatedAt        time.Time  `json:"created_at"`
	StartedAt        *time.Time `json:"started_at,omitempty"`
	FinishedAt       *time.Time `json:"finished_at,omitempty"`
	DeadlineAt       time.Time  `json:"deadline_at"`

	tenantID   string
	requestSHA string
}

// ValidateExportWindow: from < to, at most MaxExportWindow wide, not older than the audit_events
// retention, and not in the future.
func ValidateExportWindow(from, to, now time.Time) error {
	if from.IsZero() || to.IsZero() || !from.Before(to) {
		return ErrInvalid
	}
	if to.Sub(from) > MaxExportWindow {
		return ErrInvalid
	}
	if from.Before(now.Add(-retentionPeriods[ClassAuditEvents])) {
		return ErrInvalid
	}
	if to.After(now.Add(clockSkew)) {
		return ErrInvalid
	}
	return nil
}

func exportSecretPrefix(tenantID string) string {
	return "tenants/" + tenantID + "/siem-export/"
}

// ExportSecretRef is the SecretProvider name of the tenant's export secret called name, or false
// when name is not one plain lowercase name. Every name lands under the tenant's own namespace.
func ExportSecretRef(tenantID, name string) (string, bool) {
	switch {
	case !uuidV7.MatchString(tenantID):
		return "", false
	case !exportSecretName.MatchString(name):
		return "", false
	case strings.Contains(name, ".."):
		return "", false
	case credentialWord.MatchString(name):
		return "", false // a secret's value pasted as its name
	}
	return exportSecretPrefix(tenantID) + name, true
}

// ValidExportSecretRef reports whether ref is an ExportSecretRef of tenantID; the worker checks it
// before it resolves ref.
func ValidExportSecretRef(tenantID, ref string) bool {
	name, ok := strings.CutPrefix(ref, exportSecretPrefix(tenantID))
	if !ok {
		return false // another tenant's namespace, or a platform secret
	}
	_, ok = ExportSecretRef(tenantID, name)
	return ok
}

// exportPermitted: a start needs capabilityExportStart and AuditCapability; a read either.
func exportPermitted(role string, write bool) bool {
	if write {
		return rbac.Allowed(role, capabilityExportStart) && rbac.Allowed(role, AuditCapability)
	}
	return rbac.Allowed(role, AuditCapability) || rbac.Allowed(role, capabilityExportStart)
}

// authorizeExports resolves the caller from server-side context only.
func authorizeExports(ctx context.Context, write bool) (tenancy.Scope, string, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return tenancy.Scope{}, "", ErrUnauthenticated
	}
	role, principal, ok := audit.VerifiedIdentityFrom(ctx)
	if !ok {
		return tenancy.Scope{}, "", ErrUnauthenticated
	}
	if !exportPermitted(role, write) {
		return tenancy.Scope{}, "", ErrForbidden
	}
	return scope, principal, nil
}

func validOperationKey(key string) bool {
	return idempotencyKeyPattern.MatchString(key) && !credentialWord.MatchString(key)
}

// validateStart checks a body against the tenant, the allow-list and the clock before any
// database work.
func validateStart(tenantID string, allowedHosts []string, in StartInput, now time.Time) (ExportOperation, error) {
	if in.Kind == nil || in.Endpoint == nil || in.Index == nil || in.HECTokenSecret == nil || in.SigningSecret == nil || in.From == nil || in.To == nil {
		return ExportOperation{}, ErrInvalid
	}
	if *in.Kind != string(SinkSplunkHEC) {
		return ExportOperation{}, ErrInvalid // adds other sinks
	}
	if !hecIndexPattern.MatchString(*in.Index) || credentialWord.MatchString(*in.Index) {
		return ExportOperation{}, ErrInvalid
	}
	hecRef, ok := ExportSecretRef(tenantID, *in.HECTokenSecret)
	if !ok {
		return ExportOperation{}, ErrInvalid
	}
	signingRef, ok := ExportSecretRef(tenantID, *in.SigningSecret)
	if !ok {
		return ExportOperation{}, ErrInvalid
	}
	from, errFrom := time.Parse(time.RFC3339Nano, *in.From)
	to, errTo := time.Parse(time.RFC3339Nano, *in.To)
	if errFrom != nil || errTo != nil {
		return ExportOperation{}, ErrInvalid
	}
	from, to = from.UTC().Truncate(time.Microsecond), to.UTC().Truncate(time.Microsecond)
	if err := ValidateExportWindow(from, to, now); err != nil {
		return ExportOperation{}, err
	}
	endpoint := *in.Endpoint
	u, err := url.Parse(endpoint)
	if err != nil {
		return ExportOperation{}, ErrEndpointNotAllowed
	}
	sink := TrailExportSink{Kind: SinkSplunkHEC, Endpoint: endpoint, SecretRef: signingRef, ObserveOnly: true, Index: *in.Index, HECTokenRef: hecRef}
	switch {
	case len(endpoint) > maxExportEndpoint:
		return ExportOperation{}, ErrEndpointNotAllowed
	case strings.ContainsAny(endpoint, "?#@ \t\r\n"):
		return ExportOperation{}, ErrEndpointNotAllowed
	case credentialWord.MatchString(endpoint):
		return ExportOperation{}, ErrEndpointNotAllowed
	case (&SIEMExporter{AllowedHosts: allowedHosts}).validateSink(sink) != nil:
		return ExportOperation{}, ErrEndpointNotAllowed
	case u.Path != hecPath: // exactly the HEC path: no prefix segment can carry a HEC token, which GET would return
		return ExportOperation{}, ErrEndpointNotAllowed
	}
	op := ExportOperation{Kind: string(SinkSplunkHEC), Endpoint: endpoint, Index: *in.Index, HECTokenRef: hecRef, SigningSecretRef: signingRef,
		From: from, To: to, tenantID: tenantID}
	op.requestSHA = sha256Hex([]byte(strings.Join([]string{op.Kind, op.Endpoint, op.Index, op.HECTokenRef, op.SigningSecretRef,
		op.From.Format(time.RFC3339Nano), op.To.Format(time.RFC3339Nano)}, "\x00")))
	return op, nil
}

// ExportService starts and reads SIEM export operations.
type ExportService struct {
	DB *sql.DB
	// AllowedHosts is the operator's SIEM host allow-list (CONTROL_API_SIEM_EXPORT_ALLOWED_HOSTS);
	// empty refuses every endpoint.
	AllowedHosts []string
	Now          func() time.Time
}

func (s *ExportService) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

const exportColumns = `id, state, kind, endpoint, hec_index, hec_token_ref, signing_secret_ref, window_from, window_to, head_sequence,
        cursor_sequence, events_exported, batches_delivered, truncated, coalesce(failure_reason, ''), requested_by, created_at, started_at,
        finished_at, deadline_at, tenant_id, request_sha256`

type rowScanner interface{ Scan(dest ...any) error }

func scanExport(row rowScanner, extra ...any) (ExportOperation, error) {
	var op ExportOperation
	var started, finished sql.NullTime
	dest := append([]any{&op.ID, &op.State, &op.Kind, &op.Endpoint, &op.Index, &op.HECTokenRef, &op.SigningSecretRef, &op.From, &op.To,
		&op.HeadSequence, &op.CursorSequence, &op.EventsExported, &op.BatchesDelivered, &op.Truncated, &op.FailureReason, &op.RequestedBy,
		&op.CreatedAt, &started, &finished, &op.DeadlineAt, &op.tenantID, &op.requestSHA}, extra...)
	if err := row.Scan(dest...); errors.Is(err, sql.ErrNoRows) {
		return ExportOperation{}, ErrNotFound
	} else if err != nil {
		return ExportOperation{}, fmt.Errorf("%w: %w", ErrUnavailable, err) // insertErr reads the SQLSTATE
	}
	op.From, op.To, op.CreatedAt, op.DeadlineAt = op.From.UTC(), op.To.UTC(), op.CreatedAt.UTC(), op.DeadlineAt.UTC()
	if started.Valid {
		t := started.Time.UTC()
		op.StartedAt = &t
	}
	if finished.Valid {
		t := finished.Time.UTC()
		op.FinishedAt = &t
	}
	return op, nil
}

func beginBound(ctx context.Context, db *sql.DB, readOnly bool) (*sql.Tx, error) {
	if db == nil {
		return nil, ErrUnavailable
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: readOnly})
	if err != nil {
		return nil, ErrUnavailable
	}
	if err := tenancy.BindTx(ctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, ErrUnavailable
	}
	return tx, nil
}

// Start queues an export under the caller's Idempotency-Key. The same key with the same body
// replays the operation in its current state; with another body it is ErrConflict.
func (s *ExportService) Start(ctx context.Context, idempotencyKey string, in StartInput) (ExportOperation, error) {
	scope, principal, err := authorizeExports(ctx, true)
	if err != nil {
		return ExportOperation{}, err
	}
	if !validOperationKey(idempotencyKey) {
		return ExportOperation{}, ErrInvalid
	}
	now := s.now()
	op, err := validateStart(scope.TenantID, s.AllowedHosts, in, now)
	if err != nil {
		return ExportOperation{}, err
	}
	if s == nil {
		return ExportOperation{}, ErrUnavailable
	}
	// READ COMMITTED (the server default; beginBound sets no isolation): each statement below sees
	// what committed before it.
	tx, err := beginBound(ctx, s.DB, false)
	if err != nil {
		return ExportOperation{}, err
	}
	defer tx.Rollback()
	// The insert trigger's own per-tenant lock (seed 63, re-entrant in this transaction), taken before
	// the replay read: of two concurrent first starts under one key, the second reads the first's
	// committed row and replays it, never 429 or 503.
	if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text, 63))", scope.TenantID); err != nil {
		return ExportOperation{}, ErrUnavailable
	}
	// Only an active tenant starts an export (Q1, ruled by the user). FOR SHARE, as
	// tenancy.AdmitTx: no start commits after a suspension commits.
	var state string
	if err := tx.QueryRowContext(ctx, "SELECT state FROM tenants WHERE id = $1 FOR SHARE", scope.TenantID).Scan(&state); err != nil {
		return ExportOperation{}, ErrUnavailable
	}
	if state != "active" {
		return ExportOperation{}, tenancy.ErrTenantNotActive
	}
	if prior, err := scanExport(tx.QueryRowContext(ctx, "SELECT "+exportColumns+" FROM audit_siem_exports WHERE tenant_id = $1 AND idempotency_key = $2",
		scope.TenantID, idempotencyKey)); err == nil {
		if prior.requestSHA != op.requestSHA {
			return ExportOperation{}, ErrConflict
		}
		return prior, commitOrUnavailable(tx)
	} else if !errors.Is(err, ErrNotFound) {
		return ExportOperation{}, err
	}
	id, err := newUUIDv7(now)
	if err != nil {
		return ExportOperation{}, ErrUnavailable
	}
	var head int64
	if err := tx.QueryRowContext(ctx, "SELECT coalesce(max(sequence), 0) FROM audit_events WHERE tenant_id = $1", scope.TenantID).Scan(&head); err != nil {
		return ExportOperation{}, ErrUnavailable
	}
	created, err := scanExport(tx.QueryRowContext(ctx, `INSERT INTO audit_siem_exports (id, tenant_id, idempotency_key, request_sha256, requested_by,
        kind, endpoint, hec_index, hec_token_ref, signing_secret_ref, window_from, window_to, head_sequence)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING `+exportColumns,
		id, scope.TenantID, idempotencyKey, op.requestSHA, principal, op.Kind, op.Endpoint, op.Index, op.HECTokenRef, op.SigningSecretRef,
		op.From, op.To, head))
	if err != nil {
		return ExportOperation{}, insertErr(err)
	}
	meta := callMetaFrom(ctx)
	data := map[string]string{"kind": created.Kind, "endpoint_sha256": sha256Hex([]byte(created.Endpoint)), "index": created.Index,
		"window_from": created.From.Format(time.RFC3339Nano), "window_to": created.To.Format(time.RFC3339Nano),
		"head_sequence": fmt.Sprint(created.HeadSequence), "request_sha256": created.requestSHA}
	ce, err := cloudEvent(scope.TenantID, EventSIEMExportStarted, created.ID, "aex:start:"+created.ID, meta, now, data)
	if err != nil {
		return ExportOperation{}, err
	}
	e := audit.Event{TenantID: scope.TenantID, OccurredAt: now, Actor: actorName(scope.TenantID, principal), Action: ActionSIEMExportStart,
		Resource: "audit_siem_export", Outcome: ExportQueued, RequestID: meta.requestID, TraceID: meta.traceID, PolicyBundle: rbac.BundleID(),
		Payload: stringPayload(data)}
	if err := appendAuditAndEvent(ctx, tx, e, ce); err != nil {
		return ExportOperation{}, err
	}
	return created, commitOrUnavailable(tx)
}

// insertErr maps the insert trigger's cap (54000) to ErrExportLimit; a unique-key violation (a
// backstop: Start's lock serialises same-key starts) and every other error are ErrUnavailable.
func insertErr(err error) error {
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		switch pqErr.Code {
		case "54000":
			return ErrExportLimit
		}
	}
	return ErrUnavailable
}

func commitOrUnavailable(tx *sql.Tx) error {
	if err := tx.Commit(); err != nil {
		return ErrUnavailable
	}
	return nil
}

// Get returns one operation of the caller's tenant; unknown, malformed and other-tenant ids are the
// same ErrNotFound.
func (s *ExportService) Get(ctx context.Context, id string) (ExportOperation, error) {
	scope, _, err := authorizeExports(ctx, false)
	if err != nil {
		return ExportOperation{}, err
	}
	if !uuidV7.MatchString(id) {
		return ExportOperation{}, ErrNotFound
	}
	if s == nil {
		return ExportOperation{}, ErrUnavailable
	}
	tx, err := beginBound(ctx, s.DB, true)
	if err != nil {
		return ExportOperation{}, err
	}
	defer tx.Rollback()
	op, err := scanExport(tx.QueryRowContext(ctx, "SELECT "+exportColumns+" FROM audit_siem_exports WHERE tenant_id = $1 AND id = $2", scope.TenantID, id))
	if err != nil {
		return ExportOperation{}, err
	}
	return op, commitOrUnavailable(tx)
}

// List returns the caller's tenant's newest operations, at most exportListLimit.
func (s *ExportService) List(ctx context.Context) ([]ExportOperation, error) {
	scope, _, err := authorizeExports(ctx, false)
	if err != nil {
		return nil, err
	}
	if s == nil {
		return nil, ErrUnavailable
	}
	tx, err := beginBound(ctx, s.DB, true)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, "SELECT "+exportColumns+" FROM audit_siem_exports WHERE tenant_id = $1 ORDER BY created_at DESC, id DESC LIMIT $2",
		scope.TenantID, exportListLimit)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	out := []ExportOperation{}
	for rows.Next() {
		op, err := scanExport(rows)
		if err != nil {
			return nil, ErrUnavailable
		}
		out = append(out, op)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return out, commitOrUnavailable(tx)
}
