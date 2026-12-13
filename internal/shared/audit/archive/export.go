// Package archive implements: WORM audit archive export, tamper-evident
// verification, retention/legal hold, the bounded 30-day per-agent evidence trail, the
// privileged-read alert and signed SIEM export. It consumes the P0 audit hash chain
// (audit.AuditWriter, audit.HashEvent), tenancy RLS, the outbox and the ObjectStore; it
// never rewrites them.
package archive

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

var (
	ErrNotFound        = errors.New("not found")
	ErrInvalid         = errors.New("invalid request")
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrForbidden       = errors.New("forbidden")
	ErrConflict        = errors.New("conflict")
	ErrUnavailable     = errors.New("unavailable")
)

const (
	// SegmentFormat versions the archived segment document.
	SegmentFormat = "ent-harness/audit-archive/v1"
	// DefaultSegmentSize bounds events per segment object.
	DefaultSegmentSize = 500
	// AuditCapability is the reviewed RBAC capability (admin, auditor) for every read here.
	AuditCapability = "audit.read"

	ActionArchiveExport = "platform.audit.archive_export"
	EventArchiveExport  = "platform.audit.archive-export"

	eventSource = "urn:pingalert:agentguard:audit:archive"
	eventSchema = "https://schemas.agentguard.pingalert.io/v1/audit-archive-event.json"
	zeroHash    = "0000000000000000000000000000000000000000000000000000000000000000"
	timeLayout  = "2006-01-02T15:04:05.000000Z"
)

var (
	uuidV7   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	hexHash  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	traceHex = regexp.MustCompile(`^[0-9a-f]{32}$`)
	spanHex  = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

// SegmentEvent is one P0 audit event as archived. Payload is the exact stored JSON text,
// kept as a string so re-encoding can never change the hashed bytes.
type SegmentEvent struct {
	Sequence     int64  `json:"sequence"`
	ID           string `json:"id"`
	OccurredAt   string `json:"occurred_at"`
	Actor        string `json:"actor"`
	Action       string `json:"action"`
	Resource     string `json:"resource"`
	Outcome      string `json:"outcome"`
	RequestID    string `json:"request_id"`
	TraceID      string `json:"trace_id"`
	PolicyBundle string `json:"policy_bundle"`
	Payload      string `json:"payload_redacted"`
	PreviousHash string `json:"previous_hash"`
	EventHash    string `json:"event_hash"`
}

// SegmentEventFrom converts a P0 audit event (with its table sequence) for archiving.
func SegmentEventFrom(sequence int64, e audit.Event) SegmentEvent {
	return SegmentEvent{Sequence: sequence, ID: e.ID, OccurredAt: e.OccurredAt.UTC().Truncate(time.Microsecond).Format(timeLayout),
		Actor: e.Actor, Action: e.Action, Resource: e.Resource, Outcome: e.Outcome, RequestID: e.RequestID, TraceID: e.TraceID,
		PolicyBundle: e.PolicyBundle, Payload: string(e.Payload), PreviousHash: e.PreviousHash, EventHash: e.EventHash}
}

// AuditEvent rebuilds the P0 event so audit.HashEvent can recompute its hash.
func (e SegmentEvent) AuditEvent(tenantID string) (audit.Event, error) {
	at, err := time.Parse(time.RFC3339Nano, e.OccurredAt)
	if err != nil {
		return audit.Event{}, ErrInvalid
	}
	return audit.Event{ID: e.ID, TenantID: tenantID, OccurredAt: at.UTC(), Actor: e.Actor, Action: e.Action, Resource: e.Resource,
		Outcome: e.Outcome, RequestID: e.RequestID, TraceID: e.TraceID, PolicyBundle: e.PolicyBundle,
		Payload: json.RawMessage(e.Payload), PreviousHash: e.PreviousHash, EventHash: e.EventHash}, nil
}

// Segment is one WORM archive object: a contiguous run of one tenant's hash chain.
type Segment struct {
	Format        string         `json:"format"`
	TenantID      string         `json:"tenant_id"`
	Index         int64          `json:"segment_index"`
	FirstSequence int64          `json:"first_sequence"`
	LastSequence  int64          `json:"last_sequence"`
	PreviousHash  string         `json:"previous_hash"`
	LastEventHash string         `json:"last_event_hash"`
	Events        []SegmentEvent `json:"events"`
}

// BuildSegments splits chain-ordered events into segments of at most max events that
// never span a calendar month (each lives under its own yyyy/mm prefix).
func BuildSegments(tenantID string, nextIndex int64, previousHash string, evs []SegmentEvent, max int) ([]Segment, error) {
	if !uuidV7.MatchString(tenantID) || max < 1 || nextIndex < 0 || !hexHash.MatchString(previousHash) {
		return nil, ErrInvalid
	}
	var out []Segment
	var cur *Segment
	for _, e := range evs {
		if len(e.OccurredAt) < 7 || e.Sequence < 1 {
			return nil, ErrInvalid
		}
		if cur == nil || len(cur.Events) >= max || cur.Events[0].OccurredAt[:7] != e.OccurredAt[:7] {
			if cur != nil {
				out = append(out, *cur)
				previousHash = cur.LastEventHash
				nextIndex++
			}
			cur = &Segment{Format: SegmentFormat, TenantID: tenantID, Index: nextIndex, FirstSequence: e.Sequence, PreviousHash: previousHash}
		}
		cur.Events = append(cur.Events, e)
		cur.LastSequence = e.Sequence
		cur.LastEventHash = e.EventHash
	}
	if cur != nil {
		out = append(out, *cur)
	}
	return out, nil
}

// RelativeKey is the tenant-relative object key: audit-archive/{yyyy}/{mm}/{index}-{seq}.json.
func (s Segment) RelativeKey() (string, error) {
	if len(s.Events) == 0 || len(s.Events[0].OccurredAt) < 7 {
		return "", ErrInvalid
	}
	month := s.Events[0].OccurredAt
	return fmt.Sprintf("audit-archive/%s/%s/%012d-%020d.json", month[:4], month[5:7], s.Index, s.FirstSequence), nil
}

// ObjectKey is the full key under the P0 tenant prefix tenants/{TenantID}/.
func (s Segment) ObjectKey() (string, error) {
	relative, err := s.RelativeKey()
	if err != nil {
		return "", err
	}
	return object.TenantKey(s.TenantID, relative)
}

// EncodeSegment is the canonical byte form whose SHA-256 the index records.
func EncodeSegment(s Segment) ([]byte, error) {
	body, err := json.Marshal(s)
	if err != nil {
		return nil, ErrInvalid
	}
	return body, nil
}

func sha256Hex(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// SegmentRecord is the immutable index row (table audit_archive_segments) for one segment.
type SegmentRecord struct {
	TenantID        string
	Index           int64
	ObjectKey       string
	FirstSequence   int64
	LastSequence    int64
	FirstOccurredAt time.Time
	LastOccurredAt  time.Time
	EventCount      int
	PreviousHash    string
	LastEventHash   string
	SHA256          string
	RetentionClass  string
	RetainUntil     time.Time
	CreatedAt       time.Time
}

// PutSegment writes a segment write-once (WORM at the application layer): identical bytes
// already present are a no-op, different bytes under the same key are ErrConflict.
func PutSegment(store object.ObjectStore, s Segment, now time.Time) (SegmentRecord, error) {
	if store == nil || len(s.Events) == 0 {
		return SegmentRecord{}, ErrInvalid
	}
	key, err := s.ObjectKey()
	if err != nil {
		return SegmentRecord{}, err
	}
	relative, _ := s.RelativeKey()
	body, err := EncodeSegment(s)
	if err != nil {
		return SegmentRecord{}, err
	}
	digest := sha256Hex(body)
	first, err1 := time.Parse(time.RFC3339Nano, s.Events[0].OccurredAt)
	last, err2 := time.Parse(time.RFC3339Nano, s.Events[len(s.Events)-1].OccurredAt)
	if err1 != nil || err2 != nil {
		return SegmentRecord{}, ErrInvalid
	}
	created := now.UTC().Truncate(time.Microsecond)
	until, err := RetainUntil(ClassAuditEvents, created)
	if err != nil {
		return SegmentRecord{}, err
	}
	record := SegmentRecord{TenantID: s.TenantID, Index: s.Index, ObjectKey: key, FirstSequence: s.FirstSequence, LastSequence: s.LastSequence,
		FirstOccurredAt: first.UTC(), LastOccurredAt: last.UTC(), EventCount: len(s.Events), PreviousHash: s.PreviousHash,
		LastEventHash: s.LastEventHash, SHA256: digest, RetentionClass: string(ClassAuditEvents), RetainUntil: until, CreatedAt: created}
	_, existing, err := store.Get(s.TenantID, key)
	switch {
	case err == nil && sha256Hex(existing) == digest:
		return record, nil
	case err == nil:
		return SegmentRecord{}, ErrConflict
	case !errors.Is(err, object.ErrNotFound):
		return SegmentRecord{}, ErrUnavailable
	}
	ref := object.ObjectRef{TenantID: s.TenantID, Key: relative, SHA256: digest, Size: int64(len(body)),
		Classification: "audit_archive", Encryption: "AES256"}
	if err := store.Put(ref, body); err != nil {
		return SegmentRecord{}, ErrUnavailable
	}
	return record, nil
}

// SegmentIndex lists a tenant's segment records in index order. Implementations must
// return ErrNotFound when the tenant is not the caller's context tenant.
type SegmentIndex interface {
	Segments(ctx context.Context, tenantID string) ([]SegmentRecord, error)
}

// PostgresSegmentIndex reads audit_archive_segments through a tenant-bound transaction.
type PostgresSegmentIndex struct{ DB *sql.DB }

func (p PostgresSegmentIndex) Segments(ctx context.Context, tenantID string) ([]SegmentRecord, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok || scope.TenantID != tenantID {
		return nil, ErrNotFound
	}
	if p.DB == nil {
		return nil, ErrUnavailable
	}
	tx, err := p.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, ErrUnavailable
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		return nil, ErrUnavailable
	}
	out, err := segmentsTx(ctx, tx, tenantID)
	if err != nil {
		return nil, err
	}
	return out, tx.Commit()
}

func segmentsTx(ctx context.Context, tx *sql.Tx, tenantID string) ([]SegmentRecord, error) {
	rows, err := tx.QueryContext(ctx, `SELECT tenant_id, segment_index, object_key, first_sequence, last_sequence, first_occurred_at,
        last_occurred_at, event_count, previous_hash, last_event_hash, segment_sha256, retention_class, retain_until, created_at
        FROM audit_archive_segments WHERE tenant_id = $1 ORDER BY segment_index`, tenantID)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	var out []SegmentRecord
	for rows.Next() {
		var r SegmentRecord
		if err := rows.Scan(&r.TenantID, &r.Index, &r.ObjectKey, &r.FirstSequence, &r.LastSequence, &r.FirstOccurredAt, &r.LastOccurredAt,
			&r.EventCount, &r.PreviousHash, &r.LastEventHash, &r.SHA256, &r.RetentionClass, &r.RetainUntil, &r.CreatedAt); err != nil {
			return nil, ErrUnavailable
		}
		out = append(out, r)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return out, nil
}

// callMeta carries the request, trace and span IDs of the current call.
type callMeta struct{ requestID, traceID, spanID string }

type callMetaKey struct{}

func withCallMeta(ctx context.Context, m callMeta) context.Context {
	return context.WithValue(ctx, callMetaKey{}, m)
}

func callMetaFrom(ctx context.Context) callMeta {
	if m, ok := ctx.Value(callMetaKey{}).(callMeta); ok && m.requestID != "" && traceHex.MatchString(m.traceID) && spanHex.MatchString(m.spanID) {
		return m
	}
	id, _ := newUUIDv7(time.Now())
	trace, _ := randomHex(16)
	span, _ := randomHex(8)
	return callMeta{requestID: id, traceID: trace, spanID: span}
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	if strings.Trim(hex.EncodeToString(b), "0") == "" {
		b[0] = 1
	}
	return hex.EncodeToString(b), nil
}

func newUUIDv7(now time.Time) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	ms := uint64(now.UnixMilli())
	for i := 5; i >= 0; i-- {
		b[i] = byte(ms)
		ms >>= 8
	}
	b[6] = b[6]&0x0f | 0x70
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

// authorize resolves the caller from server-side context only: tenancy scope plus the
// verified identity, which must hold the reviewed audit.read capability.
func authorize(ctx context.Context) (tenancy.Scope, string, string, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return tenancy.Scope{}, "", "", ErrUnauthenticated
	}
	role, principal, ok := audit.VerifiedIdentityFrom(ctx)
	if !ok {
		return tenancy.Scope{}, "", "", ErrUnauthenticated
	}
	if !rbac.Allowed(role, AuditCapability) {
		return tenancy.Scope{}, "", "", ErrForbidden
	}
	return scope, role, principal, nil
}

// actorName hashes the principal so audit actors never carry raw principal UUIDs.
func actorName(tenantID, principalID string) string {
	sum := sha256.Sum256([]byte("ent-harness/audit-actor/v1\x00" + tenantID + "\x00" + principalID))
	return "principal:" + hex.EncodeToString(sum[:])
}

// actionEnvelope derives the ActionEnvelopeV1 for an archive action and validates it
// against the published contract before any side effect.
func actionEnvelope(scope tenancy.Scope, principalID, capability, resourceType, resourceID, idempotencyKey, environment string, meta callMeta, now time.Time) (*platformv1.ActionEnvelopeV1, error) {
	actionID, err := newUUIDv7(now)
	if err != nil {
		return nil, ErrUnavailable
	}
	if environment == "" {
		environment = "staging"
	}
	score := uint32(40)
	bundle := rbac.BundleID()
	envelope := &platformv1.ActionEnvelopeV1{
		Version: "1", ActionId: actionID, TenantId: scope.TenantID,
		Principal:      &platformv1.PrincipalRefV1{Id: principalID, Type: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER},
		Purpose:        "audit-evidence",
		Capability:     capability,
		Resource:       &platformv1.ResourceRefV1{Type: resourceType, Id: resourceID},
		Environment:    environment,
		Risk:           &platformv1.RiskRefV1{Level: platformv1.RiskLevelV1_RISK_LEVEL_V1_MEDIUM, Score: &score},
		Policy:         &platformv1.PolicyRefV1{BundleId: bundle, Version: rbac.MatrixVersion, Digest: strings.TrimPrefix(bundle, rbac.MatrixVersion+":")},
		Trace:          &platformv1.TraceContextV1{TraceId: meta.traceID, SpanId: meta.spanID},
		OccurredAt:     now.UTC().Format(time.RFC3339Nano),
		IdempotencyKey: idempotencyKey,
	}
	wire, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(envelope)
	if err != nil {
		return nil, ErrUnavailable
	}
	if _, err := contracts.ParseActionEnvelopeJSON(wire); err != nil {
		return nil, ErrInvalid
	}
	return envelope, nil
}

// cloudEvent builds a PlatformCloudEventV1 for the outbox; data values are strings.
func cloudEvent(tenantID, eventType, subject, idempotencyKey string, meta callMeta, now time.Time, data map[string]string) (*platformv1.PlatformCloudEventV1, error) {
	id, err := newUUIDv7(now)
	if err != nil {
		return nil, ErrUnavailable
	}
	fields := make(map[string]any, len(data))
	for k, v := range data {
		fields[k] = v
	}
	body, err := structpb.NewStruct(fields)
	if err != nil {
		return nil, ErrInvalid
	}
	return &platformv1.PlatformCloudEventV1{
		Specversion: "1.0", Id: id, Source: eventSource, Type: eventType, Subject: subject,
		Time: now.UTC().Format(time.RFC3339Nano), Datacontenttype: "application/json", Dataschema: eventSchema,
		Tenantid: tenantID, Idempotencykey: idempotencyKey,
		Traceparent: "00-" + meta.traceID + "-" + meta.spanID + "-01", Data: body,
	}, nil
}

// appendAuditAndEvent writes the redacted audit row and its CloudEvent in the caller's
// tenant-bound transaction (the outbox requires the audit row in the same transaction).
func appendAuditAndEvent(ctx context.Context, tx *sql.Tx, e audit.Event, ce *platformv1.PlatformCloudEventV1) error {
	if _, err := (audit.AuditWriter{}).AppendTx(ctx, tx, e); err != nil {
		return ErrUnavailable
	}
	if ce != nil {
		if err := (events.OutboxWriter{}).AddTx(ctx, tx, ce); err != nil {
			return ErrUnavailable
		}
	}
	return nil
}

func stringPayload(data map[string]string) json.RawMessage {
	body, _ := json.Marshal(data)
	return body
}

// Exporter is the archive job: it copies the caller tenant's not-yet-archived audit
// chain into WORM segments under tenants/{tenant}/audit-archive/{yyyy}/{mm}/.
type Exporter struct {
	DB          *sql.DB
	Store       object.ObjectStore
	Now         func() time.Time
	SegmentSize int
	Environment string
	// Policy, when set, evaluates the derived ActionEnvelopeV1 before any side effect.
	Policy func(context.Context, *platformv1.ActionEnvelopeV1) error
}

// ExportSummary lists the segments written by one Export call.
type ExportSummary struct {
	Segments []SegmentRecord
	Events   int
}

func (x *Exporter) now() time.Time {
	if x.Now != nil {
		return x.Now().UTC()
	}
	return time.Now().UTC()
}

// Export archives every audit event after the tenant's last archived segment. It is
// idempotent: re-running after a crash re-derives identical segment bytes.
func (x *Exporter) Export(ctx context.Context) (ExportSummary, error) {
	scope, _, principal, err := authorize(ctx)
	if err != nil {
		return ExportSummary{}, err
	}
	if x.DB == nil || x.Store == nil {
		return ExportSummary{}, ErrUnavailable
	}
	size := x.SegmentSize
	if size <= 0 {
		size = DefaultSegmentSize
	}
	meta := callMetaFrom(ctx)
	envelope, err := actionEnvelope(scope, principal, AuditCapability, "audit_archive", scope.TenantID, "archive:"+meta.requestID, x.Environment, meta, x.now())
	if err != nil {
		return ExportSummary{}, err
	}
	if x.Policy != nil && x.Policy(ctx, envelope) != nil {
		return ExportSummary{}, ErrForbidden
	}
	// Snapshot the chain head first: the export's own audit rows are archived next run,
	// so one run always terminates.
	head, err := x.head(ctx)
	if err != nil {
		return ExportSummary{}, err
	}
	var summary ExportSummary
	for {
		record, n, err := x.exportOne(ctx, scope, principal, meta, size, head)
		if err != nil {
			return summary, err
		}
		if n == 0 {
			return summary, nil
		}
		summary.Segments = append(summary.Segments, record)
		summary.Events += n
	}
}

func (x *Exporter) head(ctx context.Context) (int64, error) {
	tx, err := x.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return 0, ErrUnavailable
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		return 0, ErrUnavailable
	}
	var head int64
	if err := tx.QueryRowContext(ctx, "SELECT coalesce(max(sequence), 0) FROM audit_events").Scan(&head); err != nil {
		return 0, ErrUnavailable
	}
	return head, tx.Commit()
}

// exportOne archives at most one segment in its own tenant-bound transaction.
func (x *Exporter) exportOne(ctx context.Context, scope tenancy.Scope, principal string, meta callMeta, size int, head int64) (SegmentRecord, int, error) {
	tx, err := x.DB.BeginTx(ctx, nil)
	if err != nil {
		return SegmentRecord{}, 0, ErrUnavailable
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		return SegmentRecord{}, 0, ErrUnavailable
	}
	if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 7))", "audit-archive:"+scope.TenantID); err != nil {
		return SegmentRecord{}, 0, ErrUnavailable
	}
	var nextIndex, after int64
	previous := zeroHash
	err = tx.QueryRowContext(ctx, `SELECT segment_index + 1, last_sequence, last_event_hash FROM audit_archive_segments
        WHERE tenant_id = $1 ORDER BY segment_index DESC LIMIT 1`, scope.TenantID).Scan(&nextIndex, &after, &previous)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return SegmentRecord{}, 0, ErrUnavailable
	}
	evs, err := auditEventsAfter(ctx, tx, scope.TenantID, after, head, size)
	if err != nil || len(evs) == 0 {
		return SegmentRecord{}, 0, err
	}
	segments, err := BuildSegments(scope.TenantID, nextIndex, previous, evs, size)
	if err != nil || len(segments) == 0 {
		return SegmentRecord{}, 0, ErrUnavailable
	}
	seg := segments[0]
	if seg.PreviousHash != seg.Events[0].PreviousHash {
		// The live chain no longer links to the archive head: never archive a fork.
		return SegmentRecord{}, 0, ErrConflict
	}
	now := x.now()
	record, err := putOrAdopt(x.Store, seg, now)
	if err != nil {
		return SegmentRecord{}, 0, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO audit_archive_segments (tenant_id, segment_index, object_key, first_sequence, last_sequence,
        first_occurred_at, last_occurred_at, event_count, previous_hash, last_event_hash, segment_sha256, retention_class, retain_until, created_at)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`, record.TenantID, record.Index, record.ObjectKey, record.FirstSequence,
		record.LastSequence, record.FirstOccurredAt, record.LastOccurredAt, record.EventCount, record.PreviousHash, record.LastEventHash,
		record.SHA256, record.RetentionClass, record.RetainUntil, record.CreatedAt)
	if err != nil {
		return SegmentRecord{}, 0, ErrUnavailable
	}
	data := map[string]string{"segment_index": fmt.Sprint(record.Index), "event_count": fmt.Sprint(record.EventCount),
		"segment_digest": "sha256:" + record.SHA256, "retention_class": record.RetentionClass, "retain_until": record.RetainUntil.Format(time.RFC3339)}
	ce, err := cloudEvent(scope.TenantID, EventArchiveExport, "audit_archive", fmt.Sprintf("archive:%d:%s", record.Index, record.SHA256[:16]), meta, now, data)
	if err != nil {
		return SegmentRecord{}, 0, err
	}
	e := audit.Event{TenantID: scope.TenantID, OccurredAt: now, Actor: actorName(scope.TenantID, principal), Action: ActionArchiveExport,
		Resource: "audit_archive", Outcome: "archived", RequestID: meta.requestID, TraceID: meta.traceID, PolicyBundle: rbac.BundleID(), Payload: stringPayload(data)}
	if err := appendAuditAndEvent(ctx, tx, e, ce); err != nil {
		return SegmentRecord{}, 0, err
	}
	if err := tx.Commit(); err != nil {
		return SegmentRecord{}, 0, ErrUnavailable
	}
	return record, record.EventCount, nil
}

func auditEventsAfter(ctx context.Context, tx *sql.Tx, tenantID string, after, head int64, limit int) ([]SegmentEvent, error) {
	rows, err := tx.QueryContext(ctx, `SELECT sequence, id, occurred_at, actor, action, resource, outcome, request_id, trace_id, policy_bundle,
        payload_redacted::text, previous_hash, event_hash FROM audit_events WHERE tenant_id = $1 AND sequence > $2 AND sequence <= $3 ORDER BY sequence LIMIT $4`,
		tenantID, after, head, limit)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	var out []SegmentEvent
	for rows.Next() {
		var e SegmentEvent
		var at time.Time
		if err := rows.Scan(&e.Sequence, &e.ID, &at, &e.Actor, &e.Action, &e.Resource, &e.Outcome, &e.RequestID, &e.TraceID,
			&e.PolicyBundle, &e.Payload, &e.PreviousHash, &e.EventHash); err != nil {
			return nil, ErrUnavailable
		}
		e.OccurredAt = at.UTC().Truncate(time.Microsecond).Format(timeLayout)
		out = append(out, e)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return out, nil
}

// putOrAdopt writes seg write-once (PutSegment). Other bytes under seg's key are, for the next segment index
// (which has no index row yet), most likely the orphan of an export cut between its Put and its commit (the tenant
// or run budget, a signal, a database error, a pod kill); adopts that object when it is a valid
// prefix of seg (adoptOrphan). Anything else stays ErrConflict.
func putOrAdopt(store object.ObjectStore, seg Segment, now time.Time) (SegmentRecord, error) {
	record, err := PutSegment(store, seg, now)
	if errors.Is(err, ErrConflict) {
		return adoptOrphan(store, seg, now)
	}
	return record, err
}

// adoptOrphan returns the index record of the object stored under want's key when that object is a valid prefix of
// want: its bytes are exactly the canonical encoding of want cut to its first k events (1 <= k <= len(want.Events)),
// so the format, tenant, index, first sequence and previous hash (the archive head) are want's and every event
// equals want's event one by one. The record is the stored object's own (its digest, last sequence and count), and
// nothing is written. Any other bytes are ErrConflict.
func adoptOrphan(store object.ObjectStore, want Segment, now time.Time) (SegmentRecord, error) {
	key, err := want.ObjectKey()
	if err != nil {
		return SegmentRecord{}, err
	}
	_, body, err := store.Get(want.TenantID, key)
	if err != nil {
		return SegmentRecord{}, ErrUnavailable
	}
	var stored Segment
	_ = json.Unmarshal(body, &stored) // unreadable bytes are refused below: no prefix encodes to them
	k := len(stored.Events)
	if k < 1 || k > len(want.Events) {
		return SegmentRecord{}, ErrConflict
	}
	prefix := want
	prefix.Events = want.Events[:k]
	prefix.LastSequence, prefix.LastEventHash = want.Events[k-1].Sequence, want.Events[k-1].EventHash
	// Identical bytes make PutSegment a no-op that returns the stored object's record; other bytes are ErrConflict.
	return PutSegment(store, prefix, now)
}
