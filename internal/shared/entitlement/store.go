package entitlement

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strconv"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

var (
	ErrForbidden    = errors.New("forbidden")
	ErrInvalidState = errors.New("invalid state")
	ErrUnavailable  = errors.New("unavailable")
	ErrConflict     = errors.New("idempotency conflict")
)

const (
	entitlementEventSource = "urn:pingalert:agentguard:entitlement"
	entitlementEventType   = "platform.entitlement.changed"
	entitlementEventSchema = "https://schemas.agentguard.pingalert.io/v1/entitlement-changed.json"
)

// VerifiedMutation must originate from trusted upstream authentication/tracing,
// never a request body or an unchecked role/idempotency header.
type VerifiedMutation struct {
	Role, PrincipalID, RequestID, TraceID, SpanID, IdempotencyKey string
}

type Audit interface {
	AppendTx(context.Context, *sql.Tx, audit.Event) (audit.Event, error)
}
type AuditFunc func(context.Context, *sql.Tx, audit.Event) (audit.Event, error)

func (f AuditFunc) AppendTx(ctx context.Context, tx *sql.Tx, e audit.Event) (audit.Event, error) {
	return f(ctx, tx, e)
}

type Outbox interface {
	AddTx(context.Context, *sql.Tx, *platformv1.PlatformCloudEventV1) error
}
type OutboxFunc func(context.Context, *sql.Tx, *platformv1.PlatformCloudEventV1) error

func (f OutboxFunc) AddTx(ctx context.Context, tx *sql.Tx, e *platformv1.PlatformCloudEventV1) error {
	return f(ctx, tx, e)
}

var uuidV7 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
var traceHex = regexp.MustCompile(`^[0-9a-f]{32}$`)
var spanHex = regexp.MustCompile(`^[0-9a-f]{16}$`)
var safeKey = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,256}$`)

func missingWriter(writer any) bool {
	if writer == nil {
		return true
	}
	value := reflect.ValueOf(writer)
	switch value.Kind() {
	case reflect.Ptr, reflect.Func, reflect.Interface:
		return value.IsNil()
	}
	return false
}

func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	ms := uint64(time.Now().UnixMilli())
	for i := 5; i >= 0; i-- {
		b[i] = byte(ms)
		ms >>= 8
	}
	b[6] = b[6]&0x0f | 0x70
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

type Store struct {
	db      *sql.DB
	audit   Audit
	outbox  Outbox
	install kernel.Entitlements
	// missingEnabled reads a missing tenant row for an installed pack as on (MissingRowEnabled).
	missingEnabled bool
}

// Option configures a Store at construction.
type Option func(*Store)

// MissingRowEnabled makes State read a tenant without an entitlements row for an installed
// pack as the install state (enabled, or licensed when the install is licensed) instead of off
// (CONTROL_API_PACKS_DEFAULT=enabled; refused at boot in staging and prod-saas). An
// explicit row (an off row included), an install-level off, an unknown pack, a missing tenant
// and every database error keep their results.
func MissingRowEnabled() Option {
	return func(s *Store) { s.missingEnabled = true }
}

func (s *Store) Known(pack kernel.PackID) bool {
	if s == nil {
		return false
	}
	_, ok := s.install[pack]
	return ok
}

func (s *Store) InstallEnabled(pack kernel.PackID) bool {
	return s != nil && s.install[pack] == kernel.PackEnabled
}

// The install map is trusted configuration (modules.*.enabled), never request input.
// Copy it so a caller cannot enable a pack through a mutable map after construction.
func NewPostgres(db *sql.DB, audit Audit, outbox Outbox, install kernel.Entitlements, opts ...Option) *Store {
	states := make(kernel.Entitlements, len(install))
	for pack, state := range install {
		states[pack] = state
	}
	s := &Store{db: db, audit: audit, outbox: outbox, install: states}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// State reads canonical state on every call, never cached. A missing row is off, or, with
// MissingRowEnabled, the install state (licensed for a licensed install, else enabled).
func (s *Store) State(ctx context.Context, pack kernel.PackID) (kernel.PackState, error) {
	if _, ok := tenancy.FromContext(ctx); !ok {
		return kernel.PackOff, tenancy.ErrTenantContextRequired
	}
	if !s.Known(pack) {
		return kernel.PackOff, nil
	}
	install := s.install[pack]
	if install != kernel.PackEnabled && install != kernel.PackLicensed {
		return kernel.PackOff, nil
	}
	if s.db == nil {
		return kernel.PackOff, ErrUnavailable
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return kernel.PackOff, ErrUnavailable
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return kernel.PackOff, ErrUnavailable
	}
	var state kernel.PackState
	err = tx.QueryRowContext(ctx, "SELECT state FROM entitlements WHERE pack_id = $1", pack).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		if s.missingEnabled {
			if install == kernel.PackLicensed {
				return kernel.PackLicensed, nil
			}
			return kernel.PackEnabled, nil
		}
		return kernel.PackOff, nil
	}
	if err != nil {
		return kernel.PackOff, ErrUnavailable
	}
	if err := tx.Commit(); err != nil {
		return kernel.PackOff, ErrUnavailable
	}
	if state != kernel.PackOff && state != kernel.PackLicensed && state != kernel.PackEnabled {
		return kernel.PackOff, ErrUnavailable
	}
	if install == kernel.PackLicensed && state == kernel.PackEnabled {
		return kernel.PackLicensed, nil
	}
	return state, nil
}

// Set atomically persists entitlement, audit and outbox under a tenant-bound transaction.
func (s *Store) Set(ctx context.Context, mutation VerifiedMutation, pack kernel.PackID, state kernel.PackState) error {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return tenancy.ErrTenantContextRequired
	}
	if !rbac.Allowed(mutation.Role, "entitlement.manage") {
		return ErrForbidden
	}
	if !s.Known(pack) {
		return ErrForbidden
	}
	if state != kernel.PackOff && state != kernel.PackLicensed && state != kernel.PackEnabled {
		return ErrInvalidState
	}
	if !uuidV7.MatchString(mutation.PrincipalID) || !uuidV7.MatchString(mutation.RequestID) || !traceHex.MatchString(mutation.TraceID) || !spanHex.MatchString(mutation.SpanID) || mutation.TraceID == "00000000000000000000000000000000" || mutation.SpanID == "0000000000000000" || !safeKey.MatchString(mutation.IdempotencyKey) {
		return ErrForbidden
	}
	if s == nil || s.db == nil || missingWriter(s.audit) || missingWriter(s.outbox) {
		return ErrUnavailable
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		return ErrUnavailable
	}
	// Serialize retries before examining the unique tenant/key outbox record.
	if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", scope.TenantID+":"+mutation.IdempotencyKey); err != nil {
		return ErrUnavailable
	}
	var previousType, previousAggregateType, previousAggregateID string
	var previousPayload []byte
	err = tx.QueryRowContext(ctx, "SELECT event_type,aggregate_type,aggregate_id,payload FROM outbox_events WHERE tenant_id=$1 AND idempotency_key=$2", scope.TenantID, mutation.IdempotencyKey).Scan(&previousType, &previousAggregateType, &previousAggregateID, &previousPayload)
	if err == nil {
		previousEvent, parseErr := contracts.ParseCloudEventJSON(previousPayload)
		if parseErr != nil || previousEvent.Data == nil || previousType != entitlementEventType || previousAggregateType != entitlementEventType || previousAggregateID != string(pack) || previousEvent.Type != entitlementEventType || previousEvent.Source != entitlementEventSource || previousEvent.Dataschema != entitlementEventSchema || previousEvent.Subject != string(pack) || previousEvent.Tenantid != scope.TenantID || previousEvent.Idempotencykey != mutation.IdempotencyKey {
			return ErrConflict
		}
		previousData := previousEvent.Data.AsMap()
		if len(previousData) != 3 || previousData["pack"] != string(pack) || previousData["state"] != string(state) {
			return ErrConflict
		}
		previousRevision, ok := previousData["revision"].(string)
		if !ok {
			return ErrConflict
		}
		var currentState string
		var currentRevision int64
		if err := tx.QueryRowContext(ctx, "SELECT state, revision FROM entitlements WHERE tenant_id=$1 AND pack_id=$2", scope.TenantID, pack).Scan(&currentState, &currentRevision); err != nil {
			return ErrUnavailable
		}
		if currentState != string(state) || currentRevision < 1 || previousRevision != strconv.FormatInt(currentRevision, 10) {
			return ErrConflict
		}
		if err := tx.Commit(); err != nil {
			return ErrUnavailable
		}
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return ErrUnavailable
	}
	var revision int64
	err = tx.QueryRowContext(ctx, `INSERT INTO entitlements (tenant_id,pack_id,state,revision) VALUES ($1,$2,$3,1)
		ON CONFLICT (tenant_id,pack_id) DO UPDATE SET state = EXCLUDED.state, revision = entitlements.revision + 1
		RETURNING revision`, scope.TenantID, pack, state).Scan(&revision)
	if err != nil || revision < 1 {
		return ErrUnavailable
	}
	revisionText := strconv.FormatInt(revision, 10)
	payload, err := json.Marshal(map[string]string{"pack": string(pack), "state": string(state), "revision": revisionText})
	if err != nil {
		return ErrUnavailable
	}
	actor := sha256.Sum256([]byte("ent-harness/actor/v1:" + scope.TenantID + ":" + mutation.PrincipalID))
	actorName := "principal:" + hex.EncodeToString(actor[:])
	bundle := rbac.BundleID()
	auditRow, err := s.audit.AppendTx(ctx, tx, audit.Event{TenantID: scope.TenantID, Actor: actorName, Action: "entitlement.set", Resource: string(pack), Outcome: "success", RequestID: mutation.RequestID, TraceID: mutation.TraceID, PolicyBundle: bundle, Payload: payload})
	if err != nil {
		return ErrUnavailable
	}
	var matched int
	err = tx.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE id=$1 AND tenant_id=$2 AND actor=$3
		AND action='entitlement.set' AND resource=$4 AND outcome='success' AND request_id=$5
		AND trace_id=$6 AND policy_bundle=$7 AND payload_redacted::jsonb=$8::jsonb
		AND xmin::text::bigint=(pg_current_xact_id()::text::bigint % 4294967296)`,
		auditRow.ID, scope.TenantID, actorName, pack, mutation.RequestID, mutation.TraceID, bundle, string(payload)).Scan(&matched)
	if err != nil || matched != 1 {
		return ErrUnavailable
	}
	id, err := newID()
	if err != nil {
		return ErrUnavailable
	}
	data, err := structpb.NewStruct(map[string]any{"pack": string(pack), "state": string(state), "revision": revisionText})
	if err != nil {
		return ErrUnavailable
	}
	event := &platformv1.PlatformCloudEventV1{Specversion: "1.0", Id: id, Source: entitlementEventSource, Type: entitlementEventType, Subject: string(pack), Time: time.Now().UTC().Format(time.RFC3339Nano), Datacontenttype: "application/json", Dataschema: entitlementEventSchema, Tenantid: scope.TenantID, Idempotencykey: mutation.IdempotencyKey, Traceparent: "00-" + mutation.TraceID + "-" + mutation.SpanID + "-01", Data: data}
	canonical, err := protojson.Marshal(event)
	if err != nil {
		return ErrUnavailable
	}
	if _, err = contracts.ParseCloudEventJSON(canonical); err != nil {
		return ErrUnavailable
	}
	if err := s.outbox.AddTx(ctx, tx, event); err != nil {
		return ErrUnavailable
	}
	err = tx.QueryRowContext(ctx, `SELECT count(*) FROM outbox_events WHERE id=$1 AND tenant_id=$2
		AND idempotency_key=$3 AND event_type=$4 AND aggregate_type=$4 AND aggregate_id=$5
		AND payload=$6::jsonb AND payload->'data'->>'pack'=$5 AND payload->'data'->>'state'=$7
		AND payload->'data'->>'revision'=$8
		AND xmin::text::bigint=(pg_current_xact_id()::text::bigint % 4294967296)`,
		event.Id, scope.TenantID, mutation.IdempotencyKey, event.Type, pack, string(canonical), state, revisionText).Scan(&matched)
	if err != nil || matched != 1 {
		return ErrUnavailable
	}
	if err := tx.Commit(); err != nil {
		return ErrUnavailable
	}
	return nil
}

// Resolve produces a fresh per-tenant registration snapshot, including workloads.
func (s *Store) Resolve(ctx context.Context, packs []kernel.Pack) (kernel.Resolution, error) {
	states := make(kernel.Entitlements)
	for _, pack := range packs {
		if pack == nil {
			return kernel.Resolution{}, ErrUnavailable
		}
		state, err := s.State(ctx, pack.ID())
		if err != nil {
			return kernel.Resolution{}, err
		}
		states[pack.ID()] = state
	}
	return (kernel.Registry{Packs: packs, Entitlements: states}).Resolve()
}
