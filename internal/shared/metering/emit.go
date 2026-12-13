// Package metering emits usage events for later billing. It never carries prices:
// billing, rating and invoicing are out of scope and consume these events downstream.
package metering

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
	"strconv"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"google.golang.org/protobuf/types/known/structpb"
)

type Dimension string

const (
	DimensionIngest  Dimension = "ingest"
	DimensionEval    Dimension = "eval"
	DimensionGateway Dimension = "gateway"
)

const (
	EventSource = "urn:pingalert:agentguard:metering"
	EventSchema = "https://schemas.agentguard.pingalert.io/v1/usage-event.json"
	typePrefix  = "platform.usage."
	redacted    = "[REDACTED]"
)

var (
	ErrInvalidUsage = errors.New("invalid usage event")
	ErrPriceField   = fmt.Errorf("usage events must not carry prices: %w", ErrInvalidUsage)
	ErrUnavailable  = errors.New("metering unavailable")
)

var (
	uuidV7    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	traceHex  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	spanHex   = regexp.MustCompile(`^[0-9a-f]{16}$`)
	safeKey   = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,256}$`)
	keyLeak   = regexp.MustCompile(`(?i)(password|secret|token|authorization|credential|bearer|sk_live_|ghp_|AKIA)`)
	priceLike = regexp.MustCompile(`(?i)(price|cost|amount|currency|usd|eur|charge|invoice|billing|rate_card|fee|tariff|sku)`)
)

// Usage is a counted quantity of one dimension over a UTC window. It has no price field.
type Usage struct {
	Dimension   Dimension
	Count       int64
	WindowStart time.Time
	WindowEnd   time.Time
}

// Meta must come from trusted upstream authentication and tracing.
type Meta struct {
	PrincipalID, RequestID, TraceID, SpanID, IdempotencyKey string
}

func knownDimension(d Dimension) bool {
	return d == DimensionIngest || d == DimensionEval || d == DimensionGateway
}

func window(u Usage) string {
	return u.WindowStart.UTC().Format(time.RFC3339) + "/" + u.WindowEnd.UTC().Format(time.RFC3339)
}

func validate(tenantID string, u Usage, meta Meta) (string, error) {
	if !uuidV7.MatchString(tenantID) || !knownDimension(u.Dimension) || u.Count < 1 || u.Count > 1_000_000_000_000 ||
		u.WindowStart.IsZero() || u.WindowEnd.IsZero() || !u.WindowStart.Before(u.WindowEnd) {
		return "", ErrInvalidUsage
	}
	if !traceHex.MatchString(meta.TraceID) || !spanHex.MatchString(meta.SpanID) || strings.Trim(meta.TraceID, "0") == "" || strings.Trim(meta.SpanID, "0") == "" {
		return "", ErrInvalidUsage
	}
	key := meta.IdempotencyKey + "/usage." + string(u.Dimension)
	if meta.IdempotencyKey == "" || !safeKey.MatchString(key) || keyLeak.MatchString(key) {
		return "", ErrInvalidUsage
	}
	return key, nil
}

// BuildEvent returns the PlatformCloudEventV1 platform.usage.<dimension> with data exactly
// {tenant_id,dimension,count,window}, all strings. The P0 outbox redacts the tenant_id data
// value on write; consumers attribute usage by the canonical tenantid extension.
func BuildEvent(tenantID string, u Usage, meta Meta, now time.Time) (*platformv1.PlatformCloudEventV1, error) {
	key, err := validate(tenantID, u, meta)
	if err != nil {
		return nil, err
	}
	id, err := newID(now)
	if err != nil {
		return nil, ErrUnavailable
	}
	data, err := structpb.NewStruct(map[string]any{
		"tenant_id": tenantID,
		"dimension": string(u.Dimension),
		"count":     strconv.FormatInt(u.Count, 10),
		"window":    window(u),
	})
	if err != nil {
		return nil, ErrInvalidUsage
	}
	return &platformv1.PlatformCloudEventV1{
		Specversion: "1.0", Id: id, Source: EventSource, Type: typePrefix + string(u.Dimension),
		Subject: "usage." + string(u.Dimension), Time: now.UTC().Format(time.RFC3339Nano),
		Datacontenttype: "application/json", Dataschema: EventSchema, Tenantid: tenantID,
		Idempotencykey: key, Traceparent: "00-" + meta.TraceID + "-" + meta.SpanID + "-01", Data: data,
	}, nil
}

// ValidateUsageEvent rejects any usage event that carries a price-like field, a numeric
// value, an unknown field or dimension, or a malformed window. Consumers should call it too.
func ValidateUsageEvent(event *platformv1.PlatformCloudEventV1) error {
	if event == nil || event.Data == nil || !strings.HasPrefix(event.Type, typePrefix) {
		return ErrInvalidUsage
	}
	fields := event.Data.AsMap()
	for key := range fields {
		if priceLike.MatchString(key) {
			return ErrPriceField
		}
	}
	if len(fields) != 4 {
		return ErrInvalidUsage
	}
	values := map[string]string{}
	for _, key := range []string{"tenant_id", "dimension", "count", "window"} {
		value, ok := fields[key].(string)
		if !ok {
			return ErrInvalidUsage
		}
		if priceLike.MatchString(value) && key != "tenant_id" {
			return ErrPriceField
		}
		values[key] = value
	}
	dimension := Dimension(values["dimension"])
	if !knownDimension(dimension) || event.Type != typePrefix+string(dimension) {
		return ErrInvalidUsage
	}
	if values["tenant_id"] != event.Tenantid && values["tenant_id"] != redacted {
		return ErrInvalidUsage
	}
	count, err := strconv.ParseInt(values["count"], 10, 64)
	if err != nil || count < 1 || strconv.FormatInt(count, 10) != values["count"] {
		return ErrInvalidUsage
	}
	start, end, ok := strings.Cut(values["window"], "/")
	if !ok {
		return ErrInvalidUsage
	}
	from, errFrom := time.Parse(time.RFC3339, start)
	to, errTo := time.Parse(time.RFC3339, end)
	if errFrom != nil || errTo != nil || !from.Before(to) || from.Location() != time.UTC || to.Location() != time.UTC {
		return ErrInvalidUsage
	}
	return nil
}

// Journal adapts the P0 AuditWriter and OutboxWriter for tenancy.Lifecycle (which cannot
// import them: both import tenancy) and records usage. The zero value is ready to use.
type Journal struct {
	Audit  audit.AuditWriter
	Outbox events.OutboxWriter
}

func (j Journal) AppendAuditTx(ctx context.Context, tx *sql.Tx, entry tenancy.AuditEntry) error {
	_, err := j.Audit.AppendTx(ctx, tx, audit.Event{
		TenantID: entry.TenantID, OccurredAt: entry.OccurredAt, Actor: entry.Actor, Action: entry.Action,
		Resource: entry.Resource, Outcome: entry.Outcome, RequestID: entry.RequestID, TraceID: entry.TraceID,
		PolicyBundle: entry.PolicyBundle, Payload: entry.Payload,
	})
	return err
}

func (j Journal) AddEventTx(ctx context.Context, tx *sql.Tx, event *platformv1.PlatformCloudEventV1) error {
	return j.Outbox.AddTx(ctx, tx, event)
}

// RecordTx appends a redacted usage audit row and then the usage CloudEvent in the caller's
// tenant-bound transaction (the run/ingest/gateway transaction that consumed the usage).
// A replay of the same caller idempotency key records nothing new.
func (j Journal) RecordTx(ctx context.Context, tx *sql.Tx, u Usage, meta Meta) error {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return tenancy.ErrTenantContextRequired
	}
	if tx == nil || !uuidV7.MatchString(meta.PrincipalID) || !uuidV7.MatchString(meta.RequestID) {
		return ErrInvalidUsage
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	event, err := BuildEvent(scope.TenantID, u, meta, now)
	if err != nil {
		return err
	}
	if err = ValidateUsageEvent(event); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", scope.TenantID+":"+event.Idempotencykey); err != nil {
		return ErrUnavailable
	}
	var existing string
	err = tx.QueryRowContext(ctx, "SELECT event_type FROM outbox_events WHERE idempotency_key = $1", event.Idempotencykey).Scan(&existing)
	if err == nil {
		if existing != event.Type {
			return ErrInvalidUsage
		}
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return ErrUnavailable
	}
	payload, err := json.Marshal(map[string]string{"dimension": string(u.Dimension), "count": strconv.FormatInt(u.Count, 10), "window": window(u)})
	if err != nil {
		return ErrUnavailable
	}
	sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + scope.TenantID + ":" + meta.PrincipalID))
	if err = j.AppendAuditTx(ctx, tx, tenancy.AuditEntry{
		TenantID: scope.TenantID, OccurredAt: now, Actor: "principal:" + hex.EncodeToString(sum[:]),
		Action: "usage." + string(u.Dimension), Resource: "usage", Outcome: "success",
		RequestID: meta.RequestID, TraceID: meta.TraceID, PolicyBundle: rbac.BundleID(), Payload: payload,
	}); err != nil {
		return ErrUnavailable
	}
	if err = j.AddEventTx(ctx, tx, event); err != nil {
		return ErrUnavailable
	}
	return nil
}

func newID(now time.Time) (string, error) {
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
