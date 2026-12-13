package eventsub

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/edition"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/netutil"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	eventSource = "urn:pingalert:agentguard:agp:event-subscriptions"
	eventSchema = "https://schemas.agentguard.pingalert.io/v1/event-subscription-event.json"

	// CloudEvent types are hyphenated: the CloudEvents contract (internal/shared/contracts) admits no
	// underscore in a type, while audit actions keep it (as agent's sponsor-policy and the audit trail export).
	eventCreated = "agp.event-subscription.created"
	eventDeleted = "agp.event-subscription.deleted"

	actionCreate = "agp.event_subscription.create"
	actionDelete = "agp.event_subscription.delete"

	envelopePurpose = "agp.event_subscriptions"
	resourceType    = "event_subscription"
)

var (
	traceHex     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	spanHex      = regexp.MustCompile(`^[0-9a-f]{16}$`)
	environments = []string{"local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap"}
)

// Actor must originate from trusted upstream authentication and tracing; the idempotency key is the
// trusted per-request key (Idempotency-Key).
type Actor struct {
	PrincipalID, Role, RequestID, TraceID, SpanID, IdempotencyKey, Environment string
}

type actorKey struct{}

func WithActor(ctx context.Context, actor Actor) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

func actorFrom(ctx context.Context) (Actor, bool) {
	actor, ok := ctx.Value(actorKey{}).(Actor)
	if !ok || actor.Role == "" || !types.Valid(types.PrincipalID(actor.PrincipalID)) || !types.Valid(types.PrincipalID(actor.RequestID)) ||
		!traceHex.MatchString(actor.TraceID) || !spanHex.MatchString(actor.SpanID) ||
		strings.Trim(actor.TraceID, "0") == "" || strings.Trim(actor.SpanID, "0") == "" || !slices.Contains(environments, actor.Environment) {
		return Actor{}, false
	}
	return actor, true
}

type Option func(*Service)

func WithClock(now func() time.Time) Option { return func(s *Service) { s.now = now } }

func WithIDs(ids func() (string, error)) Option { return func(s *Service) { s.ids = ids } }

// WithPack supplies the agp.core entitlement check; without it every call is 404.
func WithPack(enabled func(context.Context) bool) Option {
	return func(s *Service) { s.pack = enabled }
}

// WithEgress supplies the operator's allow-list endpoints must pass; without it (nil) every create is
// ErrEndpointNotAllowed.
func WithEgress(egress *netutil.AllowList) Option { return func(s *Service) { s.egress = egress } }

// WithStreams supplies the licence seam: Create refuses a stream format (ocsf, sentinel, secops) with
// edition.Required(edition.SIEMSinks) while allowed reports false, right after authorization. Without it (nil) every
// format is allowed.
func WithStreams(allowed func() bool) Option { return func(s *Service) { s.streams = allowed } }

type Service struct {
	db     *sql.DB
	now    func() time.Time
	ids    func() (string, error)
	pack   func(context.Context) bool
	egress *netutil.AllowList
	audit  audit.AuditWriter
	outbox events.OutboxWriter
	// streams is the licence seam of the stream formats; nil allows them.
	streams func() bool
}

func NewService(db *sql.DB, opts ...Option) *Service {
	s := &Service{db: db, now: time.Now, ids: types.NewUUIDv7}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (s *Service) enabled(ctx context.Context) bool {
	return s != nil && s.pack != nil && s.pack(ctx)
}

func (s *Service) clock() time.Time { return s.now().UTC().Truncate(time.Microsecond) }

// authorize denies before any side effect: pack, identity, capability and key run before the database.
func (s *Service) authorize(ctx context.Context, write bool) (tenancy.Scope, Actor, error) {
	if !s.enabled(ctx) {
		return tenancy.Scope{}, Actor{}, ErrNotFound
	}
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return tenancy.Scope{}, Actor{}, ErrUnauthenticated
	}
	actor, ok := actorFrom(ctx)
	if !ok {
		return tenancy.Scope{}, Actor{}, ErrUnauthenticated
	}
	if !permitted(actor.Role, write) {
		return tenancy.Scope{}, Actor{}, ErrForbidden
	}
	if write && !validKey(actor.IdempotencyKey) {
		return tenancy.Scope{}, Actor{}, ErrInvalid
	}
	return scope, actor, nil
}

// begin opens a transaction bound to the caller's tenant; a write holds the per-key advisory lock.
func (s *Service) begin(ctx context.Context, scope tenancy.Scope, actor Actor, write bool) (*sql.Tx, error) {
	if s.db == nil {
		return nil, ErrUnavailable
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: !write})
	if err != nil {
		return nil, ErrUnavailable
	}
	if err = tenancy.BindTx(ctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, ErrUnavailable
	}
	if write {
		if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
			scope.TenantID+":eventsub:key:"+actor.IdempotencyKey); err != nil {
			_ = tx.Rollback()
			return nil, ErrUnavailable
		}
	}
	return tx, nil
}

// requestHash binds an idempotency key to the exact request (a replay with a different body is 409).
func requestHash(operation string, body any) string {
	raw, _ := json.Marshal(map[string]any{"op": operation, "body": body})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// sha256Hex is the lowercase hex SHA-256 of s.
func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// replay resolves the committed mutation of key (outbox_events is unique on tenant and key). Found returns
// its subject. The request hash binds the operation, the subscription and the body, so any other use of
// the key is ErrConflict.
func replay(ctx context.Context, tx *sql.Tx, key, hash string) (string, bool, error) {
	gotSubject, gotHash, found, err := eventForKey(ctx, tx, key)
	if err != nil {
		return "", false, ErrUnavailable
	}
	if !found {
		return "", false, nil
	}
	if gotHash != hash {
		return "", false, ErrConflict // the key was used for another operation, subscription or body
	}
	return gotSubject, true, nil
}

// Create files a subscription in the caller's tenant (201), with its audit row and event in the same
// transaction. A replay of the key returns the subscription it created, in its current state. The 21st
// active subscription is ErrLimit (governance 0038's insert trigger). Nothing touches the network.
func (s *Service) Create(ctx context.Context, in CreateInput) (Subscription, error) {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return Subscription{}, err
	}
	if in.Format != nil && streamFormat(*in.Format) && s.streams != nil && !s.streams() {
		return Subscription{}, edition.Required(edition.SIEMSinks)
	}
	sub, err := validateCreate(scope.TenantID, s.egress, in)
	if err != nil {
		return Subscription{}, err
	}
	hash := requestHash("create", sub)
	tx, err := s.begin(ctx, scope, actor, true)
	if err != nil {
		return Subscription{}, err
	}
	defer tx.Rollback()
	if subject, done, err := replay(ctx, tx, actor.IdempotencyKey, hash); err != nil || done {
		if err != nil {
			return Subscription{}, err
		}
		prior, err := subscriptionByID(ctx, tx, subject)
		if err != nil {
			return Subscription{}, storeErr(err)
		}
		return prior, commit(tx)
	}
	id, err := s.ids()
	if err != nil || !types.Valid(types.PrincipalID(id)) {
		return Subscription{}, ErrUnavailable
	}
	sub.ID, sub.State, sub.CreatedBy, sub.CreatedAt = id, StateActive, actor.PrincipalID, s.clock()
	if err = insertSubscription(ctx, tx, scope.TenantID, sub); err != nil {
		return Subscription{}, storeErr(err)
	}
	if streamFormat(sub.Format) {
		if err = insertStreamCursor(ctx, tx, sub.ID); err != nil {
			return Subscription{}, storeErr(err) // before emit: the stream starts at this head, its creation included
		}
	}
	data := map[string]string{"event_types": strings.Join(sub.EventTypes, ","), "format": sub.Format,
		"endpoint_sha256": sha256Hex(sub.Endpoint), "request_sha256": hash}
	if err = s.emit(ctx, tx, scope, actor, sub.CreatedAt, actionCreate, sub.ID, eventCreated, data); err != nil {
		return Subscription{}, err
	}
	return sub, commit(tx)
}

// List returns the tenant's active subscriptions, oldest first.
func (s *Service) List(ctx context.Context) ([]Subscription, error) {
	scope, actor, err := s.authorize(ctx, false)
	if err != nil {
		return nil, err
	}
	tx, err := s.begin(ctx, scope, actor, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	subs, err := listActive(ctx, tx)
	if err != nil {
		return nil, storeErr(err)
	}
	return subs, commit(tx)
}

// Get returns one subscription of the tenant, active or deleted; an unknown or foreign id is ErrNotFound.
func (s *Service) Get(ctx context.Context, id string) (Subscription, error) {
	scope, actor, err := s.authorize(ctx, false)
	if err != nil {
		return Subscription{}, err
	}
	if !types.Valid(types.PrincipalID(id)) {
		return Subscription{}, ErrNotFound
	}
	tx, err := s.begin(ctx, scope, actor, false)
	if err != nil {
		return Subscription{}, err
	}
	defer tx.Rollback()
	sub, err := subscriptionByID(ctx, tx, id)
	if err != nil {
		return Subscription{}, storeErr(err)
	}
	return sub, commit(tx)
}

// Delete ends an active subscription (204): active -> deleted, kept as the record. A replay of the key is
// 204 again; an unknown, foreign or already deleted id is ErrNotFound.
func (s *Service) Delete(ctx context.Context, id string) error {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return err
	}
	if !types.Valid(types.PrincipalID(id)) {
		return ErrNotFound
	}
	hash := requestHash("delete", id)
	tx, err := s.begin(ctx, scope, actor, true)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, done, err := replay(ctx, tx, actor.IdempotencyKey, hash); err != nil || done {
		if err != nil {
			return err
		}
		return commit(tx)
	}
	now := s.clock()
	sub, err := deleteSubscription(ctx, tx, id, now)
	if err != nil {
		return storeErr(err)
	}
	data := map[string]string{"event_types": strings.Join(sub.EventTypes, ","), "format": sub.Format,
		"endpoint_sha256": sha256Hex(sub.Endpoint), "request_sha256": hash, "state": StateDeleted}
	if err = s.emit(ctx, tx, scope, actor, now, actionDelete, id, eventDeleted, data); err != nil {
		return err
	}
	return commit(tx)
}

// envelope derives and validates the ActionEnvelopeV1 for a mutation; its digest binds the audit row and
// event to the authorization input.
func (s *Service) envelope(scope tenancy.Scope, actor Actor, now time.Time, resourceID string) (string, error) {
	actionID, err := types.NewUUIDv7()
	if err != nil {
		return "", ErrUnavailable
	}
	bundle, policyDigest, _ := strings.Cut(rbac.BundleID(), ":sha256:")
	score := uint32(0)
	message := &platformv1.ActionEnvelopeV1{
		Version: "1", ActionId: actionID, TenantId: scope.TenantID,
		Principal:   &platformv1.PrincipalRefV1{Id: actor.PrincipalID, Type: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER},
		Purpose:     envelopePurpose,
		Capability:  capabilityManage,
		Resource:    &platformv1.ResourceRefV1{Type: resourceType, Id: resourceID},
		Environment: actor.Environment, Classification: []string{"internal"},
		Risk:           &platformv1.RiskRefV1{Level: platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW, Score: &score},
		Policy:         &platformv1.PolicyRefV1{BundleId: bundle, Version: "1", Digest: "sha256:" + policyDigest},
		Trace:          &platformv1.TraceContextV1{TraceId: actor.TraceID, SpanId: actor.SpanID},
		OccurredAt:     now.Format(time.RFC3339Nano),
		IdempotencyKey: actor.IdempotencyKey,
	}
	raw, err := (protojson.MarshalOptions{UseProtoNames: true}).Marshal(message)
	if err != nil {
		return "", ErrUnavailable
	}
	if _, err = contracts.ParseActionEnvelopeJSON(raw); err != nil {
		return "", ErrUnavailable
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// emit writes the redacted audit row and its CloudEvent in the caller's transaction. Payloads carry
// strings only and never the endpoint, the secret reference, an id or a tenant.
func (s *Service) emit(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, now time.Time, action, resourceID, eventType string, data map[string]string) error {
	envelopeDigest, err := s.envelope(scope, actor, now, resourceID)
	if err != nil {
		return err
	}
	data["envelope_sha256"] = envelopeDigest
	payload, err := json.Marshal(data)
	if err != nil {
		return ErrUnavailable
	}
	sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + scope.TenantID + ":" + actor.PrincipalID))
	if _, err = s.audit.AppendTx(ctx, tx, audit.Event{
		TenantID: scope.TenantID, OccurredAt: now, Actor: "principal:" + hex.EncodeToString(sum[:]),
		Action: action, Resource: resourceType, Outcome: "success", RequestID: actor.RequestID,
		TraceID: actor.TraceID, PolicyBundle: rbac.BundleID(), Payload: payload,
	}); err != nil {
		return ErrUnavailable
	}
	id, err := types.NewUUIDv7()
	if err != nil {
		return ErrUnavailable
	}
	fields := make(map[string]any, len(data))
	for key, value := range data {
		fields[key] = value
	}
	body, err := structpb.NewStruct(fields)
	if err != nil {
		return ErrUnavailable
	}
	event := &platformv1.PlatformCloudEventV1{
		Specversion: "1.0", Id: id, Source: eventSource, Type: eventType, Subject: resourceID,
		Time: now.Format(time.RFC3339Nano), Datacontenttype: "application/json", Dataschema: eventSchema,
		Tenantid: scope.TenantID, Idempotencykey: actor.IdempotencyKey,
		Traceparent: "00-" + actor.TraceID + "-" + actor.SpanID + "-01", Data: body,
	}
	if err = s.outbox.AddTx(ctx, tx, event); err != nil {
		return ErrUnavailable
	}
	return nil
}

// storeErr keeps domain sentinels and hides every database detail behind ErrUnavailable.
func storeErr(err error) error {
	for _, known := range []error{ErrNotFound, ErrConflict, ErrInvalid, ErrForbidden, ErrUnauthenticated, ErrLimit} {
		if errors.Is(err, known) {
			return err
		}
	}
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		switch pqErr.Code {
		case "54000":
			return ErrLimit // governance 0038: the tenant is at MaxActivePerTenant active subscriptions
		case "23505":
			return ErrConflict
		case "23514":
			return ErrInvalid
		}
	}
	return ErrUnavailable
}

func commit(tx *sql.Tx) error {
	if err := tx.Commit(); err != nil {
		return ErrUnavailable
	}
	return nil
}
