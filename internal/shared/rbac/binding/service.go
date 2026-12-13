package binding

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

var (
	traceHex     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	spanHex      = regexp.MustCompile(`^[0-9a-f]{16}$`)
	environments = []string{"local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap"}
)

// validActor: a role, a request id and a non-zero trace and span from the bridge, and a known environment.
func validActor(actor Actor) bool {
	return actor.Role != "" && types.Valid(types.PrincipalID(actor.RequestID)) && traceHex.MatchString(actor.TraceID) &&
		spanHex.MatchString(actor.SpanID) && strings.Trim(actor.TraceID, "0") != "" && strings.Trim(actor.SpanID, "0") != "" &&
		slices.Contains(environments, actor.Environment)
}

type Option func(*Service)

func WithClock(now func() time.Time) Option { return func(s *Service) { s.now = now } }

func WithIDs(ids func() (string, error)) Option { return func(s *Service) { s.ids = ids } }

// Service is the role-binding API over the tenancy_app pool.
type Service struct {
	db     *sql.DB
	now    func() time.Time
	ids    func() (string, error)
	audit  audit.AuditWriter
	outbox events.OutboxWriter
}

// NewService binds the pool. Without one every authorized call is ErrUnavailable.
func NewService(db *sql.DB, opts ...Option) *Service {
	s := &Service{db: db, now: time.Now, ids: types.NewUUIDv7}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (s *Service) clock() time.Time { return s.now().UTC().Truncate(time.Microsecond) }

// authorize denies before any side effect: identity, then permitted, then the key, all before the database.
func (s *Service) authorize(ctx context.Context, write bool) (tenancy.Scope, Actor, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return tenancy.Scope{}, Actor{}, ErrUnauthenticated
	}
	actor, ok := actorFrom(ctx)
	if !ok || !validActor(actor) {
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
	if s == nil || s.db == nil {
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
			scope.TenantID+":rbac-binding:key:"+actor.IdempotencyKey); err != nil {
			_ = tx.Rollback()
			return nil, ErrUnavailable
		}
	}
	return tx, nil
}

// requestHash binds an idempotency key to the exact request by one authenticated principal: a replay with a
// different body is 409, and another admin reusing the key is a different request (409), never a replay of the
// first admin's write (as hitl and riskcontext bind the caller).
func requestHash(operation, principalID string, body any) string {
	raw, _ := json.Marshal(map[string]any{"domain": "ent-harness/rbac/role-binding/v1", "op": operation,
		"principal": strings.ToLower(principalID), "body": body})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// payload is the data of a binding write's audit row and CloudEvent: strings only, never an id, a tenant or a
// name (emit adds envelope_sha256).
func payload(b RoleBinding, hash string) map[string]string {
	return map[string]string{"subject_kind": b.Subject.Kind, "role": b.Role, "scope_kind": b.Scope.Kind,
		"state": b.State, "request_sha256": hash}
}

// replay resolves the committed write of key (outbox_events is unique on tenant and key). Found returns its
// subject (the binding id). Only request_sha256 is compared: it binds the operation, the caller and the body, so
// any other use of the key is ErrConflict.
func replay(ctx context.Context, tx *sql.Tx, key, hash string) (string, bool, error) {
	gotSubject, gotHash, found, err := eventForKey(ctx, tx, key)
	if err != nil {
		return "", false, ErrUnavailable
	}
	if !found {
		return "", false, nil
	}
	if gotHash != hash {
		return "", false, ErrConflict
	}
	return gotSubject, true, nil
}

// Create binds a subject to a role on an agent set (201), with its audit row and event in the same transaction.
// A replay of the key returns the binding it created, in its current state.
func (s *Service) Create(ctx context.Context, in CreateInput) (RoleBinding, error) {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return RoleBinding{}, err
	}
	b, err := validateCreate(in)
	if err != nil {
		return RoleBinding{}, err
	}
	hash := requestHash("create", actor.PrincipalID, b)
	tx, err := s.begin(ctx, scope, actor, true)
	if err != nil {
		return RoleBinding{}, err
	}
	defer tx.Rollback()
	if subject, done, err := replay(ctx, tx, actor.IdempotencyKey, hash); err != nil || done {
		if err != nil {
			return RoleBinding{}, err
		}
		prior, err := bindingByID(ctx, tx, scope.TenantID, subject)
		if err != nil {
			return RoleBinding{}, storeErr(err)
		}
		return prior, commit(tx)
	}
	subjectKind := "user"
	if b.Subject.Kind == SubjectGroup {
		subjectKind = "group"
	}
	if err = requirePrincipal(ctx, tx, scope.TenantID, b.Subject.ID, subjectKind); err != nil {
		return RoleBinding{}, err
	}
	if err = requirePrincipal(ctx, tx, scope.TenantID, b.Scope.OwnerGroupID, "group"); err != nil {
		return RoleBinding{}, err
	}
	id, err := s.ids()
	if err != nil || !types.Valid(types.PrincipalID(id)) {
		return RoleBinding{}, ErrUnavailable
	}
	b.ID, b.State, b.CreatedBy, b.CreatedAt = id, StateActive, actor.PrincipalID, s.clock()
	if err = insertBinding(ctx, tx, scope.TenantID, b); err != nil {
		return RoleBinding{}, storeErr(err)
	}
	if err = s.emit(ctx, tx, scope, actor, b.CreatedAt, actionCreate, b.ID, eventCreated, payload(b, hash)); err != nil {
		return RoleBinding{}, err
	}
	return b, commit(tx)
}

// List returns one page of the tenant's live bindings ordered by id.
func (s *Service) List(ctx context.Context, limit int, cursor string) (ListPage, error) {
	scope, actor, err := s.authorize(ctx, false)
	if err != nil {
		return ListPage{}, err
	}
	if limit < 1 || limit > MaxPage || (cursor != "" && !uuidPattern.MatchString(cursor)) {
		return ListPage{}, ErrInvalid
	}
	tx, err := s.begin(ctx, scope, actor, false)
	if err != nil {
		return ListPage{}, err
	}
	defer tx.Rollback()
	items, err := listLive(ctx, tx, scope.TenantID, cursor, limit)
	if err != nil {
		return ListPage{}, storeErr(err)
	}
	page := ListPage{Items: items}
	if len(page.Items) > limit {
		page.Items = page.Items[:limit]
		last := page.Items[limit-1].ID
		page.NextCursor = &last
	}
	return page, commit(tx)
}

// Get returns one binding of the tenant, live or revoked; an unknown, foreign or malformed id is ErrNotFound.
func (s *Service) Get(ctx context.Context, id string) (RoleBinding, error) {
	scope, actor, err := s.authorize(ctx, false)
	if err != nil {
		return RoleBinding{}, err
	}
	if !uuidPattern.MatchString(id) {
		return RoleBinding{}, ErrNotFound
	}
	tx, err := s.begin(ctx, scope, actor, false)
	if err != nil {
		return RoleBinding{}, err
	}
	defer tx.Rollback()
	b, err := bindingByID(ctx, tx, scope.TenantID, id)
	if err != nil {
		return RoleBinding{}, storeErr(err)
	}
	return b, commit(tx)
}

// Revoke ends a live binding (204), kept as the record. A replay of the key is 204 again; an unknown, foreign,
// malformed or already revoked id is ErrNotFound.
func (s *Service) Revoke(ctx context.Context, id string) error {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return err
	}
	if !uuidPattern.MatchString(id) {
		return ErrNotFound
	}
	hash := requestHash("revoke", actor.PrincipalID, id)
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
	b, err := revokeBinding(ctx, tx, scope.TenantID, id, actor.PrincipalID, now)
	if err != nil {
		return storeErr(err)
	}
	if err = s.emit(ctx, tx, scope, actor, now, actionRevoke, id, eventRevoked, payload(b, hash)); err != nil {
		return err
	}
	return commit(tx)
}

// envelope derives and validates the ActionEnvelopeV1 of a write; its digest binds the audit row and event to the
// authorization input.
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
		Capability:  envelopeCapability,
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

// emit writes the audit row and its CloudEvent in the caller's transaction. Their data is payload plus
// envelope_sha256: strings only, never an id, a tenant or a name.
func (s *Service) emit(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, now time.Time, action, resourceID, eventType string, data map[string]string) error {
	envelopeDigest, err := s.envelope(scope, actor, now, resourceID)
	if err != nil {
		return err
	}
	data["envelope_sha256"] = envelopeDigest
	raw, err := json.Marshal(data)
	if err != nil {
		return ErrUnavailable
	}
	sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + scope.TenantID + ":" + actor.PrincipalID))
	if _, err = s.audit.AppendTx(ctx, tx, audit.Event{
		TenantID: scope.TenantID, OccurredAt: now, Actor: "principal:" + hex.EncodeToString(sum[:]),
		Action: action, Resource: resourceType, Outcome: "success", RequestID: actor.RequestID,
		TraceID: actor.TraceID, PolicyBundle: rbac.BundleID(), Payload: raw,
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
