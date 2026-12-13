package contextfw

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	eventSource = "urn:pingalert:agentguard:agp:context"
	eventSchema = "https://schemas.agentguard.pingalert.io/v1/context-event.json"

	eventACLUpdated       = "agp.context.acl.updated"
	eventRetrievalAllowed = "agp.context.retrieval.allowed"
	eventRetrievalDenied  = "agp.context.retrieval.denied"

	actionACLPut    = "agp.context.acl.put"
	actionAuthorize = "agp.context.retrieval.authorize"

	// capability is the reviewed RBAC capability reused for context administration and
	// retrieval authorization (the RBAC matrix is P0-owned; no new capability is forked).
	// The SourceACL is the fine-grained check.
	capability      = "agent.manage"
	envelopePurpose = "agp.context"
	resourceType    = "context_source"
)

var (
	ErrNotFound        = errors.New("not found")
	ErrConflict        = errors.New("conflict")
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrForbidden       = errors.New("forbidden")
	ErrUnavailable     = errors.New("unavailable")
	ErrInvalid         = errors.New("invalid request")
)

// DeniedError is an ACL deny: 403 with the fixed reason as the only ErrorV1 detail.
type DeniedError struct{ Reason string }

func (e *DeniedError) Error() string        { return "context retrieval denied: " + e.Reason }
func (e *DeniedError) Is(target error) bool { return target == ErrForbidden }

var (
	traceHex     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	spanHex      = regexp.MustCompile(`^[0-9a-f]{16}$`)
	safeKey      = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,256}$`)
	keyLeak      = regexp.MustCompile(`(?i)(password|secret|token|authorization|credential|bearer|sk_live_|ghp_|AKIA)`)
	environments = []string{"local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap"}
)

// StatusOf maps a domain error to its HTTP status and ErrorV1 code.
func StatusOf(err error) (int, string) {
	switch {
	case errors.Is(err, ErrInvalid):
		return 400, "ERROR_CODE_V1_INVALID_ARGUMENT"
	case errors.Is(err, ErrUnauthenticated):
		return 401, "ERROR_CODE_V1_UNAUTHENTICATED"
	case errors.Is(err, ErrForbidden):
		return 403, "ERROR_CODE_V1_PERMISSION_DENIED"
	case errors.Is(err, ErrNotFound):
		return 404, "ERROR_CODE_V1_NOT_FOUND"
	case errors.Is(err, ErrConflict):
		return 409, "ERROR_CODE_V1_ALREADY_EXISTS"
	default:
		return 503, "ERROR_CODE_V1_UNAVAILABLE"
	}
}

// Actor must originate from trusted upstream authentication and tracing; the
// idempotency key is the trusted per-request key (Idempotency-Key).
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

// ACLInput is presence-checked: every field is required (allow_regions may be []), except the
// injection terms: absent or null, they take DefaultInjectionThreshold and deny. A
// PUT replaces the whole ACL, terms included.
type ACLInput struct {
	AllowPrincipals    *[]string `json:"allow_principals"`
	AllowPurposes      *[]string `json:"allow_purposes"`
	MaxClassification  *string   `json:"max_classification"`
	AllowRegions       *[]string `json:"allow_regions"`
	InjectionThreshold *int      `json:"injection_threshold,omitempty"`
	OnInjection        *string   `json:"on_injection,omitempty"`
}

// DestinationInput is presence-checked.
type DestinationInput struct {
	Kind   *string `json:"kind"`
	ID     *string `json:"id"`
	Region *string `json:"region"`
}

// RetrievalInput is the public RetrievalRequest body; tenant and idempotency key come
// from the authenticated context, never the body.
type RetrievalInput struct {
	Principal      *string           `json:"principal"`
	Purpose        *string           `json:"purpose"`
	SourceID       *string           `json:"source_id"`
	QueryRef       *string           `json:"query_ref"`
	Classification *[]string         `json:"classification"`
	Destination    *DestinationInput `json:"destination"`
}

type Option func(*Service)

func WithClock(now func() time.Time) Option { return func(s *Service) { s.now = now } }

func WithIDs(ids func() (string, error)) Option { return func(s *Service) { s.ids = ids } }

// WithPack supplies the agp.context entitlement check; without it every call is 404.
func WithPack(enabled func(context.Context) bool) Option {
	return func(s *Service) { s.pack = enabled }
}

type Service struct {
	db     *sql.DB
	now    func() time.Time
	ids    func() (string, error)
	pack   func(context.Context) bool
	audit  audit.AuditWriter
	outbox events.OutboxWriter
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

// authorize denies before any side effect: pack, identity, RBAC and key checks run before
// the database is reached.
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
	if !rbac.Allowed(actor.Role, capability) {
		return tenancy.Scope{}, Actor{}, ErrForbidden
	}
	if write && (!safeKey.MatchString(actor.IdempotencyKey) || keyLeak.MatchString(actor.IdempotencyKey)) {
		return tenancy.Scope{}, Actor{}, ErrInvalid
	}
	return scope, actor, nil
}

// begin opens a tenant-bound transaction; writes take the per-key advisory lock and any
// extra named locks (always in the same order).
func (s *Service) begin(ctx context.Context, scope tenancy.Scope, actor Actor, write bool, locks ...string) (*sql.Tx, error) {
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
		for _, name := range append([]string{"key:" + actor.IdempotencyKey}, locks...) {
			if err = lock(ctx, tx, scope.TenantID+":contextfw:"+name); err != nil {
				_ = tx.Rollback()
				return nil, ErrUnavailable
			}
		}
	}
	return tx, nil
}

// uniqueList validates a 1..max (or 0..max) list with no duplicates.
func uniqueList(in []string, min, max int, valid func(string) bool) bool {
	if len(in) < min || len(in) > max {
		return false
	}
	for i, v := range in {
		if !valid(v) || slices.Contains(in[:i], v) {
			return false
		}
	}
	return true
}

func validPrincipal(v string) bool { return types.Valid(types.PrincipalID(v)) }

func validateACL(in ACLInput) (SourceACL, error) {
	if in.AllowPrincipals == nil || in.AllowPurposes == nil || in.MaxClassification == nil || in.AllowRegions == nil {
		return SourceACL{}, ErrInvalid
	}
	max, err := taint.ParseClassification(*in.MaxClassification)
	if err != nil || *in.MaxClassification != string(max) {
		return SourceACL{}, ErrInvalid
	}
	if !uniqueList(*in.AllowPrincipals, 1, maxListLength, validPrincipal) || !uniqueList(*in.AllowPurposes, 1, maxListLength, ValidPurpose) ||
		!uniqueList(*in.AllowRegions, 0, maxListLength, ValidRegion) {
		return SourceACL{}, ErrInvalid
	}
	threshold, action := DefaultInjectionThreshold, OnInjectionDeny
	if in.InjectionThreshold != nil {
		threshold = *in.InjectionThreshold
	}
	if in.OnInjection != nil {
		action = *in.OnInjection
	}
	if !ValidInjectionThreshold(threshold) || !ValidOnInjection(action) {
		return SourceACL{}, ErrInvalid
	}
	return SourceACL{AllowPrincipals: slices.Clone(*in.AllowPrincipals), AllowPurposes: slices.Clone(*in.AllowPurposes),
		MaxClassification: string(max), AllowRegions: slices.Clone(*in.AllowRegions), InjectionThreshold: threshold, OnInjection: action}, nil
}

func validateRetrieval(tenant string, in RetrievalInput) (RetrievalRequest, error) {
	if in.Principal == nil || in.Purpose == nil || in.SourceID == nil || in.QueryRef == nil || in.Classification == nil || in.Destination == nil ||
		in.Destination.Kind == nil || in.Destination.ID == nil || in.Destination.Region == nil {
		return RetrievalRequest{}, ErrInvalid
	}
	req := RetrievalRequest{TenantID: tenant, Principal: *in.Principal, Purpose: *in.Purpose, SourceID: *in.SourceID, QueryRef: *in.QueryRef,
		Destination: Destination{Kind: *in.Destination.Kind, ID: *in.Destination.ID, Region: *in.Destination.Region}}
	if !validPrincipal(req.Principal) || !validPrincipal(req.SourceID) || !ValidPurpose(req.Purpose) || !ValidDestination(req.Destination) {
		return RetrievalRequest{}, ErrInvalid
	}
	// query_ref must be an object key under this tenant's prefix (no traversal, no other tenant).
	rel, ok := strings.CutPrefix(req.QueryRef, "tenants/"+tenant+"/")
	if !ok || len(req.QueryRef) > 512 {
		return RetrievalRequest{}, ErrInvalid
	}
	if key, err := object.TenantKey(tenant, rel); err != nil || key != req.QueryRef {
		return RetrievalRequest{}, ErrInvalid
	}
	classes := *in.Classification
	if len(classes) == 0 || len(classes) > 4 {
		return RetrievalRequest{}, ErrInvalid
	}
	for _, raw := range classes {
		c, err := taint.ParseClassification(raw)
		if err != nil || slices.Contains(req.Classification, string(c)) {
			return RetrievalRequest{}, ErrInvalid
		}
		req.Classification = append(req.Classification, string(c))
	}
	return req, nil
}

// requestHash binds an idempotency key to the exact request (a replay with a different
// body is 409).
func requestHash(operation string, body any) string {
	raw, _ := json.Marshal(map[string]any{"op": operation, "body": body})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// replay resolves a committed mutation for the actor's key: found returns the event
// type; a key used for another operation, subject or body conflicts.
func replay(ctx context.Context, tx *sql.Tx, key string, eventTypes []string, subject, hash string) (string, bool, error) {
	gotType, gotSubject, gotHash, found, err := eventForKey(ctx, tx, key)
	if err != nil {
		return "", false, ErrUnavailable
	}
	if !found {
		return "", false, nil
	}
	if !slices.Contains(eventTypes, gotType) || gotHash != hash || (subject != "" && gotSubject != subject) {
		return "", false, ErrConflict
	}
	return gotType, true, nil
}

// GetACL reads one source ACL; a missing or foreign source is ErrNotFound.
func (s *Service) GetACL(ctx context.Context, sourceID string) (SourceACL, error) {
	scope, actor, err := s.authorize(ctx, false)
	if err != nil {
		return SourceACL{}, err
	}
	if !validPrincipal(sourceID) {
		return SourceACL{}, ErrNotFound
	}
	tx, err := s.begin(ctx, scope, actor, false)
	if err != nil {
		return SourceACL{}, err
	}
	defer tx.Rollback()
	acl, err := aclBySource(ctx, tx, sourceID, false)
	if err != nil {
		return SourceACL{}, storeErr(err)
	}
	return acl, commit(tx)
}

// PutACL creates or replaces the ACL of a source in the caller's tenant (version + 1),
// with its audit row and agp.context.acl.updated event in the same transaction.
func (s *Service) PutACL(ctx context.Context, sourceID string, in ACLInput) (SourceACL, error) {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return SourceACL{}, err
	}
	if !validPrincipal(sourceID) {
		return SourceACL{}, ErrNotFound
	}
	next, err := validateACL(in)
	if err != nil {
		return SourceACL{}, err
	}
	hash := requestHash("put_acl", map[string]any{"source_id": sourceID, "acl": in})
	tx, err := s.begin(ctx, scope, actor, true, "source:"+sourceID)
	if err != nil {
		return SourceACL{}, err
	}
	defer tx.Rollback()
	if _, done, err := replay(ctx, tx, actor.IdempotencyKey, []string{eventACLUpdated}, sourceID, hash); err != nil || done {
		if err != nil {
			return SourceACL{}, err
		}
		// A replay returns the terms committed by this key (bound by request_sha256) at the
		// version that commit recorded, not a later version of the row.
		version, err := committedVersion(ctx, tx, actor.IdempotencyKey)
		if err != nil {
			return SourceACL{}, err
		}
		acl, err := aclBySource(ctx, tx, sourceID, false)
		if err != nil {
			return SourceACL{}, storeErr(err)
		}
		next.TenantID, next.SourceID, next.Version = acl.TenantID, sourceID, version
		next.UpdatedAt, next.PolicyDigest = committedAt(ctx, tx, actor.IdempotencyKey, acl.UpdatedAt), ""
		next.PolicyDigest = next.Digest()
		return next, commit(tx)
	}
	now := s.clock()
	current, err := aclBySource(ctx, tx, sourceID, true)
	next.TenantID, next.SourceID, next.UpdatedAt = scope.TenantID, sourceID, now
	switch {
	case errors.Is(err, ErrNotFound):
		next.Version = 1
		err = insertACL(ctx, tx, next)
	case err == nil:
		next.Version = current.Version + 1
		err = updateACL(ctx, tx, next)
	}
	if err != nil {
		return SourceACL{}, storeErr(err)
	}
	next.PolicyDigest = next.Digest()
	data := map[string]string{
		"version": strconv.Itoa(next.Version), "max_classification": next.MaxClassification,
		"allow_purposes": strings.Join(next.AllowPurposes, ","), "allow_regions": strings.Join(next.AllowRegions, ","),
		"injection_threshold": strconv.Itoa(next.InjectionThreshold), "on_injection": next.OnInjection,
		"principal_count": strconv.Itoa(len(next.AllowPrincipals)), "policy_digest": next.PolicyDigest, "request_sha256": hash,
	}
	if err = s.emit(ctx, tx, scope, actor, now, actionACLPut, "success", sourceID, eventACLUpdated, []string{"internal"}, data); err != nil {
		return SourceACL{}, err
	}
	return next, commit(tx)
}

// committedVersion reads the ACL version recorded by the key's committed event.
func committedVersion(ctx context.Context, tx *sql.Tx, key string) (int, error) {
	var raw sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT payload->'data'->>'version' FROM outbox_events WHERE idempotency_key = $1`, key).Scan(&raw); err != nil {
		return 0, ErrUnavailable
	}
	v, err := strconv.Atoi(raw.String)
	if err != nil || v < 1 {
		return 0, ErrUnavailable
	}
	return v, nil
}

// committedAt reads the commit time of the key's event (the ACL updated_at it wrote).
func committedAt(ctx context.Context, tx *sql.Tx, key string, fallback time.Time) time.Time {
	var at time.Time
	if err := tx.QueryRowContext(ctx, `SELECT (payload->>'time')::timestamptz FROM outbox_events WHERE idempotency_key = $1`, key).Scan(&at); err != nil {
		return fallback
	}
	return at.UTC()
}

// Authorize records and decides one RetrievalRequest against the source ACL. Allow
// returns the Retrieval (201); an ACL deny is recorded and returned as *DeniedError
// (403). A missing or foreign source is ErrNotFound and records nothing. The caller may
// only authorize retrievals for its own principal.
func (s *Service) Authorize(ctx context.Context, in RetrievalInput) (Retrieval, error) {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return Retrieval{}, err
	}
	req, err := validateRetrieval(scope.TenantID, in)
	if err != nil {
		return Retrieval{}, err
	}
	if req.Principal != actor.PrincipalID {
		return Retrieval{}, ErrForbidden
	}
	req.IdempotencyKey = actor.IdempotencyKey
	hash := requestHash("authorize", in)
	tx, err := s.begin(ctx, scope, actor, true)
	if err != nil {
		return Retrieval{}, err
	}
	defer tx.Rollback()
	if _, done, err := replay(ctx, tx, actor.IdempotencyKey, []string{eventRetrievalAllowed, eventRetrievalDenied}, "", hash); err != nil || done {
		if err != nil {
			return Retrieval{}, err
		}
		r, err := retrievalByKey(ctx, tx, actor.IdempotencyKey)
		if err != nil {
			return Retrieval{}, storeErr(err)
		}
		if err = commit(tx); err != nil {
			return Retrieval{}, err
		}
		return outcome(r)
	}
	acl, err := aclBySource(ctx, tx, req.SourceID, false)
	if err != nil {
		return Retrieval{}, storeErr(err)
	}
	decision := Evaluate(acl, req)
	if decision.Reason == ReasonNotFound {
		return Retrieval{}, ErrNotFound
	}
	id, err := s.ids()
	if err != nil || !validPrincipal(id) {
		return Retrieval{}, ErrUnavailable
	}
	now := s.clock()
	r := Retrieval{ID: id, SourceID: req.SourceID, Purpose: req.Purpose, Classification: req.Classification, Destination: req.Destination,
		Decision: DecisionAllow, MaxClassification: acl.MaxClassification, AllowRegions: acl.AllowRegions,
		InjectionThreshold: acl.InjectionThreshold, OnInjection: acl.OnInjection, PolicyDigest: acl.PolicyDigest, CreatedAt: now}
	eventType, result := eventRetrievalAllowed, "allowed"
	if !decision.Allow {
		r.Decision, r.Reason, eventType, result = DecisionDeny, decision.Reason, eventRetrievalDenied, "denied"
	}
	row := retrievalRow{Retrieval: r, tenantID: scope.TenantID, principal: req.Principal, queryRef: req.QueryRef, key: actor.IdempotencyKey, aclVersion: acl.Version}
	if err = insertRetrieval(ctx, tx, row); err != nil {
		return Retrieval{}, storeErr(err)
	}
	data := map[string]string{
		"decision": r.Decision, "reason": r.Reason, "purpose": r.Purpose, "classification": strings.Join(r.Classification, ","),
		"destination_kind": r.Destination.Kind, "destination_region": r.Destination.Region, "max_classification": r.MaxClassification,
		"injection_threshold": strconv.Itoa(r.InjectionThreshold), "on_injection": r.OnInjection,
		"policy_digest": r.PolicyDigest, "acl_version": strconv.Itoa(acl.Version), "request_sha256": hash,
	}
	if err = s.emit(ctx, tx, scope, actor, now, actionAuthorize, result, r.ID, eventType, r.Classification, data); err != nil {
		return Retrieval{}, err
	}
	if err = commit(tx); err != nil {
		return Retrieval{}, err
	}
	return outcome(r)
}

func outcome(r Retrieval) (Retrieval, error) {
	if r.Decision != DecisionAllow {
		return r, &DeniedError{Reason: r.Reason}
	}
	r.Reason = ""
	return r, nil
}

// envelope derives and validates the ActionEnvelopeV1 for a mutation; its digest binds
// the audit row and event to the authorization input.
func (s *Service) envelope(scope tenancy.Scope, actor Actor, now time.Time, resourceID string, classification []string) (string, error) {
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
		Capability:  capability,
		Resource:    &platformv1.ResourceRefV1{Type: resourceType, Id: resourceID},
		Environment: actor.Environment, Classification: classification,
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

// emit writes the redacted audit row and its CloudEvent in the caller's transaction.
// Payloads carry strings only and never tenant, principal, source or query identifiers.
func (s *Service) emit(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, now time.Time, action, result, resourceID, eventType string, classification []string, data map[string]string) error {
	envelopeDigest, err := s.envelope(scope, actor, now, resourceID, classification)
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
		Action: action, Resource: resourceType, Outcome: result, RequestID: actor.RequestID,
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
	for _, known := range []error{ErrNotFound, ErrConflict, ErrInvalid, ErrForbidden, ErrUnauthenticated} {
		if errors.Is(err, known) {
			return err
		}
	}
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		switch pqErr.Code {
		case "23505":
			return ErrConflict
		case "23514", "23503":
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
