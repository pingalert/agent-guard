package tenancy

import (
	"context"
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
	"unicode"
	"unicode/utf8"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

// TenantLifecycleState is the persisted tenants.state vocabulary (migration 0006).
type TenantLifecycleState string

const (
	LifecycleActive      TenantLifecycleState = "active"
	LifecycleSuspended   TenantLifecycleState = "suspended"
	LifecycleOffboarding TenantLifecycleState = "offboarding"
	LifecycleOffboarded  TenantLifecycleState = "offboarded"
)

type LifecycleTransition string

const (
	TransitionSuspend          LifecycleTransition = "suspend"
	TransitionResume           LifecycleTransition = "resume"
	TransitionOffboardBegin    LifecycleTransition = "offboard_begin"
	TransitionOffboardComplete LifecycleTransition = "offboard_complete"
)

// WorkKind names the new work a suspended tenant may not start.
type WorkKind string

const (
	WorkAgentRun      WorkKind = "agent_run"
	WorkEvaluationRun WorkKind = "evaluation_run"
	WorkIngest        WorkKind = "ingest"
)

var (
	ErrFailedPrecondition = errors.New("failed precondition")
	ErrIllegalTransition  = fmt.Errorf("illegal tenant lifecycle transition: %w", ErrFailedPrecondition)
	ErrLegalHold          = fmt.Errorf("legal hold blocks offboard: %w", ErrFailedPrecondition)
	ErrTenantNotActive    = fmt.Errorf("tenant is not active: %w", ErrFailedPrecondition)
	errLegalHoldUnchanged = fmt.Errorf("legal hold unchanged: %w", ErrFailedPrecondition)

	ErrUnauthenticated = errors.New("unauthenticated")
	ErrForbidden       = errors.New("forbidden")
	ErrInvalid         = errors.New("invalid request")
	ErrConflict        = errors.New("idempotency conflict")
	ErrUnavailable     = errors.New("unavailable")
)

const (
	lifecycleEventSource = "urn:pingalert:agentguard:tenancy:lifecycle"
	lifecycleEventSchema = "https://schemas.agentguard.pingalert.io/v1/tenant-lifecycle-event.json"

	eventOnboarded        = "platform.tenant.onboarded"
	eventProvisioned      = "platform.tenant.provisioned"
	eventSuspended        = "platform.tenant.suspended"
	eventResumed          = "platform.tenant.resumed"
	eventOffboarding      = "platform.tenant.offboarding"
	eventOffboarded       = "platform.tenant.offboarded"
	eventLegalHoldSet     = "platform.tenant.legal-hold-set"
	eventLegalHoldCleared = "platform.tenant.legal-hold-released"

	// Tenant lifecycle is admin-only: it reuses the reviewed matrix's admin-only
	// install-management capability until the matrix gains a dedicated one.
	lifecycleCapability = "entitlement.manage"
	auditResource       = "tenant"
)

var (
	lifecycleTraceHex = regexp.MustCompile(`^[0-9a-f]{32}$`)
	lifecycleSpanHex  = regexp.MustCompile(`^[0-9a-f]{16}$`)
	lifecycleSafeKey  = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,200}$`)
	lifecycleKeyLeak  = regexp.MustCompile(`(?i)(password|secret|token|authorization|credential|bearer|sk_live_|ghp_|AKIA)`)
	slugPattern       = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	credentialText    = regexp.MustCompile(`(?i)(bearer\s|(password|passwd|secret|token|api[_-]?key|authorization)\s*[:=]|ghp_|gho_|github_pat_|sk[_-]live|AKIA[0-9A-Z]{8}|-----BEGIN)`)
)

// LegalHold is the tenant-level hold (not the P6 published-gold hold).
type LegalHold struct {
	Held    bool       `json:"held"`
	Reason  string     `json:"reason"`
	HeldAt  *time.Time `json:"held_at"`
	ActorID string     `json:"actor_id"`
}

// TenantLifecycle is the public lifecycle view of the caller's own tenant.
type TenantLifecycle struct {
	ID             string               `json:"id"`
	OrganizationID string               `json:"organization_id"`
	Slug           string               `json:"slug"`
	State          TenantLifecycleState `json:"state"`
	Revision       int64                `json:"lifecycle_revision"`
	StateChangedAt time.Time            `json:"state_changed_at"`
	LegalHold      LegalHold            `json:"legal_hold"`
}

type OnboardInput struct {
	Slug             string `json:"slug"`
	OrganizationName string `json:"organization_name"`
}

type OffboardInput struct {
	Stage string `json:"stage"`
}

type LegalHoldInput struct {
	Held   *bool  `json:"held"`
	Reason string `json:"reason"`
}

// NextState is the pure lifecycle state machine. Offboarded is terminal, and a held
// legal hold blocks every offboard step with FAILED_PRECONDITION.
func NextState(from TenantLifecycleState, transition LifecycleTransition, hold LegalHold) (TenantLifecycleState, error) {
	var to TenantLifecycleState
	switch {
	case from == LifecycleActive && transition == TransitionSuspend:
		to = LifecycleSuspended
	case from == LifecycleSuspended && transition == TransitionResume:
		to = LifecycleActive
	case (from == LifecycleActive || from == LifecycleSuspended) && transition == TransitionOffboardBegin:
		to = LifecycleOffboarding
	case from == LifecycleOffboarding && transition == TransitionOffboardComplete:
		to = LifecycleOffboarded
	default:
		return from, ErrIllegalTransition
	}
	if (to == LifecycleOffboarding || to == LifecycleOffboarded) && hold.Held {
		return from, ErrLegalHold
	}
	return to, nil
}

func ParseLifecycleState(raw string) (TenantLifecycleState, error) {
	switch state := TenantLifecycleState(raw); state {
	case LifecycleActive, LifecycleSuspended, LifecycleOffboarding, LifecycleOffboarded:
		return state, nil
	}
	return "", ErrUnavailable
}

func admitsNewWork(state TenantLifecycleState, kind WorkKind) error {
	switch kind {
	case WorkAgentRun, WorkEvaluationRun, WorkIngest:
	default:
		return ErrInvalid
	}
	if state != LifecycleActive {
		return ErrTenantNotActive
	}
	return nil
}

// LifecycleActor must originate from trusted upstream authentication and tracing,
// never from a request body or an unchecked header.
type LifecycleActor struct {
	PrincipalID, Role, RequestID, TraceID, SpanID, IdempotencyKey string
}

type lifecycleActorKey struct{}

func WithLifecycleActor(ctx context.Context, actor LifecycleActor) context.Context {
	return context.WithValue(ctx, lifecycleActorKey{}, actor)
}

func LifecycleActorFrom(ctx context.Context) (LifecycleActor, bool) {
	if ctx == nil {
		return LifecycleActor{}, false
	}
	actor, ok := ctx.Value(lifecycleActorKey{}).(LifecycleActor)
	if !ok || actor.Role == "" || !tenantUUID.MatchString(actor.PrincipalID) || !tenantUUID.MatchString(actor.RequestID) ||
		!lifecycleTraceHex.MatchString(actor.TraceID) || !lifecycleSpanHex.MatchString(actor.SpanID) ||
		strings.Trim(actor.TraceID, "0") == "" || strings.Trim(actor.SpanID, "0") == "" {
		return LifecycleActor{}, false
	}
	return actor, true
}

// AuditEntry mirrors the P0 audit event without importing internal/shared/audit, which
// itself imports tenancy. Payload values must be strings (audit_crypto.payload_safe).
type AuditEntry struct {
	TenantID, Actor, Action, Resource, Outcome, RequestID, TraceID, PolicyBundle string
	OccurredAt                                                                   time.Time
	Payload                                                                      []byte
}

// Journal appends the redacted audit row and then its outbox CloudEvent inside the
// caller's tenant-bound transaction. metering.Journal adapts the P0 AuditWriter and
// OutboxWriter; the outbox guard rejects an event without an audit row in the same tx.
type Journal interface {
	AppendAuditTx(ctx context.Context, tx *sql.Tx, entry AuditEntry) error
	AddEventTx(ctx context.Context, tx *sql.Tx, event *platformv1.PlatformCloudEventV1) error
}

type LifecycleOption func(*Lifecycle)

// WithLifecyclePolicy evaluates the derived ActionEnvelopeV1 before any side effect.
func WithLifecyclePolicy(policy func(context.Context, *platformv1.ActionEnvelopeV1) error) LifecycleOption {
	return func(l *Lifecycle) { l.policy = policy }
}

func WithLifecycleClock(now func() time.Time) LifecycleOption {
	return func(l *Lifecycle) { l.now = now }
}

func WithLifecycleEnvironment(environment string) LifecycleOption {
	return func(l *Lifecycle) { l.environment = environment }
}

// WithLifecycleNotify calls notify with the tenant's id after a state transition (suspend, resume, offboard
// begin or complete) commits, a replayed one included, outside the transaction and before the call returns
// (control-api republishes the tenant's kill snapshot). It is not called for a refused, failed or
// legal-hold call. notify must bound its own work; a nil notify is ignored.
func WithLifecycleNotify(notify func(ctx context.Context, tenantID string)) LifecycleOption {
	return func(l *Lifecycle) { l.notify = notify }
}

// Lifecycle wraps the P0 TenantStore with the lifecycle state machine; it does not
// replace store.go or postgres.go and adds only columns from migration 0006.
type Lifecycle struct {
	db          *sql.DB
	store       TenantStore
	journal     Journal
	policy      func(context.Context, *platformv1.ActionEnvelopeV1) error
	now         func() time.Time
	environment string
	notify      func(context.Context, string)
}

func NewLifecycle(db *sql.DB, store TenantStore, journal Journal, opts ...LifecycleOption) *Lifecycle {
	l := &Lifecycle{db: db, store: store, journal: journal, now: time.Now, environment: "prod-saas"}
	for _, opt := range opts {
		opt(l)
	}
	return l
}

// Topology and GetTenant delegate to the wrapped P0 TenantStore.
func (l *Lifecycle) Topology() Topology {
	if l == nil || l.store == nil {
		return ""
	}
	return l.store.Topology()
}

func (l *Lifecycle) GetTenant(ctx context.Context, id string) (Tenant, error) {
	if l == nil || l.store == nil {
		return Tenant{}, ErrUnavailable
	}
	return l.store.GetTenant(ctx, id)
}

func (l *Lifecycle) clock() time.Time {
	return l.now().UTC().Truncate(time.Microsecond)
}

func (l *Lifecycle) authorize(ctx context.Context, write bool) (Scope, LifecycleActor, error) {
	scope, ok := FromContext(ctx)
	if !ok {
		return Scope{}, LifecycleActor{}, ErrUnauthenticated
	}
	actor, ok := LifecycleActorFrom(ctx)
	if !ok {
		return Scope{}, LifecycleActor{}, ErrUnauthenticated
	}
	if !rbac.Allowed(actor.Role, lifecycleCapability) {
		return Scope{}, LifecycleActor{}, ErrForbidden
	}
	if write && (!lifecycleSafeKey.MatchString(actor.IdempotencyKey) || lifecycleKeyLeak.MatchString(actor.IdempotencyKey)) {
		return Scope{}, LifecycleActor{}, ErrInvalid
	}
	return scope, actor, nil
}

// envelope derives the ActionEnvelopeV1 for a lifecycle action and validates it against
// the published contract before policy evaluation.
func (l *Lifecycle) envelope(scope Scope, actor LifecycleActor, capability, resourceID string) (*platformv1.ActionEnvelopeV1, error) {
	actionID, err := newUUIDv7(l.clock())
	if err != nil {
		return nil, ErrUnavailable
	}
	level, score := platformv1.RiskLevelV1_RISK_LEVEL_V1_MEDIUM, uint32(50)
	switch capability {
	case "tenant.offboard":
		level, score = platformv1.RiskLevelV1_RISK_LEVEL_V1_HIGH, 80
	case "tenant.legal_hold":
		level, score = platformv1.RiskLevelV1_RISK_LEVEL_V1_HIGH, 70
	case "tenant.read":
		level, score = platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW, 10
	}
	key := actor.IdempotencyKey
	if key == "" {
		key = "read:" + actor.RequestID
	}
	bundle := rbac.BundleID()
	envelope := &platformv1.ActionEnvelopeV1{
		Version: "1", ActionId: actionID, TenantId: scope.TenantID,
		Principal:      &platformv1.PrincipalRefV1{Id: actor.PrincipalID, Type: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER},
		Purpose:        "tenant-lifecycle",
		Capability:     capability,
		Resource:       &platformv1.ResourceRefV1{Type: "tenant", Id: resourceID},
		Environment:    l.environment,
		Risk:           &platformv1.RiskRefV1{Level: level, Score: &score},
		Policy:         &platformv1.PolicyRefV1{BundleId: bundle, Version: rbac.MatrixVersion, Digest: strings.TrimPrefix(bundle, rbac.MatrixVersion+":")},
		Trace:          &platformv1.TraceContextV1{TraceId: actor.TraceID, SpanId: actor.SpanID},
		OccurredAt:     l.clock().Format(time.RFC3339Nano),
		IdempotencyKey: key,
	}
	wire, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(envelope)
	if err != nil {
		return nil, ErrUnavailable
	}
	if _, err = contracts.ParseActionEnvelopeJSON(wire); err != nil {
		return nil, ErrUnavailable
	}
	return envelope, nil
}

// guard derives the envelope and applies policy before any side effect.
func (l *Lifecycle) guard(ctx context.Context, scope Scope, actor LifecycleActor, capability, resourceID string) error {
	envelope, err := l.envelope(scope, actor, capability, resourceID)
	if err != nil {
		return err
	}
	if l.policy != nil && l.policy(ctx, envelope) != nil {
		return ErrForbidden
	}
	if l.db == nil || l.journal == nil {
		return ErrUnavailable
	}
	return nil
}

func validateOnboard(in OnboardInput) error {
	name := strings.TrimSpace(in.OrganizationName)
	if !slugPattern.MatchString(in.Slug) || name == "" || utf8.RuneCountInString(name) > 256 || !printable(name) || credentialText.MatchString(name) {
		return ErrInvalid
	}
	return nil
}

func validateLegalHold(in LegalHoldInput) error {
	if in.Held == nil {
		return ErrInvalid
	}
	if !*in.Held {
		if in.Reason != "" {
			return ErrInvalid
		}
		return nil
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" || reason != in.Reason || utf8.RuneCountInString(reason) > 512 || !printable(reason) || credentialText.MatchString(reason) {
		return ErrInvalid
	}
	return nil
}

func printable(value string) bool {
	for _, r := range value {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return utf8.ValidString(value)
}

func (l *Lifecycle) begin(ctx context.Context, scope Scope, key string) (*sql.Tx, error) {
	tx, err := l.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	if err = BindTx(ctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, ErrUnavailable
	}
	// Serialize retries of one idempotency key before examining the outbox record.
	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", scope.TenantID+":"+key); err != nil {
		_ = tx.Rollback()
		return nil, ErrUnavailable
	}
	return tx, nil
}

// replayed reports a committed mutation for this key in the bound tenant; reusing a key
// for a different mutation or tenant resource is a conflict.
func replayed(ctx context.Context, tx *sql.Tx, key, eventType, subject string) (string, bool, error) {
	var gotType, gotSubject string
	err := tx.QueryRowContext(ctx, "SELECT event_type, aggregate_id FROM outbox_events WHERE idempotency_key = $1", key).Scan(&gotType, &gotSubject)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, ErrUnavailable
	}
	if gotType != eventType || (subject != "" && gotSubject != subject) {
		return "", false, ErrConflict
	}
	return gotSubject, true, nil
}

func readLifecycle(ctx context.Context, tx *sql.Tx, id string, lock string) (TenantLifecycle, error) {
	var view TenantLifecycle
	var state string
	var heldAt sql.NullTime
	query := `SELECT id::text, organization_id::text, slug, state, lifecycle_revision, state_changed_at,
		legal_hold, legal_hold_reason, legal_hold_at, coalesce(legal_hold_actor_id::text, '')
		FROM tenants WHERE id = $1 ` + lock
	err := tx.QueryRowContext(ctx, query, id).Scan(&view.ID, &view.OrganizationID, &view.Slug, &state, &view.Revision,
		&view.StateChangedAt, &view.LegalHold.Held, &view.LegalHold.Reason, &heldAt, &view.LegalHold.ActorID)
	if errors.Is(err, sql.ErrNoRows) {
		return TenantLifecycle{}, ErrNotFound
	}
	if err != nil {
		return TenantLifecycle{}, ErrUnavailable
	}
	if view.State, err = ParseLifecycleState(state); err != nil {
		return TenantLifecycle{}, ErrUnavailable
	}
	view.StateChangedAt = view.StateChangedAt.UTC()
	if heldAt.Valid {
		at := heldAt.Time.UTC()
		view.LegalHold.HeldAt = &at
	}
	return view, nil
}

func commitTx(tx *sql.Tx) error {
	if err := tx.Commit(); err != nil {
		return ErrUnavailable
	}
	return nil
}

func actorName(scope Scope, actor LifecycleActor) string {
	sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + scope.TenantID + ":" + actor.PrincipalID))
	return "principal:" + hex.EncodeToString(sum[:])
}

// record writes the redacted audit row, then (for successful mutations) its CloudEvent.
func (l *Lifecycle) record(ctx context.Context, tx *sql.Tx, actor LifecycleActor, now time.Time, action, outcome, eventType, subject string, data map[string]string) error {
	scope, ok := FromContext(ctx)
	if !ok {
		return ErrUnavailable
	}
	payload, err := json.Marshal(data)
	if err != nil {
		return ErrUnavailable
	}
	if err = l.journal.AppendAuditTx(ctx, tx, AuditEntry{
		TenantID: scope.TenantID, OccurredAt: now, Actor: actorName(scope, actor), Action: action, Resource: auditResource,
		Outcome: outcome, RequestID: actor.RequestID, TraceID: actor.TraceID, PolicyBundle: rbac.BundleID(), Payload: payload,
	}); err != nil {
		return ErrUnavailable
	}
	if eventType == "" {
		return nil
	}
	id, err := newUUIDv7(now)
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
		Specversion: "1.0", Id: id, Source: lifecycleEventSource, Type: eventType, Subject: subject,
		Time: now.Format(time.RFC3339Nano), Datacontenttype: "application/json", Dataschema: lifecycleEventSchema,
		Tenantid: scope.TenantID, Idempotencykey: actor.IdempotencyKey,
		Traceparent: "00-" + actor.TraceID + "-" + actor.SpanID + "-01", Data: body,
	}
	if err = l.journal.AddEventTx(ctx, tx, event); err != nil {
		return ErrUnavailable
	}
	return nil
}

// Onboard provisions a new tenant from the operator's authenticated tenant. The new
// tenant ID is minted server-side; the new tenant's audit chain and the operator's
// audit chain both record it, with outbox events, in one transaction.
func (l *Lifecycle) Onboard(ctx context.Context, in OnboardInput) (TenantLifecycle, error) {
	scope, actor, err := l.authorize(ctx, true)
	if err != nil {
		return TenantLifecycle{}, err
	}
	if err = validateOnboard(in); err != nil {
		return TenantLifecycle{}, err
	}
	now := l.clock()
	tenantID, err := newUUIDv7(now)
	if err != nil {
		return TenantLifecycle{}, ErrUnavailable
	}
	orgID, err := newUUIDv7(now)
	if err != nil {
		return TenantLifecycle{}, ErrUnavailable
	}
	if err = l.guard(ctx, scope, actor, "tenant.onboard", tenantID); err != nil {
		return TenantLifecycle{}, err
	}
	tx, err := l.begin(ctx, scope, actor.IdempotencyKey)
	if err != nil {
		return TenantLifecycle{}, err
	}
	defer tx.Rollback()
	if existing, done, err := replayed(ctx, tx, actor.IdempotencyKey, eventProvisioned, ""); err != nil || done {
		if err != nil {
			return TenantLifecycle{}, err
		}
		return l.readAs(ctx, tx, existing)
	}
	tenantCtx, err := WithTenant(ctx, tenantID)
	if err != nil {
		return TenantLifecycle{}, ErrUnavailable
	}
	if err = BindTx(tenantCtx, tx); err != nil {
		return TenantLifecycle{}, ErrUnavailable
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO organizations (id, name, tenant_id) VALUES ($1, $2, $3)", orgID, strings.TrimSpace(in.OrganizationName), tenantID); err != nil {
		return TenantLifecycle{}, ErrUnavailable
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO tenants (id, organization_id, slug, state, tenant_id, lifecycle_revision, state_changed_at)
		VALUES ($1, $2, $3, 'active', $1, 1, $4)`, tenantID, orgID, in.Slug, now); err != nil {
		return TenantLifecycle{}, ErrUnavailable
	}
	data := map[string]string{"from": "none", "to": string(LifecycleActive), "revision": "1"}
	if err = l.record(tenantCtx, tx, actor, now, "tenant.onboard", "success", eventOnboarded, tenantID, data); err != nil {
		return TenantLifecycle{}, err
	}
	view, err := readLifecycle(tenantCtx, tx, tenantID, "")
	if err != nil {
		return TenantLifecycle{}, err
	}
	if err = BindTx(ctx, tx); err != nil {
		return TenantLifecycle{}, ErrUnavailable
	}
	if err = l.record(ctx, tx, actor, now, "tenant.provision", "success", eventProvisioned, tenantID, map[string]string{"to": string(LifecycleActive)}); err != nil {
		return TenantLifecycle{}, err
	}
	return view, commitTx(tx)
}

// readAs rebinds the transaction to a tenant this operator provisioned and reads it.
func (l *Lifecycle) readAs(ctx context.Context, tx *sql.Tx, tenantID string) (TenantLifecycle, error) {
	tenantCtx, err := WithTenant(ctx, tenantID)
	if err != nil {
		return TenantLifecycle{}, ErrUnavailable
	}
	if err = BindTx(tenantCtx, tx); err != nil {
		return TenantLifecycle{}, ErrUnavailable
	}
	view, err := readLifecycle(tenantCtx, tx, tenantID, "")
	if err != nil {
		return TenantLifecycle{}, err
	}
	return view, commitTx(tx)
}

func (l *Lifecycle) Suspend(ctx context.Context, id string) (TenantLifecycle, error) {
	return l.transition(ctx, id, TransitionSuspend)
}

func (l *Lifecycle) Resume(ctx context.Context, id string) (TenantLifecycle, error) {
	return l.transition(ctx, id, TransitionResume)
}

// Offboard never deletes data or audit rows: "begin" moves to offboarding, and
// "complete" (after the offboard checklist) moves to the terminal offboarded state.
// Data deletion/export is owned by and must honor the legal hold.
func (l *Lifecycle) Offboard(ctx context.Context, id string, in OffboardInput) (TenantLifecycle, error) {
	switch in.Stage {
	case "begin":
		return l.transition(ctx, id, TransitionOffboardBegin)
	case "complete":
		return l.transition(ctx, id, TransitionOffboardComplete)
	}
	if _, _, err := l.authorize(ctx, true); err != nil {
		return TenantLifecycle{}, err
	}
	return TenantLifecycle{}, ErrInvalid
}

var transitionMeta = map[LifecycleTransition]struct{ capability, action, event string }{
	TransitionSuspend:          {"tenant.suspend", "tenant.suspend", eventSuspended},
	TransitionResume:           {"tenant.resume", "tenant.resume", eventResumed},
	TransitionOffboardBegin:    {"tenant.offboard", "tenant.offboard.begin", eventOffboarding},
	TransitionOffboardComplete: {"tenant.offboard", "tenant.offboard.complete", eventOffboarded},
}

func (l *Lifecycle) transition(ctx context.Context, id string, transition LifecycleTransition) (TenantLifecycle, error) {
	meta, ok := transitionMeta[transition]
	if !ok {
		return TenantLifecycle{}, ErrIllegalTransition
	}
	scope, actor, err := l.authorize(ctx, true)
	if err != nil {
		return TenantLifecycle{}, err
	}
	resource := id
	if !tenantUUID.MatchString(resource) {
		resource = scope.TenantID
	}
	if err = l.guard(ctx, scope, actor, meta.capability, resource); err != nil {
		return TenantLifecycle{}, err
	}
	if !tenantUUID.MatchString(id) {
		return TenantLifecycle{}, ErrNotFound
	}
	tx, err := l.begin(ctx, scope, actor.IdempotencyKey)
	if err != nil {
		return TenantLifecycle{}, err
	}
	defer tx.Rollback()
	if _, done, err := replayed(ctx, tx, actor.IdempotencyKey, meta.event, id); err != nil || done {
		if err != nil {
			return TenantLifecycle{}, err
		}
		view, err := readLifecycle(ctx, tx, id, "")
		if err != nil {
			return TenantLifecycle{}, err
		}
		return l.committed(ctx, tx, view) // a replay notifies too
	}
	// RLS hides foreign tenants, so a foreign id is indistinguishable from an absent one.
	current, err := readLifecycle(ctx, tx, id, "FOR UPDATE")
	if err != nil {
		return TenantLifecycle{}, err
	}
	now := l.clock()
	next, err := NextState(current.State, transition, current.LegalHold)
	if errors.Is(err, ErrLegalHold) {
		// The refused destructive attempt is itself audited (no event: nothing changed).
		if auditErr := l.record(ctx, tx, actor, now, "tenant.offboard", "denied", "", "", map[string]string{"from": string(current.State), "blocked_by": "legal_hold"}); auditErr != nil {
			return TenantLifecycle{}, auditErr
		}
		if commitErr := commitTx(tx); commitErr != nil {
			return TenantLifecycle{}, commitErr
		}
		return TenantLifecycle{}, ErrLegalHold
	}
	if err != nil {
		return TenantLifecycle{}, err
	}
	var revision int64
	if err = tx.QueryRowContext(ctx, `UPDATE tenants SET state = $2, lifecycle_revision = lifecycle_revision + 1, state_changed_at = $3
		WHERE id = $1 RETURNING lifecycle_revision`, id, string(next), now).Scan(&revision); err != nil {
		return TenantLifecycle{}, ErrUnavailable
	}
	data := map[string]string{"from": string(current.State), "to": string(next), "revision": strconv.FormatInt(revision, 10)}
	if err = l.record(ctx, tx, actor, now, meta.action, "success", meta.event, id, data); err != nil {
		return TenantLifecycle{}, err
	}
	view, err := readLifecycle(ctx, tx, id, "")
	if err != nil {
		return TenantLifecycle{}, err
	}
	return l.committed(ctx, tx, view)
}

// committed commits a transition (or its replay) and then notifies (WithLifecycleNotify).
func (l *Lifecycle) committed(ctx context.Context, tx *sql.Tx, view TenantLifecycle) (TenantLifecycle, error) {
	if err := commitTx(tx); err != nil {
		return TenantLifecycle{}, err
	}
	if l.notify != nil {
		l.notify(ctx, view.ID)
	}
	return view, nil
}

// SetLegalHold places or releases the tenant-level legal hold. Holds may be placed in
// any state, including offboarded, so later deletion must honor them.
func (l *Lifecycle) SetLegalHold(ctx context.Context, id string, in LegalHoldInput) (TenantLifecycle, error) {
	scope, actor, err := l.authorize(ctx, true)
	if err != nil {
		return TenantLifecycle{}, err
	}
	if err = validateLegalHold(in); err != nil {
		return TenantLifecycle{}, err
	}
	resource := id
	if !tenantUUID.MatchString(resource) {
		resource = scope.TenantID
	}
	if err = l.guard(ctx, scope, actor, "tenant.legal_hold", resource); err != nil {
		return TenantLifecycle{}, err
	}
	if !tenantUUID.MatchString(id) {
		return TenantLifecycle{}, ErrNotFound
	}
	held := *in.Held
	eventType, action := eventLegalHoldCleared, "tenant.legal_hold.release"
	if held {
		eventType, action = eventLegalHoldSet, "tenant.legal_hold.set"
	}
	tx, err := l.begin(ctx, scope, actor.IdempotencyKey)
	if err != nil {
		return TenantLifecycle{}, err
	}
	defer tx.Rollback()
	if _, done, err := replayed(ctx, tx, actor.IdempotencyKey, eventType, id); err != nil || done {
		if err != nil {
			return TenantLifecycle{}, err
		}
		view, err := readLifecycle(ctx, tx, id, "")
		if err != nil {
			return TenantLifecycle{}, err
		}
		return view, commitTx(tx)
	}
	current, err := readLifecycle(ctx, tx, id, "FOR UPDATE")
	if err != nil {
		return TenantLifecycle{}, err
	}
	if current.LegalHold.Held == held {
		return TenantLifecycle{}, errLegalHoldUnchanged
	}
	now := l.clock()
	var revision int64
	if held {
		err = tx.QueryRowContext(ctx, `UPDATE tenants SET legal_hold = true, legal_hold_reason = $2, legal_hold_at = $3,
			legal_hold_actor_id = $4, lifecycle_revision = lifecycle_revision + 1 WHERE id = $1 RETURNING lifecycle_revision`,
			id, in.Reason, now, actor.PrincipalID).Scan(&revision)
	} else {
		err = tx.QueryRowContext(ctx, `UPDATE tenants SET legal_hold = false, legal_hold_reason = '', legal_hold_at = NULL,
			legal_hold_actor_id = NULL, lifecycle_revision = lifecycle_revision + 1 WHERE id = $1 RETURNING lifecycle_revision`,
			id).Scan(&revision)
	}
	if err != nil {
		return TenantLifecycle{}, ErrUnavailable
	}
	// The free-text reason stays in the tenant row; audit and events carry only its digest.
	data := map[string]string{"held": strconv.FormatBool(held), "state": string(current.State), "revision": strconv.FormatInt(revision, 10)}
	if held {
		sum := sha256.Sum256([]byte(in.Reason))
		data["reason_sha256"] = hex.EncodeToString(sum[:])
	}
	if err = l.record(ctx, tx, actor, now, action, "success", eventType, id, data); err != nil {
		return TenantLifecycle{}, err
	}
	view, err := readLifecycle(ctx, tx, id, "")
	if err != nil {
		return TenantLifecycle{}, err
	}
	return view, commitTx(tx)
}

// Get returns the caller's own tenant lifecycle view; other tenants are 404.
func (l *Lifecycle) Get(ctx context.Context, id string) (TenantLifecycle, error) {
	scope, actor, err := l.authorize(ctx, false)
	if err != nil {
		return TenantLifecycle{}, err
	}
	resource := id
	if !tenantUUID.MatchString(resource) {
		resource = scope.TenantID
	}
	if err = l.guard(ctx, scope, actor, "tenant.read", resource); err != nil {
		return TenantLifecycle{}, err
	}
	if !tenantUUID.MatchString(id) {
		return TenantLifecycle{}, ErrNotFound
	}
	tx, err := l.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return TenantLifecycle{}, ErrUnavailable
	}
	defer tx.Rollback()
	if err = BindTx(ctx, tx); err != nil {
		return TenantLifecycle{}, ErrUnavailable
	}
	view, err := readLifecycle(ctx, tx, id, "")
	if err != nil {
		return TenantLifecycle{}, err
	}
	return view, commitTx(tx)
}

// AdmitTx is the admission gate for new AgentRun, EvaluationRun and ingest work. Call it
// inside the run's own tenant-bound transaction: FOR SHARE on the tenant row serializes
// against a concurrent suspend, so no run starts after a suspend commits.
func (l *Lifecycle) AdmitTx(ctx context.Context, tx *sql.Tx, kind WorkKind) error {
	scope, ok := FromContext(ctx)
	if !ok {
		return ErrUnauthenticated
	}
	if err := admitsNewWork(LifecycleActive, kind); err != nil {
		return err
	}
	if tx == nil {
		return ErrUnavailable
	}
	var raw string
	err := tx.QueryRowContext(ctx, "SELECT state FROM tenants WHERE id = $1 FOR SHARE", scope.TenantID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return ErrUnavailable
	}
	state, err := ParseLifecycleState(raw)
	if err != nil {
		return ErrUnavailable
	}
	return admitsNewWork(state, kind)
}

// LifecycleStateTx reads tenantID's lifecycle state on tx, a transaction its caller opened and bound to that
// tenant: the state as stored, when it last changed, and whether tx sees the tenant's row at all (RLS
// hides every other tenant's row, so another tenant's id is not found). The state is not checked against the
// vocabulary: callers treat every state but active as not active, as AdmitTx does. lock takes the row FOR
// SHARE, as AdmitTx does, so a concurrent transition waits for tx to end; it needs a read-write transaction.
// No transaction, a malformed id or a failed read is ErrUnavailable.
func LifecycleStateTx(ctx context.Context, tx *sql.Tx, tenantID string, lock bool) (TenantLifecycleState, time.Time, bool, error) {
	if tx == nil || !tenantUUID.MatchString(tenantID) {
		return "", time.Time{}, false, ErrUnavailable
	}
	query := "SELECT state, state_changed_at FROM tenants WHERE id = $1"
	if lock {
		query += " FOR SHARE"
	}
	var raw string
	var changed time.Time
	err := tx.QueryRowContext(ctx, query, tenantID).Scan(&raw, &changed)
	if errors.Is(err, sql.ErrNoRows) {
		return "", time.Time{}, false, nil
	}
	if err != nil {
		return "", time.Time{}, false, ErrUnavailable
	}
	return TenantLifecycleState(raw), changed.UTC(), true, nil
}

// Admit checks admission in its own transaction (for callers without one).
func (l *Lifecycle) Admit(ctx context.Context, kind WorkKind) error {
	if _, ok := FromContext(ctx); !ok {
		return ErrUnauthenticated
	}
	if l == nil || l.db == nil {
		return ErrUnavailable
	}
	tx, err := l.db.BeginTx(ctx, nil)
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Rollback()
	if err = BindTx(ctx, tx); err != nil {
		return ErrUnavailable
	}
	if err = l.AdmitTx(ctx, tx, kind); err != nil {
		return err
	}
	return commitTx(tx)
}
