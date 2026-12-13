package agent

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
	"unicode/utf8"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	eventSource = "urn:pingalert:agentguard:agp:agents"
	eventSchema = "https://schemas.agentguard.pingalert.io/v1/agent-event.json"

	eventCreated        = "agp.agent.created"
	eventUpdated        = "agp.agent.updated"
	eventDeleted        = "agp.agent.deleted"
	eventVersionCreated = "agp.agent.version.created"
	eventRunStarted     = "agp.agent.run.started"

	// capability is the P0 RBAC capability for every agent registry call.
	capability = "agent.manage"
	// envelopePurpose is the ActionEnvelopeV1 purpose derived for registry mutations.
	envelopePurpose = "agent.registry"
)

var errIfMatchRequired = fmt.Errorf("if-match required: %w", ErrPrecondition)

var (
	traceHex = regexp.MustCompile(`^[0-9a-f]{32}$`)
	spanHex  = regexp.MustCompile(`^[0-9a-f]{16}$`)
	safeKey  = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,256}$`)
	keyLeak  = regexp.MustCompile(`(?i)(password|secret|token|authorization|credential|bearer|sk_live_|ghp_|AKIA)`)
	digest   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	purpose  = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
)

// Actor must originate from trusted upstream authentication and tracing, never
// from a request body or an unchecked header.
type Actor struct {
	PrincipalID, Role, RequestID, TraceID, SpanID, IdempotencyKey, Environment string
	// PrincipalType is the verified principal's type: an agent principal may start and end only
	// its own attached run (selfrun.go).
	PrincipalType platformv1.PrincipalTypeV1
}

type actorKey struct{}

func WithActor(ctx context.Context, actor Actor) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

func actorFrom(ctx context.Context) (Actor, bool) {
	actor, ok := ctx.Value(actorKey{}).(Actor)
	if !ok || actor.Role == "" || !types.Valid(types.PrincipalID(actor.PrincipalID)) || !types.Valid(types.PrincipalID(actor.RequestID)) ||
		!traceHex.MatchString(actor.TraceID) || !spanHex.MatchString(actor.SpanID) ||
		strings.Trim(actor.TraceID, "0") == "" || strings.Trim(actor.SpanID, "0") == "" || !oneOf(actor.Environment, environments) {
		return Actor{}, false
	}
	return actor, true
}

// AgentInput creates an agent. QualifyEligible is optional: omitted means eligible
// unless attachment_mode is discovered; true for a discovered agent is 412.
type AgentInput struct {
	Name               string            `json:"name"`
	Origin             string            `json:"origin"`
	AttachmentMode     string            `json:"attachment_mode"`
	ControlMode        string            `json:"control_mode"`
	ObservationTraces  string            `json:"observation_traces"`
	SponsorPrincipalID types.PrincipalID `json:"sponsor_principal_id"`
	QualifyEligible    *bool             `json:"qualify_eligible,omitempty"`
}

// AgentUpdate replaces an agent's mutable fields. Origin is immutable provenance
// and is rejected as an unknown field.
type AgentUpdate struct {
	Name               string            `json:"name"`
	AttachmentMode     string            `json:"attachment_mode"`
	ControlMode        string            `json:"control_mode"`
	ObservationTraces  string            `json:"observation_traces"`
	SponsorPrincipalID types.PrincipalID `json:"sponsor_principal_id"`
	QualifyEligible    *bool             `json:"qualify_eligible,omitempty"`
}

type VersionInput struct {
	ArtifactDigest string `json:"artifact_digest"`
	ConfigDigest   string `json:"config_digest"`
	// Optional runtime digests: absent or JSON null means not registered; a
	// present value must be a sha256 digest ("" is invalid).
	ModelDigest  *string `json:"model_digest,omitempty"`
	PromptDigest *string `json:"prompt_digest,omitempty"`
	ToolDigest   *string `json:"tool_digest,omitempty"`
	PolicyDigest *string `json:"policy_digest,omitempty"`
}

// runtimeDigests names the registered runtime digests of a version input, in a fixed order.
func (in VersionInput) runtimeDigests() []struct {
	key   string
	value *string
} {
	return []struct {
		key   string
		value *string
	}{{"model_digest", in.ModelDigest}, {"prompt_digest", in.PromptDigest}, {"tool_digest", in.ToolDigest}, {"policy_digest", in.PolicyDigest}}
}

// RunInput starts a run. Attached is optional (default false): true starts an attached run,
// which the caller's own process executes; it is never handed to a runtime adapter and stays
// running until it is ended (EndRun).
type RunInput struct {
	AgentVersionID types.AgentVersionID `json:"agent_version_id"`
	Purpose        string               `json:"purpose"`
	Environment    string               `json:"environment"`
	Attached       bool                 `json:"attached,omitempty"`
	// ParentRunID starts the run as a child of a running run of this tenant; PeerCallID names the
	// PeerCall that authorizes the hop when the parent belongs to another agent (lineage.go).
	// root_run_id and hop_token_id are never taken from a request.
	ParentRunID types.AgentRunID `json:"parent_run_id,omitempty"`
	PeerCallID  string           `json:"peer_call_id,omitempty"`
}

// ListFilter narrows List; an empty Origin lists every live agent.
type ListFilter struct {
	Origin string
}

type Option func(*Service)

func WithClock(now func() time.Time) Option { return func(s *Service) { s.now = now } }

func WithIDs(ids func() (string, error)) Option { return func(s *Service) { s.ids = ids } }

// WithPack supplies the agp.core entitlement check; without it every call is 404.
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
	guards []StartGuard
	hooks  []RunStartHook
	// killBatchSize overrides sponsorKillBatch for this service (WithSponsorKillBatch; 0: the default).
	killBatchSize int
	// attachedLease is WithAttachedRunLease's lease (0: lease_until is not reported).
	attachedLease time.Duration
	stager        TaintStager // WithTaintStager's (nil: resumes are 503)
	// runTokens and runTokenLease are WithRunTokens' issuer and lease (nil: no run tokens).
	runTokens     RunTokenIssuer
	runTokenLease time.Duration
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

func (s *Service) clock() time.Time {
	return s.now().UTC().Truncate(time.Microsecond)
}

// authorize denies before any side effect: pack, identity, RBAC and key checks
// all run before the database is reached.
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
		// Serialize retries of one idempotency key within the tenant.
		if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", scope.TenantID+":"+actor.IdempotencyKey); err != nil {
			_ = tx.Rollback()
			return nil, ErrUnavailable
		}
	}
	return tx, nil
}

// replayed reports a committed mutation for this key; reusing a key for another mutation conflicts.
func replayed(ctx context.Context, tx *sql.Tx, key, eventType, subject string) (bool, error) {
	var gotType, gotSubject string
	err := tx.QueryRowContext(ctx, "SELECT event_type, aggregate_id FROM outbox_events WHERE idempotency_key = $1", key).Scan(&gotType, &gotSubject)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, ErrUnavailable
	}
	if gotType != eventType || (subject != "" && gotSubject != subject) {
		return false, ErrConflict
	}
	return true, nil
}

// envelopeMessage derives the ActionEnvelopeV1 of a mutation (envelope digests it). Its principal
// is the actor, typed as a service for the deprovision cascade, as the agent for an
// agent's start or end of its own run, and as a person otherwise. Its capability is
// agent.manage, except agent.run.self for the agent's own run, which holds no agent.manage.
func (s *Service) envelopeMessage(scope tenancy.Scope, actor Actor, now time.Time, resourceType, resourceID string) (*platformv1.ActionEnvelopeV1, error) {
	actionID, err := types.NewUUIDv7()
	if err != nil {
		return nil, ErrUnavailable
	}
	bundle, policyDigest, _ := strings.Cut(rbac.BundleID(), ":sha256:")
	score := uint32(0)
	principalType := platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER
	envelopeCapability := capability
	if actor.PrincipalID == cascadePrincipal {
		// the deprovision cascade's suspensions are a service's, never a user's.
		principalType = platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE
	}
	if selfRun(actor) {
		// an agent's start or end of its own run is the agent's action, named by the
		// agent's own capability (the digest never binds agent.manage, which was not checked).
		principalType = platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT
		envelopeCapability = selfRunCapability
	}
	return &platformv1.ActionEnvelopeV1{
		Version: "1", ActionId: actionID, TenantId: scope.TenantID,
		Principal:   &platformv1.PrincipalRefV1{Id: actor.PrincipalID, Type: principalType},
		Purpose:     envelopePurpose,
		Capability:  envelopeCapability,
		Resource:    &platformv1.ResourceRefV1{Type: resourceType, Id: resourceID},
		Environment: actor.Environment, Classification: []string{"internal"},
		Risk:           &platformv1.RiskRefV1{Level: platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW, Score: &score},
		Policy:         &platformv1.PolicyRefV1{BundleId: bundle, Version: "1", Digest: "sha256:" + policyDigest},
		Trace:          &platformv1.TraceContextV1{TraceId: actor.TraceID, SpanId: actor.SpanID},
		OccurredAt:     now.Format(time.RFC3339Nano),
		IdempotencyKey: actor.IdempotencyKey,
	}, nil
}

// envelope derives and validates the ActionEnvelopeV1 for a mutation; its digest
// binds the audit row and event to the authorization input.
func (s *Service) envelope(scope tenancy.Scope, actor Actor, now time.Time, resourceType, resourceID string) (string, error) {
	message, err := s.envelopeMessage(scope, actor, now, resourceType, resourceID)
	if err != nil {
		return "", err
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
// Payload values are strings and never UUIDs, names or sponsors: audit_crypto.payload_safe
// rejects JSON numbers/booleans and UUID-shaped strings.
func (s *Service) emit(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, now time.Time, action, resourceType, resourceID, eventType string, data map[string]string) error {
	envelopeDigest, err := s.envelope(scope, actor, now, resourceType, resourceID)
	if err != nil {
		return err
	}
	data["envelope_sha256"] = envelopeDigest
	payload, err := json.Marshal(data)
	if err != nil {
		return ErrUnavailable
	}
	sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + scope.TenantID + ":" + actor.PrincipalID))
	auditActor := "principal:" + hex.EncodeToString(sum[:])
	if actor.PrincipalID == cascadePrincipal {
		auditActor = "service:deprovision-cascade"
	}
	if _, err = s.audit.AppendTx(ctx, tx, audit.Event{
		TenantID: scope.TenantID, OccurredAt: now, Actor: auditActor,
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

func agentData(agent Agent) map[string]string {
	return map[string]string{
		"origin": agent.Origin, "attachment_mode": agent.AttachmentMode, "control_mode": agent.ControlMode,
		"observation_traces": agent.ObservationTraces, "qualify_eligible": strconv.FormatBool(agent.QualifyEligible),
		"version": strconv.Itoa(agent.Version), "state": agent.State,
	}
}

func validName(name string) bool {
	trimmed := strings.TrimSpace(name)
	return trimmed != "" && utf8.RuneCountInString(trimmed) <= 256
}

func validateAgentFields(name, attachment, control, traces string, sponsor types.PrincipalID) error {
	if !validName(name) || !oneOf(attachment, attachmentModes) || !oneOf(control, controlModes) ||
		!oneOf(traces, observationTraces) || !types.Valid(sponsor) {
		return ErrInvalid
	}
	return nil
}

func validateAgentInput(in AgentInput) error {
	if !oneOf(in.Origin, attachmentModes) {
		return ErrInvalid
	}
	if err := validateAgentFields(in.Name, in.AttachmentMode, in.ControlMode, in.ObservationTraces, in.SponsorPrincipalID); err != nil {
		return err
	}
	_, err := ResolveQualifyEligible(in.AttachmentMode, in.QualifyEligible)
	return err
}

func validateAgentUpdate(in AgentUpdate) error {
	if err := validateAgentFields(in.Name, in.AttachmentMode, in.ControlMode, in.ObservationTraces, in.SponsorPrincipalID); err != nil {
		return err
	}
	_, err := ResolveQualifyEligible(in.AttachmentMode, in.QualifyEligible)
	return err
}

func validateVersionInput(in VersionInput) error {
	if !digest.MatchString(in.ArtifactDigest) || !digest.MatchString(in.ConfigDigest) {
		return ErrInvalid
	}
	for _, d := range in.runtimeDigests() {
		if d.value != nil && !digest.MatchString(*d.value) {
			return ErrInvalid
		}
	}
	return nil
}

func validateRunInput(in RunInput) error {
	if !types.Valid(in.AgentVersionID) || !purpose.MatchString(in.Purpose) || !oneOf(in.Environment, environments) {
		return ErrInvalid
	}
	return nil
}

// storeErr keeps domain sentinels and hides every database detail behind ErrUnavailable.
func storeErr(err error) error {
	for _, known := range []error{ErrNotFound, ErrConflict, ErrPrecondition, ErrInvalid, ErrForbidden, ErrUnauthenticated} {
		if errors.Is(err, known) {
			return err
		}
	}
	var pqErr *pq.Error
	if errors.As(err, &pqErr) && pqErr.Code == "23505" {
		return ErrConflict
	}
	return ErrUnavailable
}

func commit(tx *sql.Tx) error {
	if err := tx.Commit(); err != nil {
		return ErrUnavailable
	}
	return nil
}

func liveAgent(ctx context.Context, tx *sql.Tx, id types.AgentID) (Agent, error) {
	agent, err := agentByID(ctx, tx, id)
	if err != nil {
		return Agent{}, storeErr(err)
	}
	if agent.DeletedAt != nil {
		return Agent{}, ErrNotFound
	}
	return agent, nil
}

func (s *Service) Get(ctx context.Context, id types.AgentID) (Agent, error) {
	scope, actor, err := s.authorize(ctx, false)
	if err != nil {
		return Agent{}, err
	}
	tx, err := s.begin(ctx, scope, actor, false)
	if err != nil {
		return Agent{}, err
	}
	defer tx.Rollback()
	agent, err := liveAgent(ctx, tx, id)
	if err != nil {
		return Agent{}, err
	}
	return agent, commit(tx)
}

func (s *Service) List(ctx context.Context, filter ListFilter) ([]Agent, error) {
	scope, actor, err := s.authorize(ctx, false)
	if err != nil {
		return nil, err
	}
	if filter.Origin != "" && !oneOf(filter.Origin, attachmentModes) {
		return nil, ErrInvalid
	}
	tx, err := s.begin(ctx, scope, actor, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	items, err := listAgents(ctx, tx, filter.Origin)
	if err != nil {
		return nil, ErrUnavailable
	}
	if err = fillDiscoveredSources(ctx, tx, items); err != nil {
		return nil, ErrUnavailable
	}
	return items, commit(tx)
}

// fillDiscoveredSources sets the read-only connector kind, region and account of each discovered agent of the page
// with one read; every other agent keeps the zero values.
func fillDiscoveredSources(ctx context.Context, tx *sql.Tx, items []Agent) error {
	var ids []string
	for _, a := range items {
		if a.Origin == AttachmentDiscovered {
			ids = append(ids, string(a.ID))
		}
	}
	sources, err := discoveredSources(ctx, tx, ids)
	if err != nil {
		return err
	}
	for i := range items {
		if src, ok := sources[string(items[i].ID)]; ok {
			items[i].ConnectorKind, items[i].Region, items[i].Account = src.kind, src.region, src.account
		}
	}
	return nil
}

func (s *Service) Create(ctx context.Context, in AgentInput) (Agent, error) {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return Agent{}, err
	}
	if err = validateAgentInput(in); err != nil {
		return Agent{}, err
	}
	eligible, _ := ResolveQualifyEligible(in.AttachmentMode, in.QualifyEligible)
	tx, err := s.begin(ctx, scope, actor, true)
	if err != nil {
		return Agent{}, err
	}
	defer tx.Rollback()
	if done, err := replayed(ctx, tx, actor.IdempotencyKey, eventCreated, ""); err != nil || done {
		if err != nil {
			return Agent{}, err
		}
		agent, err := agentByKey(ctx, tx, actor.IdempotencyKey)
		if err != nil {
			return Agent{}, storeErr(err)
		}
		return agent, commit(tx)
	}
	// a deprovisioned user of the tenant is never made a sponsor.
	if err = requireSponsor(ctx, tx, in.SponsorPrincipalID); err != nil {
		return Agent{}, err
	}
	id, err := s.ids()
	if err != nil || !types.Valid(types.AgentID(id)) {
		return Agent{}, ErrUnavailable
	}
	now := s.clock()
	agent := Agent{ID: types.AgentID(id), TenantID: types.TenantID(scope.TenantID), Name: strings.TrimSpace(in.Name), Origin: in.Origin,
		AttachmentMode: in.AttachmentMode, ControlMode: in.ControlMode, ObservationTraces: in.ObservationTraces,
		SponsorPrincipalID: in.SponsorPrincipalID, QualifyEligible: eligible, State: StateActive, Version: 1, CreatedAt: now, UpdatedAt: now}
	if err = insertAgent(ctx, tx, agent, actor.IdempotencyKey); err != nil {
		return Agent{}, storeErr(err)
	}
	if err = s.emit(ctx, tx, scope, actor, now, "agp.agent.create", "agent", id, eventCreated, agentData(agent)); err != nil {
		return Agent{}, err
	}
	return agent, commit(tx)
}

func (s *Service) Update(ctx context.Context, id types.AgentID, expected int, in AgentUpdate) (Agent, error) {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return Agent{}, err
	}
	if err = validateAgentUpdate(in); err != nil {
		return Agent{}, err
	}
	eligible, _ := ResolveQualifyEligible(in.AttachmentMode, in.QualifyEligible)
	tx, err := s.begin(ctx, scope, actor, true)
	if err != nil {
		return Agent{}, err
	}
	defer tx.Rollback()
	done, err := replayed(ctx, tx, actor.IdempotencyKey, eventUpdated, string(id))
	if err != nil {
		return Agent{}, err
	}
	agent, err := liveAgent(ctx, tx, id)
	if err != nil || done {
		if err != nil {
			return Agent{}, err
		}
		return agent, commit(tx)
	}
	// an agent that is suspended, or whose current sponsor has departed, is sponsorless;
	// only an admin updates (re-sponsors) it, checked before the version check and before
	// requireSponsor, so a non-admin never learns from a 412 that a user has departed.
	departed, err := sponsorDeparted(ctx, tx, agent.SponsorPrincipalID)
	if err != nil {
		return Agent{}, err
	}
	reinstate := agent.State == StateSuspendedPendingSponsor
	if (reinstate || departed) && !sponsorAdmin(actor.Role) {
		return Agent{}, ErrForbidden
	}
	if agent.Version != expected {
		return Agent{}, ErrConflict
	}
	if err = requireSponsor(ctx, tx, in.SponsorPrincipalID); err != nil {
		return Agent{}, err
	}
	now := s.clock()
	agent.Name, agent.AttachmentMode, agent.ControlMode, agent.ObservationTraces = strings.TrimSpace(in.Name), in.AttachmentMode, in.ControlMode, in.ObservationTraces
	agent.SponsorPrincipalID, agent.QualifyEligible, agent.UpdatedAt = in.SponsorPrincipalID, eligible, now
	if err = updateAgent(ctx, tx, agent, expected); err != nil {
		return Agent{}, storeErr(err)
	}
	if reinstate {
		if err = reinstateAgent(ctx, tx, id); err != nil {
			return Agent{}, storeErr(err)
		}
		agent.State, agent.SponsorGraceUntil = StateActive, nil
	}
	agent.Version = expected + 1
	data := agentData(agent)
	if reinstate {
		data["reinstated"], data["previous_state"] = "true", StateSuspendedPendingSponsor
	}
	if departed {
		// The replaced sponsor was a deprovisioned user: an auditor finds these re-sponsors, also the ones
		// made before the agents step suspended the agent, without comparing rows.
		data["previous_sponsor_departed"] = "true"
	}
	if err = s.emit(ctx, tx, scope, actor, now, "agp.agent.update", "agent", string(id), eventUpdated, data); err != nil {
		return Agent{}, err
	}
	return agent, commit(tx)
}

// Delete soft-deletes the agent; versions, runs, audit and events are retained.
func (s *Service) Delete(ctx context.Context, id types.AgentID, expected int) error {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return err
	}
	tx, err := s.begin(ctx, scope, actor, true)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if done, err := replayed(ctx, tx, actor.IdempotencyKey, eventDeleted, string(id)); err != nil || done {
		if err != nil {
			return err
		}
		return commit(tx)
	}
	agent, err := liveAgent(ctx, tx, id)
	if err != nil {
		return err
	}
	if agent.Version != expected {
		return ErrConflict
	}
	now := s.clock()
	if err = softDeleteAgent(ctx, tx, id, expected, now); err != nil {
		return storeErr(err)
	}
	agent.Version = expected + 1
	data := agentData(agent)
	data["state"] = "deleted"
	if err = s.emit(ctx, tx, scope, actor, now, "agp.agent.delete", "agent", string(id), eventDeleted, data); err != nil {
		return err
	}
	return commit(tx)
}

func (s *Service) CreateVersion(ctx context.Context, agentID types.AgentID, in VersionInput) (AgentVersion, error) {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return AgentVersion{}, err
	}
	if err = validateVersionInput(in); err != nil {
		return AgentVersion{}, err
	}
	tx, err := s.begin(ctx, scope, actor, true)
	if err != nil {
		return AgentVersion{}, err
	}
	defer tx.Rollback()
	if done, err := replayed(ctx, tx, actor.IdempotencyKey, eventVersionCreated, ""); err != nil || done {
		if err != nil {
			return AgentVersion{}, err
		}
		version, err := versionByKey(ctx, tx, actor.IdempotencyKey)
		if err != nil {
			return AgentVersion{}, storeErr(err)
		}
		if version.AgentID != agentID {
			return AgentVersion{}, ErrConflict
		}
		return version, commit(tx)
	}
	if _, err = liveAgent(ctx, tx, agentID); err != nil {
		return AgentVersion{}, err
	}
	// Serialize ordinal assignment per agent.
	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", "agent-version:"+string(agentID)); err != nil {
		return AgentVersion{}, ErrUnavailable
	}
	ordinal, err := nextOrdinal(ctx, tx, agentID)
	if err != nil {
		return AgentVersion{}, ErrUnavailable
	}
	id, err := s.ids()
	if err != nil || !types.Valid(types.AgentVersionID(id)) {
		return AgentVersion{}, ErrUnavailable
	}
	now := s.clock()
	version := AgentVersion{ID: types.AgentVersionID(id), AgentID: agentID, Ordinal: ordinal, ArtifactDigest: in.ArtifactDigest, ConfigDigest: in.ConfigDigest,
		ModelDigest: in.ModelDigest, PromptDigest: in.PromptDigest, ToolDigest: in.ToolDigest, PolicyDigest: in.PolicyDigest, CreatedAt: now}
	if err = insertVersion(ctx, tx, types.TenantID(scope.TenantID), version, actor.IdempotencyKey); err != nil {
		return AgentVersion{}, storeErr(err)
	}
	data := map[string]string{"ordinal": strconv.Itoa(ordinal), "artifact_digest": in.ArtifactDigest, "config_digest": in.ConfigDigest}
	for _, d := range in.runtimeDigests() {
		if d.value != nil {
			data[d.key] = *d.value
		}
	}
	if err = s.emit(ctx, tx, scope, actor, now, "agp.agent.version.create", "agent_version", id, eventVersionCreated, data); err != nil {
		return AgentVersion{}, err
	}
	return version, commit(tx)
}

func (s *Service) ListVersions(ctx context.Context, agentID types.AgentID) ([]AgentVersion, error) {
	scope, actor, err := s.authorize(ctx, false)
	if err != nil {
		return nil, err
	}
	tx, err := s.begin(ctx, scope, actor, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err = liveAgent(ctx, tx, agentID); err != nil {
		return nil, err
	}
	items, err := listVersions(ctx, tx, agentID)
	if err != nil {
		return nil, ErrUnavailable
	}
	return items, commit(tx)
}

func (s *Service) GetVersion(ctx context.Context, agentID types.AgentID, id types.AgentVersionID) (AgentVersion, error) {
	scope, actor, err := s.authorize(ctx, false)
	if err != nil {
		return AgentVersion{}, err
	}
	tx, err := s.begin(ctx, scope, actor, false)
	if err != nil {
		return AgentVersion{}, err
	}
	defer tx.Rollback()
	if _, err = liveAgent(ctx, tx, agentID); err != nil {
		return AgentVersion{}, err
	}
	version, err := versionByID(ctx, tx, agentID, id)
	if err != nil {
		return AgentVersion{}, storeErr(err)
	}
	return version, commit(tx)
}

// StartRun persists an AgentRun in state running for a version of this agent. An agent principal
// starts only its own run, always attached (selfrun.go).
func (s *Service) StartRun(ctx context.Context, agentID types.AgentID, in RunInput) (AgentRun, error) {
	scope, actor, err := s.authorizeRun(ctx, agentID)
	if err != nil {
		return AgentRun{}, err
	}
	if selfRun(actor) {
		in.Attached = true // an agent's own run is always attached (never handed to a runtime adapter)
	}
	if err = validateRunInput(in); err != nil {
		return AgentRun{}, err
	}
	if err = validateLineageInput(in); err != nil {
		return AgentRun{}, err
	}
	tx, err := s.begin(ctx, scope, actor, true)
	if err != nil {
		return AgentRun{}, err
	}
	defer tx.Rollback()
	if done, err := replayed(ctx, tx, actor.IdempotencyKey, eventRunStarted, ""); err != nil || done {
		if err != nil {
			return AgentRun{}, err
		}
		run, err := runByKey(ctx, tx, actor.IdempotencyKey)
		if err != nil {
			return AgentRun{}, storeErr(err)
		}
		// A key reused for a run under another agent is a conflict, not a replay.
		if _, err = versionByID(ctx, tx, agentID, run.AgentVersionID); err != nil {
			return AgentRun{}, ErrConflict
		}
		if selfRun(actor) && !run.Attached {
			return AgentRun{}, ErrConflict // an agent never replays a run that is not attached
		}
		if !sameLineage(run, in) {
			return AgentRun{}, ErrConflict // a key reused for another parent or PeerCall
		}
		// An idempotent replay reports the same lease and, while the agent's own run is running, a fresh
		// token. A replay runs no hook.
		answer, err := s.withRunToken(s.leased(run), agentID, selfRun(actor))
		if err != nil {
			return AgentRun{}, err
		}
		return answer, commit(tx)
	}
	// a suspended agent starts no run (before the guards, the run, its audit row and event).
	live, err := liveAgent(ctx, tx, agentID)
	if err != nil {
		return AgentRun{}, err
	}
	if live.State != StateActive {
		return AgentRun{}, ErrAgentSuspended
	}
	if _, err = versionByID(ctx, tx, agentID, in.AgentVersionID); err != nil {
		return AgentRun{}, storeErr(err)
	}
	// a child run's parent and PeerCall are checked before the guards (the parent is
	// key-share locked); an agent principal gets 404 for a run it may not name.
	lin, err := s.resolveLineage(ctx, tx, live.ID, in, selfRun(actor))
	if err != nil {
		return AgentRun{}, err
	}
	// Run-start guards deny before the run, its audit row or its event is written.
	if err = s.guardStart(ctx, tx, StartGuardInput{TenantID: types.TenantID(scope.TenantID), AgentID: live.ID,
		AgentVersionID: in.AgentVersionID, Purpose: in.Purpose, Environment: in.Environment, Actor: actor}); err != nil {
		return AgentRun{}, err
	}
	id, err := s.ids()
	if err != nil || !types.Valid(types.AgentRunID(id)) {
		return AgentRun{}, ErrUnavailable
	}
	now := lin.startedAt(s.clock())
	run := AgentRun{ID: types.AgentRunID(id), TenantID: types.TenantID(scope.TenantID), AgentVersionID: in.AgentVersionID,
		Purpose: in.Purpose, Environment: in.Environment, State: RunRunning, StartedAt: now, Attached: in.Attached}
	data := map[string]string{"state": RunRunning, "purpose": in.Purpose, "environment": in.Environment}
	lin.apply(&run, data)
	if err = insertRun(ctx, tx, run, actor.IdempotencyKey); err != nil {
		return AgentRun{}, storeErr(err)
	}
	if in.Attached {
		data["attached"] = "true"
	}
	if selfRun(actor) {
		data["started_by"] = "agent" // the audit row and event say the agent started its own run
	}
	if err = s.emit(ctx, tx, scope, actor, now, "agp.agent.run.start", "agent_run", id, eventRunStarted, data); err != nil {
		return AgentRun{}, err
	}
	// the run token is issued before the run-start hooks, which act outside the transaction (the
	// run taint's Valkey write, the runtime hand-off), and before the commit: an issue failure aborts the
	// start before either, and a hook or commit failure discards a token that was never sent.
	answer, err := s.withRunToken(s.leased(run), live.ID, selfRun(actor))
	if err != nil {
		return AgentRun{}, err
	}
	if err = s.runStarted(ctx, run); err != nil {
		return AgentRun{}, err
	}
	return answer, commit(tx) // the start answer carries lease_until and the run token
}

func (s *Service) GetRun(ctx context.Context, agentID types.AgentID, id types.AgentRunID) (AgentRun, error) {
	scope, actor, err := s.authorize(ctx, false)
	if err != nil {
		return AgentRun{}, err
	}
	tx, err := s.begin(ctx, scope, actor, false)
	if err != nil {
		return AgentRun{}, err
	}
	defer tx.Rollback()
	if _, err = liveAgent(ctx, tx, agentID); err != nil {
		return AgentRun{}, err
	}
	run, err := runByID(ctx, tx, agentID, id)
	if err != nil {
		return AgentRun{}, storeErr(err)
	}
	return run, commit(tx)
}
