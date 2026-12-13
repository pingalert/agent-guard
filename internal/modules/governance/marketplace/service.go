package marketplace

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	eventSource = "urn:pingalert:agentguard:agp:marketplace"
	eventSchema = "https://schemas.agentguard.pingalert.io/v1/marketplace-event.json"

	eventCreated  = "agp.marketplace.listing.created"
	eventComposed = "agp.marketplace.listing.composed"
	eventApproved = "agp.marketplace.listing.approved"
	eventCloned   = "agp.marketplace.listing.cloned"

	// capability is the base action of the marketplace: reads, submissions and clones (agent.manage).
	capability = rbac.AgentManage
	// actionApprove approves a listing.
	actionApprove   = rbac.MarketplaceApprove
	envelopePurpose = "agent.marketplace"
	tracerName      = "github.com/pingalert/agent-guard/internal/modules/governance/marketplace"
)

var (
	traceHex = regexp.MustCompile(`^[0-9a-f]{32}$`)
	spanHex  = regexp.MustCompile(`^[0-9a-f]{16}$`)
	// Keys stay short enough that the registry keys derived from a clone id never collide
	// with, or exceed, the registry's own key bound.
	safeKey = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,200}$`)
	keyLeak = regexp.MustCompile(`(?i)(password|secret|token|authorization|credential|bearer|sk_live_|ghp_|AKIA)`)
	// environments are the canonical topology names (legacy "prod" is not accepted).
	environments = map[string]bool{"local": true, "ci": true, "staging": true, "prod-saas": true, "dedicated": true, "hybrid-control": true, "hybrid-dp": true, "airgap": true}
)

// Registry is the agent registry surface the marketplace consumes. *agent.Service
// satisfies it. It deliberately has no run, invoke or execute method.
type Registry interface {
	Get(ctx context.Context, id types.AgentID) (agent.Agent, error)
	GetVersion(ctx context.Context, agentID types.AgentID, id types.AgentVersionID) (agent.AgentVersion, error)
	Create(ctx context.Context, in agent.AgentInput) (agent.Agent, error)
	CreateVersion(ctx context.Context, agentID types.AgentID, in agent.VersionInput) (agent.AgentVersion, error)
}

var _ Registry = (*agent.Service)(nil)

// Actor must originate from trusted upstream authentication and tracing, never from a
// request body or an unchecked header.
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
		strings.Trim(actor.TraceID, "0") == "" || strings.Trim(actor.SpanID, "0") == "" || !environments[actor.Environment] {
		return Actor{}, false
	}
	return actor, true
}

type Option func(*Service)

func WithClock(now func() time.Time) Option { return func(s *Service) { s.now = now } }

func WithIDs(ids func() (string, error)) Option { return func(s *Service) { s.ids = ids } }

// WithPack supplies the agp.marketplace entitlement check; without it every call is 404.
func WithPack(enabled func(context.Context) bool) Option {
	return func(s *Service) { s.pack = enabled }
}

// WithVerifier supplies the trusted-key signature verifier; without one nothing can be
// approved (ErrUntrustedKey).
func WithVerifier(v Verifier) Option { return func(s *Service) { s.verifier = v } }

// WithTracerProvider overrides the global OpenTelemetry tracer provider.
func WithTracerProvider(tp trace.TracerProvider) Option {
	return func(s *Service) { s.tracer = tp.Tracer(tracerName) }
}

// withStore replaces the Postgres store (unit tests).
func withStore(st store) Option { return func(s *Service) { s.store = st } }

type Service struct {
	registry Registry
	store    store
	now      func() time.Time
	ids      func() (string, error)
	pack     func(context.Context) bool
	verifier Verifier
	tracer   trace.Tracer

	// beforeApproveCAS is a test hook between verification and the state CAS.
	beforeApproveCAS func()
}

func NewService(db *sql.DB, registry Registry, opts ...Option) *Service {
	s := &Service{registry: registry, store: &sqlStore{db: db}, now: time.Now, ids: types.NewUUIDv7, tracer: otel.GetTracerProvider().Tracer(tracerName)}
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

func (s *Service) newID() (string, error) {
	id, err := s.ids()
	if err != nil || !validID(id) {
		return "", ErrUnavailable
	}
	return id, nil
}

// authorize denies before any side effect: pack, identity, RBAC and key checks all run
// before the registry or the database is reached.
func (s *Service) authorize(ctx context.Context, action string, write bool) (tenancy.Scope, Actor, error) {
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
	if !rbac.Allowed(actor.Role, action) {
		return tenancy.Scope{}, Actor{}, ErrForbidden
	}
	if write && (!safeKey.MatchString(actor.IdempotencyKey) || keyLeak.MatchString(actor.IdempotencyKey)) {
		return tenancy.Scope{}, Actor{}, ErrInvalid
	}
	return scope, actor, nil
}

// registryContext carries the caller's identity to the agent registry with a registry
// idempotency key.
func registryContext(ctx context.Context, actor Actor, key string) context.Context {
	return agent.WithActor(ctx, agent.Actor{PrincipalID: actor.PrincipalID, Role: actor.Role, RequestID: actor.RequestID,
		TraceID: actor.TraceID, SpanID: actor.SpanID, IdempotencyKey: key, Environment: actor.Environment})
}

// registryErr keeps the shared sentinels and hides everything else behind ErrUnavailable.
func registryErr(err error) error {
	return storeErr(err)
}

// requestHash binds an idempotency key to one operation, target and request body.
func requestHash(operation, target string, body any) string {
	raw, _ := json.Marshal(body)
	sum := sha256.Sum256([]byte(operation + "\x00" + target + "\x00" + string(raw)))
	return hex.EncodeToString(sum[:])
}

// replayed reports a committed mutation for this key. The same key with another event
// type or another request hash is a 409 conflict.
func replayed(tx storeTx, key, eventType, hash string) (bool, error) {
	gotType, gotHash, found, err := tx.eventForKey(key)
	if err != nil {
		return false, ErrUnavailable
	}
	if !found {
		return false, nil
	}
	if gotType != eventType || gotHash != hash {
		return false, ErrConflict
	}
	return true, nil
}

// storeErr keeps domain sentinels and hides every storage detail behind ErrUnavailable.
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

// present fills the derived response fields.
func (s *Service) present(l Listing) Listing {
	if l.Components == nil {
		l.Components = []Component{}
	}
	l.SignedStatement = string(Statement(l))
	return l
}

// List returns the tenant catalog: approved listings only. Pending (unsigned,
// SBOM-less or unverified) listings are never listed.
func (s *Service) List(ctx context.Context) ([]Listing, error) {
	return s.ListState(ctx, StateApproved)
}

// ListState lists the tenant's listings in one state: approved (the catalog) or pending (awaiting
// approval). Approved are ordered by approval time, pending by submission time.
func (s *Service) ListState(ctx context.Context, state string) ([]Listing, error) {
	if state != StateApproved && state != StatePending {
		return nil, ErrInvalid
	}
	ctx, span := s.tracer.Start(ctx, "marketplace.listing.list")
	defer span.End()
	scope, actor, err := s.authorize(ctx, capability, false)
	if err != nil {
		return nil, err
	}
	tx, err := s.store.begin(ctx, false, scope.TenantID+":"+actor.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	defer tx.rollback()
	items, err := tx.listingsInState(state)
	if err != nil {
		return nil, ErrUnavailable
	}
	out := make([]Listing, 0, len(items))
	for _, item := range items {
		out = append(out, s.present(item))
	}
	return out, tx.commit()
}

// Get returns one listing in the caller's tenant in any state.
func (s *Service) Get(ctx context.Context, id string) (Listing, error) {
	ctx, span := s.tracer.Start(ctx, "marketplace.listing.get")
	defer span.End()
	scope, actor, err := s.authorize(ctx, capability, false)
	if err != nil {
		return Listing{}, err
	}
	if !validID(id) {
		return Listing{}, ErrNotFound
	}
	tx, err := s.store.begin(ctx, false, scope.TenantID+":"+actor.IdempotencyKey)
	if err != nil {
		return Listing{}, err
	}
	defer tx.rollback()
	listing, err := tx.listing(id)
	if err != nil {
		return Listing{}, storeErr(err)
	}
	return s.present(listing), tx.commit()
}

// Create submits an AgentVersion for listing in state pending.
func (s *Service) Create(ctx context.Context, in ListingInput) (Listing, error) {
	ctx, span := s.tracer.Start(ctx, "marketplace.listing.create")
	defer span.End()
	return s.submit(ctx, KindAgent, in.AgentID, in.AgentVersionID, in.SBOM, nil)
}

func decodeSBOM(sbom *string) (*string, error) {
	if sbom == nil {
		return nil, nil
	}
	if len(*sbom) > base64.StdEncoding.EncodedLen(MaxSBOMBytes) {
		return nil, ErrInvalidSBOM
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(*sbom)
	if err != nil {
		return nil, ErrInvalid
	}
	digest, err := ParseSBOM(raw)
	if err != nil {
		return nil, err
	}
	return &digest, nil
}

func validateComponents(kind string, ids []string) error {
	if kind == KindAgent {
		return nil
	}
	if len(ids) == 0 || len(ids) > MaxComponents {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if !validID(id) || seen[id] {
			return ErrInvalid
		}
		seen[id] = true
	}
	return nil
}

// submit creates a pending listing (kind agent) or composition (kind composite). The
// version pin and agent profile come from the registry, never from the request.
func (s *Service) submit(ctx context.Context, kind string, agentID types.AgentID, versionID types.AgentVersionID, sbom *string, componentIDs []string) (Listing, error) {
	scope, actor, err := s.authorize(ctx, capability, true)
	if err != nil {
		return Listing{}, err
	}
	if !types.Valid(agentID) || !types.Valid(versionID) {
		return Listing{}, ErrInvalid
	}
	if err = validateComponents(kind, componentIDs); err != nil {
		return Listing{}, err
	}
	sbomDigest, err := decodeSBOM(sbom)
	if err != nil {
		return Listing{}, err
	}
	eventType, operation := eventCreated, "listing.create"
	if kind == KindComposite {
		eventType, operation = eventComposed, "listing.compose"
	}
	hash := requestHash(operation, "", map[string]any{"agent_id": agentID, "agent_version_id": versionID, "sbom_digest": sbomDigest, "components": componentIDs})
	lockKey := scope.TenantID + ":" + actor.IdempotencyKey
	// A committed replay answers before the registry is consulted.
	if listing, done, err := s.replayListing(ctx, lockKey, actor.IdempotencyKey, eventType, hash); err != nil || done {
		return listing, err
	}
	rctx := registryContext(ctx, actor, actor.IdempotencyKey)
	source, err := s.registry.Get(rctx, agentID)
	if err != nil {
		return Listing{}, registryErr(err)
	}
	version, err := s.registry.GetVersion(rctx, agentID, versionID)
	if err != nil {
		return Listing{}, registryErr(err)
	}
	if source.AttachmentMode == agent.AttachmentDiscovered {
		return Listing{}, ErrDiscoveredNotListable
	}
	if !digestPattern.MatchString(version.ArtifactDigest) || !digestPattern.MatchString(version.ConfigDigest) || version.AgentID != agentID || version.ID != versionID {
		return Listing{}, ErrUnavailable
	}
	tx, err := s.store.begin(ctx, true, lockKey)
	if err != nil {
		return Listing{}, err
	}
	defer tx.rollback()
	if done, err := replayed(tx, actor.IdempotencyKey, eventType, hash); err != nil || done {
		if err != nil {
			return Listing{}, err
		}
		listing, err := tx.listingByKey(actor.IdempotencyKey)
		if err != nil {
			return Listing{}, storeErr(err)
		}
		return s.present(listing), tx.commit()
	}
	components := make([]Component, 0, len(componentIDs))
	for _, id := range componentIDs {
		component, err := tx.listing(id)
		if err != nil {
			return Listing{}, storeErr(err)
		}
		if component.State != StateApproved {
			return Listing{}, ErrNotApproved
		}
		components = append(components, Component{ListingID: id, ArtifactDigest: component.ArtifactDigest})
	}
	id, err := s.newID()
	if err != nil {
		return Listing{}, err
	}
	now := s.clock()
	listing := Listing{ID: id, TenantID: types.TenantID(scope.TenantID), Kind: kind, AgentID: agentID, AgentVersionID: versionID,
		ArtifactDigest: version.ArtifactDigest, ConfigDigest: version.ConfigDigest, Origin: source.Origin, AttachmentMode: source.AttachmentMode,
		ControlMode: source.ControlMode, ObservationTraces: source.ObservationTraces, SBOMDigest: sbomDigest, Components: components,
		State: StatePending, CreatedAt: now}
	if err = tx.insertListing(listing, actor.IdempotencyKey); err != nil {
		return Listing{}, storeErr(err)
	}
	sbomValue := ""
	if sbomDigest != nil {
		sbomValue = *sbomDigest
	}
	if err = tx.emit(ctx, record{scope: scope, actor: actor, now: now, action: "agp.marketplace.listing." + strings.TrimPrefix(operation, "listing."),
		resourceType: "marketplace_listing", resourceID: id, eventType: eventType, data: map[string]string{
			"state": StatePending, "kind": kind, "artifact_digest": listing.ArtifactDigest, "config_digest": listing.ConfigDigest,
			"sbom_digest": sbomValue, "component_count": strconv.Itoa(len(components)), "request_sha256": hash,
		}}); err != nil {
		return Listing{}, err
	}
	return s.present(listing), tx.commit()
}

func (s *Service) replayListing(ctx context.Context, lockKey, key, eventType, hash string) (Listing, bool, error) {
	tx, err := s.store.begin(ctx, false, lockKey)
	if err != nil {
		return Listing{}, false, err
	}
	defer tx.rollback()
	done, err := replayed(tx, key, eventType, hash)
	if err != nil || !done {
		return Listing{}, false, err
	}
	listing, err := tx.listingByKey(key)
	if err != nil {
		return Listing{}, false, storeErr(err)
	}
	return s.present(listing), true, tx.commit()
}

// --- storage ---------------------------------------------------------------------------

// record is one redacted audit row plus its CloudEvent, written in the caller's transaction.
type record struct {
	scope        tenancy.Scope
	actor        Actor
	now          time.Time
	action       string
	resourceType string
	resourceID   string
	eventType    string
	data         map[string]string
}

type store interface {
	// begin opens a tenant-bound transaction; a write transaction first takes the
	// advisory lock for lockKey so retries of one idempotency key serialize.
	begin(ctx context.Context, write bool, lockKey string) (storeTx, error)
}

type storeTx interface {
	commit() error
	rollback()
	eventForKey(key string) (eventType, requestHash string, found bool, err error)
	insertListing(l Listing, key string) error
	listing(id string) (Listing, error)
	listingByKey(key string) (Listing, error)
	listingsInState(state string) ([]Listing, error)
	markApproved(id, signature, keyID string, at time.Time) (bool, error)
	insertClone(c Clone, key, hash string) error
	cloneByKey(key string) (Clone, string, error)
	cloneByID(id string) (Clone, error)
	completeClone(id string, agentID types.AgentID, versionID types.AgentVersionID, at time.Time) (bool, error)
	emit(ctx context.Context, rec record) error
}

type sqlStore struct {
	db     *sql.DB
	audit  audit.AuditWriter
	outbox events.OutboxWriter
}

type sqlTx struct {
	ctx   context.Context
	tx    *sql.Tx
	store *sqlStore
}

func (s *sqlStore) begin(ctx context.Context, write bool, lockKey string) (storeTx, error) {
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
		if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", "marketplace:"+lockKey); err != nil {
			_ = tx.Rollback()
			return nil, ErrUnavailable
		}
	}
	return &sqlTx{ctx: ctx, tx: tx, store: s}, nil
}

func (t *sqlTx) commit() error {
	if err := t.tx.Commit(); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (t *sqlTx) rollback() { _ = t.tx.Rollback() }

func (t *sqlTx) eventForKey(key string) (string, string, bool, error) {
	var gotType string
	var gotHash sql.NullString
	err := t.tx.QueryRowContext(t.ctx, "SELECT event_type, payload->'data'->>'request_sha256' FROM outbox_events WHERE idempotency_key = $1", key).Scan(&gotType, &gotHash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	return gotType, gotHash.String, true, nil
}

const listingColumns = `id::text, tenant_id::text, kind::text, agent_id::text, agent_version_id::text, artifact_digest, config_digest,
	origin::text, attachment_mode::text, control_mode::text, observation_traces::text, sbom_digest, signature, signing_key_id,
	state::text, created_at, approved_at`

func scanListing(row interface{ Scan(...any) error }) (Listing, error) {
	var l Listing
	var sbom, signature, keyID sql.NullString
	var approved sql.NullTime
	err := row.Scan(&l.ID, &l.TenantID, &l.Kind, &l.AgentID, &l.AgentVersionID, &l.ArtifactDigest, &l.ConfigDigest, &l.Origin, &l.AttachmentMode,
		&l.ControlMode, &l.ObservationTraces, &sbom, &signature, &keyID, &l.State, &l.CreatedAt, &approved)
	if errors.Is(err, sql.ErrNoRows) {
		return Listing{}, ErrNotFound
	}
	if err != nil {
		return Listing{}, err
	}
	if sbom.Valid {
		l.SBOMDigest = &sbom.String
	}
	if signature.Valid {
		l.Signature = &signature.String
	}
	if keyID.Valid {
		l.SigningKeyID = &keyID.String
	}
	if approved.Valid {
		at := approved.Time.UTC()
		l.ApprovedAt = &at
	}
	l.CreatedAt = l.CreatedAt.UTC()
	return l, nil
}

func (t *sqlTx) components(l *Listing) error {
	rows, err := t.tx.QueryContext(t.ctx, "SELECT component_listing_id::text, artifact_digest FROM marketplace_listing_components WHERE listing_id = $1 ORDER BY position", l.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	l.Components = []Component{}
	for rows.Next() {
		var c Component
		if err = rows.Scan(&c.ListingID, &c.ArtifactDigest); err != nil {
			return err
		}
		l.Components = append(l.Components, c)
	}
	return rows.Err()
}

func (t *sqlTx) insertListing(l Listing, key string) error {
	_, err := t.tx.ExecContext(t.ctx, `INSERT INTO marketplace_listings (id, tenant_id, kind, agent_id, agent_version_id, artifact_digest, config_digest,
		origin, attachment_mode, control_mode, observation_traces, sbom_digest, state, created_at, idempotency_key)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)`,
		l.ID, string(l.TenantID), l.Kind, string(l.AgentID), string(l.AgentVersionID), l.ArtifactDigest, l.ConfigDigest, l.Origin, l.AttachmentMode,
		l.ControlMode, l.ObservationTraces, l.SBOMDigest, l.State, l.CreatedAt, key)
	if err != nil {
		return err
	}
	for i, c := range l.Components {
		if _, err = t.tx.ExecContext(t.ctx, `INSERT INTO marketplace_listing_components (tenant_id, listing_id, position, component_listing_id, artifact_digest)
			VALUES ($1, $2, $3, $4, $5)`, string(l.TenantID), l.ID, i+1, c.ListingID, c.ArtifactDigest); err != nil {
			return err
		}
	}
	return nil
}

func (t *sqlTx) listing(id string) (Listing, error) {
	l, err := scanListing(t.tx.QueryRowContext(t.ctx, "SELECT "+listingColumns+" FROM marketplace_listings WHERE id = $1", id))
	if err != nil {
		return Listing{}, err
	}
	return l, t.components(&l)
}

func (t *sqlTx) listingByKey(key string) (Listing, error) {
	l, err := scanListing(t.tx.QueryRowContext(t.ctx, "SELECT "+listingColumns+" FROM marketplace_listings WHERE idempotency_key = $1", key))
	if err != nil {
		return Listing{}, err
	}
	return l, t.components(&l)
}

func (t *sqlTx) listingsInState(state string) ([]Listing, error) {
	rows, err := t.tx.QueryContext(t.ctx, "SELECT "+listingColumns+" FROM marketplace_listings WHERE state = $1 ORDER BY CASE WHEN $1 = 'approved' THEN approved_at ELSE created_at END, id", state)
	if err != nil {
		return nil, err
	}
	var items []Listing
	for rows.Next() {
		l, err := scanListing(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		items = append(items, l)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	for i := range items {
		if err = t.components(&items[i]); err != nil {
			return nil, err
		}
	}
	return items, nil
}

func (t *sqlTx) markApproved(id, signature, keyID string, at time.Time) (bool, error) {
	res, err := t.tx.ExecContext(t.ctx, `UPDATE marketplace_listings SET state = 'approved', signature = $2, signing_key_id = $3, approved_at = $4
		WHERE id = $1 AND state = 'pending'`, id, signature, keyID, at)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

const cloneColumns = `id::text, tenant_id::text, listing_id::text, name, sponsor_principal_id::text, artifact_digest, config_digest,
	agent_id::text, agent_version_id::text, state::text, created_at, completed_at`

func scanClone(row interface{ Scan(...any) error }, extra ...any) (Clone, error) {
	var c Clone
	var agentID, versionID sql.NullString
	var completed sql.NullTime
	dest := append([]any{&c.ID, &c.TenantID, &c.ListingID, &c.Name, &c.SponsorPrincipalID, &c.ArtifactDigest, &c.ConfigDigest, &agentID, &versionID,
		&c.State, &c.CreatedAt, &completed}, extra...)
	err := row.Scan(dest...)
	if errors.Is(err, sql.ErrNoRows) {
		return Clone{}, ErrNotFound
	}
	if err != nil {
		return Clone{}, err
	}
	if agentID.Valid {
		id := types.AgentID(agentID.String)
		c.AgentID = &id
	}
	if versionID.Valid {
		id := types.AgentVersionID(versionID.String)
		c.AgentVersionID = &id
	}
	if completed.Valid {
		at := completed.Time.UTC()
		c.CompletedAt = &at
	}
	c.CreatedAt = c.CreatedAt.UTC()
	return c, nil
}

func (t *sqlTx) insertClone(c Clone, key, hash string) error {
	_, err := t.tx.ExecContext(t.ctx, `INSERT INTO marketplace_clones (id, tenant_id, listing_id, name, sponsor_principal_id, artifact_digest, config_digest,
		state, created_at, request_sha256, idempotency_key) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		c.ID, string(c.TenantID), c.ListingID, c.Name, string(c.SponsorPrincipalID), c.ArtifactDigest, c.ConfigDigest, c.State, c.CreatedAt, hash, key)
	return err
}

func (t *sqlTx) cloneByKey(key string) (Clone, string, error) {
	var hash string
	c, err := scanClone(t.tx.QueryRowContext(t.ctx, "SELECT "+cloneColumns+", request_sha256 FROM marketplace_clones WHERE idempotency_key = $1", key), &hash)
	return c, hash, err
}

func (t *sqlTx) cloneByID(id string) (Clone, error) {
	return scanClone(t.tx.QueryRowContext(t.ctx, "SELECT "+cloneColumns+" FROM marketplace_clones WHERE id = $1", id))
}

func (t *sqlTx) completeClone(id string, agentID types.AgentID, versionID types.AgentVersionID, at time.Time) (bool, error) {
	res, err := t.tx.ExecContext(t.ctx, `UPDATE marketplace_clones SET agent_id = $2, agent_version_id = $3, state = 'completed', completed_at = $4
		WHERE id = $1 AND state = 'pending'`, id, string(agentID), string(versionID), at)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// emit writes the redacted audit row and its CloudEvent in this transaction. Payload
// values are strings and never UUIDs, names or sponsors (audit_crypto.payload_safe).
func (t *sqlTx) emit(ctx context.Context, rec record) error {
	envelopeDigest, err := envelope(rec)
	if err != nil {
		return err
	}
	rec.data["envelope_sha256"] = envelopeDigest
	payload, err := json.Marshal(rec.data)
	if err != nil {
		return ErrUnavailable
	}
	sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + rec.scope.TenantID + ":" + rec.actor.PrincipalID))
	if _, err = t.store.audit.AppendTx(ctx, t.tx, audit.Event{
		TenantID: rec.scope.TenantID, OccurredAt: rec.now, Actor: "principal:" + hex.EncodeToString(sum[:]),
		Action: rec.action, Resource: rec.resourceType, Outcome: "success", RequestID: rec.actor.RequestID,
		TraceID: rec.actor.TraceID, PolicyBundle: rbac.BundleID(), Payload: payload,
	}); err != nil {
		return ErrUnavailable
	}
	id, err := types.NewUUIDv7()
	if err != nil {
		return ErrUnavailable
	}
	fields := make(map[string]any, len(rec.data))
	for key, value := range rec.data {
		fields[key] = value
	}
	body, err := structpb.NewStruct(fields)
	if err != nil {
		return ErrUnavailable
	}
	event := &platformv1.PlatformCloudEventV1{
		Specversion: "1.0", Id: id, Source: eventSource, Type: rec.eventType, Subject: rec.resourceID,
		Time: rec.now.Format(time.RFC3339Nano), Datacontenttype: "application/json", Dataschema: eventSchema,
		Tenantid: rec.scope.TenantID, Idempotencykey: rec.actor.IdempotencyKey,
		Traceparent: "00-" + rec.actor.TraceID + "-" + rec.actor.SpanID + "-01", Data: body,
	}
	if err = t.store.outbox.AddTx(ctx, t.tx, event); err != nil {
		return ErrUnavailable
	}
	return nil
}

// envelope derives and validates the ActionEnvelopeV1 for a mutation; its digest binds
// the audit row and event to the authorization input.
func envelope(rec record) (string, error) {
	actionID, err := types.NewUUIDv7()
	if err != nil {
		return "", ErrUnavailable
	}
	bundle, policyDigest, _ := strings.Cut(rbac.BundleID(), ":sha256:")
	score := uint32(0)
	message := &platformv1.ActionEnvelopeV1{
		Version: "1", ActionId: actionID, TenantId: rec.scope.TenantID,
		Principal:   &platformv1.PrincipalRefV1{Id: rec.actor.PrincipalID, Type: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER},
		Purpose:     envelopePurpose,
		Capability:  capability,
		Resource:    &platformv1.ResourceRefV1{Type: rec.resourceType, Id: rec.resourceID},
		Environment: rec.actor.Environment, Classification: []string{"internal"},
		Risk:           &platformv1.RiskRefV1{Level: platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW, Score: &score},
		Policy:         &platformv1.PolicyRefV1{BundleId: bundle, Version: "1", Digest: "sha256:" + policyDigest},
		Trace:          &platformv1.TraceContextV1{TraceId: rec.actor.TraceID, SpanId: rec.actor.SpanID},
		OccurredAt:     rec.now.Format(time.RFC3339Nano),
		IdempotencyKey: rec.actor.IdempotencyKey,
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
