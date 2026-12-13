package shadow

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/netutil"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	eventSource = "urn:pingalert:agentguard:agp:shadow"
	eventSchema = "https://schemas.agentguard.pingalert.io/v1/shadow-event.json"

	eventDiscovered  = "agp.shadow.item.discovered"
	eventQuarantined = "agp.shadow.item.quarantined"

	// capability reuses the P0 agent registry capability: shadow inventory writes agents.
	capability      = "agent.manage"
	envelopePurpose = "agent.shadow"
	tracerName      = "github.com/pingalert/agent-guard/internal/modules/governance/shadow"

	// rejectedFeed names the source of a feed whose envelope could not be read.
	rejectedFeed = "rejected-feed"
)

var (
	traceHex     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	spanHex      = regexp.MustCompile(`^[0-9a-f]{16}$`)
	safeKey      = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,200}$`)
	environments = map[string]bool{"local": true, "ci": true, "staging": true, "prod-saas": true, "dedicated": true, "hybrid-control": true, "hybrid-dp": true, "airgap": true}
)

// Registry is the agent registry surface shadow inventory consumes; *agent.Service
// satisfies it. It has no run, invoke or execute method.
type Registry interface {
	Get(ctx context.Context, id types.AgentID) (agent.Agent, error)
	Create(ctx context.Context, in agent.AgentInput) (agent.Agent, error)
}

var _ Registry = (*agent.Service)(nil)

// QualificationWriter is the qualification HTTP client (DEP public API). Shadow inventory
// never reaches it for a discovered item: the guard in qualify.go rejects first.
type QualificationWriter interface {
	WriteQualification(ctx context.Context, agentID types.AgentID) error
}

// ConnectorResolver returns the connectors configured for a tenant. Credentials stay in
// the SecretProvider; descriptors carry only auth_ref.
type ConnectorResolver func(ctx context.Context, tenantID string) ([]Connector, error)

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

// WithPack supplies the agp.shadow entitlement check; without it every call is 404.
func WithPack(enabled func(context.Context) bool) Option {
	return func(s *Service) { s.pack = enabled }
}

// WithConnectors supplies the per-tenant connector configuration.
func WithConnectors(resolve ConnectorResolver) Option {
	return func(s *Service) { s.connectors = resolve }
}

// WithQualificationWriter supplies the qualification HTTP client (only ever reached by a
// non-discovered agent, which shadow inventory never holds).
func WithQualificationWriter(w QualificationWriter) Option { return func(s *Service) { s.writer = w } }

// WithTracerProvider overrides the global OpenTelemetry tracer provider.
func WithTracerProvider(tp trace.TracerProvider) Option {
	return func(s *Service) { s.tracer = tp.Tracer(tracerName) }
}

// withStore replaces the Postgres store (unit tests).
func withStore(st store) Option { return func(s *Service) { s.store = st } }

type Service struct {
	registry   Registry
	store      store
	db         *sql.DB            // the connector registry's store (registry.go)
	egress     *netutil.AllowList // the registry's endpoint allow-list (WithRegistryEgress)
	kinds      []KindBuilder      // the vendor kinds a create may record (WithRegistryKinds)
	now        func() time.Time
	ids        func() (string, error)
	pack       func(context.Context) bool
	connectors ConnectorResolver
	writer     QualificationWriter
	tracer     trace.Tracer
}

func NewService(db *sql.DB, registry Registry, opts ...Option) *Service {
	s := &Service{registry: registry, store: &sqlStore{db: db}, db: db, now: time.Now, ids: types.NewUUIDv7, tracer: otel.GetTracerProvider().Tracer(tracerName)}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (s *Service) enabled(ctx context.Context) bool {
	return s != nil && s.pack != nil && s.pack(ctx)
}

func (s *Service) clock() time.Time { return s.now().UTC().Truncate(time.Microsecond) }

// authorize denies before any side effect: pack, identity, RBAC and key checks all run
// before a connector, the registry or the database is reached.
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

// registryCtx carries the caller's identity to the agent registry under a derived key.
func registryCtx(ctx context.Context, actor Actor, key string) context.Context {
	return agent.WithActor(ctx, agent.Actor{PrincipalID: actor.PrincipalID, Role: actor.Role, RequestID: actor.RequestID,
		TraceID: actor.TraceID, SpanID: actor.SpanID, IdempotencyKey: key, Environment: actor.Environment})
}

// Connectors lists the tenant's connector descriptors (no credentials).
func (s *Service) Connectors(ctx context.Context) ([]ShadowConnectorV1, error) {
	scope, _, err := s.authorize(ctx, false)
	if err != nil {
		return nil, err
	}
	all, err := s.tenantConnectors(ctx, scope)
	if err != nil {
		return nil, err
	}
	out := make([]ShadowConnectorV1, 0, len(all))
	for _, c := range all {
		out = append(out, c.Descriptor())
	}
	return out, nil
}

func (s *Service) tenantConnectors(ctx context.Context, scope tenancy.Scope) ([]Connector, error) {
	if s.connectors == nil {
		return nil, nil
	}
	all, err := s.connectors(ctx, scope.TenantID)
	if err != nil {
		return nil, ErrUnavailable
	}
	return all, nil
}

func (s *Service) connector(ctx context.Context, scope tenancy.Scope, id string) (Connector, error) {
	if !types.Valid(types.PrincipalID(id)) {
		return nil, ErrNotFound
	}
	all, err := s.tenantConnectors(ctx, scope)
	if err != nil {
		return nil, err
	}
	for _, c := range all {
		if c != nil && c.Descriptor().ID == id {
			if err := c.Descriptor().Validate(); err != nil {
				return nil, err
			}
			return c, nil
		}
	}
	return nil, ErrNotFound
}

// Sync pulls one connector's feed and records every observation as a discovered agent
// plus an immutable ShadowItem. It is naturally idempotent: each observation's registry
// and item writes use keys derived from (connector, external id), so a retry or a re-sync
// replays instead of duplicating, and partial progress converges.
func (s *Service) Sync(ctx context.Context, connectorID string) (SyncResult, error) {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return SyncResult{}, err
	}
	c, err := s.connector(ctx, scope, connectorID)
	if err != nil {
		return SyncResult{}, err
	}
	desc := c.Descriptor()
	ctx, span := s.tracer.Start(ctx, "shadow.sync", trace.WithAttributes(attribute.String("shadow.kind", desc.Kind),
		attribute.String("request.id", actor.RequestID)))
	defer span.End()
	feed, err := c.Pull(ctx)
	if err != nil {
		for _, known := range []error{ErrAuthenticationRequired, ErrInvalidFeed, ErrObserveOnly, ErrInvalid} {
			if errors.Is(err, known) {
				return SyncResult{}, known
			}
		}
		return SyncResult{}, ErrUnavailable
	}
	span.SetAttributes(attribute.String("shadow.transport", feed.Transport))
	norm, err := c.Normalize(feed)
	if err != nil {
		if !errors.Is(err, ErrInvalidFeed) {
			return SyncResult{}, ErrUnavailable
		}
		for _, q := range norm.Quarantined {
			if _, qerr := s.quarantine(ctx, scope, actor, desc, rejectedFeed, q); qerr != nil {
				return SyncResult{}, qerr
			}
		}
		return SyncResult{}, ErrInvalidFeed
	}
	result := SyncResult{ConnectorID: desc.ID, Kind: desc.Kind, SourceFeed: norm.SourceFeed, Transport: feed.Transport,
		Observed: len(norm.Observations), QuarantineReasons: map[string]int{}, Items: []ShadowItem{}}
	for _, obs := range norm.Observations {
		item, created, err := s.observe(ctx, scope, actor, desc, norm.SourceFeed, feed.Transport, obs)
		if err != nil {
			return SyncResult{}, err
		}
		if VendorOf(desc.Kind) != "" {
			if err = s.sight(ctx, desc, item, obs); err != nil {
				return SyncResult{}, err
			}
		}
		if created {
			result.Created++
		} else {
			result.Existing++
		}
		result.Items = append(result.Items, item)
	}
	for _, q := range norm.Quarantined {
		if _, err := s.quarantine(ctx, scope, actor, desc, norm.SourceFeed, q); err != nil {
			return SyncResult{}, err
		}
		result.Quarantined++
		result.QuarantineReasons[q.Reason]++
	}
	return result, nil
}

func observationKeys(connectorID, externalID string) (agentKey, itemKey string) {
	sum := sha256.Sum256([]byte(connectorID + "\x00" + externalID))
	suffix := connectorID + ":" + hex.EncodeToString(sum[:])[:40]
	return "shadow-agent:" + suffix, "shadow-item:" + suffix
}

func (s *Service) observe(ctx context.Context, scope tenancy.Scope, actor Actor, desc ShadowConnectorV1, source, transport string, obs Observation) (ShadowItem, bool, error) {
	agentKey, itemKey := observationKeys(desc.ID, obs.ExternalID)
	if existing, found, err := s.existing(ctx, desc.ID, obs.ExternalID); err != nil || found {
		return existing, false, err
	}
	// The registry applies its own rules: origin and attachment mode discovered, observe
	// control, never QUALIFY-eligible (agents_discovered_not_qualify_eligible).
	created, err := s.registry.Create(registryCtx(ctx, actor, agentKey), agent.AgentInput{
		Name: obs.Name, Origin: agent.AttachmentDiscovered, AttachmentMode: agent.AttachmentDiscovered,
		ControlMode: agent.ControlObserve, ObservationTraces: agent.TracesOff, SponsorPrincipalID: types.PrincipalID(actor.PrincipalID),
	})
	if err != nil {
		return ShadowItem{}, false, storeErr(err)
	}
	if created.Origin != agent.AttachmentDiscovered || created.AttachmentMode != agent.AttachmentDiscovered || created.QualifyEligible {
		return ShadowItem{}, false, ErrUnavailable
	}
	tx, err := s.store.begin(ctx, true, itemKey)
	if err != nil {
		return ShadowItem{}, false, err
	}
	defer tx.rollback()
	if existing, err := tx.itemByExternal(desc.ID, obs.ExternalID); err == nil {
		return existing, false, tx.commit()
	} else if !errors.Is(err, ErrNotFound) {
		return ShadowItem{}, false, storeErr(err)
	}
	id, err := s.ids()
	if err != nil || !types.Valid(types.PrincipalID(id)) {
		return ShadowItem{}, false, ErrUnavailable
	}
	now := s.clock()
	item := ShadowItem{ID: id, TenantID: types.TenantID(scope.TenantID), AgentID: created.ID, ConnectorID: desc.ID, Kind: desc.Kind,
		ExternalID: obs.ExternalID, SourceFeed: source, Origin: agent.AttachmentDiscovered, AttachmentMode: agent.AttachmentDiscovered,
		CoveragePercent: CoverageDiscovered, QualifyEligible: false, ObservedAt: now}
	if err = tx.insertItem(item, itemKey); err != nil {
		return ShadowItem{}, false, storeErr(err)
	}
	itemActor := actor
	itemActor.IdempotencyKey = itemKey
	if err = tx.emit(ctx, record{scope: scope, actor: itemActor, now: now, action: "agp.shadow.item.discover", resourceType: "shadow_item",
		resourceID: id, eventType: eventDiscovered, data: map[string]string{
			"origin": agent.AttachmentDiscovered, "attachment_mode": agent.AttachmentDiscovered, "coverage_percent": "0",
			"qualify_eligible": "false", "kind": desc.Kind, "source_feed": source, "transport": transport,
			"external_sha256": "sha256:" + digest([]byte(obs.ExternalID)),
		}}); err != nil {
		return ShadowItem{}, false, err
	}
	return item, true, tx.commit()
}

// vendorSighting is one row of shadow_vendor_sightings (governance 0053): the vendor item behind a shadow item, where
// it was seen, and when.
type vendorSighting struct {
	ItemID, ConnectorID, Vendor, ResourceID, Region, Account string
	At                                                       time.Time
}

// sight records that a vendor registry item was seen at this pull: inserted at the first pull, last_seen_at
// advanced at every later one, in its own tenant-bound write transaction. A sighting is a heartbeat: it writes no
// audit row and no event (the item's discovery was audited once). An observation without a region or account fails
// the sync, as a failed item write would.
func (s *Service) sight(ctx context.Context, desc ShadowConnectorV1, item ShadowItem, obs Observation) error {
	if obs.Region == "" || obs.Account == "" {
		return ErrUnavailable
	}
	tx, err := s.store.begin(ctx, true, "shadow-sighting:"+item.ID)
	if err != nil {
		return err
	}
	defer tx.rollback()
	if err = tx.upsertSighting(vendorSighting{ItemID: item.ID, ConnectorID: desc.ID, Vendor: VendorOf(desc.Kind), ResourceID: obs.ExternalID,
		Region: obs.Region, Account: obs.Account, At: s.clock()}); err != nil {
		return storeErr(err)
	}
	return tx.commit()
}

func (s *Service) existing(ctx context.Context, connectorID, externalID string) (ShadowItem, bool, error) {
	tx, err := s.store.begin(ctx, false, "")
	if err != nil {
		return ShadowItem{}, false, err
	}
	defer tx.rollback()
	item, err := tx.itemByExternal(connectorID, externalID)
	if errors.Is(err, ErrNotFound) {
		return ShadowItem{}, false, tx.commit()
	}
	if err != nil {
		return ShadowItem{}, false, storeErr(err)
	}
	return item, true, tx.commit()
}

// quarantine records a poison item (or rejected feed) once per (connector, digest) with
// a sanitized reason; the raw bytes are never stored, logged or emitted.
func (s *Service) quarantine(ctx context.Context, scope tenancy.Scope, actor Actor, desc ShadowConnectorV1, source string, q Quarantined) (bool, error) {
	key := "shadow-quarantine:" + desc.ID + ":" + q.ItemSHA256[:40]
	tx, err := s.store.begin(ctx, true, key)
	if err != nil {
		return false, err
	}
	defer tx.rollback()
	id, err := s.ids()
	if err != nil || !types.Valid(types.PrincipalID(id)) {
		return false, ErrUnavailable
	}
	now := s.clock()
	inserted, err := tx.insertQuarantine(QuarantineRecord{ID: id, ConnectorID: desc.ID, SourceFeed: source, Reason: q.Reason, ItemSHA256: q.ItemSHA256, At: now}, key)
	if err != nil {
		return false, storeErr(err)
	}
	if inserted {
		quarantineActor := actor
		quarantineActor.IdempotencyKey = key
		if err = tx.emit(ctx, record{scope: scope, actor: quarantineActor, now: now, action: "agp.shadow.item.quarantine", resourceType: "shadow_quarantine",
			resourceID: id, eventType: eventQuarantined, data: map[string]string{
				"reason": q.Reason, "kind": desc.Kind, "source_feed": source, "item_sha256": "sha256:" + q.ItemSHA256,
			}}); err != nil {
			return false, err
		}
	}
	return inserted, tx.commit()
}

// Get returns one tenant item; foreign and unknown ids are the same 404.
func (s *Service) Get(ctx context.Context, id string) (ShadowItem, error) {
	if _, _, err := s.authorize(ctx, false); err != nil {
		return ShadowItem{}, err
	}
	return s.readItem(ctx, id)
}

func (s *Service) readItem(ctx context.Context, id string) (ShadowItem, error) {
	if !types.Valid(types.PrincipalID(id)) {
		return ShadowItem{}, ErrNotFound
	}
	tx, err := s.store.begin(ctx, false, "")
	if err != nil {
		return ShadowItem{}, err
	}
	defer tx.rollback()
	item, err := tx.item(id)
	if err != nil {
		return ShadowItem{}, storeErr(err)
	}
	return item, tx.commit()
}

// List returns the tenant's items ordered by observation time.
func (s *Service) List(ctx context.Context) ([]ShadowItem, error) {
	if _, _, err := s.authorize(ctx, false); err != nil {
		return nil, err
	}
	tx, err := s.store.begin(ctx, false, "")
	if err != nil {
		return nil, err
	}
	defer tx.rollback()
	items, err := tx.listItems()
	if err != nil {
		return nil, ErrUnavailable
	}
	return items, tx.commit()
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
	// capability is the envelope's capability when it is not agent.manage (the registry's writes).
	capability string
}

type store interface {
	// begin opens a tenant-bound transaction; a write transaction first takes the
	// advisory lock for lockKey so concurrent writes of one observation serialize.
	begin(ctx context.Context, write bool, lockKey string) (storeTx, error)
}

type storeTx interface {
	commit() error
	rollback()
	itemByExternal(connectorID, externalID string) (ShadowItem, error)
	item(id string) (ShadowItem, error)
	listItems() ([]ShadowItem, error)
	insertItem(item ShadowItem, key string) error
	insertQuarantine(q QuarantineRecord, key string) (bool, error)
	upsertSighting(v vendorSighting) error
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
		if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", "shadow:"+lockKey); err != nil {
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

const itemColumns = `id::text, tenant_id::text, agent_id::text, connector_id::text, kind::text, external_id, source_feed,
	origin::text, attachment_mode::text, coverage_percent, qualify_eligible, observed_at`

func scanItem(row interface{ Scan(...any) error }) (ShadowItem, error) {
	var item ShadowItem
	err := row.Scan(&item.ID, &item.TenantID, &item.AgentID, &item.ConnectorID, &item.Kind, &item.ExternalID, &item.SourceFeed,
		&item.Origin, &item.AttachmentMode, &item.CoveragePercent, &item.QualifyEligible, &item.ObservedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ShadowItem{}, ErrNotFound
	}
	if err != nil {
		return ShadowItem{}, err
	}
	item.ObservedAt = item.ObservedAt.UTC()
	return item, nil
}

func (t *sqlTx) itemByExternal(connectorID, externalID string) (ShadowItem, error) {
	return scanItem(t.tx.QueryRowContext(t.ctx, "SELECT "+itemColumns+" FROM shadow_items WHERE connector_id = $1 AND external_id = $2", connectorID, externalID))
}

func (t *sqlTx) item(id string) (ShadowItem, error) {
	return scanItem(t.tx.QueryRowContext(t.ctx, "SELECT "+itemColumns+" FROM shadow_items WHERE id = $1", id))
}

func (t *sqlTx) listItems() ([]ShadowItem, error) {
	rows, err := t.tx.QueryContext(t.ctx, "SELECT "+itemColumns+" FROM shadow_items ORDER BY observed_at, id LIMIT 1000")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []ShadowItem{}
	for rows.Next() {
		item, err := scanItem(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (t *sqlTx) insertItem(item ShadowItem, key string) error {
	_, err := t.tx.ExecContext(t.ctx, `INSERT INTO shadow_items (id, tenant_id, agent_id, connector_id, kind, external_id, source_feed,
		origin, attachment_mode, coverage_percent, qualify_eligible, observed_at, idempotency_key)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
		item.ID, string(item.TenantID), string(item.AgentID), item.ConnectorID, item.Kind, item.ExternalID, item.SourceFeed,
		item.Origin, item.AttachmentMode, item.CoveragePercent, item.QualifyEligible, item.ObservedAt, key)
	return err
}

func (t *sqlTx) insertQuarantine(q QuarantineRecord, key string) (bool, error) {
	res, err := t.tx.ExecContext(t.ctx, `INSERT INTO shadow_quarantine (id, tenant_id, connector_id, source_feed, reason, item_sha256, quarantined_at, idempotency_key)
		VALUES ($1, nullif(current_setting('app.tenant_id', true), '')::uuid, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (tenant_id, connector_id, item_sha256) DO NOTHING`,
		q.ID, q.ConnectorID, q.SourceFeed, q.Reason, q.ItemSHA256, q.At, key)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// upsertSighting inserts the item's sighting or advances its last_seen_at (never backwards); governance 0053's admit
// trigger ties the row to the tenant's own item of the same connector, resource id and vendor kind.
func (t *sqlTx) upsertSighting(v vendorSighting) error {
	_, err := t.tx.ExecContext(t.ctx, `INSERT INTO shadow_vendor_sightings (tenant_id, item_id, connector_id, vendor, vendor_resource_id, region, account,
    first_seen_at, last_seen_at)
VALUES (nullif(current_setting('app.tenant_id', true), '')::uuid, $1, $2, $3, $4, $5, $6, $7, $7)
ON CONFLICT (tenant_id, item_id) DO UPDATE SET last_seen_at = greatest(shadow_vendor_sightings.last_seen_at, EXCLUDED.last_seen_at)`,
		v.ItemID, v.ConnectorID, v.Vendor, v.ResourceID, v.Region, v.Account, v.At)
	return err
}

// emit writes the redacted audit row and its CloudEvent in this transaction. Payload
// values are strings and never UUIDs, names, external ids or credentials
// (audit_crypto.payload_safe).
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
	action := capability
	if rec.capability != "" {
		action = rec.capability
	}
	message := &platformv1.ActionEnvelopeV1{
		Version: "1", ActionId: actionID, TenantId: rec.scope.TenantID,
		Principal:   &platformv1.PrincipalRefV1{Id: rec.actor.PrincipalID, Type: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER},
		Purpose:     envelopePurpose,
		Capability:  action,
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
