package hybrid

import (
	"context"
	"database/sql"
	"strconv"
	"sync"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/prometheus/client_golang/prometheus"
)

// capabilityManage is the reviewed P0 capability for the registry (admin only): a data plane
// receives the tenant's policy and entitlements, so no new capability is forked.
const capabilityManage = "entitlement.manage"

// ensureTimeout bounds one post-commit retention ensure.
const ensureTimeout = 5 * time.Second

// RetentionScheduler ensures one data plane's retention schedule exists (idempotent). The
// composition root implements it over hybridretention.Ensure; errors never change a response.
type RetentionScheduler interface {
	Ensure(ctx context.Context, tenantID, dataplaneID string) error
}

// Option configures a Service.
type Option func(*Service)

// WithPack supplies the agp.hybrid entitlement check; without it every call is 404.
func WithPack(enabled func(context.Context) bool) Option {
	return func(s *Service) { s.pack = enabled }
}

// WithClock overrides the clock (tests).
func WithClock(now func() time.Time) Option { return func(s *Service) { s.now = now } }

// WithSecrets supplies the SecretProvider holding the cursor key (CursorKeySecret). Without
// it, or with a key shorter than MinCursorKeyBytes, work-pull fails closed (503).
func WithSecrets(p secrets.SecretProvider) Option { return func(s *Service) { s.secrets = p } }

// WithConfig supplies the HYBRID_* settings (default: DefaultConfig).
func WithConfig(c Config) Option { return func(s *Service) { s.cfg = c } }

// WithRetention supplies the post-commit retention schedule ensure.
func WithRetention(r RetentionScheduler) Option { return func(s *Service) { s.retention = r } }

// WithProducerMetrics supplies the hybrid_producer_* counters; Prune counts expired production
// rows on hybrid_producer_expired_total. Optional.
func WithProducerMetrics(m *ProducerMetrics) Option { return func(s *Service) { s.metrics = m } }

// Service is the hybrid registry, work-pull and heartbeat logic.
type Service struct {
	st        store
	now       func() time.Time
	pack      func(context.Context) bool
	secrets   secrets.SecretProvider
	cfg       Config
	retention RetentionScheduler
	metrics   *ProducerMetrics

	// seen is this process's view of each data plane's last heartbeat (nil: registered, never
	// heard), for the hybrid_dataplanes_stale gauge. It is filled only from requests that
	// already carry their tenant (registration, listing, pulls and heartbeats), never from a
	// cross-tenant query.
	mu   sync.Mutex
	seen map[string]*time.Time
}

// NewService returns the Postgres-backed service. db must connect as the RLS-bound app role.
func NewService(db *sql.DB, opts ...Option) *Service {
	return newServiceWithStore(&pgStore{db: db}, opts...)
}

func newServiceWithStore(st store, opts ...Option) *Service {
	s := &Service{st: st, now: time.Now, cfg: DefaultConfig(), seen: map[string]*time.Time{}}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (s *Service) enabled(ctx context.Context) bool {
	return s != nil && s.pack != nil && s.pack(ctx)
}

func (s *Service) clock() time.Time { return s.now().UTC().Truncate(time.Microsecond) }

func (s *Service) view(d Dataplane, now time.Time) Dataplane {
	d.Stale = Stale(d.LastHeartbeatAt, now, s.cfg.StaleAfter)
	return d
}

func (s *Service) observe(tenant string, d Dataplane) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := tenant + "/" + d.DataplaneID
	if d.State != StateActive {
		delete(s.seen, key)
		return
	}
	s.seen[key] = d.LastHeartbeatAt
}

// authorizeAdmin denies before any side effect: pack, tenant, actor, human principal and
// capability.
func (s *Service) authorizeAdmin(ctx context.Context) (tenancy.Scope, Actor, error) {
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
	if actor.PrincipalType != platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER {
		return tenancy.Scope{}, Actor{}, ErrForbidden
	}
	if !rbac.Allowed(actor.Role, capabilityManage) {
		return tenancy.Scope{}, Actor{}, ErrForbidden
	}
	return scope, actor, nil
}

func validAdminKey(key string) bool {
	return key != "" && len(key) <= 256 && requestKey.MatchString(key) && !keyLeak.MatchString(key)
}

// Register adds an active data plane. It requires a human admin and an Idempotency-Key: a
// replay with the same body returns the stored row, a different body or an existing data plane
// is 409. After the commit (and on a replay) it ensures the retention schedule while that is
// not yet recorded.
func (s *Service) Register(ctx context.Context, in RegisterInput) (Dataplane, error) {
	scope, actor, err := s.authorizeAdmin(ctx)
	if err != nil {
		return Dataplane{}, err
	}
	if !validAdminKey(actor.IdempotencyKey) || !ValidDataplaneID(in.DataplaneID) || !validDisplayName(in.DisplayName) {
		return Dataplane{}, ErrInvalid
	}
	now := s.clock()
	ev := event{Action: actionRegister, Type: eventRegistered, ResourceID: in.DataplaneID,
		Data: map[string]string{"dataplane_id": in.DataplaneID, "state": StateActive}}
	d, _, err := s.st.register(ctx, scope.TenantID, Dataplane{DataplaneID: in.DataplaneID, DisplayName: in.DisplayName},
		actor.IdempotencyKey, registerHash(in.DataplaneID, in.DisplayName), now, ev)
	if err != nil {
		return Dataplane{}, storeErr(err)
	}
	s.observe(scope.TenantID, d)
	s.ensureRetention(ctx, scope.TenantID, d)
	return s.view(d, now), nil
}

// List returns one keyset page of the tenant's data planes (limit 1..100; cursor = the last id).
func (s *Service) List(ctx context.Context, cursor string, limit int) (Page, error) {
	scope, _, err := s.authorizeAdmin(ctx)
	if err != nil {
		return Page{}, err
	}
	if limit < 1 || limit > MaxBatch || (cursor != "" && !ValidDataplaneID(cursor)) {
		return Page{}, ErrInvalid
	}
	rows, err := s.st.list(ctx, scope.TenantID, cursor, limit)
	if err != nil {
		return Page{}, storeErr(err)
	}
	now := s.clock()
	page := Page{Items: make([]Dataplane, 0, len(rows))}
	for _, d := range rows {
		s.observe(scope.TenantID, d)
		page.Items = append(page.Items, s.view(d, now))
	}
	if len(rows) == limit {
		page.NextCursor = rows[len(rows)-1].DataplaneID
	}
	return page, nil
}

// Retire moves a data plane to retired: its pulls and heartbeats become 404. Its retention
// schedule is deliberately kept so its rows still age out (spec §6, R2.N1-a).
func (s *Service) Retire(ctx context.Context, id string) (Dataplane, error) {
	scope, actor, err := s.authorizeAdmin(ctx)
	if err != nil {
		return Dataplane{}, err
	}
	if !ValidDataplaneID(id) {
		return Dataplane{}, ErrNotFound
	}
	if !validAdminKey(actor.IdempotencyKey) {
		return Dataplane{}, ErrInvalid
	}
	now := s.clock()
	ev := event{Action: actionRetire, Type: eventRetired, ResourceID: id, Data: map[string]string{"dataplane_id": id, "state": StateRetired}}
	d, err := s.st.retire(ctx, scope.TenantID, id, now, ev)
	if err != nil {
		return Dataplane{}, storeErr(err)
	}
	s.observe(scope.TenantID, d)
	return s.view(d, now), nil
}

// identity returns the certificate identity bound to a data-plane request, or ErrNotFound.
func (s *Service) identity(ctx context.Context) (dataplaneIdentity, error) {
	if !s.enabled(ctx) {
		return dataplaneIdentity{}, ErrNotFound
	}
	id, ok := dataplaneFrom(ctx)
	if !ok {
		return dataplaneIdentity{}, ErrNotFound
	}
	scope, ok := tenancy.FromContext(ctx)
	if !ok || scope.TenantID != id.TenantID {
		return dataplaneIdentity{}, ErrNotFound
	}
	return id, nil
}

func (s *Service) cursorKey(ctx context.Context) ([]byte, error) {
	if s.secrets == nil {
		return nil, ErrUnavailable
	}
	key, err := s.secrets.Get(ctx, CursorKeySecret)
	if err != nil || len(key) < MinCursorKeyBytes {
		return nil, ErrUnavailable
	}
	return key, nil
}

// Pull serves the data plane's queue after the cursor. Identity is the certificate's: a body
// tenant or data plane that differs, an unknown or a retired data plane is ErrNotFound.
// Every call re-reads the queue; key's earlier hash, if any, must equal this body's (409).
// Items whose lease has passed are never served. An empty page answers the empty cursor, so
// the next pass starts from the beginning of the queue: the producer's deterministic UUIDv8
// items can sort below a cursor and are delivered on that next pass, never lost
// (m6). Delivery stays at-least-once; the data plane deduplicates by id.
func (s *Service) Pull(ctx context.Context, in PullInput, key string) (PullResult, error) {
	id, err := s.identity(ctx)
	if err != nil {
		return PullResult{}, err
	}
	if !uuidV7.MatchString(in.TenantID) || !ValidDataplaneID(in.DataplaneID) {
		return PullResult{}, ErrInvalid
	}
	if in.TenantID != id.TenantID || in.DataplaneID != id.DataplaneID {
		return PullResult{}, ErrNotFound
	}
	if !validRequestKey(key, id.DataplaneID) {
		return PullResult{}, ErrInvalid
	}
	secret, err := s.cursorKey(ctx)
	if err != nil {
		return PullResult{}, err
	}
	after, err := decodeCursor(secret, id.TenantID, id.DataplaneID, in.Cursor)
	if err != nil {
		return PullResult{}, err
	}
	items, err := s.st.pull(ctx, id.TenantID, id.DataplaneID, key, pullHash(in), after, MaxBatch, s.clock())
	if err != nil {
		return PullResult{}, storeErr(err)
	}
	out := PullResult{Items: make([]PulledItem, 0, len(items))}
	for _, it := range items {
		pi := PulledItem{ID: it.ID, Capability: it.Capability, Environment: it.Environment, IssuedAt: it.IssuedAt.UTC(),
			Descriptor: it.Descriptor, PayloadRef: it.PayloadRef}
		if !it.ExpiresAt.IsZero() {
			at := it.ExpiresAt.UTC()
			pi.ExpiresAt = &at
		}
		out.Items = append(out.Items, pi)
	}
	if len(items) > 0 {
		if out.NextCursor = encodeCursor(secret, id.TenantID, id.DataplaneID, items[len(items)-1].ID); out.NextCursor == "" {
			return PullResult{}, ErrUnavailable
		}
	}
	return out, nil
}

// Heartbeat records liveness and the running digests. Order: validation and identity, then
// the replay check (same key and body: no write; different body: 409), then the rate bound
// (429). An accepted heartbeat retries this data plane's retention ensure while unrecorded.
func (s *Service) Heartbeat(ctx context.Context, in HeartbeatInput, key string) error {
	id, err := s.identity(ctx)
	if err != nil {
		return err
	}
	if !ValidDataplaneID(in.DataplaneID) || in.SentAt.IsZero() || !digest.MatchString(in.BundleDigest) || !digest.MatchString(in.KillSnapshotDigest) {
		return ErrInvalid
	}
	if in.DataplaneID != id.DataplaneID {
		return ErrNotFound
	}
	if key != heartbeatKey(in.DataplaneID, in.SentAt) || len(key) > maxKeyLength {
		return ErrInvalid
	}
	now := s.clock()
	if skew := now.Sub(in.SentAt); skew > MaxClockSkew || skew < -MaxClockSkew {
		return ErrInvalid
	}
	d, written, err := s.st.heartbeat(ctx, id.TenantID, in, key, heartbeatHash(in), now, s.cfg.HeartbeatMinInterval)
	if err != nil {
		return storeErr(err)
	}
	s.observe(id.TenantID, d)
	if written {
		s.ensureRetention(ctx, id.TenantID, d)
	}
	return nil
}

// ensureRetention runs the post-commit ensure while the data plane's retention is unrecorded.
// It never changes the caller's response; a failure leaves retention_ensured_at NULL so this
// data plane's next registration replay or accepted heartbeat retries.
func (s *Service) ensureRetention(ctx context.Context, tenant string, d Dataplane) {
	if s.retention == nil || d.retentionEnsured {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ensureTimeout)
	defer cancel()
	if err := s.retention.Ensure(ctx, tenant, d.DataplaneID); err != nil {
		return
	}
	_ = s.st.markRetentionEnsured(ctx, tenant, d.DataplaneID, s.clock())
}

// StaleCollector is the hybrid_dataplanes_stale gauge (no tenant label): active data planes
// this process has seen whose last heartbeat is older than HYBRID_STALE_AFTER (or none yet).
func (s *Service) StaleCollector() prometheus.Collector {
	return prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "hybrid_dataplanes_stale",
		Help: "Active hybrid data planes silent for longer than HYBRID_STALE_AFTER (or never heard), as seen by this process.",
	}, func() float64 {
		now := s.clock()
		s.mu.Lock()
		defer s.mu.Unlock()
		n := 0
		for _, last := range s.seen {
			if Stale(last, now, s.cfg.StaleAfter) {
				n++
			}
		}
		return float64(n)
	})
}

func parseLimit(raw []string) (int, bool) {
	switch len(raw) {
	case 0:
		return listDefaultLimit, true
	case 1:
		n, err := strconv.Atoi(raw[0])
		return n, err == nil && strconv.Itoa(n) == raw[0]
	default:
		return 0, false
	}
}
