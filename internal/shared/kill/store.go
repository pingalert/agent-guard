package kill

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/pingalert/agent-guard/internal/shared/valkey"
)

var (
	// ErrNotPublished: the source holds no snapshot for the tenant.
	ErrNotPublished = errors.New("kill: snapshot not published")
	// ErrStoreUnavailable: the source could not be read or written.
	ErrStoreUnavailable = errors.New("kill: snapshot store unavailable")
	// ErrSnapshotUnavailable: the gateway has no verified snapshot fresher than its TTL.
	// Callers must deny (fail closed); tool-gw maps it to 503 before any side effect.
	ErrSnapshotUnavailable = errors.New("kill: no fresh verified snapshot")
)

// Source reads a tenant's encoded snapshot.
type Source interface {
	Fetch(ctx context.Context, tenantID string) ([]byte, error)
}

// Sink writes a tenant's encoded snapshot.
type Sink interface {
	Store(ctx context.Context, tenantID string, raw []byte) error
}

// Store is a readable and writable snapshot location (Valkey, the fallback directory).
type Store interface {
	Source
	Sink
}

// SnapshotKey is the Valkey key of a tenant's snapshot (spec: kill:{tenant_id}).
func SnapshotKey(tenantID string) string { return "kill:" + tenantID }

// ValkeyStore GETs and SETs kill:{tenant_id} (no wall-clock expiry) on the shared Valkey
// client.
type ValkeyStore struct {
	client *valkey.Client
}

// NewValkeyStore requires an address and the AUTH password; it builds a plain-TCP client (tests
// and local tools). Binaries use NewValkeyStoreWithClient.
func NewValkeyStore(addr, password string) (*ValkeyStore, error) {
	if strings.TrimSpace(addr) == "" || password == "" {
		return nil, errors.New("kill: valkey address and password are required")
	}
	client, err := valkey.New(valkey.Config{Addr: addr, Password: password})
	if err != nil {
		return nil, errors.New("kill: valkey address and password are required")
	}
	return NewValkeyStoreWithClient(client)
}

// NewValkeyStoreWithClient requires a client that authenticates.
func NewValkeyStoreWithClient(client *valkey.Client) (*ValkeyStore, error) {
	if !client.Authenticated() {
		return nil, errors.New("kill: valkey client with AUTH is required")
	}
	return &ValkeyStore{client: client}, nil
}

// Fetch GETs kill:{tenant_id}. A nil reply is ErrNotPublished.
func (v *ValkeyStore) Fetch(ctx context.Context, tenantID string) ([]byte, error) {
	if !uuidV7.MatchString(tenantID) {
		return nil, ErrNotPublished
	}
	value, isNil, err := v.call(ctx, "GET", SnapshotKey(tenantID))
	if err != nil {
		return nil, ErrStoreUnavailable
	}
	if isNil {
		return nil, ErrNotPublished
	}
	return []byte(value), nil
}

// Store SETs kill:{tenant_id} without expiry.
func (v *ValkeyStore) Store(ctx context.Context, tenantID string, raw []byte) error {
	if !uuidV7.MatchString(tenantID) || len(raw) == 0 {
		return ErrStoreUnavailable
	}
	value, _, err := v.call(ctx, "SET", SnapshotKey(tenantID), string(raw))
	if err != nil || value != "OK" {
		return ErrStoreUnavailable
	}
	return nil
}

// call retries once; GET and SET of a whole snapshot are both idempotent.
func (v *ValkeyStore) call(ctx context.Context, args ...string) (string, bool, error) {
	var last error
	for attempt := 0; attempt < 2; attempt++ {
		value, isNil, err := v.callOnce(ctx, args)
		if err == nil {
			return value, isNil, nil
		}
		last = err
		if ctx.Err() != nil {
			break
		}
	}
	return "", false, last
}

func (v *ValkeyStore) callOnce(ctx context.Context, args []string) (string, bool, error) {
	reply, err := v.client.Do(ctx, args...)
	if err != nil {
		return "", false, err
	}
	switch reply.Kind {
	case valkey.KindSimple:
		return reply.Str, false, nil
	case valkey.KindBulk:
		if reply.Null {
			return "", true, nil
		}
		if len(reply.Str) > maxSnapshotBytes {
			return "", false, errors.New("kill: malformed valkey bulk reply")
		}
		return reply.Str, false, nil
	}
	return "", false, errors.New("kill: unexpected valkey reply")
}

// FileStore is the signed file fallback: {dir}/{tenant_id}.json (spec
// deploy/kill-fallback/{tenant_id}.json, mounted into gateways by the kill-fallback
// template). Files carry the same signed KillSnapshotV1 as Valkey.
type FileStore struct {
	dir string
}

// NewFileStore requires an absolute directory.
func NewFileStore(dir string) (*FileStore, error) {
	if dir == "" || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return nil, errors.New("kill: fallback directory must be an absolute clean path")
	}
	return &FileStore{dir: dir}, nil
}

func (f *FileStore) path(tenantID string) (string, bool) {
	if f == nil || !uuidV7.MatchString(tenantID) {
		return "", false
	}
	return filepath.Join(f.dir, tenantID+".json"), true
}

// Fetch reads the tenant's fallback file.
func (f *FileStore) Fetch(_ context.Context, tenantID string) ([]byte, error) {
	path, ok := f.path(tenantID)
	if !ok {
		return nil, ErrNotPublished
	}
	file, err := os.Open(path) // #nosec G304 G703 -- path is {clean absolute dir}/{UUIDv7-validated tenant}.json
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotPublished
	}
	if err != nil {
		return nil, ErrStoreUnavailable
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxSnapshotBytes+1))
	if err != nil || len(raw) > maxSnapshotBytes {
		return nil, ErrStoreUnavailable
	}
	return raw, nil
}

// Store replaces the tenant's fallback file atomically (temp file + fsync + rename).
func (f *FileStore) Store(_ context.Context, tenantID string, raw []byte) error {
	path, ok := f.path(tenantID)
	if !ok || len(raw) == 0 {
		return ErrStoreUnavailable
	}
	tmp, err := os.CreateTemp(f.dir, ".kill-*.tmp")
	if err != nil {
		return ErrStoreUnavailable
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err = tmp.Write(raw); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Chmod(name, 0o640)
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	if err != nil {
		return ErrStoreUnavailable
	}
	return nil
}

// ---------------------------------------------------------------------------------------
// Gateway side: Poller.

// DefaultSkew is the clock skew tolerated around issued_at when none is configured.
const DefaultSkew = 5 * time.Second

// MaxSkew bounds a configured skew.
const MaxSkew = 30 * time.Second

// Background refresh bounds: a tenant's refresher stops after refreshIdle without a
// Snapshot of the tenant, and at most maxRefreshers run at once; a tenant over that bound is
// polled inline, as without refresh.
const (
	refreshIdle   = 5 * time.Minute
	maxRefreshers = 1024
)

// PollerConfig configures a gateway poller. Primary is Valkey; Fallback (mandatory) is the
// signed file fallback; TTL is the gateway bound, 0 < TTL ≤ 30s; Skew (0 means
// DefaultSkew, at most MaxSkew) is the clock skew tolerated around issued_at. Refresh
// starts a background refresher per tenant; Close stops them.
type PollerConfig struct {
	Primary    Source
	Fallback   Source
	Verifier   *Verifier
	TTL        time.Duration
	Skew       time.Duration
	Now        func() time.Time
	Registerer prometheus.Registerer
	Refresh    bool
}

// Poller serves verified per-tenant snapshots to the gateway kill hook.
//
// Freshness is checked against the wall clock on every use, so it holds
// across gateway restarts: a snapshot is usable only while
//
//	now - TTL - skew <= issued_at <= now + skew
//
// with TTL = min(gateway TTL, snapshot ttl_seconds) ≤ 30s. Publishers re-sign every
// tenant's snapshot every TTL/3 (Publisher.RunHeartbeat), so a replayed older snapshot or
// a stale fallback file is rejected by any gateway, restarted or not. A future-dated
// snapshot is rejected and never advances the rollback mark. In addition, within a
// process a candidate older than the accepted one (version, issued_at, or the same version
// with another digest) is a rollback and is rejected.
//
// A poll reads Valkey first and the fallback on any Valkey failure. Without Refresh, a call
// polls inline, under the tenant's lock, once the accepted snapshot was verified TTL/2 ago.
// With Refresh, the tenant's first call starts a refresher that polls every TTL/4
// under a TTL/8 deadline and swaps each accepted snapshot in behind an atomic pointer. A call is
// answered without a poll of its own only from a snapshot accepted by a poll that started less
// than TTL/2 ago, so while the refresher keeps accepting, calls wait on no lock and no network.
// A call polls inline when no such poll exists: the tenant's first call, sources that fail or
// hold nothing fresh, a stalled or idle-stopped refresher, a tenant over maxRefreshers, or after
// Close. When no fresh snapshot verifies, Check returns
// ErrSnapshotUnavailable (deny). Consequence: when every publisher is down for longer than
// TTL + skew, gateways deny every call (fail closed).
type Poller struct {
	primary  Source
	fallback Source
	verifier *Verifier
	ttl      time.Duration
	skew     time.Duration
	now      func() time.Time
	metrics  *pollMetrics
	refresh  bool
	epoch    time.Time            // now() at NewPoller: attempted, used and snapshot ages are offsets from it
	elapsed  func() time.Duration // nil: now.Sub(epoch); a test that steps the wall clock sets the monotonic clock here
	idle     time.Duration        // refreshIdle; tests shorten it
	limit    int                  // maxRefreshers; tests lower it
	bg       context.Context
	stop     context.CancelFunc
	coverage *CoverageRecorder //
	wg       sync.WaitGroup

	mu      sync.RWMutex
	tenants map[string]*tenantState
	running int  // live refreshers
	closed  bool // Close was called
}

// verified is an accepted snapshot and the start of the poll that accepted it.
type verified struct {
	snap       KillSnapshotV1
	verifiedAt time.Time
}

type tenantState struct {
	mu         sync.Mutex               // serialises inline polls; the refresher never takes it
	cur        atomic.Pointer[verified] // the accepted snapshot; calls read it without a lock
	attempted  atomic.Int64             // start of the refresher's last poll that accepted a snapshot (ns since Poller.epoch); 0: none
	used       atomic.Int64             // the last Snapshot of the tenant (ns since Poller.epoch)
	refreshing atomic.Bool              // a refresher runs (set and cleared under Poller.mu)
	beforeSwap func()                   // test seam: runs before accept's compare-and-swap; nil in production
}

type pollMetrics struct {
	polls      *prometheus.CounterVec
	decisions  *prometheus.CounterVec
	inline     prometheus.Counter
	refreshers prometheus.Gauge
}

func newPollMetrics(reg prometheus.Registerer) (*pollMetrics, error) {
	m := &pollMetrics{
		polls: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "kill_snapshot_polls_total",
			Help: "Kill snapshot polls by source and result."}, []string{"source", "result"}),
		decisions: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "kill_decisions_total",
			Help: "Kill decisions by result and deciding scope."}, []string{"result", "scope"}),
		inline: prometheus.NewCounter(prometheus.CounterOpts{Name: "kill_snapshot_inline_polls_total",
			Help: "Kill snapshot polls a call waited for: no live refresher for its tenant."}),
		refreshers: prometheus.NewGauge(prometheus.GaugeOpts{Name: "kill_snapshot_refreshers",
			Help: "Background kill snapshot refreshers running."}),
	}
	if reg != nil {
		for _, c := range []prometheus.Collector{m.polls, m.decisions, m.inline, m.refreshers} {
			if err := reg.Register(c); err != nil {
				return nil, err
			}
		}
	}
	return m, nil
}

// NewPoller validates the configuration: both sources, a verifier, 0 < TTL ≤ 30s and
// 0 ≤ skew ≤ 30s.
func NewPoller(cfg PollerConfig) (*Poller, error) {
	if cfg.Primary == nil || cfg.Fallback == nil || cfg.Verifier == nil {
		return nil, errors.New("kill: poller needs a primary, a file fallback and a verifier")
	}
	if cfg.TTL <= 0 || cfg.TTL > MaxTTL {
		return nil, errors.New("kill: poller TTL must be in (0, 30s]")
	}
	if cfg.Skew < 0 || cfg.Skew > MaxSkew {
		return nil, errors.New("kill: poller skew must be in [0, 30s]")
	}
	skew := cfg.Skew
	if skew == 0 {
		skew = DefaultSkew
	}
	metrics, err := newPollMetrics(cfg.Registerer)
	if err != nil {
		return nil, err
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	var coverage *CoverageRecorder
	if sink, ok := cfg.Primary.(CoverageSink); ok {
		coverage = NewCoverageRecorder(sink, now, nil) // the primary store also takes the point's reports
	} else {
		slog.Default().Info("kill.poller_coverage_off") // a primary that takes no reports
	}
	bg, stop := context.WithCancel(context.Background())
	return &Poller{primary: cfg.Primary, fallback: cfg.Fallback, verifier: cfg.Verifier, ttl: cfg.TTL, skew: skew, now: now,
		metrics: metrics, refresh: cfg.Refresh, epoch: now(), idle: refreshIdle, limit: maxRefreshers, bg: bg, stop: stop,
		tenants: map[string]*tenantState{}, coverage: coverage}, nil
}

// Refreshing reports whether the poller refreshes tenants in the background (PollerConfig.Refresh).
func (p *Poller) Refreshing() bool { return p != nil && p.refresh }

// Collectors returns the poller's metrics (kill_snapshot_polls_total, kill_decisions_total,
// kill_snapshot_inline_polls_total, kill_snapshot_refreshers), for a process that registers them
// after building the poller (tool-gw builds it in init()). A nil poller has none.
func (p *Poller) Collectors() []prometheus.Collector {
	if p == nil {
		return nil
	}
	return []prometheus.Collector{p.metrics.polls, p.metrics.decisions, p.metrics.inline, p.metrics.refreshers}
}

// Close stops every refresher and waits for them; calls poll inline once the last accepted
// refresh is TTL/2 old. A poll in a source that ignores ctx holds Close until that read returns.
// It may be called more than once.
func (p *Poller) Close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	p.stop()
	p.wg.Wait()
}

func (p *Poller) state(tenantID string) *tenantState {
	p.mu.RLock()
	st, ok := p.tenants[tenantID]
	p.mu.RUnlock()
	if ok {
		return st
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if st, ok = p.tenants[tenantID]; !ok {
		st = &tenantState{}
		p.tenants[tenantID] = st
	}
	return st
}

func (p *Poller) ttlFor(s KillSnapshotV1) time.Duration {
	if own := time.Duration(s.TTLSeconds) * time.Second; own < p.ttl {
		return own
	}
	return p.ttl
}

// ttlOf is the TTL that governs a tenant: its accepted snapshot's, else the gateway's.
func (p *Poller) ttlOf(v *verified) time.Duration {
	if v == nil {
		return p.ttl
	}
	return p.ttlFor(v.snap)
}

// freshness classifies issued_at against the window.
func (p *Poller) freshness(s KillSnapshotV1, now time.Time) string {
	switch {
	case s.IssuedAt.After(now.Add(p.skew)):
		return "future"
	case s.IssuedAt.Before(now.Add(-p.ttlFor(s) - p.skew)):
		return "stale"
	}
	return "fresh"
}

func isRollback(current, candidate KillSnapshotV1) bool {
	return candidate.Version < current.Version || candidate.IssuedAt.Before(current.IssuedAt) ||
		(candidate.Version == current.Version && candidate.Digest != current.Digest)
}

// sinceEpoch is now as an offset from the poller's epoch: now.Sub(epoch), which Go takes from the
// monotonic readings when now is time.Now (the default), so a wall-clock step never moves it.
func (p *Poller) sinceEpoch(now time.Time) time.Duration {
	if p.elapsed != nil {
		return p.elapsed()
	}
	return now.Sub(p.epoch)
}

// age is how long before mono (an offset from the epoch) the poll that accepted v started.
func (p *Poller) age(v *verified, mono time.Duration) time.Duration {
	return mono - v.verifiedAt.Sub(p.epoch)
}

// live reports whether the start of the refresher's last poll that accepted a snapshot is less
// than TTL/2 before mono (and not after it: a clock stepped back is not live). A refresher whose
// polls fail, that has stalled or that is not running is not live. Both are offsets from the
// epoch, so a backward wall-clock step cannot lengthen the window.
func (p *Poller) live(st *tenantState, ttl, mono time.Duration) bool {
	at := st.attempted.Load()
	d := mono - time.Duration(at)
	return at != 0 && d >= 0 && d < ttl/2
}

// Snapshot returns the tenant's fresh verified snapshot under the rules above.
func (p *Poller) Snapshot(ctx context.Context, tenantID string) (KillSnapshotV1, error) {
	if p == nil || !uuidV7.MatchString(tenantID) {
		return KillSnapshotV1{}, ErrSnapshotUnavailable
	}
	st := p.state(tenantID)
	now := p.now()
	mono := p.sinceEpoch(now)
	st.used.Store(int64(mono))
	p.ensureRefresher(tenantID, st)
	v := st.cur.Load()
	fresh := v != nil && p.freshness(v.snap, now) == "fresh"
	if fresh && p.age(v, mono) < p.ttlOf(v)/2 {
		return v.snap, nil
	}
	if p.live(st, p.ttlOf(v), mono) {
		if fresh {
			return v.snap, nil // the refresher polls; the call waits on nothing
		}
		return KillSnapshotV1{}, ErrSnapshotUnavailable // accepted within TTL/2 and stale since
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	now = p.now()
	mono = p.sinceEpoch(now)
	if v = st.cur.Load(); v != nil && p.freshness(v.snap, now) == "fresh" && p.age(v, mono) < p.ttlOf(v)/2 {
		return v.snap, nil // a poll finished while this call waited for the lock
	}
	p.metrics.inline.Inc()
	if snap, ok := p.poll(ctx, tenantID, st, now); ok {
		return snap, nil
	}
	if v = st.cur.Load(); v != nil && p.freshness(v.snap, now) == "fresh" {
		return v.snap, nil
	}
	return KillSnapshotV1{}, ErrSnapshotUnavailable
}

// poll reads Valkey, then the fallback, and accepts the first candidate that verifies for
// tenantID, is fresh at now and is no rollback of the accepted snapshot.
func (p *Poller) poll(ctx context.Context, tenantID string, st *tenantState, now time.Time) (KillSnapshotV1, bool) {
	for _, src := range []struct {
		name   string
		source Source
	}{{"valkey", p.primary}, {"file", p.fallback}} {
		raw, err := src.source.Fetch(ctx, tenantID)
		if err != nil {
			result := "unavailable"
			if errors.Is(err, ErrNotPublished) {
				result = "missing"
			}
			p.metrics.polls.WithLabelValues(src.name, result).Inc()
			continue
		}
		candidate, err := p.verifier.Verify(raw, tenantID)
		if err != nil {
			p.metrics.polls.WithLabelValues(src.name, "bad_signature").Inc()
			continue
		}
		if f := p.freshness(candidate, now); f != "fresh" {
			p.metrics.polls.WithLabelValues(src.name, f).Inc() // never advances the rollback mark
			continue
		}
		if !st.accept(candidate, now) {
			p.metrics.polls.WithLabelValues(src.name, "rollback").Inc()
			continue
		}
		p.metrics.polls.WithLabelValues(src.name, "accepted").Inc()
		return candidate, true
	}
	return KillSnapshotV1{}, false
}

// accept swaps candidate in unless it is a rollback of the accepted snapshot. The swap is a
// compare-and-swap: when another poll swapped first, the rollback check runs again against it.
func (st *tenantState) accept(candidate KillSnapshotV1, now time.Time) bool {
	for {
		cur := st.cur.Load()
		if cur != nil && isRollback(cur.snap, candidate) {
			return false
		}
		next := &verified{snap: candidate, verifiedAt: now}
		if st.beforeSwap != nil {
			st.beforeSwap()
		}
		if st.cur.CompareAndSwap(cur, next) {
			return true
		}
	}
}

// ensureRefresher starts the tenant's refresher when the poller refreshes, is open, runs none
// for the tenant and runs fewer than its limit.
func (p *Poller) ensureRefresher(tenantID string, st *tenantState) {
	if !p.refresh || st.refreshing.Load() {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || st.refreshing.Load() || p.running >= p.limit {
		return
	}
	st.refreshing.Store(true)
	p.running++
	p.metrics.refreshers.Set(float64(p.running))
	p.wg.Add(1)
	go p.refreshLoop(tenantID, st)
}

// refreshLoop polls the tenant every TTL/4 until the poller closes or the tenant has had no
// Snapshot for p.idle.
func (p *Poller) refreshLoop(tenantID string, st *tenantState) {
	defer p.wg.Done()
	defer p.stopRefresher(st)
	for {
		every := p.ttlOf(st.cur.Load()) / 4
		timer := time.NewTimer(every)
		select {
		case <-p.bg.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if p.sinceEpoch(p.now())-time.Duration(st.used.Load()) >= p.idle {
			return
		}
		p.refreshOnce(tenantID, st, every/2)
	}
}

// refreshOnce runs one background poll under a deadline and, when it accepted a snapshot,
// records its start.
func (p *Poller) refreshOnce(tenantID string, st *tenantState, deadline time.Duration) {
	ctx, cancel := context.WithTimeout(p.bg, deadline)
	defer cancel()
	start := p.now()
	mono := p.sinceEpoch(start) // at least TTL/4 after the epoch, so never 0 ("none")
	if _, ok := p.poll(ctx, tenantID, st, start); ok {
		st.attempted.Store(int64(mono))
	}
}

func (p *Poller) stopRefresher(st *tenantState) {
	p.mu.Lock()
	defer p.mu.Unlock()
	st.refreshing.Store(false)
	p.running--
	p.metrics.refreshers.Set(float64(p.running))
}

// Check decides one call. An error means no fresh verified snapshot: deny.
func (p *Poller) Check(ctx context.Context, subject Subject) (Decision, error) {
	snap, err := p.Snapshot(ctx, subject.TenantID)
	if err != nil {
		if p != nil {
			p.metrics.decisions.WithLabelValues("unavailable", "").Inc()
		}
		return Decision{}, ErrSnapshotUnavailable
	}
	p.coverage.Note(PointToolGW, subject.TenantID) // a decision was made from a current snapshot
	d := Evaluate(snap, subject, p.now())
	result := "allow"
	if d.Denied {
		result = "deny"
	}
	p.metrics.decisions.WithLabelValues(result, string(d.Scope)).Inc()
	return d, nil
}

// ---------------------------------------------------------------------------------------
// Control side: Publisher.

// PublisherConfig configures the snapshot writer. Records is the durable source of truth
// (Postgres kill_records).
type PublisherConfig struct {
	Records  RecordStore
	Primary  Store
	Fallback Store
	Signer   *Signer
	Verifier *Verifier
	TTL      time.Duration
	Now      func() time.Time
	Logger   *slog.Logger
}

// Publisher rebuilds a tenant's snapshot from the record store, signs it with the store's
// monotonic version and issued_at = now, and writes Valkey and the file fallback. It runs
// in whichever process hosts it (the :kill API host); RunHeartbeat must run there too, or
// every gateway denies once snapshots age past TTL + skew.
type Publisher struct {
	records  RecordStore
	primary  Store
	fallback Store
	signer   *Signer
	verifier *Verifier
	ttl      time.Duration
	now      func() time.Time
	logger   *slog.Logger
}

// NewPublisher validates the configuration (TTL whole seconds in [1s, 30s]).
func NewPublisher(cfg PublisherConfig) (*Publisher, error) {
	if cfg.Records == nil || cfg.Primary == nil || cfg.Fallback == nil || cfg.Signer == nil || cfg.Verifier == nil {
		return nil, errors.New("kill: publisher needs a record store, valkey, a file fallback, a signer and a verifier")
	}
	if cfg.TTL < time.Second || cfg.TTL > MaxTTL || cfg.TTL%time.Second != 0 {
		return nil, errors.New("kill: publisher TTL must be whole seconds in [1s, 30s]")
	}
	now, logger := cfg.Now, cfg.Logger
	if now == nil {
		now = time.Now
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Publisher{records: cfg.Records, primary: cfg.Primary, fallback: cfg.Fallback, signer: cfg.Signer,
		verifier: cfg.Verifier, ttl: cfg.TTL, now: now, logger: logger}, nil
}

// HeartbeatInterval is TTL/3.
func (p *Publisher) HeartbeatInterval() time.Duration { return p.ttl / 3 }

// Publish rebuilds, signs and writes the tenant's snapshot. Both locations are always
// attempted; it fails only when neither accepted the snapshot.
func (p *Publisher) Publish(ctx context.Context, tenantID string) (KillSnapshotV1, error) {
	if !uuidV7.MatchString(tenantID) {
		return KillSnapshotV1{}, ErrInvalid
	}
	var published KillSnapshotV1
	err := p.records.WithSnapshot(ctx, tenantID, func(records []KillRecord, version int64) error {
		snap, err := p.signer.Sign(KillSnapshotV1{Schema: SnapshotSchema, TenantID: tenantID, Version: version,
			IssuedAt: p.now().UTC(), TTLSeconds: int(p.ttl / time.Second), Entries: records})
		if err != nil {
			return ErrInvalid
		}
		raw, err := Encode(snap)
		if err != nil {
			return ErrUnavailable
		}
		primaryErr, fallbackErr := p.primary.Store(ctx, tenantID, raw), p.fallback.Store(ctx, tenantID, raw)
		if primaryErr != nil || fallbackErr != nil {
			p.logger.WarnContext(ctx, "kill.publish_partial", "valkey_ok", primaryErr == nil, "fallback_ok", fallbackErr == nil)
		}
		if primaryErr != nil && fallbackErr != nil {
			return ErrUnavailable
		}
		published = snap
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrInvalid) {
			return KillSnapshotV1{}, ErrInvalid
		}
		return KillSnapshotV1{}, ErrUnavailable
	}
	return published, nil
}

// Bootstrap publishes the tenant's snapshot now (tenant setup; the heartbeat also covers
// every tenant within TTL/3).
func (p *Publisher) Bootstrap(ctx context.Context, tenantID string) (KillSnapshotV1, error) {
	return p.Publish(ctx, tenantID)
}

// HeartbeatOnce republishes every tenant. It returns how many were published and the
// first error; one tenant failing never stops the others.
func (p *Publisher) HeartbeatOnce(ctx context.Context) (int, error) {
	tenants, err := p.records.TenantIDs(ctx)
	if err != nil {
		p.logger.ErrorContext(ctx, "kill.heartbeat_failed", "stage", "tenants")
		return 0, ErrUnavailable
	}
	published := 0
	var first error
	for _, tenant := range tenants {
		if _, err := p.Publish(ctx, tenant); err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		published++
	}
	if first != nil {
		p.logger.ErrorContext(ctx, "kill.heartbeat_failed", "stage", "publish", "published", published, "tenants", len(tenants))
	}
	return published, first
}

// RunHeartbeat republishes every tenant immediately and then every TTL/3 until ctx ends.
func (p *Publisher) RunHeartbeat(ctx context.Context) error {
	ticker := time.NewTicker(p.HeartbeatInterval())
	defer ticker.Stop()
	for {
		_, _ = p.HeartbeatOnce(ctx)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// Current returns the newest verified snapshot across Valkey and the fallback file (for
// operators and tests; publishing never builds on it).
func (p *Publisher) Current(ctx context.Context, tenantID string) (KillSnapshotV1, error) {
	if !uuidV7.MatchString(tenantID) {
		return KillSnapshotV1{}, ErrInvalid
	}
	var best KillSnapshotV1
	found := false
	for _, src := range []Source{p.primary, p.fallback} {
		raw, err := src.Fetch(ctx, tenantID)
		if err != nil {
			continue
		}
		snap, err := p.verifier.Verify(raw, tenantID)
		if err != nil {
			continue
		}
		if !found || snap.Version > best.Version {
			best, found = snap, true
		}
	}
	if !found {
		return KillSnapshotV1{}, ErrNotPublished
	}
	return best, nil
}
