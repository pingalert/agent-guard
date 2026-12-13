package main

// Kill snapshot publisher composition. control-api composes the existing
// kill.Publisher (internal/shared/kill is unchanged): the kill API and its recovery routes are
// served, the heartbeat republishes every tenant's signed snapshot to Valkey and the file
// fallback every TTL/3, and the data-plane snapshot route reads the publisher's own Valkey
// store. All four CONTROL_API_KILL_* variables unset leaves kill off (routes 503, boot
// continues); any of them set makes the whole configuration boot-validated.
//
// at N replicas only the holder of the heartbeat lease (a session-level Postgres advisory
// lock, below) runs the heartbeat; every replica still serves the kill API and publishes at once.

import (
	"context"
	"crypto/ecdsa"
	"database/sql"
	"database/sql/driver"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/valkey"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	// defaultKillTTL is the snapshot TTL when CONTROL_API_KILL_TTL_SECONDS is unset.
	defaultKillTTL = 30 * time.Second
	// maxKillTTLSeconds is kill.MaxTTL in whole seconds (kill.NewPublisher enforces the same).
	maxKillTTLSeconds = 30
	// killHeartbeatStopTimeout bounds how long close waits for the heartbeat goroutine.
	killHeartbeatStopTimeout = 5 * time.Second
)

// killTTLGrammar is whole seconds without sign, unit, fraction, space or leading zero.
var killTTLGrammar = regexp.MustCompile(`^[1-9][0-9]?$`)

// killConfig is the validated publisher configuration (enabled false: kill is off).
type killConfig struct {
	enabled     bool
	keyID       string
	fallbackDir string
	ttl         time.Duration
	signer      *kill.Signer
	verifier    *kill.Verifier
}

// loadKillConfig reads CONTROL_API_KILL_SIGNING_KEY_FILE, _KEY_ID, _FALLBACK_DIR and
// _TTL_SECONDS. All unset: off, nothing else read. Any set: every rule below refuses boot with
// an error naming its variable; no error ever carries the key file's bytes.
func loadKillConfig(getenv func(string) string, c config) (killConfig, error) {
	keyFile, keyID := getenv("CONTROL_API_KILL_SIGNING_KEY_FILE"), getenv("CONTROL_API_KILL_KEY_ID")
	dir, ttlRaw := getenv("CONTROL_API_KILL_FALLBACK_DIR"), getenv("CONTROL_API_KILL_TTL_SECONDS")
	if keyFile == "" && keyID == "" && dir == "" && ttlRaw == "" {
		return killConfig{}, nil
	}
	switch {
	case keyFile == "":
		return killConfig{}, errors.New("CONTROL_API_KILL_SIGNING_KEY_FILE is required when any CONTROL_API_KILL_ variable is set")
	case keyID == "":
		return killConfig{}, errors.New("CONTROL_API_KILL_KEY_ID is required when any CONTROL_API_KILL_ variable is set")
	case dir == "":
		return killConfig{}, errors.New("CONTROL_API_KILL_FALLBACK_DIR is required when any CONTROL_API_KILL_ variable is set")
	}
	ttl := defaultKillTTL
	if ttlRaw != "" {
		if !killTTLGrammar.MatchString(ttlRaw) {
			return killConfig{}, errors.New("CONTROL_API_KILL_TTL_SECONDS must be whole seconds 1..30")
		}
		n, err := strconv.Atoi(ttlRaw)
		if err != nil || n > maxKillTTLSeconds {
			return killConfig{}, errors.New("CONTROL_API_KILL_TTL_SECONDS must be whole seconds 1..30")
		}
		ttl = time.Duration(n) * time.Second
	}
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return killConfig{}, errors.New("CONTROL_API_KILL_FALLBACK_DIR must be an absolute clean path")
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return killConfig{}, errors.New("CONTROL_API_KILL_FALLBACK_DIR must be an existing directory")
	}
	raw, err := readBounded(keyFile)
	if err != nil {
		return killConfig{}, errors.New("CONTROL_API_KILL_SIGNING_KEY_FILE unreadable or larger than 64 KiB")
	}
	key, err := kill.ParsePrivateKeyPEM(raw)
	if err != nil {
		return killConfig{}, errors.New("CONTROL_API_KILL_SIGNING_KEY_FILE must hold one PKCS#8 or SEC1 P-256 private key PEM block")
	}
	signer, err := kill.NewSigner(keyID, key)
	if err != nil {
		return killConfig{}, errors.New("CONTROL_API_KILL_KEY_ID must match ^[A-Za-z0-9._-]{1,64}$")
	}
	verifier, err := kill.NewVerifier(map[string]*ecdsa.PublicKey{keyID: &key.PublicKey})
	if err != nil {
		return killConfig{}, errors.New("CONTROL_API_KILL_KEY_ID must match ^[A-Za-z0-9._-]{1,64}$")
	}
	if c.valkeyAddr == "" {
		return killConfig{}, errors.New("CONTROL_API_KILL_* requires CONTROL_API_VALKEY_ADDR")
	}
	if c.valkeyPassword == "" {
		return killConfig{}, errors.New("CONTROL_API_KILL_* requires a non-empty CONTROL_API_VALKEY_PASSWORD_FILE")
	}
	if c.databaseURLFile == "" {
		return killConfig{}, errors.New("CONTROL_API_KILL_* requires CONTROL_API_DATABASE_URL_FILE")
	}
	return killConfig{enabled: true, keyID: keyID, fallbackDir: dir, ttl: ttl, signer: signer, verifier: verifier}, nil
}

// killComposition is the composed publisher, the kill API service on it, and the publisher's
// own Valkey store (the data-plane snapshot route's source).
type killComposition struct {
	pub      *kill.Publisher
	svc      *kill.Service
	primary  *kill.ValkeyStore
	writes   *valkeyWrites // the publisher's Valkey writes, read by the heartbeat
	coverage *kill.CoverageRecorder
}

// newKillComposition builds the publisher when kill is configured and agp.tools or agp.hybrid
// is enabled at install (the extproc install-pack pattern). Otherwise it returns nil: the kill
// routes stay 503 and no heartbeat runs. A constructor error refuses boot.
func newKillComposition(cfg killConfig, db *sql.DB, resolved kernel.Resolution, valkeyClient func() (*valkey.Client, error), logger *slog.Logger) (*killComposition, error) {
	if !cfg.enabled {
		return nil, nil
	}
	if logger == nil {
		logger = slog.Default()
	}
	if !slices.Contains(resolved.Enabled, packAgpTools) && !slices.Contains(resolved.Enabled, packAgpHybrid) {
		logger.Info("control-api kill publisher not composed: agp.tools and agp.hybrid are off at install")
		return nil, nil
	}
	client, err := valkeyClient()
	if err != nil {
		return nil, errors.New("kill publisher: CONTROL_API_VALKEY_ADDR/CONTROL_API_VALKEY_PASSWORD_FILE rejected")
	}
	primary, err := kill.NewValkeyStoreWithClient(client)
	if err != nil {
		return nil, errors.New("kill publisher: CONTROL_API_VALKEY_ADDR/CONTROL_API_VALKEY_PASSWORD_FILE rejected")
	}
	fallback, err := kill.NewFileStore(cfg.fallbackDir)
	if err != nil {
		return nil, errors.New("kill publisher: CONTROL_API_KILL_FALLBACK_DIR rejected")
	}
	writes := &valkeyWrites{primary: primary} // the heartbeat's step-down counts Valkey writes
	pub, err := kill.NewPublisher(kill.PublisherConfig{Records: kill.PostgresRecords{DB: db}, Primary: writes, Fallback: fallback,
		Signer: cfg.signer, Verifier: cfg.verifier, TTL: cfg.ttl, Logger: logger})
	if err != nil {
		return nil, errors.New("kill publisher: CONTROL_API_KILL_* rejected")
	}
	svc := kill.NewService(db, pub, kill.WithLogger(logger), kill.WithCoverage(primary))
	coverage := kill.NewCoverageRecorder(primary, nil, logger)
	logger.Info("control-api kill coverage reporting on", "points", len(kill.EnforcementPoints()))
	logger.Info("control-api kill publisher composed", "key_id", cfg.keyID, "ttl_seconds", int(cfg.ttl/time.Second))
	return &killComposition{pub: pub, svc: svc, primary: primary, writes: writes, coverage: coverage}, nil
}

// startKillHeartbeat runs run (the publisher's RunHeartbeat) in a goroutine; the cleanup it
// appends cancels it and waits for it to return (bounded), so close stops the heartbeat
// before the database closes (cleanups run in reverse).
func startKillHeartbeat(b *boot, run func(context.Context) error) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = run(ctx)
		close(done)
	}()
	b.cleanup = append(b.cleanup, func() {
		cancel()
		select {
		case <-done:
		case <-time.After(killHeartbeatStopTimeout):
		}
	})
}

// ---------------------------------------------------------------------------------------
// The heartbeat at N replicas.
//
// Exactly one replica runs the heartbeat: the holder of a session-level Postgres advisory lock
// (killHeartbeatLockClass, killHeartbeatLockID) on one connection taken out of the pool. The
// holder republishes every tenant as soon as it takes the lease and then every interval (TTL/3),
// and renews the lease (one query on that connection) after each round that reached Valkey; a
// round that reached no Valkey gives the lease up, so a healthy standby takes over. Every other
// replica tries to take the lease every interval/2. The session sets idle_session_timeout to
// TTL/2 before it asks for the lock: a holder that stops renewing (hung, partitioned, or on a
// lost node) loses its session, and with it the lock, within TTL/2 of its last renewal; a holder
// that stops, or whose process exits on a live node, releases it at once. A replica whose takes
// only fail for longer than TTL/2 publishes unleased every interval (the behaviour before
//) until a take answers. Two writers for a moment (a hung holder resuming, an unleased
// replica) are harmless: kill.Publisher signs each tenant under that tenant's advisory lock with
// the next kill_snapshot_version_seq value.

// killHeartbeatLockName names the lease in logs and documents. The lock itself is the two-int4
// advisory key (class, id), a key space apart from the single-bigint hashtextextended keys.
const (
	killHeartbeatLockName  = "control-api:kill:heartbeat"
	killHeartbeatLockClass = 0x6b696c6c // "kill"
	killHeartbeatLockID    = 1
)

// Changes of control_api_kill_heartbeat_lease_changes_total{change}.
const (
	leaseAcquired      = "acquired"
	leaseLost          = "lost"
	leaseReleased      = "released"
	leaseUnhealthy     = "unhealthy"
	leaseAcquireFailed = "acquire_failed"
)

var leaseChanges = []string{leaseAcquired, leaseLost, leaseReleased, leaseUnhealthy, leaseAcquireFailed}

// Stages of a lease failure, the closed stage attribute of its log line.
const (
	leaseStageConnect = "connect"
	leaseStageSetting = "setting"
	leaseStageLock    = "lock"
	leaseStageRenew   = "renew"
)

// errLeaseNotHeld: Renew without the lease, or a lease without a database.
var errLeaseNotHeld = errors.New("kill heartbeat lease not held")

// leaseError is a lease query's failure at one stage; its text never carries the server's message.
type leaseError struct {
	stage string
	err   error
}

func (e *leaseError) Error() string { return "kill heartbeat lease " + e.stage + " failed" }
func (e *leaseError) Unwrap() error { return e.err }

// leaseStage is err's stage (connect when it names none).
func leaseStage(err error) string {
	var le *leaseError
	if errors.As(err, &le) {
		return le.stage
	}
	return leaseStageConnect
}

// valkeyWrites decorates the publisher's Valkey store and counts its writes, so the heartbeat can
// tell a round that reached Valkey from one that wrote only this pod's fallback file (which no
// gateway reads). Reads pass through uncounted.
type valkeyWrites struct {
	primary              kill.Store
	attempted, succeeded atomic.Int64
}

func (w *valkeyWrites) Fetch(ctx context.Context, tenantID string) ([]byte, error) {
	return w.primary.Fetch(ctx, tenantID)
}

func (w *valkeyWrites) Store(ctx context.Context, tenantID string, raw []byte) error {
	w.attempted.Add(1)
	if err := w.primary.Store(ctx, tenantID, raw); err != nil {
		return err
	}
	w.succeeded.Add(1)
	return nil
}

// take returns the writes since the last take and starts counting afresh. Kill API publishes of
// this replica in the same span count too: they reach the same Valkey.
func (w *valkeyWrites) take() (attempted, succeeded int64) {
	return w.attempted.Swap(0), w.succeeded.Swap(0)
}

// heartbeatPublisher is the part of kill.Publisher the heartbeat drives.
type heartbeatPublisher interface {
	HeartbeatOnce(ctx context.Context) (int, error)
	HeartbeatInterval() time.Duration
}

// heartbeatWrites is the Valkey write count the heartbeat reads around each round (valkeyWrites).
type heartbeatWrites interface {
	take() (attempted, succeeded int64)
}

// heartbeatLease is the heartbeat's single-writer lease. One goroutine uses it.
type heartbeatLease interface {
	// TryAcquire takes the lease when no replica holds it; false: another replica does; an error:
	// unknown (a *leaseError names the stage).
	TryAcquire(ctx context.Context) (bool, error)
	// Renew shows the holder is alive; an error means the lease may be lost.
	Renew(ctx context.Context) error
	// Release gives the lease up; without the lease it does nothing.
	Release()
}

// killHeartbeatMetrics are control_api_kill_heartbeat_leader (1 while this replica holds the
// lease) and control_api_kill_heartbeat_lease_changes_total{change}, with the lease's log lines.
type killHeartbeatMetrics struct {
	leader      prometheus.Gauge
	changes     *prometheus.CounterVec
	log         *slog.Logger
	lastFailLog time.Time
}

// newKillHeartbeatMetrics builds the metrics with every series present and registers them on reg
// (nil: not registered).
func newKillHeartbeatMetrics(reg prometheus.Registerer) (*killHeartbeatMetrics, error) {
	m := &killHeartbeatMetrics{
		leader: prometheus.NewGauge(prometheus.GaugeOpts{Name: "control_api_kill_heartbeat_leader",
			Help: "1 while this replica holds the kill heartbeat lease and republishes every tenant's snapshot."}),
		changes: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "control_api_kill_heartbeat_lease_changes_total",
			Help: "Kill heartbeat lease changes of this replica: acquired, lost (a renewal failed), released (shutdown), unhealthy (a round reached no Valkey), acquire_failed (a take failed)."}, []string{"change"}),
		log: slog.Default(),
	}
	for _, c := range leaseChanges {
		m.changes.WithLabelValues(c)
	}
	if reg != nil {
		for _, c := range []prometheus.Collector{m.leader, m.changes} {
			if err := reg.Register(c); err != nil {
				return nil, err
			}
		}
	}
	return m, nil
}

// change counts one lease change, sets the leader gauge and logs it (fixed text).
func (m *killHeartbeatMetrics) change(change string, attrs ...any) {
	m.changes.WithLabelValues(change).Inc()
	if change == leaseAcquired {
		m.leader.Set(1)
	} else {
		m.leader.Set(0)
	}
	m.log.Info("control-api kill heartbeat lease "+change, attrs...)
}

// acquireFailed counts a failed take and logs it (fixed text, the closed stage, no error text) at
// most once per interval.
func (m *killHeartbeatMetrics) acquireFailed(stage string, now time.Time, interval time.Duration) {
	m.changes.WithLabelValues(leaseAcquireFailed).Inc()
	if now.Sub(m.lastFailLog) >= interval {
		m.lastFailLog = now
		m.log.Warn("control-api kill heartbeat lease acquire failed", "stage", stage)
	}
}

// heartbeatLeaseIdle is the holder session's idle_session_timeout for a heartbeat interval: TTL/2.
// With the standby retry of interval/2, a hung holder is replaced within 2*TTL/3 of its last round.
func heartbeatLeaseIdle(interval time.Duration) time.Duration { return interval * 3 / 2 }

// killHeartbeat is the heartbeat newBoot starts: the publisher's rounds under the Postgres lease,
// its metrics on the control-api registry.
func (d *deps) killHeartbeat() (func(context.Context) error, error) {
	var reg prometheus.Registerer
	if d.metrics != nil {
		reg = d.metrics.registry
	}
	m, err := newKillHeartbeatMetrics(reg)
	if err != nil {
		return nil, err
	}
	pub, writes := d.kill.pub, d.kill.writes
	lease := newPGHeartbeatLease(d.db, heartbeatLeaseIdle(pub.HeartbeatInterval()))
	return func(ctx context.Context) error { return runLeasedHeartbeat(ctx, pub, writes, lease, m) }, nil
}

// runLeasedHeartbeat runs the heartbeat under the lease until ctx ends. Without the lease it tries
// to take it every interval/2 and publishes nothing. With it, it republishes every tenant at once
// and then every interval. After a round that reached no Valkey it gives the lease up and waits a
// full interval before its next take; after any other round it renews, and a failed renewal gives
// the lease up at once. When its takes have only failed for longer than TTL/2 it runs one unleased
// round every interval until a take answers. ctx ending releases the lease.
func runLeasedHeartbeat(ctx context.Context, pub heartbeatPublisher, writes heartbeatWrites, lease heartbeatLease, m *killHeartbeatMetrics) error {
	interval := pub.HeartbeatInterval()
	held, unleased := false, false
	var failingSince time.Time // the first failed take since the last answered one (zero: none)
	defer func() {
		lease.Release()
		if held {
			m.change(leaseReleased)
		}
	}()
	for {
		start := time.Now()
		wait := interval / 2
		if !held {
			actx, cancel := context.WithTimeout(ctx, interval/2)
			ok, err := lease.TryAcquire(actx)
			cancel()
			if err != nil {
				if failingSince.IsZero() {
					failingSince = start
				}
				m.acquireFailed(leaseStage(err), start, interval)
			} else {
				failingSince = time.Time{}
			}
			if err == nil && ok {
				held = true
				m.change(leaseAcquired, "lock", killHeartbeatLockName)
			}
		}
		was := unleased
		unleased = !held && !failingSince.IsZero() && start.Sub(failingSince) > heartbeatLeaseIdle(interval)
		if unleased && !was {
			m.log.Warn("control-api kill heartbeat publishing unleased")
		}
		if held || unleased { // the holder, or a replica that cannot learn who holds it: one round
			writes.take() // count this round's Valkey writes only
			published, err := pub.HeartbeatOnce(ctx)
			attempted, succeeded := writes.take()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			wait = time.Until(start.Add(interval))
			unhealthy := (attempted > 0 && succeeded == 0) || (err != nil && published == 0)
			switch {
			case unleased: // nothing to renew or give up
			case unhealthy: // the round reached no Valkey: every gateway goes stale while this replica holds
				lease.Release()
				held = false
				m.change(leaseUnhealthy)
				wait = interval // skip the next take: a standby (every interval/2) takes over first
			default:
				rctx, cancel := context.WithTimeout(ctx, interval/2)
				renewErr := lease.Renew(rctx)
				cancel()
				if renewErr != nil {
					lease.Release()
					held = false
					m.change(leaseLost, "stage", leaseStageRenew)
				}
			}
		}
		timer := time.NewTimer(max(wait, 0))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// pgHeartbeatLease is the lease as a session-level advisory lock on one connection taken out of
// the pool. The session sets idle_session_timeout before it asks for the lock, so the server ends
// a holder session that has not renewed for idle, which releases the lock, and a lock granted
// whose reply was lost still ends with its session. Every connection this lease takes is closed,
// never returned to the pool, so neither the lock nor the setting reaches another user of the
// pool.
type pgHeartbeatLease struct {
	db   *sql.DB
	idle time.Duration
	conn *sql.Conn
}

func newPGHeartbeatLease(db *sql.DB, idle time.Duration) *pgHeartbeatLease {
	return &pgHeartbeatLease{db: db, idle: idle}
}

// TryAcquire sets the dead-man on a fresh connection, then takes the lock and keeps that
// connection while it holds it. Every path that does not end holding the lock closes it.
func (l *pgHeartbeatLease) TryAcquire(ctx context.Context) (bool, error) {
	if l.conn != nil {
		return true, nil
	}
	if l.db == nil {
		return false, &leaseError{stage: leaseStageConnect, err: errLeaseNotHeld}
	}
	conn, err := l.db.Conn(ctx)
	if err != nil {
		return false, &leaseError{stage: leaseStageConnect, err: err}
	}
	if _, err = conn.ExecContext(ctx, "SELECT set_config('idle_session_timeout', $1, false)", strconv.FormatInt(l.idle.Milliseconds(), 10)); err != nil {
		discardConn(conn)
		return false, &leaseError{stage: leaseStageSetting, err: err}
	}
	var locked bool
	if err = conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1::int4, $2::int4)", killHeartbeatLockClass, killHeartbeatLockID).Scan(&locked); err != nil {
		discardConn(conn) // ending the session releases a lock whose reply was lost
		return false, &leaseError{stage: leaseStageLock, err: err}
	}
	if !locked {
		discardConn(conn) // refused: the session carries the setting, so it is closed too
		return false, nil
	}
	l.conn = conn
	return true, nil
}

// Renew runs one query on the holder's session: it fails once the server has ended the session.
func (l *pgHeartbeatLease) Renew(ctx context.Context) error {
	if l.conn == nil {
		return &leaseError{stage: leaseStageRenew, err: errLeaseNotHeld}
	}
	var one int
	if err := l.conn.QueryRowContext(ctx, "SELECT 1").Scan(&one); err != nil {
		return &leaseError{stage: leaseStageRenew, err: err}
	}
	return nil
}

// Release closes the holder's session; the server releases its lock.
func (l *pgHeartbeatLease) Release() {
	if l.conn == nil {
		return
	}
	discardConn(l.conn)
	l.conn = nil
}

// discardConn closes conn's session instead of returning it to the pool: database/sql closes a
// connection whose Raw callback reports driver.ErrBadConn.
func discardConn(conn *sql.Conn) {
	_ = conn.Raw(func(any) error { return driver.ErrBadConn })
}
