//go:build integration

package main

// integration tests of the kill heartbeat lease over PostgreSQL 18.6 (the
// RLS-bound tenancy_app role) and Valkey 9.1.2: the session-level advisory lock and its dead-man,
// the Valkey write count of a composed publisher, and two replicas (one booted as the binary
// boots, one composed here) handing the heartbeat over after a hung and after a stopped holder.
// Keys are generated at run time.

import (
	"context"
	"crypto/ecdsa"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/kill"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

// openAppPool opens one more pool on the app DSN (tenancy_app), closed when the test ends.
func openAppPool(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func queryCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// sessionSetting is the pool's next session's idle_session_timeout and backend pid.
func sessionSetting(t *testing.T, db *sql.DB) (string, int) {
	t.Helper()
	var setting string
	var pid int
	if err := db.QueryRowContext(queryCtx(t), "SELECT current_setting('idle_session_timeout'), pg_backend_pid()").Scan(&setting, &pid); err != nil {
		t.Fatal(err)
	}
	return setting, pid
}

// TestKillHeartbeatLeasePostgres (F5-F8, F19): one holder at a time; the holder's session carries
// the dead-man, so a holder that stops renewing loses the lock and notices; a release, a refused
// take and a failed setting never return the lock or the setting to the pool; take errors name
// their stage.
func TestKillHeartbeatLeasePostgres(t *testing.T) {
	_, appDSN, _ := cxPostgres(t)
	poolA, poolB := openAppPool(t, appDSN), openAppPool(t, appDSN)
	leaseA, leaseB := newPGHeartbeatLease(poolA, time.Second), newPGHeartbeatLease(poolB, time.Second)
	t.Cleanup(func() { leaseA.Release(); leaseB.Release() })

	ok, err := leaseA.TryAcquire(queryCtx(t))
	if err != nil {
		if leaseStage(err) == leaseStageSetting {
			t.Fatalf("stop and report: tenancy_app may not set idle_session_timeout: %v", err)
		}
		t.Fatalf("A's take: %v", err)
	}
	if !ok {
		t.Fatal("A's take refused on a free lease")
	}
	var shown string
	if err = leaseA.conn.QueryRowContext(queryCtx(t), "SHOW idle_session_timeout").Scan(&shown); err != nil || shown != "1s" {
		t.Fatalf("A's session idle_session_timeout = %q, %v; want 1s", shown, err)
	}

	// While A renews, B's take is refused every time.
	for end := time.Now().Add(1500 * time.Millisecond); time.Now().Before(end); time.Sleep(300 * time.Millisecond) {
		if err = leaseA.Renew(queryCtx(t)); err != nil {
			t.Fatalf("A's renew: %v", err)
		}
		if got, err := leaseB.TryAcquire(queryCtx(t)); err != nil || got {
			t.Fatalf("B's take while A holds = %v, %v", got, err)
		}
	}

	// A stops renewing: the server ends its session, B takes the lease, A's renew fails.
	stopped := time.Now()
	for {
		got, err := leaseB.TryAcquire(queryCtx(t))
		if err != nil {
			t.Fatalf("B's take: %v", err)
		}
		if got {
			break
		}
		if time.Since(stopped) > 3*time.Second {
			t.Fatal("B did not take the lease within 3 s of A's last renewal")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err = leaseA.Renew(queryCtx(t)); err == nil {
		t.Fatal("A's renew succeeded after the server ended its session")
	}
	leaseA.Release()
	if leaseA.conn != nil {
		t.Fatal("A's release kept its connection")
	}

	// B releases: A takes the lease at once.
	leaseB.Release()
	if got, err := leaseA.TryAcquire(queryCtx(t)); err != nil || !got {
		t.Fatalf("A's take after B released = %v, %v", got, err)
	}

	// A one-connection pool: neither a refused take nor a release returns the session.
	poolC := openAppPool(t, appDSN)
	poolC.SetMaxOpenConns(1)
	_, pidBefore := sessionSetting(t, poolC)
	leaseC := newPGHeartbeatLease(poolC, time.Second)
	t.Cleanup(leaseC.Release)
	if got, err := leaseC.TryAcquire(queryCtx(t)); err != nil || got {
		t.Fatalf("C's take while A holds = %v, %v", got, err)
	}
	if setting, pid := sessionSetting(t, poolC); setting != "0" || pid == pidBefore {
		t.Fatalf("after a refused take the pool's session has idle_session_timeout %q and pid %d (before %d)", setting, pid, pidBefore)
	}
	leaseA.Release()
	if got, err := leaseC.TryAcquire(queryCtx(t)); err != nil || !got {
		t.Fatalf("C's take after A released = %v, %v", got, err)
	}
	var pidHeld int
	if err = leaseC.conn.QueryRowContext(queryCtx(t), "SELECT pg_backend_pid()").Scan(&pidHeld); err != nil {
		t.Fatal(err)
	}
	leaseC.Release()
	if setting, pid := sessionSetting(t, poolC); setting != "0" || pid == pidHeld {
		t.Fatalf("after a release the pool's session has idle_session_timeout %q and pid %d (holder %d)", setting, pid, pidHeld)
	}

	// A refused setting fails at stage setting and holds nothing.
	bad := newPGHeartbeatLease(poolB, -time.Millisecond)
	if got, err := bad.TryAcquire(queryCtx(t)); got || err == nil || leaseStage(err) != leaseStageSetting {
		t.Fatalf("take with an invalid idle = %v, %v (stage %s); want stage setting", got, err, leaseStage(err))
	}
	if got, err := leaseB.TryAcquire(queryCtx(t)); err != nil || !got {
		t.Fatalf("B's take after the refused setting = %v, %v", got, err)
	}
	leaseB.Release()

	// A closed pool fails at stage connect.
	closed := openAppPool(t, appDSN)
	_ = closed.Close()
	if got, err := newPGHeartbeatLease(closed, time.Second).TryAcquire(queryCtx(t)); got || err == nil || leaseStage(err) != leaseStageConnect {
		t.Fatalf("take on a closed pool = %v, %v; want stage connect", got, err)
	}
}

// killHeartbeatTestConfig is a kill configuration with a fresh key, its fallback directory and TTL.
func killHeartbeatTestConfig(t *testing.T, fallback string, ttl time.Duration) (killConfig, *kill.Verifier) {
	t.Helper()
	key, _ := killITKey(t)
	signer, err := kill.NewSigner(killITKeyID, key)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := kill.NewVerifier(map[string]*ecdsa.PublicKey{killITKeyID: &key.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	return killConfig{enabled: true, keyID: killITKeyID, fallbackDir: fallback, ttl: ttl, signer: signer, verifier: verifier}, verifier
}

// TestKillHeartbeatCountsValkeyWrites (F20): a composed publisher's round against live Valkey
// counts every write succeeded; against an unreachable Valkey every write failed, although the
// round published (the fallback took the snapshots).
func TestKillHeartbeatCountsValkeyWrites(t *testing.T) {
	admin, _, app := cxPostgres(t)
	seedKillTenants(t, admin, tenantA, tenantB)
	addr, password := startValkey(t)
	resolved, _, err := resolveInstall(allInstall(), false, envMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	cfg1, _ := killHeartbeatTestConfig(t, t.TempDir(), 3*time.Second)
	live, err := newKillComposition(cfg1, app, resolved, config{valkeyAddr: addr, valkeyPassword: password}.valkeyClient, nil)
	if err != nil || live == nil {
		t.Fatalf("composition = %v, %v", live, err)
	}
	cfg2, _ := killHeartbeatTestConfig(t, t.TempDir(), 3*time.Second)
	cut, err := newKillComposition(cfg2, app, resolved, config{valkeyAddr: "127.0.0.1:1", valkeyPassword: password}.valkeyClient, nil)
	if err != nil || cut == nil {
		t.Fatalf("composition = %v, %v", cut, err)
	}

	if published, err := live.pub.HeartbeatOnce(context.Background()); err != nil || published < 2 {
		t.Fatalf("live round = %d, %v", published, err)
	}
	if attempted, succeeded := live.writes.take(); attempted < 2 || succeeded != attempted {
		t.Fatalf("live Valkey writes attempted=%d succeeded=%d", attempted, succeeded)
	}
	published, err := cut.pub.HeartbeatOnce(context.Background())
	if err != nil || published < 2 {
		t.Fatalf("round with Valkey unreachable = %d, %v; want the fallback to take every tenant", published, err)
	}
	if attempted, succeeded := cut.writes.take(); attempted < 2 || succeeded != 0 {
		t.Fatalf("unreachable Valkey writes attempted=%d succeeded=%d", attempted, succeeded)
	}
}

// hangingPublisher wraps the heartbeat's publisher: once told to hang, its next round blocks
// until released (or its context ends), then runs.
type hangingPublisher struct {
	heartbeatPublisher
	mu      sync.Mutex
	hang    chan struct{}
	entered chan struct{}
}

func (p *hangingPublisher) HeartbeatOnce(ctx context.Context) (int, error) {
	p.mu.Lock()
	hang, entered := p.hang, p.entered
	p.hang = nil
	p.mu.Unlock()
	if hang != nil {
		close(entered)
		select {
		case <-hang:
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
	return p.heartbeatPublisher.HeartbeatOnce(ctx)
}

func (p *hangingPublisher) hangNext() (release, entered chan struct{}) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.hang, p.entered = make(chan struct{}), make(chan struct{})
	return p.hang, p.entered
}

// leaderGauge reads control_api_kill_heartbeat_leader from a registry (exists false: absent).
func leaderGauge(t *testing.T, g prometheus.Gatherer) (float64, bool) {
	t.Helper()
	families, err := g.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() == "control_api_kill_heartbeat_leader" && len(f.GetMetric()) == 1 {
			return f.GetMetric()[0].GetGauge().GetValue(), true
		}
	}
	return 0, false
}

func waitGauge(t *testing.T, g prometheus.Gatherer, want float64, within time.Duration, who string) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		if v, ok := leaderGauge(t, g); ok && v == want {
			return
		}
		if time.Now().After(deadline) {
			v, ok := leaderGauge(t, g)
			t.Fatalf("%s leader gauge = %v (present %v), want %v within %v", who, v, ok, want, within)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestKillHeartbeatReplicasFailover (F9, F10): replica A booted as the binary boots and replica B
// composed here share one database and one Valkey (TTL 3 s, interval 1 s). One writer in steady
// state; the kill API publishes on the standby; a hung holder and a stopped holder are replaced
// with every tenant's snapshot younger than the TTL throughout.
func TestKillHeartbeatReplicasFailover(t *testing.T) {
	// The recovery routes bind one kill service per process; this test uses only POST /v1/kill
	// (served by kill.NewHandler), so the guard is a no-op here and restored after A's close.
	old := processKillRecovery
	processKillRecovery = &killRecoveryGuard{register: func(*kill.Service) error { return nil }}
	t.Cleanup(func() { processKillRecovery = old })

	const ttl, interval = 3 * time.Second, time.Second
	admin, appDSN, _ := cxPostgres(t)
	seedKillTenants(t, admin, tenantA, tenantB)
	addr, password := startValkey(t)
	sessions, err := identity.NewValkeyStore(addr, password, "session:")
	if err != nil {
		t.Fatal(err)
	}
	if err = sessions.PutSession(context.Background(), liveSession(sessionA, tenantA, principalA, csrfA, "admins"), time.Hour); err != nil {
		t.Fatal(err)
	}
	valkey, err := kill.NewValkeyStore(addr, password)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "private-key.pem")
	key, keyPEM := killITKey(t)
	if err = os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	verifier, err := kill.NewVerifier(map[string]*ecdsa.PublicKey{killITKeyID: &key.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := kill.NewSigner(killITKeyID, key)
	if err != nil {
		t.Fatal(err)
	}

	// Replica B: composed here, its heartbeat under the Postgres lease on its own pool.
	poolB := openAppPool(t, appDSN)
	resolved, _, err := resolveInstall(allInstall(), false, envMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	fallbackB := t.TempDir()
	compB, err := newKillComposition(killConfig{enabled: true, keyID: killITKeyID, fallbackDir: fallbackB, ttl: ttl, signer: signer, verifier: verifier},
		poolB, resolved, config{valkeyAddr: addr, valkeyPassword: password}.valkeyClient, nil)
	if err != nil || compB == nil {
		t.Fatalf("replica B composition = %v, %v", compB, err)
	}
	if got := compB.pub.HeartbeatInterval(); got != interval {
		t.Fatalf("interval = %v", got)
	}
	regB := prometheus.NewRegistry()
	mB, err := newKillHeartbeatMetrics(regB)
	if err != nil {
		t.Fatal(err)
	}
	pubB := &hangingPublisher{heartbeatPublisher: compB.pub}
	leaseB := newPGHeartbeatLease(poolB, heartbeatLeaseIdle(interval))
	bootB := &boot{}
	startKillHeartbeat(bootB, func(ctx context.Context) error { return runLeasedHeartbeat(ctx, pubB, compB.writes, leaseB, mB) })
	t.Cleanup(bootB.close)
	waitGauge(t, regB, 1, 5*time.Second, "replica B")
	// The gauge is set when the lease is taken; the first round then writes every tenant.
	for _, tenant := range []string{tenantA, tenantB} {
		awaitSnapshot(t, valkey, verifier, tenant, 5*time.Second, func(kill.KillSnapshotV1) bool { return true })
	}

	// Replica A: booted as the binary boots.
	fallbackA := filepath.Join(dir, "kill-fallback-a")
	if err = os.MkdirAll(fallbackA, 0o700); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"CONTROL_API_ENVIRONMENT":           "ci",
		"CONTROL_API_DATABASE_URL_FILE":     writeFile(t, dir, "database-url", appDSN),
		"CONTROL_API_VALKEY_ADDR":           addr,
		"CONTROL_API_VALKEY_PASSWORD_FILE":  writeFile(t, dir, "valkey-password", password),
		"PLATFORM_ENTITLEMENTS_FILE":        writeFile(t, dir, "entitlements.json", `{"agp.tools":"enabled"}`),
		"CONTROL_API_ROLE_MAP_FILE":         writeFile(t, dir, "role-map.json", `{"groups":{"admins":"admin","readers":"reviewer"}}`),
		"CONTROL_API_KILL_SIGNING_KEY_FILE": keyPath,
		"CONTROL_API_KILL_KEY_ID":           killITKeyID,
		"CONTROL_API_KILL_FALLBACK_DIR":     fallbackA,
		"CONTROL_API_KILL_TTL_SECONDS":      "3",
	}
	bootA, err := newBoot(context.Background(), envMap(env))
	if err != nil {
		t.Fatalf("replica A boot refused: %v", err)
	}
	closeA := sync.OnceFunc(bootA.close)
	t.Cleanup(closeA)
	if bootA.deps.kill == nil {
		t.Fatal("replica A composed no kill publisher")
	}
	regA := bootA.deps.metrics.registry
	srv := httptest.NewServer(bootA.comp.handler)
	t.Cleanup(srv.Close)

	fresh := func(when string) {
		t.Helper()
		for _, tenant := range []string{tenantA, tenantB} {
			raw, err := valkey.Fetch(context.Background(), tenant)
			if err != nil {
				t.Fatalf("%s: %s snapshot: %v", when, tenant, err)
			}
			snap, err := verifier.Verify(raw, tenant)
			if err != nil {
				t.Fatalf("%s: %s snapshot does not verify: %v", when, tenant, err)
			}
			if age := time.Since(snap.IssuedAt); age >= ttl {
				t.Fatalf("%s: %s snapshot is %v old (TTL %v)", when, tenant, age, ttl)
			}
		}
	}
	sample := func(span time.Duration, check func()) {
		t.Helper()
		for end := time.Now().Add(span); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
			check()
		}
	}

	// Steady state: B holds, A is standby and writes nothing.
	sample(2500*time.Millisecond, func() {
		if v, ok := leaderGauge(t, regA); !ok || v != 0 {
			t.Fatalf("replica A leader gauge = %v (present %v), want present at 0", v, ok)
		}
		if v, _ := leaderGauge(t, regB); v != 1 {
			t.Fatalf("replica B leader gauge = %v, want 1", v)
		}
		if entries, err := os.ReadDir(fallbackA); err != nil || len(entries) != 0 {
			t.Fatalf("standby A wrote its fallback directory: %d entries, %v", len(entries), err)
		}
		fresh("steady state")
	})

	// The kill API publishes at once on the standby.
	code, body := killHTTP(t, srv.URL, http.MethodPost, "/v1/kill", `{"scope":"tool","scope_id":"github.pr.merge","reason":"failover drill"}`,
		sessionA, csrfA, "kill-failover-engage")
	if code != http.StatusCreated {
		t.Fatalf("engage on replica A = %d %s", code, body)
	}
	awaitSnapshot(t, valkey, verifier, tenantA, 5*time.Second, func(s kill.KillSnapshotV1) bool { return len(s.Entries) > 0 })
	deadline := time.Now().Add(time.Second)
	for {
		if _, err := os.Stat(filepath.Join(fallbackA, tenantA+".json")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("replica A's kill API did not write its own fallback file within 1 s")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Hung holder: B's next round hangs; A takes over before any snapshot outlives the TTL.
	release, entered := pubB.hangNext()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("replica B's hung round did not start")
	}
	hungAt := time.Now()
	aLeads := false
	sample(5*time.Second, func() {
		fresh("hung holder")
		if v, _ := leaderGauge(t, regA); v == 1 {
			aLeads = true
		} else if time.Since(hungAt) > 3*time.Second && !aLeads {
			t.Fatal("replica A did not take the lease within 3 s of B's hang")
		}
	})
	if !aLeads {
		t.Fatal("replica A never took the lease from the hung holder")
	}
	close(release)
	deadline = time.Now().Add(2 * time.Second)
	for {
		var lost dto.Metric
		if err := mB.changes.WithLabelValues(leaseLost).Write(&lost); err != nil {
			t.Fatal(err)
		}
		if v, _ := leaderGauge(t, regB); lost.GetCounter().GetValue() == 1 && v == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("replica B lost=%v after its hang ended, want 1 and gauge 0", lost.GetCounter().GetValue())
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Graceful stop: A's close releases the lease; B takes it at once.
	closeA()
	waitGauge(t, regB, 1, 1500*time.Millisecond, "replica B after A's close")
	sample(3*time.Second, func() { fresh("after A's close") })
}
