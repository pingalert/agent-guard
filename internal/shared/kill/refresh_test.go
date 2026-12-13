package kill

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

// the background refresher. Every test runs in a synctest bubble, so time.Now and the refresher's
// timers are the bubble's virtual clock. The poller's TTL and the snapshots' ttl_seconds are 4s: the
// refresher polls every 1s under a 500ms deadline, and a call polls inline unless a poll that started
// within 2s accepted a snapshot.

const refreshTTL = 4 * time.Second

func (m *memSource) readCount() int { m.mu.Lock(); defer m.mu.Unlock(); return m.reads }

func newRefreshPoller(t testing.TB, primary, fallback Source, verifier *Verifier) *Poller {
	t.Helper()
	p, err := NewPoller(PollerConfig{Primary: primary, Fallback: fallback, Verifier: verifier, TTL: refreshTTL, Skew: testSkew, Refresh: true})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// liveKill is a kill on agentA engaged now (the bubble's clock starts in 2000, before t0).
func liveKill() KillRecord {
	r := matching(ScopeAgent)
	r.CreatedAt = time.Now()
	return r
}

// hangOnce is a Source whose next Fetch after arm() blocks, ignoring ctx, until release(); every other Fetch
// reads the wrapped source.
type hangOnce struct {
	*memSource
	mu      sync.Mutex
	armed   bool
	release chan struct{}
}

func (h *hangOnce) arm() { h.mu.Lock(); h.armed = true; h.release = make(chan struct{}); h.mu.Unlock() }

func (h *hangOnce) Fetch(ctx context.Context, tenant string) ([]byte, error) {
	h.mu.Lock()
	armed, release := h.armed, h.release
	h.armed = false
	h.mu.Unlock()
	if armed {
		<-release
		return nil, ErrStoreUnavailable
	}
	return h.memSource.Fetch(ctx, tenant)
}

// keyedSource records the tenants it was asked for. While hold is set, a Fetch waits for its ctx to end.
type keyedSource struct {
	*memSource
	mu    sync.Mutex
	asked map[string]int
	hold  atomic.Bool
}

func (k *keyedSource) Fetch(ctx context.Context, tenant string) ([]byte, error) {
	k.mu.Lock()
	k.asked[tenant]++
	k.mu.Unlock()
	if k.hold.Load() {
		<-ctx.Done()
		return nil, ErrStoreUnavailable
	}
	return k.memSource.Fetch(ctx, tenant)
}

func (k *keyedSource) count(tenant string) int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.asked[tenant]
}

// counterValue reads a counter without prometheus/testutil (whose diff dependency is not in go.mod).
func counterValue(t testing.TB, c prometheus.Metric) float64 {
	t.Helper()
	var m dto.Metric
	if err := c.Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetCounter().GetValue()
}

func (p *Poller) refresherCount() int { p.mu.RLock(); defer p.mu.RUnlock(); return p.running }

// TestRefreshKeepsCallsOffTheNetwork: after a tenant's first call, the refresher polls every TTL/4 and calls
// read memory only. A kill published between two refreshes is enforced after the next one. While the sources
// fail, no poll accepts: once the last accepted one started TTL/2 ago, a call polls inline (as without
// refresh) and is answered from the cached snapshot while it is fresh.
func TestRefreshKeepsCallsOffTheNetwork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		signer, verifier := testKey(t, "kill-test-1")
		primary, fb := newMem(), newMem()
		primary.put(tenantA, signed(t, signer, tenantA, 1, time.Now(), 4))
		p := newRefreshPoller(t, primary, fb, verifier)
		defer p.Close()
		ctx := context.Background()
		if d, err := p.Check(ctx, fullSubject()); err != nil || d.Denied {
			t.Fatalf("first call: %+v %v", d, err)
		}
		for version := int64(2); version <= 9; version++ {
			var entries []KillRecord
			if version >= 6 {
				entries = []KillRecord{liveKill()}
			}
			primary.put(tenantA, signed(t, signer, tenantA, version, time.Now(), 4, entries...))
			time.Sleep(refreshTTL / 4)
			synctest.Wait()
			before := primary.readCount()
			d, err := p.Check(ctx, fullSubject())
			if primary.readCount() != before {
				t.Fatalf("version %d: the call read Valkey (%d -> %d reads)", version, before, primary.readCount())
			}
			if err != nil || d.Denied != (version >= 6) {
				t.Fatalf("version %d: %+v %v, want denied=%v", version, d, err, version >= 6)
			}
		}
		// The sources fail: the refresher's polls accept nothing, so after TTL/2 the call polls inline once and
		// is answered from the cached version 9 (issued 4s ago, still fresh).
		primary.setDown(true)
		time.Sleep(refreshTTL/2 + refreshTTL/4)
		synctest.Wait()
		before := primary.readCount()
		if d, err := p.Check(ctx, fullSubject()); err != nil || !d.Denied {
			t.Fatalf("sources down, snapshot fresh: %+v %v", d, err)
		}
		if primary.readCount() != before+1 {
			t.Fatalf("sources down: the call did not poll inline (%d -> %d reads)", before, primary.readCount())
		}
		if got := counterValue(t, p.metrics.inline); got != 2 {
			t.Fatalf("inline polls = %v, want 2 (the first call and the sources-down call)", got)
		}
	})
}

// TestRefreshStaleSnapshotStillDenies: with a live refresher whose polls find nothing fresh, a call
// is refused once the cached snapshot is older than TTL + skew, and reads nothing.
func TestRefreshStaleSnapshotStillDenies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		signer, verifier := testKey(t, "kill-test-1")
		primary, fb := newMem(), newMem()
		primary.put(tenantA, signed(t, signer, tenantA, 1, time.Now(), 4))
		p := newRefreshPoller(t, primary, fb, verifier)
		defer p.Close()
		ctx := context.Background()
		if _, err := p.Check(ctx, fullSubject()); err != nil {
			t.Fatal(err)
		}
		// Nobody re-signs: Valkey keeps version 1, which goes stale at issued_at + 4s + skew. The refresh at
		// 4s still accepts it; 1ms before the edge it is served from memory.
		time.Sleep(refreshTTL + testSkew - time.Millisecond)
		synctest.Wait()
		before := primary.readCount()
		if d, err := p.Check(ctx, fullSubject()); err != nil || d.Denied || primary.readCount() != before {
			t.Fatalf("1ms before TTL + skew: %+v %v, reads %d -> %d", d, err, before, primary.readCount())
		}
		time.Sleep(2 * time.Millisecond)
		if _, err := p.Check(ctx, fullSubject()); !errors.Is(err, ErrSnapshotUnavailable) {
			t.Fatalf("stale snapshot served: err = %v", err)
		}
		if primary.readCount() != before {
			t.Fatalf("the call read Valkey (%d -> %d reads)", before, primary.readCount())
		}
		// A re-signed snapshot is accepted by the next refresh.
		primary.put(tenantA, signed(t, signer, tenantA, 2, time.Now(), 4))
		time.Sleep(refreshTTL / 4)
		synctest.Wait()
		if d, err := p.Check(ctx, fullSubject()); err != nil || d.Denied {
			t.Fatalf("after re-sign: %+v %v", d, err)
		}
	})
}

// TestStalledRefresherFallsBackInline: a refresher whose poll hangs stops being live once its last accepted
// poll started TTL/2 ago; calls then poll inline, as without refresh, and see a kill the refresher missed.
// The edge is exact: TTL/2 - 1ms is served from memory, TTL/2 polls inline. A clock stepped back behind the
// last accepted poll is not live either.
func TestStalledRefresherFallsBackInline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		signer, verifier := testKey(t, "kill-test-1")
		mem, fb := newMem(), newMem()
		primary := &hangOnce{memSource: mem}
		mem.put(tenantA, signed(t, signer, tenantA, 1, time.Now(), 4))
		p := newRefreshPoller(t, primary, fb, verifier)
		var back atomic.Int64 // how far p.now is stepped back
		p.now = func() time.Time { return time.Now().Add(-time.Duration(back.Load())) }
		defer p.Close()
		ctx := context.Background()
		if _, err := p.Check(ctx, fullSubject()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(refreshTTL / 4) // the refresh at 1s accepts version 1 again
		synctest.Wait()
		primary.arm() // the refresh at 2s hangs
		time.Sleep(refreshTTL / 4)
		synctest.Wait()
		mem.put(tenantA, signed(t, signer, tenantA, 2, time.Now(), 4, liveKill()))
		time.Sleep(refreshTTL/4 - time.Millisecond) // TTL/2 - 1ms after the last accepted refresh started
		before := mem.readCount()
		if d, err := p.Check(ctx, fullSubject()); err != nil || d.Denied || mem.readCount() != before {
			t.Fatalf("TTL/2 - 1ms: %+v %v, reads %d -> %d, want version 1 from memory", d, err, before, mem.readCount())
		}
		time.Sleep(time.Millisecond) // exactly TTL/2: stalled
		if d, err := p.Check(ctx, fullSubject()); err != nil || !d.Denied {
			t.Fatalf("stalled refresher: %+v %v, want the kill of version 2", d, err)
		}
		if mem.readCount() != before+1 {
			t.Fatalf("the call did not poll inline (%d -> %d reads)", before, mem.readCount())
		}
		close(primary.release)
		time.Sleep(refreshTTL / 4) // the refresh at 4s accepts version 2
		synctest.Wait()
		// The clock steps back 3s: version 2 is future-dated, and the last accepted refresh lies ahead of now.
		back.Store(int64(3 * time.Second))
		before = mem.readCount()
		if _, err := p.Check(ctx, fullSubject()); !errors.Is(err, ErrSnapshotUnavailable) || mem.readCount() != before+1 {
			t.Fatalf("clock stepped back: %v, reads %d -> %d, want one inline poll and no snapshot", err, before, mem.readCount())
		}
		back.Store(0)
	})
}

// TestFailedRefreshDoesNotDeferAKill: a refresh that accepts nothing never keeps calls off the network. A
// tenant whose snapshot is published after its first call is allowed at the next call, and a kill published
// while the refreshes failed is enforced by the next call.
func TestFailedRefreshDoesNotDeferAKill(t *testing.T) {
	t.Run("late publish", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			signer, verifier := testKey(t, "kill-test-1")
			primary, fb := newMem(), newMem()
			p := newRefreshPoller(t, primary, fb, verifier)
			defer p.Close()
			ctx := context.Background()
			if _, err := p.Check(ctx, fullSubject()); !errors.Is(err, ErrSnapshotUnavailable) {
				t.Fatalf("nothing published: %v", err)
			}
			time.Sleep(refreshTTL / 4) // the refresh at 1s finds nothing
			synctest.Wait()
			primary.put(tenantA, signed(t, signer, tenantA, 1, time.Now(), 4))
			before := primary.readCount()
			if d, err := p.Check(ctx, fullSubject()); err != nil || d.Denied || primary.readCount() != before+1 {
				t.Fatalf("published after a missing refresh: %+v %v, reads %d -> %d, want an inline poll", d, err, before, primary.readCount())
			}
		})
	})
	t.Run("failed refreshes", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			signer, verifier := testKey(t, "kill-test-1")
			primary, fb := newMem(), newMem()
			primary.put(tenantA, signed(t, signer, tenantA, 1, time.Now(), 4))
			p := newRefreshPoller(t, primary, fb, verifier)
			defer p.Close()
			ctx := context.Background()
			if _, err := p.Check(ctx, fullSubject()); err != nil {
				t.Fatal(err)
			}
			time.Sleep(refreshTTL / 4) // the refresh at 1s accepts version 1
			synctest.Wait()
			primary.setDown(true)
			time.Sleep(refreshTTL / 2) // the refreshes at 2s and 3s fail
			synctest.Wait()
			time.Sleep(refreshTTL / 8)
			primary.setDown(false)
			primary.put(tenantA, signed(t, signer, tenantA, 2, time.Now(), 4, liveKill()))
			if d, err := p.Check(ctx, fullSubject()); err != nil || !d.Denied {
				t.Fatalf("kill published while the refreshes failed: %+v %v, want it enforced", d, err)
			}
		})
	})
}

// TestAcceptNeverRollsBack: a poll that loaded the accepted snapshot before another poll swapped a newer one
// in re-checks against the newer one and is refused.
func TestAcceptNeverRollsBack(t *testing.T) {
	snap := func(version int64) KillSnapshotV1 {
		return KillSnapshotV1{TenantID: tenantA, Version: version, IssuedAt: t0.Add(time.Duration(version) * time.Second), Digest: "sha256:" + itoa(int(version))}
	}
	st := &tenantState{}
	st.cur.Store(&verified{snap: snap(4), verifiedAt: t0})
	parked, release := make(chan struct{}), make(chan struct{})
	var fired atomic.Bool
	st.beforeSwap = func() {
		if fired.CompareAndSwap(false, true) {
			close(parked)
			<-release
		}
	}
	done := make(chan bool)
	go func() { done <- st.accept(snap(5), t0) }()
	<-parked // the version 5 poll loaded version 4 and is about to swap
	if !st.accept(snap(6), t0) {
		t.Fatal("version 6 refused over version 4")
	}
	close(release)
	if <-done {
		t.Fatal("version 5 accepted after version 6: the rollback mark moved backwards")
	}
	if got := st.cur.Load().snap.Version; got != 6 {
		t.Fatalf("accepted version = %d, want 6", got)
	}
}

// TestRefreshIsPerTenant: each tenant's refresher reads only its own key, and a tenant is served only its own
// snapshot: tenant A's kill never reaches tenant B, and tenant B's snapshot never decides tenant A.
func TestRefreshIsPerTenant(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		signer, verifier := testKey(t, "kill-test-1")
		primary, fb := &keyedSource{memSource: newMem(), asked: map[string]int{}}, newMem()
		subjectB := Subject{TenantID: tenantB, AgentVersionID: agentVersionB, AgentID: agentB, Tool: "dataset.write", Purpose: "support.triage"}
		publish := func(version int64) {
			primary.put(tenantA, signed(t, signer, tenantA, version, time.Now(), 4, liveKill()))
			primary.put(tenantB, signed(t, signer, tenantB, version, time.Now(), 4))
		}
		publish(1)
		p := newRefreshPoller(t, primary, fb, verifier)
		defer p.Close()
		ctx := context.Background()
		for version := int64(2); version <= 4; version++ {
			if d, err := p.Check(ctx, fullSubject()); err != nil || !d.Denied || d.Scope != ScopeAgent {
				t.Fatalf("version %d tenant A: %+v %v", version, d, err)
			}
			if d, err := p.Check(ctx, subjectB); err != nil || d.Denied {
				t.Fatalf("version %d tenant B: %+v %v", version, d, err)
			}
			publish(version)
			time.Sleep(refreshTTL / 4)
			synctest.Wait()
		}
		if a, b := primary.count(tenantA), primary.count(tenantB); a != 4 || b != 4 {
			t.Fatalf("reads A=%d B=%d, want 4 each (one inline, three refreshes)", a, b)
		}
		if got := p.refresherCount(); got != 2 {
			t.Fatalf("refreshers = %d, want 2", got)
		}
	})
}

// TestRefresherLifecycle: a tenant's refresher stops after p.idle without a call; at most p.limit run, and a
// tenant over the limit is polled inline; Close stops them all and calls then poll inline. Without Refresh no
// refresher starts.
func TestRefresherLifecycle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		signer, verifier := testKey(t, "kill-test-1")
		primary, fb := &keyedSource{memSource: newMem(), asked: map[string]int{}}, newMem()
		subjectB := Subject{TenantID: tenantB, AgentVersionID: agentVersionB, AgentID: agentB, Tool: "dataset.write", Purpose: "support.triage"}
		resign := func() {
			primary.put(tenantA, signed(t, signer, tenantA, time.Now().UnixNano(), time.Now(), 4))
			primary.put(tenantB, signed(t, signer, tenantB, time.Now().UnixNano(), time.Now(), 4))
		}
		resign()
		p := newRefreshPoller(t, primary, fb, verifier)
		p.idle, p.limit = 3*time.Second, 1
		ctx := context.Background()
		if _, err := p.Check(ctx, fullSubject()); err != nil {
			t.Fatal(err)
		}
		if _, err := p.Check(ctx, subjectB); err != nil {
			t.Fatal(err)
		}
		if got := p.refresherCount(); got != 1 {
			t.Fatalf("refreshers = %d, want 1 (the limit)", got)
		}
		// Tenant B, over the limit, polls inline once its snapshot is TTL/2 old.
		resign()
		time.Sleep(refreshTTL/2 + time.Millisecond)
		before := primary.count(tenantB)
		if _, err := p.Check(ctx, subjectB); err != nil {
			t.Fatal(err)
		}
		if primary.count(tenantB) != before+1 {
			t.Fatalf("tenant B over the limit: no inline poll (%d -> %d)", before, primary.count(tenantB))
		}
		time.Sleep(time.Second)
		// Tenant A had no call for longer than p.idle: its refresher stopped, and B's call starts B's.
		synctest.Wait()
		if got := p.refresherCount(); got != 0 {
			t.Fatalf("refreshers after idle = %d, want 0", got)
		}
		if _, err := p.Check(ctx, subjectB); err != nil {
			t.Fatal(err)
		}
		if got := p.refresherCount(); got != 1 {
			t.Fatalf("refreshers = %d, want tenant B's", got)
		}
		// Close while B's refresh waits on a source that honours ctx: it returns at once and records nothing.
		attemptedB := p.state(tenantB).attempted.Load()
		primary.hold.Store(true)
		time.Sleep(refreshTTL / 4)
		synctest.Wait()
		closing := time.Now()
		p.Close()
		if waited := time.Since(closing); waited != 0 {
			t.Fatalf("Close waited %v for the refreshers to notice", waited)
		}
		if got := p.refresherCount(); got != 0 {
			t.Fatalf("refreshers after Close = %d", got)
		}
		if got := p.state(tenantB).attempted.Load(); got != attemptedB {
			t.Fatalf("the cancelled refresh recorded an accepted poll (%d -> %d)", attemptedB, got)
		}
		primary.hold.Store(false)
		resign()
		time.Sleep(refreshTTL)
		before = primary.count(tenantB)
		if _, err := p.Check(ctx, subjectB); err != nil || primary.count(tenantB) != before+1 {
			t.Fatalf("after Close: %v, reads %d -> %d, want one inline poll", err, before, primary.count(tenantB))
		}
		// Without Refresh: no refresher, ever.
		resign()
		plain := newTestPoller(t, primary, fb, verifier, refreshTTL, newClock(time.Now()))
		if _, err := plain.Check(ctx, fullSubject()); err != nil || plain.refresherCount() != 0 || plain.Refreshing() {
			t.Fatalf("poller without Refresh: %v, refreshers %d, refreshing %v", err, plain.refresherCount(), plain.Refreshing())
		}
	})
}

// TestRefreshDeadlineEndsAHeldPoll: a refresh whose source waits on its ctx ends at its TTL/8 deadline, and
// the next one starts TTL/4 after it ended: over 1.5 TTL a held source is read four times (at 1s, 2.5s, 4s and
// 5.5s). Without the deadline the first held read would never end, and the source would be read once.
func TestRefreshDeadlineEndsAHeldPoll(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		signer, verifier := testKey(t, "kill-test-1")
		primary, fb := &keyedSource{memSource: newMem(), asked: map[string]int{}}, newMem()
		primary.put(tenantA, signed(t, signer, tenantA, 1, time.Now(), 4))
		p := newRefreshPoller(t, primary, fb, verifier)
		defer p.Close()
		if _, err := p.Check(context.Background(), fullSubject()); err != nil {
			t.Fatal(err)
		}
		before := primary.count(tenantA)
		primary.hold.Store(true)
		time.Sleep(refreshTTL + refreshTTL/2)
		synctest.Wait()
		if got := primary.count(tenantA) - before; got != 4 {
			t.Fatalf("held refreshes read the source %d times over 1.5 TTL, want 4 (each ends at its TTL/8 deadline)", got)
		}
	})
}

// TestRefreshLiveOnTheMonotonicClock: a refresher is live by the poller's monotonic clock, never the wall
// clock. A wall clock stepped back 1s at TTL/2 + 0.5s after the last accepted refresh (stalled since) does not keep
// the refresher live: the call polls inline and enforces version 2's kill.
func TestRefreshLiveOnTheMonotonicClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		signer, verifier := testKey(t, "kill-test-1")
		mem, fb := newMem(), newMem()
		primary := &hangOnce{memSource: mem}
		mem.put(tenantA, signed(t, signer, tenantA, 1, time.Now(), 4))
		p := newRefreshPoller(t, primary, fb, verifier)
		// The bubble's time.Now carries no monotonic reading, so the test keeps the two clocks apart: p.now is the
		// wall clock it steps, p.elapsed the monotonic clock a wall step leaves alone (time.Now in production).
		var back atomic.Int64
		p.now = func() time.Time { return time.Now().Add(-time.Duration(back.Load())) }
		p.elapsed = func() time.Duration { return time.Since(p.epoch) }
		defer p.Close()
		ctx := context.Background()
		if _, err := p.Check(ctx, fullSubject()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(refreshTTL / 4) // the refresh at 1s accepts version 1
		synctest.Wait()
		primary.arm() // the refresh at 2s hangs
		time.Sleep(refreshTTL / 4)
		synctest.Wait()
		mem.put(tenantA, signed(t, signer, tenantA, 2, time.Now(), 4, liveKill()))
		time.Sleep(refreshTTL/4 + refreshTTL/8) // TTL/2 + 0.5s after the last accepted refresh started
		back.Store(int64(time.Second))
		before := mem.readCount()
		if d, err := p.Check(ctx, fullSubject()); err != nil || !d.Denied || mem.readCount() != before+1 {
			t.Fatalf("wall clock stepped back 1s: %+v %v, reads %d -> %d, want one inline poll and version 2's kill", d, err, before, mem.readCount())
		}
		close(primary.release)
		back.Store(0)
	})
}
