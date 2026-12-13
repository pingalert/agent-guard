package main

// Unit tests of the kill heartbeat lease: the leased loop on an in-memory
// lease, its metrics and log lines, the dead-man bound and the Valkey write count. Metrics are
// read with Write(&dto.Metric) (prometheus/testutil's dependency is not in go.mod).

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

const hbInterval = 40 * time.Millisecond

// memLeaseHub is one in-memory lock several memLeases compete for.
type memLeaseHub struct {
	mu     sync.Mutex
	holder *memLease
}

func (h *memLeaseHub) heldBy() *memLease {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.holder
}

// memLease is a heartbeatLease on a memLeaseHub. failRenew makes Renew fail; refuse refuses every
// later take; takeErr makes every take an error (stage lock, with an error text no log may carry).
type memLease struct {
	hub                       *memLeaseHub
	failRenew, refuse, takeEr atomic.Bool
	releases, takes           atomic.Int32
	mu                        sync.Mutex
	freedAt                   time.Time // when this lease last freed the hub
}

func (l *memLease) TryAcquire(context.Context) (bool, error) {
	l.takes.Add(1)
	if l.takeEr.Load() {
		return false, &leaseError{stage: leaseStageLock, err: errors.New("lease-error-text")}
	}
	if l.refuse.Load() {
		return false, nil
	}
	l.hub.mu.Lock()
	defer l.hub.mu.Unlock()
	if l.hub.holder == nil || l.hub.holder == l {
		l.hub.holder = l
		return true, nil
	}
	return false, nil
}

func (l *memLease) Renew(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if l.failRenew.Load() || l.hub.heldBy() != l {
		return errors.New("renew failed")
	}
	return nil
}

func (l *memLease) Release() {
	l.releases.Add(1)
	l.hub.mu.Lock()
	defer l.hub.mu.Unlock()
	if l.hub.holder == l {
		l.hub.holder = nil
		l.mu.Lock()
		l.freedAt = time.Now()
		l.mu.Unlock()
	}
}

func (l *memLease) freed() time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.freedAt
}

// fakePublisher is the heartbeatPublisher and its heartbeatWrites: every round adds 2 attempted
// and 2 succeeded Valkey writes, unless told to block, to reach no Valkey (2 attempted, 0
// succeeded) or to fail at the tenants stage (0 published, an error, no write).
type fakePublisher struct {
	interval             time.Duration // the heartbeat interval; zero means hbInterval
	mu                   sync.Mutex
	starts               []time.Time
	block                chan struct{} // when set, the next round blocks until it is closed
	entered              chan struct{} // closed when a blocked round has started
	noValkey, tenantsErr atomic.Bool
	attempted, succeeded atomic.Int64
}

func (p *fakePublisher) HeartbeatInterval() time.Duration {
	if p.interval > 0 {
		return p.interval
	}
	return hbInterval
}

func (p *fakePublisher) HeartbeatOnce(context.Context) (int, error) {
	p.mu.Lock()
	p.starts = append(p.starts, time.Now())
	block, entered := p.block, p.entered
	p.block = nil
	p.mu.Unlock()
	if block != nil {
		close(entered)
		<-block
	}
	switch {
	case p.tenantsErr.Load():
		return 0, kill.ErrUnavailable
	case p.noValkey.Load():
		p.attempted.Add(2)
		return 2, nil
	}
	p.attempted.Add(2)
	p.succeeded.Add(2)
	return 2, nil
}

func (p *fakePublisher) take() (int64, int64) { return p.attempted.Swap(0), p.succeeded.Swap(0) }

// blockNext makes the next round block until the returned release channel is closed; entered is
// closed once that round has started.
func (p *fakePublisher) blockNext() (release, entered chan struct{}) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.block, p.entered = make(chan struct{}), make(chan struct{})
	return p.block, p.entered
}

func (p *fakePublisher) roundStarts() []time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.starts)
}

func (p *fakePublisher) rounds() int { return len(p.roundStarts()) }

// lockedBuffer is a log sink several goroutines write.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) lines(contains string) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for _, line := range strings.Split(b.buf.String(), "\n") {
		if strings.Contains(line, contains) {
			out = append(out, line)
		}
	}
	return out
}

// hbReplica is one replica's leased heartbeat loop.
type hbReplica struct {
	pub    *fakePublisher
	lease  *memLease
	m      *killHeartbeatMetrics
	logs   *lockedBuffer
	cancel context.CancelFunc
	done   chan error
}

func startHBReplica(t *testing.T, hub *memLeaseHub, configure func(*hbReplica)) *hbReplica {
	t.Helper()
	m, err := newKillHeartbeatMetrics(prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	r := &hbReplica{pub: &fakePublisher{}, lease: &memLease{hub: hub}, m: m, logs: &lockedBuffer{}, done: make(chan error, 1)}
	m.log = slog.New(slog.NewTextHandler(r.logs, nil))
	if configure != nil {
		configure(r)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	go func() { r.done <- runLeasedHeartbeat(ctx, r.pub, r.pub, r.lease, r.m) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-r.done:
		case <-time.After(5 * time.Second):
			t.Error("heartbeat loop did not return after its context ended")
		}
	})
	return r
}

func (r *hbReplica) gauge(t *testing.T) float64 {
	t.Helper()
	var out dto.Metric
	if err := r.m.leader.Write(&out); err != nil {
		t.Fatal(err)
	}
	return out.GetGauge().GetValue()
}

func (r *hbReplica) changed(t *testing.T, change string) float64 {
	t.Helper()
	var out dto.Metric
	if err := r.m.changes.WithLabelValues(change).Write(&out); err != nil {
		t.Fatal(err)
	}
	return out.GetCounter().GetValue()
}

// eventually polls cond every 2 ms until it holds or within passes.
func eventually(t *testing.T, within time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %v waiting for %s", within, what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// firstStartAfter is the first round start at or after since (zero: none).
func firstStartAfter(starts []time.Time, since time.Time) time.Time {
	for _, s := range starts {
		if !s.Before(since) {
			return s
		}
	}
	return time.Time{}
}

// TestKillHeartbeatOneWriter (F1, F2): of two loops on one lease, only the holder runs rounds; the
// leader gauge and the acquired count show which one holds it.
func TestKillHeartbeatOneWriter(t *testing.T) {
	hub := &memLeaseHub{}
	a, b := startHBReplica(t, hub, nil), startHBReplica(t, hub, nil)
	time.Sleep(400 * time.Millisecond)
	holder, standby := a, b
	if hub.heldBy() == b.lease {
		holder, standby = b, a
	}
	if n := holder.pub.rounds(); n < 5 {
		t.Fatalf("holder ran %d rounds in 400 ms, want at least 5", n)
	}
	if n := standby.pub.rounds(); n != 0 {
		t.Fatalf("standby ran %d rounds", n)
	}
	if g, s := holder.gauge(t), standby.gauge(t); g != 1 || s != 0 {
		t.Fatalf("leader gauge holder=%v standby=%v, want 1 and 0", g, s)
	}
	if h, s := holder.changed(t, leaseAcquired), standby.changed(t, leaseAcquired); h != 1 || s != 0 {
		t.Fatalf("acquired holder=%v standby=%v, want 1 and 0", h, s)
	}
	if standby.lease.takes.Load() < 2 {
		t.Fatalf("standby tried to take the lease %d times", standby.lease.takes.Load())
	}
}

// TestKillHeartbeatTakeoverOnStop (F3): a holder whose context ends during a round releases the
// lease (counted released, not lost) and the standby publishes within 1 s.
func TestKillHeartbeatTakeoverOnStop(t *testing.T) {
	hub := &memLeaseHub{}
	var release, entered chan struct{}
	a := startHBReplica(t, hub, func(r *hbReplica) { release, entered = r.pub.blockNext() })
	eventually(t, 5*time.Second, "A's blocked round", func() bool {
		select {
		case <-entered:
			return true
		default:
			return false
		}
	})
	if a.gauge(t) != 1 {
		t.Fatal("A does not hold the lease")
	}
	b := startHBReplica(t, hub, nil)
	eventually(t, 5*time.Second, "B's refused take", func() bool { return b.lease.takes.Load() >= 1 })
	a.cancel()
	close(release)
	select {
	case err := <-a.done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("A returned %v, want context.Canceled", err)
		}
		a.done <- err // for the cleanup
	case <-time.After(5 * time.Second):
		t.Fatal("A's loop did not return")
	}
	if a.lease.releases.Load() == 0 {
		t.Fatal("A's lease was not released")
	}
	if r, l, g := a.changed(t, leaseReleased), a.changed(t, leaseLost), a.gauge(t); r != 1 || l != 0 || g != 0 {
		t.Fatalf("A released=%v lost=%v gauge=%v, want 1, 0, 0", r, l, g)
	}
	freed := a.lease.freed()
	if freed.IsZero() {
		t.Fatal("A never freed the lease")
	}
	eventually(t, time.Second, "B's first round", func() bool { return b.pub.rounds() > 0 })
	first := b.pub.roundStarts()[0]
	if first.Before(freed) || first.Sub(freed) > time.Second {
		t.Fatalf("B's first round at %v, A freed the lease at %v", first, freed)
	}
	eventually(t, time.Second, "B's leader gauge", func() bool { return b.gauge(t) == 1 })
}

// TestKillHeartbeatGivesUpOnRenewFailure (F4): a holder whose renewal fails runs no further round,
// counts lost, and the standby takes over within 1 s.
func TestKillHeartbeatGivesUpOnRenewFailure(t *testing.T) {
	hub := &memLeaseHub{}
	a := startHBReplica(t, hub, nil)
	eventually(t, 5*time.Second, "A's first round", func() bool { return a.pub.rounds() > 0 && a.gauge(t) == 1 })
	b := startHBReplica(t, hub, nil)
	eventually(t, 5*time.Second, "B's refused take", func() bool { return b.lease.takes.Load() >= 1 })
	a.lease.refuse.Store(true)
	a.lease.failRenew.Store(true)
	eventually(t, 5*time.Second, "A's lost lease", func() bool { return a.changed(t, leaseLost) == 1 })
	if g := a.gauge(t); g != 0 {
		t.Fatalf("A's gauge = %v after lost", g)
	}
	freed := a.lease.freed()
	if freed.IsZero() {
		t.Fatal("A's lease was not released after lost")
	}
	after := a.pub.rounds()
	time.Sleep(5 * hbInterval)
	if n := a.pub.rounds(); n != after {
		t.Fatalf("A ran %d more rounds after it lost the lease", n-after)
	}
	if h := hub.heldBy(); h != nil && h != b.lease {
		t.Fatal("the lease is held by A after lost")
	}
	eventually(t, time.Second, "B's round", func() bool { return b.pub.rounds() > 0 })
	if first := b.pub.roundStarts()[0]; first.Sub(freed) > time.Second {
		t.Fatalf("B's first round %v after A's lost", first.Sub(freed))
	}
}

// scaleFor is the factor the timing tests stretch their interval and windows by, from the mean time
// of a 2 ms sleep: ceil(mean / 3 ms), from 1 to 16. A quiet machine sleeps about 2 ms and gets 1.
func scaleFor(meanSleep time.Duration) int {
	n := int((meanSleep + 3*time.Millisecond - 1) / (3 * time.Millisecond))
	return max(1, min(16, n))
}

// TestScaleFor: the factor follows the slowness and stays in its bounds.
func TestScaleFor(t *testing.T) {
	for _, c := range []struct {
		mean time.Duration
		want int
	}{
		{0, 1}, {2 * time.Millisecond, 1}, {3 * time.Millisecond, 1}, {3100 * time.Microsecond, 2},
		{30 * time.Millisecond, 10}, {time.Second, 16},
	} {
		if got := scaleFor(c.mean); got != c.want {
			t.Errorf("scaleFor(%s) = %d, want %d", c.mean, got, c.want)
		}
	}
}

// schedulerScale measures how late this machine wakes a 2 ms sleep right now (20 sleeps) and
// returns the scale for it (the lane is shared and loaded).
func schedulerScale(t *testing.T) int {
	t.Helper()
	const n = 20
	began := time.Now()
	for range n {
		time.Sleep(2 * time.Millisecond)
	}
	mean := time.Since(began) / n
	scale := scaleFor(mean)
	t.Logf("mean 2 ms sleep %s, scale %d", mean, scale)
	return scale
}

// TestKillHeartbeatStepsDownWhenRoundsFail (F17): a holder whose round reached no Valkey, or
// failed with nothing published, gives the lease up after that round, runs no round within the
// next interval, and the standby publishes within 1 s.
func TestKillHeartbeatStepsDownWhenRoundsFail(t *testing.T) {
	scale := schedulerScale(t)
	iv := hbInterval * time.Duration(scale)
	window := time.Duration(scale) * time.Second
	scaled := func(r *hbReplica) { r.pub.interval = iv }
	for name, fail := range map[string]func(*fakePublisher){
		"no_valkey":      func(p *fakePublisher) { p.noValkey.Store(true) },
		"tenants_failed": func(p *fakePublisher) { p.tenantsErr.Store(true) },
	} {
		t.Run(name, func(t *testing.T) {
			hub := &memLeaseHub{}
			a := startHBReplica(t, hub, scaled)
			eventually(t, 5*time.Second, "A's first round", func() bool { return a.pub.rounds() > 0 && a.gauge(t) == 1 })
			b := startHBReplica(t, hub, scaled)
			eventually(t, 5*time.Second, "B's refused take", func() bool { return b.lease.takes.Load() >= 1 })
			fail(a.pub)
			roundsBefore := a.pub.rounds()
			// A step-down is counted once per round that failed. On a loaded machine the standby can
			// lose the race and A retake and step down again, so the wait is for at least one.
			eventually(t, 5*time.Second, "A's step-down", func() bool { return a.changed(t, leaseUnhealthy) >= 1 })
			// When A gave the lease up: whatever the standby does, A runs no round within one interval of it.
			freed := a.lease.freed()
			if freed.IsZero() {
				t.Fatal("A did not give the lease up")
			}
			// The standby then holds; only then are A's gauge and lost count settled.
			eventually(t, window, "B's leader gauge", func() bool { return b.gauge(t) == 1 })
			eventually(t, window, "A's gauge", func() bool { return a.gauge(t) == 0 })
			if l := a.changed(t, leaseLost); l != 0 {
				t.Fatalf("A lost=%v, want 0", l)
			}
			eventually(t, window, "B's round", func() bool { return b.pub.rounds() > 0 })
			if first := b.pub.roundStarts()[0]; first.Sub(freed) > window {
				t.Fatalf("B's first round %v after A stepped down", first.Sub(freed))
			}
			time.Sleep(2 * iv)
			if next := firstStartAfter(a.pub.roundStarts(), freed); !next.IsZero() && next.Sub(freed) < iv {
				t.Fatalf("A ran a round %v after it stepped down, within one interval", next.Sub(freed))
			}
			// Each step-down needs one round of A's, so a step-down counted twice shows here. The
			// counter is read first: a round's start is recorded before its step-down is counted.
			unhealthy := a.changed(t, leaseUnhealthy)
			if rounds := a.pub.rounds() - roundsBefore; unhealthy > float64(rounds) {
				t.Fatalf("A counted %v step-downs in %d rounds since the failure", unhealthy, rounds)
			}
		})
	}
}

// TestKillHeartbeatPublishesWhenLeaseUnknown (F18): when every take errors, the replica holds
// nothing, counts and logs (rate-limited, closed stage, no error text) the failures, and after
// TTL/2 runs one unleased round every interval, logging that once. The interval and the windows
// scale with the measured slowness of the machine.
func TestKillHeartbeatPublishesWhenLeaseUnknown(t *testing.T) {
	scale := schedulerScale(t)
	iv := hbInterval * time.Duration(scale)
	began := time.Now()
	r := startHBReplica(t, &memLeaseHub{}, func(r *hbReplica) { r.lease.takeEr.Store(true); r.pub.interval = iv })
	eventually(t, time.Duration(scale)*time.Second, "the first unleased round", func() bool { return r.pub.rounds() > 0 })
	first := r.pub.roundStarts()[0]
	if first.Sub(began) < heartbeatLeaseIdle(iv) {
		t.Fatalf("first unleased round %v after start, want at least %v", first.Sub(began), heartbeatLeaseIdle(iv))
	}
	time.Sleep(10 * iv)
	r.cancel()
	starts := r.pub.roundStarts()
	if len(starts) < 6 {
		t.Fatalf("%d unleased rounds, want at least 6", len(starts))
	}
	// Recorded starts can be delayed by scheduling, making individual gaps noisy.
	// One interval of slack covers the first round's delay over the whole span.
	if span, least := starts[len(starts)-1].Sub(starts[0]), time.Duration(len(starts)-2)*iv; span < least {
		t.Fatalf("%d unleased rounds spanned only %v, want at least %v (one round every %v)", len(starts), span, least, iv)
	}
	if a, g := r.changed(t, leaseAcquired), r.gauge(t); a != 0 || g != 0 {
		t.Fatalf("acquired=%v gauge=%v, want 0 and 0", a, g)
	}
	failed := r.changed(t, leaseAcquireFailed)
	logged := r.logs.lines("control-api kill heartbeat lease acquire failed")
	if failed < 3 || int(failed) <= len(logged) {
		t.Fatalf("acquire_failed=%v with %d log lines, want at least 3 and more than the lines", failed, len(logged))
	}
	for _, line := range logged {
		if !strings.Contains(line, "stage=lock") || strings.Contains(line, "lease-error-text") {
			t.Fatalf("acquire failed log line %q", line)
		}
	}
	if n := len(r.logs.lines("control-api kill heartbeat publishing unleased")); n != 1 {
		t.Fatalf("publishing unleased logged %d times, want once", n)
	}
}

// TestKillHeartbeatLeaseIdle (F10): the dead-man is 3/2 of the interval, so a hung holder is
// replaced within 2/3 TTL for every TTL of 1 to 30 s.
func TestKillHeartbeatLeaseIdle(t *testing.T) {
	for _, i := range []time.Duration{time.Millisecond, time.Second, 10 * time.Second} {
		if got := heartbeatLeaseIdle(i); got != i*3/2 {
			t.Fatalf("heartbeatLeaseIdle(%v) = %v", i, got)
		}
	}
	for s := 1; s <= 30; s++ {
		ttl := time.Duration(s) * time.Second
		i := ttl / 3
		if bound := heartbeatLeaseIdle(i) + i/2; bound > 2*ttl/3 {
			t.Fatalf("TTL %v: idle + retry = %v, over 2/3 TTL", ttl, bound)
		}
	}
}

// TestKillHeartbeatMetricSeries (F21): every lease change series and the leader gauge exist at 0
// as soon as the metrics are built.
func TestKillHeartbeatMetricSeries(t *testing.T) {
	reg := prometheus.NewRegistry()
	if _, err := newKillHeartbeatMetrics(reg); err != nil {
		t.Fatal(err)
	}
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var changes []string
	leader := false
	for _, f := range families {
		switch f.GetName() {
		case "control_api_kill_heartbeat_lease_changes_total":
			for _, m := range f.GetMetric() {
				if m.GetCounter().GetValue() != 0 {
					t.Fatalf("series %v not 0", m.GetLabel())
				}
				for _, l := range m.GetLabel() {
					if l.GetName() == "change" {
						changes = append(changes, l.GetValue())
					}
				}
			}
		case "control_api_kill_heartbeat_leader":
			leader = len(f.GetMetric()) == 1 && f.GetMetric()[0].GetGauge().GetValue() == 0
		}
	}
	want := slices.Clone(leaseChanges)
	slices.Sort(want)
	slices.Sort(changes)
	if !slices.Equal(changes, want) {
		t.Fatalf("lease change series = %v, want %v", changes, want)
	}
	if !leader {
		t.Fatal("control_api_kill_heartbeat_leader missing or not 0")
	}
}

// memKillStore is an in-memory kill.Store whose writes fail when told.
type memKillStore struct {
	mu   sync.Mutex
	data map[string][]byte
	fail bool
}

var errMemStore = errors.New("mem store refused")

func (s *memKillStore) Fetch(_ context.Context, tenantID string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, ok := s.data[tenantID]
	if !ok {
		return nil, kill.ErrStoreUnavailable
	}
	return raw, nil
}

func (s *memKillStore) Store(_ context.Context, tenantID string, raw []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return errMemStore
	}
	s.data[tenantID] = raw
	return nil
}

// TestKillHeartbeatValkeyWrites (F20): the decorator counts attempted and succeeded writes, resets
// on take, passes errors through and counts no read.
func TestKillHeartbeatValkeyWrites(t *testing.T) {
	store := &memKillStore{data: map[string][]byte{}}
	w := &valkeyWrites{primary: store}
	var _ kill.Store = w
	ctx := context.Background()
	for _, tenant := range []string{"a", "b"} {
		if err := w.Store(ctx, tenant, []byte("snap-"+tenant)); err != nil {
			t.Fatal(err)
		}
	}
	store.fail = true
	if err := w.Store(ctx, "c", []byte("snap-c")); !errors.Is(err, errMemStore) {
		t.Fatalf("failed write returned %v", err)
	}
	if a, s := w.take(); a != 3 || s != 2 {
		t.Fatalf("take = %d, %d; want 3, 2", a, s)
	}
	if a, s := w.take(); a != 0 || s != 0 {
		t.Fatalf("second take = %d, %d; want 0, 0", a, s)
	}
	raw, err := w.Fetch(ctx, "a")
	if err != nil || string(raw) != "snap-a" {
		t.Fatalf("fetch = %q, %v", raw, err)
	}
	if a, s := w.take(); a != 0 || s != 0 {
		t.Fatalf("a read was counted: %d, %d", a, s)
	}
}
