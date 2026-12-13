package runtime

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Lease unit tests. memLeases is a LeaseStore over a fakeStore with the rules of
// PostgresLeaseStore's SQL. Replica A and replica B are two Managers over their own mock adapters,
// the same fakeStore and the same memLeases, with different supervisor ids.

const (
	supervisorA    = "01999999-0000-7000-8000-00000000d0a1"
	supervisorB    = "01999999-0000-7000-8000-00000000d0b2"
	supervisorDead = "01999999-0000-7000-8000-00000000d0de"
)

// leaseRow is the lease memLeases holds for one run.
type leaseRow struct {
	supervisor string
	epoch      int64
	expires    time.Time
}

// memLeases mirrors PostgresLeaseStore in memory. Visibility and state come from the fakeStore (the
// context's tenant); a live run (running or taint_lost) is claimed and renewed. The lease of each run
// is kept here, on a clock that advance moves forward.
// claimFail and renewFail make the next calls return ErrUnavailable (-1: every call). Every call is
// journaled: lease:claim:<run>, lease:renew:<run>:<epoch>, lease:expired.
type memLeases struct {
	mu         sync.Mutex
	j          *journal
	store      *fakeStore
	rows       map[types.AgentRunID]*leaseRow
	attached   map[types.AgentRunID]bool
	offset     time.Duration
	claimFail  int
	renewFail  int
	expiredErr error
	listed     []ExpiredRun // when set, Expired returns exactly these
	claims     int
	renews     int
}

func newMemLeases(j *journal, store *fakeStore) *memLeases {
	return &memLeases{j: j, store: store, rows: map[types.AgentRunID]*leaseRow{}, attached: map[types.AgentRunID]bool{}}
}

var _ LeaseStore = (*memLeases)(nil)

func (l *memLeases) now() time.Time { return time.Now().Add(l.offset) }

func (l *memLeases) row(id types.AgentRunID) *leaseRow {
	r, ok := l.rows[id]
	if !ok {
		r = &leaseRow{}
		l.rows[id] = r
	}
	return r
}

// fails consumes one failure of a switch: n < 0 always fails, n > 0 fails n more times.
func fails(n *int) bool {
	switch {
	case *n < 0:
		return true
	case *n > 0:
		*n--
		return true
	}
	return false
}

func (l *memLeases) Claim(ctx context.Context, id types.AgentRunID, supervisor string, ttl time.Duration) (int64, error) {
	l.j.add("lease:claim:" + string(id))
	l.mu.Lock()
	defer l.mu.Unlock()
	l.claims++
	if fails(&l.claimFail) {
		return 0, ErrUnavailable
	}
	run, err := l.store.Get(ctx, id)
	if err != nil {
		return 0, err
	}
	r, now := l.row(id), l.now()
	if !Live(run.State) || l.attached[id] || (r.supervisor != "" && !r.expires.Before(now)) {
		return 0, ErrPrecondition
	}
	r.supervisor, r.epoch, r.expires = supervisor, r.epoch+1, now.Add(ttl)
	return r.epoch, nil
}

func (l *memLeases) Renew(ctx context.Context, id types.AgentRunID, supervisor string, epoch int64, ttl time.Duration) (AgentRun, error) {
	l.j.add(fmt.Sprintf("lease:renew:%s:%d", id, epoch))
	l.mu.Lock()
	defer l.mu.Unlock()
	l.renews++
	if fails(&l.renewFail) {
		return AgentRun{}, ErrUnavailable
	}
	run, err := l.store.Get(ctx, id)
	if err != nil {
		return AgentRun{}, err
	}
	if !Live(run.State) {
		return run, nil
	}
	r := l.row(id)
	if r.supervisor != supervisor || r.epoch != epoch {
		return AgentRun{}, ErrLeaseLost
	}
	r.expires = l.now().Add(ttl)
	return run, nil
}

func (l *memLeases) Expired(_ context.Context, limit int) ([]ExpiredRun, error) {
	l.j.add("lease:expired")
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.expiredErr != nil {
		return nil, l.expiredErr
	}
	if l.listed != nil {
		return append([]ExpiredRun(nil), l.listed...), nil
	}
	now := l.now()
	l.store.mu.Lock()
	var out []ExpiredRun
	for id, r := range l.rows {
		run, ok := l.store.runs[id]
		if ok && Live(run.State) && !l.attached[id] && !r.expires.IsZero() && r.expires.Before(now) {
			out = append(out, ExpiredRun{TenantID: types.TenantID(l.store.tenants[id]), RunID: id})
		}
	}
	l.store.mu.Unlock()
	sort.Slice(out, func(i, k int) bool { return l.rows[out[i].RunID].expires.Before(l.rows[out[k].RunID].expires) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// set gives run id the lease of supervisor at epoch until expires.
func (l *memLeases) set(id types.AgentRunID, supervisor string, epoch int64, expires time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	*l.row(id) = leaseRow{supervisor: supervisor, epoch: epoch, expires: expires}
}

// bump raises run id's epoch, as another replica's claim would.
func (l *memLeases) bump(id types.AgentRunID) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.row(id).epoch++
}

func (l *memLeases) lease(id types.AgentRunID) leaseRow {
	l.mu.Lock()
	defer l.mu.Unlock()
	return *l.row(id)
}

func (l *memLeases) advance(d time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.offset += d
}

func (l *memLeases) failClaims(n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.claimFail = n
}

func (l *memLeases) failRenews(n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.renewFail = n
}

func (l *memLeases) counts() (claims, renews int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.claims, l.renews
}

// stampObserver records observer results in order with the time of each; on, when set, is called
// with every result.
type stampObserver struct {
	mu  sync.Mutex
	got []string
	at  []time.Time
	on  func(string)
}

func (o *stampObserver) observe(result string) {
	o.mu.Lock()
	o.got = append(o.got, result)
	o.at = append(o.at, time.Now())
	on := o.on
	o.mu.Unlock()
	if on != nil {
		on(result)
	}
}

func (o *stampObserver) results() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.got...)
}

// first is when result was first observed (zero if never).
func (o *stampObserver) first(result string) time.Time {
	o.mu.Lock()
	defer o.mu.Unlock()
	for i, got := range o.got {
		if got == result {
			return o.at[i]
		}
	}
	return time.Time{}
}

func (o *stampObserver) count(result string) int {
	n := 0
	for _, got := range o.results() {
		if got == result {
			n++
		}
	}
	return n
}

// cancelClock wraps an adapter and records when its first Cancel was called.
type cancelClock struct {
	Adapter
	mu    sync.Mutex
	first time.Time
}

func (a *cancelClock) Cancel(ctx context.Context, run AgentRun) error {
	a.mu.Lock()
	if a.first.IsZero() {
		a.first = time.Now()
	}
	a.mu.Unlock()
	return a.Adapter.Cancel(ctx, run)
}

func (a *cancelClock) at() time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.first
}

// leaseReplica is one Manager with a lease (and an end watch when watch > 0).
type leaseReplica struct {
	m       *Manager
	adapter *mockAdapter
	leases  *stampObserver
	ends    *stampObserver
}

func newLeaseReplica(t *testing.T, j *journal, store RunStore, leases LeaseStore, supervisor string, ttl, watch time.Duration,
	wrap func(*mockAdapter) Adapter) *leaseReplica {
	t.Helper()
	r := &leaseReplica{adapter: &mockAdapter{j: j, log: NewEventLog()}, leases: &stampObserver{}, ends: &stampObserver{}}
	var adapter Adapter = r.adapter
	if wrap != nil {
		adapter = wrap(r.adapter)
	}
	registry := NewRegistry()
	if err := registry.Register("mock", func() (Adapter, error) { return adapter, nil }); err != nil {
		t.Fatal(err)
	}
	opts := []Option{WithPack(packOn), WithLease(leases, supervisor, ttl, r.leases.observe)}
	if watch > 0 {
		opts = append(opts, WithEndWatch(watch, r.ends.observe))
	}
	m, err := registry.NewManager("mock", store, opts...)
	if err != nil {
		t.Fatal(err)
	}
	r.m = m
	return r
}

// stopAtEnd cancels run id through the replica when the test ends and waits for its supervisor, so
// no end watch keeps ticking after the test.
func (r *leaseReplica) stopAtEnd(t *testing.T, ctx context.Context, id types.AgentRunID) {
	t.Cleanup(func() {
		// Bounded: a wrapped adapter may still hold a blocked Cancel when the test failed early.
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		_ = r.m.Cancel(cctx, CancelRequest{TenantID: testTenant, RunID: id, Reason: "operator", IdempotencyKey: "lease-test-stop-" + string(id)})
		_ = r.adapter.Cancel(ctx, AgentRun{ID: id})
		waitManager(t, r.m, 5*time.Second)
	})
}

func heldLeases(m *Manager) int {
	m.leaseMu.Lock()
	defer m.leaseMu.Unlock()
	return len(m.held)
}

// setReadTimeout sets endWatchReadTimeout for the test.
func setReadTimeout(t *testing.T, d time.Duration) {
	old := endWatchReadTimeout
	endWatchReadTimeout = d
	t.Cleanup(func() { endWatchReadTimeout = old })
}

// pollWithin polls cond until it holds or within passes.
func pollWithin(t *testing.T, within time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("not within %s: %s", within, what)
		}
		time.Sleep(time.Millisecond)
	}
}

func hasPrefix(entries []string, prefix string) bool {
	for _, e := range entries {
		if strings.HasPrefix(e, prefix) {
			return true
		}
	}
	return false
}

// TestLeaseClaimIsExclusive (F1): A claims the run before its adapter starts it; B's Adopt of the
// same run is refused (ErrPrecondition) without starting B's adapter, and a consumer over B reports
// ended.
func TestLeaseClaimIsExclusive(t *testing.T) {
	jA, jB := &journal{}, &journal{}
	store := newFakeStore(jA)
	seedRun(store, testRun, testTenant, RunRunning)
	leases := newMemLeases(jA, store)
	a := newLeaseReplica(t, jA, store, leases, supervisorA, 10*time.Second, 0, nil)
	b := newLeaseReplica(t, jB, store, leases, supervisorB, 10*time.Second, 0, nil)
	ctx := testContext(t, testTenant, "operator")

	if err := a.m.Adopt(ctx, runningRun(testRun)); err != nil {
		t.Fatalf("A adopt: %v", err)
	}
	a.stopAtEnd(t, ctx, testRun)
	snap := jA.snapshot()
	claim, start := indexOf(snap, "lease:claim:"+testRun), indexOf(snap, "adapter:start:"+testRun)
	if claim < 0 || start < 0 || claim > start {
		t.Fatalf("journal %v: want lease:claim before adapter:start", snap)
	}
	if got := a.leases.results(); !equal(got, []string{LeaseClaimed}) {
		t.Fatalf("A lease observer = %v", got)
	}

	if err := b.m.Adopt(ctx, runningRun(testRun)); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("B adopt = %v, want ErrPrecondition", err)
	}
	if n := jB.count("adapter:start:" + testRun); n != 0 {
		t.Fatalf("B's adapter started the run %d times", n)
	}
	if got := b.leases.results(); !equal(got, []string{LeaseRefused}) {
		t.Fatalf("B lease observer = %v", got)
	}
	if s := store.state(testRun); s != RunRunning {
		t.Fatalf("run state = %s", s)
	}

	res := newResults()
	c, err := NewConsumer(b.m, 4, 1, WithObserver(res.observe))
	if err != nil {
		t.Fatal(err)
	}
	cctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(cctx); close(done) }()
	if err = c.Enqueue(ctx, runningRun(testRun)); err != nil {
		t.Fatal(err)
	}
	if got := res.next(t); got != ResultEnded {
		t.Fatalf("consumer over B = %s, want %s", got, ResultEnded)
	}
	cancel()
	<-done
	if n := jB.count("adapter:start:" + testRun); n != 0 {
		t.Fatalf("B's consumer started the run %d times", n)
	}
}

// TestLeaseClaimFailureStartsNothing (F2, F28): with Claim unavailable, Adopt is ErrUnavailable and
// starts nothing and ends nothing; Start is ErrUnavailable, starts nothing, ends the run failed,
// and a same-key Start replays it failed.
func TestLeaseClaimFailureStartsNothing(t *testing.T) {
	j := &journal{}
	store := newFakeStore(j, testRun2)
	seedRun(store, testRun, testTenant, RunRunning)
	leases := newMemLeases(j, store)
	leases.failClaims(-1)
	a := newLeaseReplica(t, j, store, leases, supervisorA, 10*time.Second, 0, nil)
	ctx := testContext(t, testTenant, "operator")

	if err := a.m.Adopt(ctx, runningRun(testRun)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("adopt = %v, want ErrUnavailable", err)
	}
	snap := j.snapshot()
	if hasPrefix(snap, "adapter:start:") || hasPrefix(snap, "store:end") {
		t.Fatalf("journal after a failed claim = %v", snap)
	}
	if s := store.state(testRun); s != RunRunning {
		t.Fatalf("adopted run state = %s, want running (its adoption deadline ends it)", s)
	}
	if got := a.leases.results(); !equal(got, []string{LeaseFailed}) {
		t.Fatalf("lease observer = %v", got)
	}
	if a.m.supervises(testRun) {
		t.Fatal("supervises a run whose claim failed")
	}

	if _, err := a.m.Start(ctx, startRequest("lease-claim-fails")); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("start = %v, want ErrUnavailable", err)
	}
	if n := j.count("adapter:start:" + testRun2); n != 0 {
		t.Fatalf("adapter started the run %d times", n)
	}
	if n := j.count("store:end:failed"); n != 1 {
		t.Fatalf("store:end:failed = %d, want 1 (journal %v)", n, j.snapshot())
	}
	replay, err := a.m.Start(ctx, startRequest("lease-claim-fails"))
	if err != nil {
		t.Fatalf("same-key start = %v", err)
	}
	if replay.ID != testRun2 || replay.State != RunFailed {
		t.Fatalf("same-key start replayed %+v, want run %s failed", replay, testRun2)
	}
	if n := j.count("adapter:start:" + testRun2); n != 0 {
		t.Fatalf("adapter started the run %d times", n)
	}
	if a.m.supervises(testRun2) {
		t.Fatal("supervises a started run whose claim failed")
	}
}

// TestLeaseRenewedEveryTick (F3): the end watch renews the claimed epoch every tick, and the run
// stays running with nothing lost, fenced or stopped.
func TestLeaseRenewedEveryTick(t *testing.T) {
	j := &journal{}
	store := newFakeStore(j)
	seedRun(store, testRun, testTenant, RunRunning)
	leases := newMemLeases(j, store)
	a := newLeaseReplica(t, j, store, leases, supervisorA, 10*time.Second, 20*time.Millisecond, nil)
	ctx := testContext(t, testTenant, "operator")
	if err := a.m.Adopt(ctx, runningRun(testRun)); err != nil {
		t.Fatal(err)
	}
	a.stopAtEnd(t, ctx, testRun)
	want := "lease:renew:" + testRun + ":1"
	pollWithin(t, 5*time.Second, "10 renewals of epoch 1", func() bool { return j.count(want) >= 10 })
	for _, e := range j.snapshot() {
		if strings.HasPrefix(e, "lease:renew:") && e != want {
			t.Fatalf("renewal %s, want only %s", e, want)
		}
	}
	if s := store.state(testRun); s != RunRunning {
		t.Fatalf("run state = %s", s)
	}
	if got := a.leases.results(); !equal(got, []string{LeaseClaimed}) {
		t.Fatalf("lease observer = %v", got)
	}
	if got := a.ends.results(); len(got) != 0 {
		t.Fatalf("end-watch observer = %v", got)
	}
}

// TestLeaseLostStopsAdapter (F4): once another claim moves the epoch, A's next renewal is lost: its
// adapter run is stopped within 1 s, lost is counted once, and the stored run is not written.
func TestLeaseLostStopsAdapter(t *testing.T) {
	j := &journal{}
	store := newFakeStore(j)
	seedRun(store, testRun, testTenant, RunRunning)
	leases := newMemLeases(j, store)
	a := newLeaseReplica(t, j, store, leases, supervisorA, 10*time.Second, 20*time.Millisecond, nil)
	ctx := testContext(t, testTenant, "operator")
	if err := a.m.Adopt(ctx, runningRun(testRun)); err != nil {
		t.Fatal(err)
	}
	a.stopAtEnd(t, ctx, testRun)
	leases.bump(testRun)
	pollWithin(t, time.Second, "A's adapter cancelled", func() bool { return j.count("adapter:cancel:"+testRun) > 0 })
	waitManager(t, a.m, time.Second)
	if got := a.leases.results(); !equal(got, []string{LeaseClaimed, LeaseLost}) {
		t.Fatalf("lease observer = %v, want [claimed lost]", got)
	}
	if got := a.ends.results(); !equal(got, []string{EndWatchStopped}) {
		t.Fatalf("end-watch observer = %v, want [stopped]", got)
	}
	if hasPrefix(j.snapshot(), "store:end") {
		t.Fatalf("the lost supervisor wrote the run: %v", j.snapshot())
	}
	if s := store.state(testRun); s != RunRunning {
		t.Fatalf("run state = %s, want running (only reclaim ends it)", s)
	}
	if a.m.supervises(testRun) {
		t.Fatal("still supervises a run whose lease was lost")
	}
}

// TestLeaseFencedWhenRenewalsFail (F5, F6, F7).
func TestLeaseFencedWhenRenewalsFail(t *testing.T) {
	const ttl, watch = 300 * time.Millisecond, 30 * time.Millisecond
	ctx := testContext(t, testTenant, "operator")

	// (a) renewals always fail: fenced once, no earlier than 200 ms after Adopt (fence after 230
	// ms), the adapter run stopped within 1 s, the store not written.
	t.Run("fenced", func(t *testing.T) {
		setReadTimeout(t, 20*time.Millisecond)
		j := &journal{}
		store := newFakeStore(j)
		seedRun(store, testRun, testTenant, RunRunning)
		leases := newMemLeases(j, store)
		leases.failRenews(-1)
		var clock *cancelClock
		a := newLeaseReplica(t, j, store, leases, supervisorA, ttl, watch, func(m *mockAdapter) Adapter {
			clock = &cancelClock{Adapter: m}
			return clock
		})
		if got := a.m.fenceAfter(); got != 230*time.Millisecond {
			t.Fatalf("fenceAfter = %s, want 230ms", got)
		}
		if err := a.m.Adopt(ctx, runningRun(testRun)); err != nil {
			t.Fatal(err)
		}
		adopted := time.Now()
		a.stopAtEnd(t, ctx, testRun)
		pollWithin(t, time.Second, "A's adapter cancelled", func() bool { return !clock.at().IsZero() })
		fenced := a.leases.first(LeaseFenced)
		if fenced.IsZero() || fenced.Sub(adopted) < 200*time.Millisecond {
			t.Fatalf("fenced %s after Adopt, want at least 200ms", fenced.Sub(adopted))
		}
		if d := clock.at().Sub(adopted); d > time.Second || clock.at().Before(fenced) {
			t.Fatalf("cancel %s after Adopt (fenced %s), want after the fence and within 1s", d, fenced.Sub(adopted))
		}
		pollWithin(t, time.Second, "stopped", func() bool { return a.ends.count(EndWatchStopped) == 1 })
		if got := a.leases.results(); !equal(got, []string{LeaseClaimed, LeaseFenced}) {
			t.Fatalf("lease observer = %v, want [claimed fenced]", got)
		}
		ends := a.ends.results()
		if a.ends.count(EndWatchReadFailed) < 3 || ends[len(ends)-1] != EndWatchStopped {
			t.Fatalf("end-watch observer = %v, want at least 3 read_failed then stopped", ends)
		}
		if hasPrefix(j.snapshot(), "store:end") || store.state(testRun) != RunRunning {
			t.Fatalf("the fenced supervisor wrote the run: %v", j.snapshot())
		}
	})

	// (b) two failed renewals, then success: nothing fenced or stopped.
	t.Run("two_failures_tolerated", func(t *testing.T) {
		setReadTimeout(t, 20*time.Millisecond)
		j := &journal{}
		store := newFakeStore(j)
		seedRun(store, testRun, testTenant, RunRunning)
		leases := newMemLeases(j, store)
		leases.failRenews(2)
		a := newLeaseReplica(t, j, store, leases, supervisorA, ttl, watch, nil)
		if err := a.m.Adopt(ctx, runningRun(testRun)); err != nil {
			t.Fatal(err)
		}
		a.stopAtEnd(t, ctx, testRun)
		pollWithin(t, 5*time.Second, "20 intervals of renewals", func() bool { _, renews := leases.counts(); return renews >= 22 })
		if n := j.count("adapter:cancel:" + testRun); n != 0 {
			t.Fatalf("adapter cancelled %d times", n)
		}
		if got := a.leases.results(); !equal(got, []string{LeaseClaimed}) {
			t.Fatalf("lease observer = %v, want [claimed]", got)
		}
		if got := a.ends.results(); !equal(got, []string{EndWatchReadFailed, EndWatchReadFailed}) {
			t.Fatalf("end-watch observer = %v, want two read_failed", got)
		}
	})

	// (c) fenced with a stop that fails once; renewals then succeed, but the next tick still stops
	// the run without renewing again.
	t.Run("fence_is_final", func(t *testing.T) {
		setReadTimeout(t, 50*time.Millisecond)
		j := &journal{}
		store := newFakeStore(j)
		seedRun(store, testRun, testTenant, RunRunning)
		leases := newMemLeases(j, store)
		leases.failRenews(-1)
		var held *heldAdapter
		a := newLeaseReplica(t, j, store, leases, supervisorA, ttl, watch, func(m *mockAdapter) Adapter {
			held = newHeldAdapter(m)
			close(held.deliver)
			close(held.hold)
			held.blockCancel.Store(true)
			return held
		})
		if got := a.m.fenceAfter(); got != 170*time.Millisecond {
			t.Fatalf("fenceAfter = %s, want 170ms", got)
		}
		var mu sync.Mutex
		atFence := -1
		a.leases.on = func(result string) {
			if result == LeaseFenced {
				_, renews := leases.counts()
				mu.Lock()
				atFence = renews
				mu.Unlock()
			}
		}
		if err := a.m.Adopt(ctx, runningRun(testRun)); err != nil {
			t.Fatal(err)
		}
		a.stopAtEnd(t, ctx, testRun)
		pollWithin(t, 5*time.Second, "stop_failed", func() bool { return a.ends.count(EndWatchStopFailed) == 1 })
		leases.failRenews(0)
		pollWithin(t, 5*time.Second, "stopped", func() bool { return a.ends.count(EndWatchStopped) == 1 })
		if got := a.leases.results(); !equal(got, []string{LeaseClaimed, LeaseFenced}) {
			t.Fatalf("lease observer = %v, want [claimed fenced]", got)
		}
		_, renews := leases.counts()
		mu.Lock()
		fenceRenews := atFence
		mu.Unlock()
		if renews != fenceRenews {
			t.Fatalf("renewals grew after the fence: %d at the fence, %d now", fenceRenews, renews)
		}
		ends := a.ends.results()
		if indexOf(ends, EndWatchStopFailed) > indexOf(ends, EndWatchStopped) {
			t.Fatalf("end-watch observer = %v, want stop_failed before stopped", ends)
		}
		if hasPrefix(j.snapshot(), "store:end") {
			t.Fatalf("the fenced supervisor wrote the run: %v", j.snapshot())
		}
	})
}

// TestLeaseFenceAfter (F27): the fence leaves the next tick's renewal and the stop their margin.
func TestLeaseFenceAfter(t *testing.T) {
	j := &journal{}
	store := newFakeStore(j)
	leases := newMemLeases(j, store)
	if got := newLeaseReplica(t, j, store, leases, supervisorA, 30*time.Second, 5*time.Second, nil).m.fenceAfter(); got != 21*time.Second {
		t.Fatalf("fenceAfter = %s, want 21s", got)
	}
	setReadTimeout(t, 20*time.Millisecond)
	if got := newLeaseReplica(t, j, store, leases, supervisorA, 300*time.Millisecond, 30*time.Millisecond, nil).m.fenceAfter(); got != 230*time.Millisecond {
		t.Fatalf("fenceAfter = %s, want 230ms", got)
	}
}

// TestLeaseDroppedWhenSupervisionEnds (F8): the lease of a run is forgotten after its terminal
// event and after a failed adapter start.
func TestLeaseDroppedWhenSupervisionEnds(t *testing.T) {
	j := &journal{}
	store := newFakeStore(j)
	seedRun(store, testRun, testTenant, RunRunning)
	seedRun(store, testRun2, testTenant, RunRunning)
	leases := newMemLeases(j, store)
	a := newLeaseReplica(t, j, store, leases, supervisorA, 10*time.Second, 0, nil)
	a.adapter.finish = EventSucceeded
	ctx := testContext(t, testTenant, "operator")
	if err := a.m.Adopt(ctx, runningRun(testRun)); err != nil {
		t.Fatal(err)
	}
	waitManager(t, a.m, 5*time.Second)
	if s := store.state(testRun); s != RunSucceeded {
		t.Fatalf("run state = %s", s)
	}
	if n := heldLeases(a.m); n != 0 {
		t.Fatalf("%d leases held after the run's terminal event", n)
	}

	a.adapter.startErr = errors.New("adapter down")
	if err := a.m.Adopt(ctx, runningRun(testRun2)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("adopt with a failing adapter = %v", err)
	}
	if n := heldLeases(a.m); n != 0 {
		t.Fatalf("%d leases held after a failed adapter start", n)
	}
	if s := store.state(testRun2); s != RunFailed {
		t.Fatalf("run state = %s, want failed", s)
	}
}

// TestResumeOnlyAtSupervisingReplica (F9): B's Resume of A's run is ErrUnavailable and reaches no
// adapter; A's succeeds; a foreign tenant's stays ErrNotFound; a Manager without a lease resumes
// as before.
func TestResumeOnlyAtSupervisingReplica(t *testing.T) {
	jA, jB, jC := &journal{}, &journal{}, &journal{}
	store := newFakeStore(jA)
	seedRun(store, testRun, testTenant, RunRunning)
	leases := newMemLeases(jA, store)
	a := newLeaseReplica(t, jA, store, leases, supervisorA, 10*time.Second, 0, nil)
	b := newLeaseReplica(t, jB, store, leases, supervisorB, 10*time.Second, 0, nil)
	ctx := testContext(t, testTenant, "operator")
	if err := a.m.Adopt(ctx, runningRun(testRun)); err != nil {
		t.Fatal(err)
	}
	a.stopAtEnd(t, ctx, testRun)
	input := map[string]string{"answer": "yes"}

	if err := b.m.Resume(ctx, ResumeRequest{TenantID: testTenant, RunID: testRun, Input: input, IdempotencyKey: "resume-b"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("B resume = %v, want ErrUnavailable", err)
	}
	if n := jB.count("adapter:resume:" + testRun); n != 0 {
		t.Fatalf("B's adapter resumed the run %d times", n)
	}
	store.mu.Lock()
	_, recorded := store.keys[testTenant+":resume-b"]
	store.mu.Unlock()
	if recorded || jA.count("store:resume") != 0 {
		t.Fatal("B's refused resume was recorded")
	}

	if err := a.m.Resume(ctx, ResumeRequest{TenantID: testTenant, RunID: testRun, Input: input, IdempotencyKey: "resume-a"}); err != nil {
		t.Fatalf("A resume = %v", err)
	}
	if n := jA.count("adapter:resume:" + testRun); n != 1 {
		t.Fatalf("A's adapter resumed the run %d times", n)
	}

	foreign := testContext(t, otherTenant, "operator")
	if err := b.m.Resume(foreign, ResumeRequest{TenantID: otherTenant, RunID: testRun, Input: input, IdempotencyKey: "resume-foreign"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign resume = %v, want ErrNotFound", err)
	}

	c := newMockManager(t, &mockAdapter{j: jC, log: NewEventLog()}, store, packOn)
	if err := c.Resume(ctx, ResumeRequest{TenantID: testTenant, RunID: testRun, Input: input, IdempotencyKey: "resume-c"}); err == nil {
		t.Fatal("resume through an adapter that does not know the run succeeded")
	}
	if n := jC.count("adapter:resume:" + testRun); n != 1 {
		t.Fatalf("a Manager without a lease did not reach its adapter (%d resumes)", n)
	}
}
