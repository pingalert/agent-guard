package toolgw

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// registryFake is the tool registry as one tenant at a time sees it: answers per tenant, name and version, a
// count of reads, and an optional clock step taken during a read (a slow registry read).
type registryFake struct {
	mu         sync.Mutex
	answers    map[string]map[string]Capability // tenant -> name@version -> capability
	errs       map[string]error                 // tenant -> the error every read of that tenant returns
	reads      map[string]int
	untenanted int // reads with no tenant bound
	during     func()
}

func newRegistryFake() *registryFake {
	return &registryFake{answers: map[string]map[string]Capability{}, errs: map[string]error{}, reads: map[string]int{}}
}

func capKey(name string, version int) string { return name + "@" + strconv.Itoa(version) }

func (r *registryFake) set(tenant string, c Capability) { r.setAs(tenant, c.Name, c.ToolVersion, c) }

// setAs answers a lookup of name@version with c, which may name another version.
func (r *registryFake) setAs(tenant, name string, version int, c Capability) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.answers[tenant] == nil {
		r.answers[tenant] = map[string]Capability{}
	}
	r.answers[tenant][capKey(name, version)] = c
}

func (r *registryFake) remove(tenant, name string, version int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.answers[tenant], capKey(name, version))
}

func (r *registryFake) fail(tenant string, err error) {
	r.mu.Lock()
	r.errs[tenant] = err
	r.mu.Unlock()
}

func (r *registryFake) count(tenant string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reads[tenant]
}

func (r *registryFake) Lookup(ctx context.Context, name string, version int) (Capability, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		r.mu.Lock()
		r.untenanted++
		r.mu.Unlock()
		return Capability{}, tenancy.ErrTenantContextRequired
	}
	r.mu.Lock()
	r.reads[scope.TenantID]++
	during := r.during
	err := r.errs[scope.TenantID]
	c, found := r.answers[scope.TenantID][capKey(name, version)]
	r.mu.Unlock()
	if during != nil {
		during()
	}
	if err != nil {
		return Capability{}, err
	}
	if !found {
		return Capability{}, ErrCapabilityNotFound
	}
	return cloneCapability(c), nil
}

func registryCapability(name string, version int, risk string) Capability {
	return Capability{Name: name, ToolVersion: version, JSONSchema: json.RawMessage(`{"type":"object"}`), BaseRisk: risk,
		Reversibility: "reversible", Environments: []string{"prod-saas"}}
}

func newCacheUnderTest(t *testing.T, registry CapabilityLookup, clock *testClock) *CachedCapabilities {
	t.Helper()
	c, err := NewCachedCapabilities(registry, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestCapabilityCacheBoundsAChange: a found capability is answered from memory for
// CapabilityCacheTTL, counted from the start of the read that filled it; a soft delete and a
// classification approval in the registry reach the gateway no later than that.
func TestCapabilityCacheBoundsAChange(t *testing.T) {
	registry, clock := newRegistryFake(), &testClock{now: time.Now()}
	cache := newCacheUnderTest(t, registry, clock)
	ctx := tenantCtx(t, tenantA)
	registry.set(tenantA, registryCapability("dataset.write", 2, "high")) // a held version reads high
	registry.during = func() { clock.Advance(time.Second) }               // the read takes 1s
	if got, err := cache.Lookup(ctx, "dataset.write", 2); err != nil || got.BaseRisk != "high" {
		t.Fatalf("first lookup: %+v %v", got, err)
	}
	registry.during = nil
	// The change request approves the class (low), and then the tool is deleted.
	registry.set(tenantA, registryCapability("dataset.write", 2, "low"))
	clock.Advance(CapabilityCacheTTL - time.Second - time.Millisecond) // 1ms before the entry's TTL
	if got, err := cache.Lookup(ctx, "dataset.write", 2); err != nil || got.BaseRisk != "high" || registry.count(tenantA) != 1 {
		t.Fatalf("inside the TTL: %+v %v, reads %d, want the cached entry", got, err, registry.count(tenantA))
	}
	clock.Advance(time.Millisecond) // CapabilityCacheTTL after the first read started
	if got, err := cache.Lookup(ctx, "dataset.write", 2); err != nil || got.BaseRisk != "low" || registry.count(tenantA) != 2 {
		t.Fatalf("at the TTL: %+v %v, reads %d, want the approved class read again", got, err, registry.count(tenantA))
	}
	// a clock stepped back behind the fill is no age: the entry is not served, the registry is read.
	clock.Advance(-time.Millisecond)
	if _, err := cache.Lookup(ctx, "dataset.write", 2); err != nil || registry.count(tenantA) != 3 {
		t.Fatalf("clock stepped back 1ms behind the fill: %v, reads %d, want the registry read again (3)", err, registry.count(tenantA))
	}
	registry.remove(tenantA, "dataset.write", 2)
	clock.Advance(CapabilityCacheTTL)
	if _, err := cache.Lookup(ctx, "dataset.write", 2); !errors.Is(err, ErrCapabilityNotFound) {
		t.Fatalf("deleted tool after the TTL: %v, want ErrCapabilityNotFound", err)
	}
}

// TestCapabilityCacheIsPerTenant: an entry is keyed by the tenant bound to ctx; another tenant's lookup of
// the same name and version reads its own registry, and gets its own answer.
func TestCapabilityCacheIsPerTenant(t *testing.T) {
	registry, clock := newRegistryFake(), &testClock{now: time.Now()}
	cache := newCacheUnderTest(t, registry, clock)
	registry.set(tenantA, registryCapability("dataset.write", 1, "low"))
	registry.set(tenantB, registryCapability("dataset.write", 1, "high"))
	if got, err := cache.Lookup(tenantCtx(t, tenantA), "dataset.write", 1); err != nil || got.BaseRisk != "low" {
		t.Fatalf("tenant A: %+v %v", got, err)
	}
	for i := 0; i < 2; i++ {
		if got, err := cache.Lookup(tenantCtx(t, tenantB), "dataset.write", 1); err != nil || got.BaseRisk != "high" {
			t.Fatalf("tenant B read %d: %+v %v, want its own capability", i, got, err)
		}
	}
	if a, b := registry.count(tenantA), registry.count(tenantB); a != 1 || b != 1 {
		t.Fatalf("registry reads A=%d B=%d, want one each", a, b)
	}
	registry.remove(tenantB, "dataset.write", 1)
	clock.Advance(CapabilityCacheTTL)
	if _, err := cache.Lookup(tenantCtx(t, tenantB), "dataset.write", 1); !errors.Is(err, ErrCapabilityNotFound) {
		t.Fatalf("tenant B without the tool: %v, want ErrCapabilityNotFound", err)
	}
	if _, err := cache.Lookup(context.Background(), "dataset.write", 1); !errors.Is(err, tenancy.ErrTenantContextRequired) {
		t.Fatalf("no tenant: %v", err)
	}
	if registry.untenanted != 0 {
		t.Fatalf("a lookup with no tenant reached the registry (%d reads)", registry.untenanted)
	}
}

// TestCapabilityCacheKeepsNoDenyOrError: ErrCapabilityNotFound and a registry error are never cached, so a
// version registered after a miss is callable at once and a recovered registry answers.
func TestCapabilityCacheKeepsNoDenyOrError(t *testing.T) {
	registry, clock := newRegistryFake(), &testClock{now: time.Now()}
	cache := newCacheUnderTest(t, registry, clock)
	ctx := tenantCtx(t, tenantA)
	if _, err := cache.Lookup(ctx, "dataset.write", 3); !errors.Is(err, ErrCapabilityNotFound) {
		t.Fatalf("unregistered: %v", err)
	}
	registry.set(tenantA, registryCapability("dataset.write", 3, "low"))
	if _, err := cache.Lookup(ctx, "dataset.write", 3); err != nil {
		t.Fatalf("registered after a miss: %v", err)
	}
	registry.fail(tenantA, ErrDependency)
	if _, err := cache.Lookup(ctx, "dataset.read", 1); !errors.Is(err, ErrDependency) {
		t.Fatalf("registry down: %v", err)
	}
	registry.fail(tenantA, nil)
	registry.set(tenantA, registryCapability("dataset.read", 1, "low"))
	if _, err := cache.Lookup(ctx, "dataset.read", 1); err != nil {
		t.Fatalf("registry back: %v", err)
	}
	// An answer naming another version than the one asked for is returned but not cached.
	registry.setAs(tenantA, "dataset.write", 4, registryCapability("dataset.write", 5, "low"))
	for i := 0; i < 2; i++ {
		if _, err := cache.Lookup(ctx, "dataset.write", 4); err != nil {
			t.Fatal(err)
		}
	}
	if got := registry.count(tenantA); got != 6 {
		t.Fatalf("registry reads = %d, want 6 (nothing answered from memory)", got)
	}
}

// TestCapabilityCacheIsBounded: a tenant holds at most perTenant entries and the cache at most max; a lookup
// that finds no room is answered from the registry, and expired entries make room.
func TestCapabilityCacheIsBounded(t *testing.T) {
	registry, clock := newRegistryFake(), &testClock{now: time.Now()}
	cache := newCacheUnderTest(t, registry, clock)
	cache.perTenant, cache.max = 2, 3
	ctxA, ctxB := tenantCtx(t, tenantA), tenantCtx(t, tenantB)
	for v := 1; v <= 3; v++ {
		registry.set(tenantA, registryCapability("dataset.write", v, "low"))
		registry.set(tenantB, registryCapability("dataset.write", v, "low"))
	}
	for v := 1; v <= 3; v++ {
		if _, err := cache.Lookup(ctxA, "dataset.write", v); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := cache.Lookup(ctxA, "dataset.write", 3); err != nil || registry.count(tenantA) != 4 {
		t.Fatalf("tenant A's third entry: %v, reads %d, want it uncached (4 reads)", err, registry.count(tenantA))
	}
	if cache.sweeps != 1 {
		t.Fatalf("sweeps = %d, want 1 (two misses of a full tenant within TTL/2 sweep once)", cache.sweeps)
	}
	for v := 1; v <= 2; v++ {
		if _, err := cache.Lookup(ctxB, "dataset.write", v); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := cache.Lookup(ctxB, "dataset.write", 2); err != nil || registry.count(tenantB) != 3 {
		t.Fatalf("tenant B over the cache bound: %v, reads %d, want 3 (its second entry uncached)", err, registry.count(tenantB))
	}
	if cache.sweeps != 2 {
		t.Fatalf("sweeps = %d, want 2 (two misses of a full cache within TTL/2 sweep once)", cache.sweeps)
	}
	if cache.size != 3 {
		t.Fatalf("size = %d, want 3", cache.size)
	}
	clock.Advance(CapabilityCacheTTL)
	if _, err := cache.Lookup(ctxB, "dataset.write", 2); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.Lookup(ctxB, "dataset.write", 2); err != nil || registry.count(tenantB) != 4 {
		t.Fatalf("after expiry: %v, reads %d, want the entry cached (4 reads)", err, registry.count(tenantB))
	}
}

// TestCapabilityCacheConcurrentMiss: concurrent misses of one key each read the registry at most once and all
// get the same answer, leaving one entry. A slow read that started first and fills last stamps the entry with
// its own start, so the entry is not served at that start + CapabilityCacheTTL.
func TestCapabilityCacheConcurrentMiss(t *testing.T) {
	registry, clock := newRegistryFake(), &testClock{now: time.Now()}
	cache := newCacheUnderTest(t, registry, clock)
	ctx := tenantCtx(t, tenantA)
	registry.set(tenantA, registryCapability("dataset.write", 1, "low"))
	var wg sync.WaitGroup
	answers := make([]Capability, 16)
	errs := make([]error, 16)
	for i := range answers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			answers[i], errs[i] = cache.Lookup(ctx, "dataset.write", 1)
		}(i)
	}
	wg.Wait()
	for i := range answers {
		if errs[i] != nil || answers[i].BaseRisk != "low" || answers[i].ToolVersion != 1 {
			t.Fatalf("lookup %d: %+v %v", i, answers[i], errs[i])
		}
	}
	if reads := registry.count(tenantA); reads < 1 || reads > 16 {
		t.Fatalf("registry reads = %d, want 1 to 16", reads)
	}
	if cache.size != 1 {
		t.Fatalf("size = %d, want 1", cache.size)
	}

	// The overwrite order: lookup A starts at T and its read waits; lookup B starts at T+1s and fills; A fills last.
	slow := newCacheUnderTest(t, registry, clock)
	registry.set(tenantA, registryCapability("dataset.read", 1, "low"))
	parked, release := make(chan struct{}), make(chan struct{})
	var fired atomic.Bool
	registry.during = func() {
		if fired.CompareAndSwap(false, true) {
			close(parked)
			<-release
		}
	}
	start := clock.Now()
	done := make(chan error)
	go func() { _, err := slow.Lookup(ctx, "dataset.read", 1); done <- err }()
	<-parked
	clock.Advance(time.Second)
	if _, err := slow.Lookup(ctx, "dataset.read", 1); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	registry.during = nil
	clock.Advance(start.Add(CapabilityCacheTTL).Sub(clock.Now()))
	before := registry.count(tenantA)
	if _, err := slow.Lookup(ctx, "dataset.read", 1); err != nil || registry.count(tenantA) != before+1 {
		t.Fatalf("at A's start + TTL: %v, reads %d -> %d, want the registry read again", err, before, registry.count(tenantA))
	}
}

// TestCapabilityCacheCopies: a caller that changes the capability it got changes no cached entry.
func TestCapabilityCacheCopies(t *testing.T) {
	registry, clock := newRegistryFake(), &testClock{now: time.Now()}
	cache := newCacheUnderTest(t, registry, clock)
	ctx := tenantCtx(t, tenantA)
	registry.set(tenantA, registryCapability("dataset.write", 1, "low"))
	for i := 0; i < 3; i++ {
		got, err := cache.Lookup(ctx, "dataset.write", 1)
		if err != nil || got.Environments[0] != "prod-saas" || string(got.JSONSchema) != `{"type":"object"}` {
			t.Fatalf("lookup %d: %+v %v", i, got, err)
		}
		got.Environments[0], got.JSONSchema[1] = "dev", 'X'
	}
	if _, err := NewCachedCapabilities(nil, nil); err == nil {
		t.Fatal("a cache over no lookup was accepted")
	}
}

// privilegedCaps is entitledCaps that also tells the delegation gate which steer targets are privileged.
type privilegedCaps struct {
	entitledCaps
	high map[string]bool
}

func (p privilegedCaps) Privileged(_ context.Context, name, _ string) (bool, error) {
	return p.high[name], nil
}

// TestCapabilityCacheKeepsSteer: the cache keeps the steer interfaces of the lookup it wraps, uncached. A
// steer through the cache answers 412 and asks the entitlement once; a wrapped lookup without entitlements still
// refuses the steer 403 steer_target_not_allowed; the delegation gate sees a wrapped privileged target as high, a
// plain one as low, and a target of a wrapped lookup that cannot say as high (fail closed).
func TestCapabilityCacheKeepsSteer(t *testing.T) {
	steer := `{"tool": "dataset.read", "reason": "Read the dataset; writes need a change ticket."}`
	t.Run("entitled steer", func(t *testing.T) {
		h, _ := steerHarness(t, tenantA, steer, false)
		asked := &[]string{}
		cached, err := NewCachedCapabilities(entitledCaps{fakeCaps: h.caps, asked: asked}, nil)
		if err != nil {
			t.Fatal(err)
		}
		h.gw.caps = cached
		assertErrorV1(t, post(t, h.gw, writeCall(tenantA)), 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
		if !slices.Equal(*asked, []string{"dataset.read@staging"}) {
			t.Fatalf("entitlement asked %v, want once", *asked)
		}
	})
	t.Run("no entitlements", func(t *testing.T) {
		h, _ := steerHarness(t, tenantA, steer, false)
		cached, err := NewCachedCapabilities(h.caps, nil)
		if err != nil {
			t.Fatal(err)
		}
		h.gw.caps = cached
		assertErrorV1(t, post(t, h.gw, writeCall(tenantA)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		if got := h.recorder.outcomes(); !slices.Equal(got, []string{"denied:policy_steer_target_not_allowed"}) {
			t.Fatalf("audit %v", got)
		}
	})
	t.Run("privileged target", func(t *testing.T) {
		fake := &fakeCaps{}
		for _, name := range []string{"dataset.read", "dataset.export"} {
			fake.add(tenantA, Capability{Name: name, ToolVersion: 1, BaseRisk: "low", Reversibility: "reversible", Environments: []string{"staging"}})
		}
		asked := []string{}
		entitled := entitledCaps{fakeCaps: fake, asked: &asked}
		ctx := tenantCtx(t, tenantA)
		trusted := trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW)
		risks := func(inner CapabilityLookup) map[string]string {
			cached, err := NewCachedCapabilities(inner, nil)
			if err != nil {
				t.Fatal(err)
			}
			gate := &gateStub{allow: map[string]bool{"dataset.read": true, "dataset.export": true}}
			target := steerTarget(cached, "staging", trusted, &platformv1.ActionEnvelopeV1{}, gate)
			if target == nil {
				t.Fatal("no steer target through the cache")
			}
			for _, tool := range []string{"dataset.read", "dataset.export"} {
				if ok, err := target(ctx, tool); err != nil || !ok {
					t.Fatalf("%s: %v %v", tool, ok, err)
				}
			}
			got := map[string]string{}
			for _, call := range gate.asked {
				got[call.Capability] = call.BaseRisk
			}
			return got
		}
		if got := risks(privilegedCaps{entitledCaps: entitled, high: map[string]bool{"dataset.export": true}}); got["dataset.export"] != "high" || got["dataset.read"] != "low" {
			t.Fatalf("privilege through the cache: %v, want dataset.export high and dataset.read low", got)
		}
		if got := risks(entitled); got["dataset.export"] != "high" || got["dataset.read"] != "high" {
			t.Fatalf("a wrapped lookup without privilege: %v, want every target high", got)
		}
	})
}
