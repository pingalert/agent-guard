package identity

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	healthTenantA = "018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d"
	healthTenantB = "018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4e"
	healthGroup   = "platform-bootstrap"
)

// healthStore is a SessionStore for the health tests: pending states, sessions and opaque keys in memory; failPut
// refuses every opaque write whose key starts with "health:", failGet every opaque read, failKey the reads of one
// key; a read on a cancelled context fails, as on Valkey; gets counts the opaque reads. block makes every "health:"
// write and read wait until its context ends (a stalled store), then fail.
type healthStore struct {
	mu       sync.Mutex
	pending  map[string]Pending
	sessions map[string]Session
	opaque   map[string]string
	failPut  bool
	failGet  bool
	failKey  string
	block    bool
	gets     int
}

func newHealthStore() *healthStore {
	return &healthStore{pending: map[string]Pending{}, sessions: map[string]Session{}, opaque: map[string]string{}}
}

func (s *healthStore) SavePending(_ context.Context, state string, p Pending, _ time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending[state] = p
	return nil
}

func (s *healthStore) ConsumePending(_ context.Context, state string) (Pending, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pending[state]
	if !ok {
		return Pending{}, errNotFound
	}
	delete(s.pending, state)
	return p, nil
}

func (s *healthStore) PutSession(_ context.Context, session Session, _ time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[session.ID] = session
	return nil
}

func (s *healthStore) GetSession(_ context.Context, id string) (Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.sessions[id]
	if !ok {
		return Session{}, errNotFound
	}
	return session, nil
}

func (s *healthStore) DeleteSession(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, id)
	return nil
}

func (s *healthStore) RefreshSession(_ context.Context, session Session, _ time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sessions[session.ID]; !ok {
		return ErrSessionGone
	}
	s.sessions[session.ID] = session
	return nil
}

func (s *healthStore) ListSessions(_ context.Context, tenantID, principalID string) ([]Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Session
	for _, session := range s.sessions {
		if session.TenantID == tenantID && session.PrincipalID == principalID {
			out = append(out, session)
		}
	}
	return out, nil
}

func (s *healthStore) EachSession(ctx context.Context, tenantID, principalID string, fn func(Session) error) error {
	sessions, err := s.ListSessions(ctx, tenantID, principalID)
	if err != nil {
		return err
	}
	for _, session := range sessions {
		if err := fn(session); err != nil {
			return err
		}
	}
	return nil
}

func (s *healthStore) PutOpaque(ctx context.Context, key, value string, _ time.Duration) error {
	if s.block && strings.HasPrefix(key, "health:") {
		<-ctx.Done()
		return ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failPut && strings.HasPrefix(key, "health:") {
		return ErrUnavailable
	}
	s.opaque[key] = value
	return nil
}

func (s *healthStore) GetOpaque(ctx context.Context, key string) (string, error) {
	if s.block && strings.HasPrefix(key, "health:") {
		<-ctx.Done()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gets++
	if s.failGet || key == s.failKey || ctx.Err() != nil {
		return "", ErrUnavailable
	}
	value, ok := s.opaque[key]
	if !ok {
		return "", errNotFound
	}
	return value, nil
}

func (s *healthStore) get(key string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.opaque[key]
}

func (s *healthStore) reads() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gets
}

// claimsAdapter is a LoginAdapter whose Finish returns the next claims it was given.
type claimsAdapter struct{ claims IdentityClaims }

func (a *claimsAdapter) Begin(string, string, string) (BeginResult, error) { return BeginResult{}, nil }

func (a *claimsAdapter) Finish(_ context.Context, in FinishInput) (IdentityClaims, error) {
	c := a.claims
	c.Nonce = in.Nonce
	return c, nil
}

type healthClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *healthClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *healthClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// signIn completes one sign-in of tenant with groups through service.complete.
func signIn(t *testing.T, s *service, tenant string, groups ...string) {
	t.Helper()
	s.deps.OIDC.(*claimsAdapter).claims = IdentityClaims{Issuer: "placeholder-issuer", Subject: "placeholder-subject", TenantID: tenant, Groups: groups}
	state := "state-" + strings.Join(groups, "-") + tenant
	if err := s.deps.Store.SavePending(context.Background(), state, Pending{Nonce: "nonce", Protocol: "oidc", ExpiresAt: s.now().Add(time.Minute)}, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.complete(context.Background(), callbackInput{State: state}); err != nil {
		t.Fatalf("sign-in failed: %v", err)
	}
}

func newHealthService(store *healthStore, clock *healthClock, hooks *HealthHooks) *service {
	return &service{cfg: Config{IdleTTL: 30 * time.Minute, AbsoluteTTL: 12 * time.Hour, StateTTL: time.Minute},
		deps: Deps{OIDC: &claimsAdapter{}, Store: store, Clock: clock, Health: hooks}}
}

// TestLoginRecordsHealthFacts: a completed sign-in records the last sign-in time, and the same time as the last
// grouped sign-in when it carried groups; while setup is open, the same time as the last bootstrap-admin or the last
// not-bootstrap sign-in. A groupless sign-in leaves the grouped fact alone. Two tenants feed the same install-wide
// keys, and no value holds a tenant, a group or a subject.
func TestLoginRecordsHealthFacts(t *testing.T) {
	store := newHealthStore()
	clock := &healthClock{now: time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)}
	open := map[string]bool{healthTenantA: true, healthTenantB: true}
	var mu sync.Mutex
	hooks := &HealthHooks{
		SetupOpen: func(_ context.Context, tenant string) (bool, error) {
			mu.Lock()
			defer mu.Unlock()
			return open[tenant], nil
		},
		BootstrapAdmin: func(groups []string) bool {
			for _, g := range groups {
				if g == healthGroup {
					return true
				}
			}
			return false
		},
	}
	s := newHealthService(store, clock, hooks)

	signIn(t, s, healthTenantA, "placeholder-readers")
	first := clock.Now().Format(time.RFC3339Nano)
	if got := store.get(HealthLastLoginKey); got != first {
		t.Fatalf("last login = %q, want %q", got, first)
	}
	if got := store.get(HealthLastGroupsKey); got != first {
		t.Fatalf("grouped sign-in = %q, want %q", got, first)
	}
	if got := store.get(HealthLastLoginNotBootstrapKey); got != first {
		t.Fatalf("not-bootstrap sign-in while setup open not recorded: %q", got)
	}
	if got := store.get(HealthLastLoginBootstrapKey); got != "" {
		t.Fatalf("not-bootstrap sign-in recorded as bootstrap: %q", got)
	}

	clock.advance(time.Minute)
	second := clock.Now().Format(time.RFC3339Nano)
	signIn(t, s, healthTenantB, healthGroup)
	if got := store.get(HealthLastLoginNotBootstrapKey); got != first {
		t.Fatalf("bootstrap admin recorded as not-bootstrap: %q", got)
	}
	if got := store.get(HealthLastLoginBootstrapKey); got != second {
		t.Fatalf("bootstrap sign-in while setup open not recorded: %q", got)
	}
	if got := store.get(HealthLastLoginKey); got != second {
		t.Fatalf("second tenant's sign-in not recorded install-wide: %q", got)
	}

	clock.advance(time.Minute)
	signIn(t, s, healthTenantB)
	if got := store.get(HealthLastGroupsKey); got != second {
		t.Fatalf("groupless sign-in recorded as grouped: %q, want %q", got, second)
	}
	if got := store.get(HealthLastLoginKey); got != clock.Now().Format(time.RFC3339Nano) {
		t.Fatalf("groupless sign-in not recorded as the last sign-in: %q", got)
	}

	mu.Lock()
	open[healthTenantA] = false
	mu.Unlock()
	clock.advance(time.Minute)
	before, beforeBootstrap := store.get(HealthLastLoginNotBootstrapKey), store.get(HealthLastLoginBootstrapKey)
	signIn(t, s, healthTenantA, "placeholder-readers")
	if got := store.get(HealthLastLoginNotBootstrapKey); got != before {
		t.Fatalf("not-bootstrap recorded after setup finished: %q", got)
	}
	signIn(t, s, healthTenantA, healthGroup)
	if got := store.get(HealthLastLoginBootstrapKey); got != beforeBootstrap {
		t.Fatalf("bootstrap recorded after setup finished: %q", got)
	}

	for key, value := range store.opaque {
		if !strings.HasPrefix(key, "health:") {
			continue
		}
		for _, secret := range []string{healthTenantA, healthTenantB, healthGroup, "placeholder-readers", "placeholder-subject", "placeholder-issuer"} {
			if strings.Contains(key, secret) || strings.Contains(value, secret) {
				t.Fatalf("health fact %s=%q holds %q", key, value, secret)
			}
		}
	}
}

// TestLoginHealthWithoutHooksOrSetupState: without hooks, or when SetupOpen fails, no bootstrap fact is recorded; a
// store that refuses every health write never fails the sign-in.
func TestLoginHealthWithoutHooksOrSetupState(t *testing.T) {
	clock := &healthClock{now: time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)}
	store := newHealthStore()
	signIn(t, newHealthService(store, clock, nil), healthTenantA, "placeholder-readers")
	if got := store.get(HealthLastLoginNotBootstrapKey) + store.get(HealthLastLoginBootstrapKey); got != "" {
		t.Fatalf("bootstrap fact recorded without hooks: %q", got)
	}
	failing := &HealthHooks{SetupOpen: func(context.Context, string) (bool, error) { return true, errors.New("down") },
		BootstrapAdmin: func([]string) bool { return false }}
	signIn(t, newHealthService(store, clock, failing), healthTenantA, "placeholder-readers")
	if got := store.get(HealthLastLoginNotBootstrapKey) + store.get(HealthLastLoginBootstrapKey); got != "" {
		t.Fatalf("bootstrap fact recorded when setup state failed: %q", got)
	}
	store.failPut = true
	signIn(t, newHealthService(store, clock, failing), healthTenantA, "placeholder-readers") // fails the test if refused
}

// TestHealthWritesBounded: a stalled store (every health write waits for its context) and a stalled setup-state read
// slow a sign-in and a SCIM request by about healthWriteTimeout (1 s), never more; neither fails.
func TestHealthWritesBounded(t *testing.T) {
	clock := &healthClock{now: time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)}
	store := newHealthStore()
	store.block = true
	hooks := &HealthHooks{
		SetupOpen: func(ctx context.Context, _ string) (bool, error) {
			<-ctx.Done()
			return false, ctx.Err()
		},
		BootstrapAdmin: func([]string) bool { return false },
	}
	for name, run := range map[string]func(){
		"sign-in": func() { signIn(t, newHealthService(store, clock, hooks), healthTenantA, "placeholder-readers") },
		"scim":    func() { NewSCIMHealth(store, clock.Now).Synced(context.Background()) },
	} {
		done := make(chan time.Duration, 1)
		go func() {
			start := time.Now()
			run()
			done <- time.Since(start)
		}()
		select {
		case took := <-done:
			if took > 3*time.Second {
				t.Fatalf("%s slowed by health writes: %v", name, took)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%s slowed by health writes: no answer within 3s", name)
		}
	}
}

// TestSCIMHealthThrottled: the SCIM fact is written at most once a minute per replica; a clock that stepped back
// writes again at once.
func TestSCIMHealthThrottled(t *testing.T) {
	store := newHealthStore()
	clock := &healthClock{now: time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)}
	h := NewSCIMHealth(store, clock.Now)
	h.Synced(context.Background())
	first := store.get(HealthLastSCIMKey)
	if first != clock.Now().Format(time.RFC3339Nano) {
		t.Fatalf("scim fact = %q", first)
	}
	clock.advance(59 * time.Second)
	h.Synced(context.Background())
	if got := store.get(HealthLastSCIMKey); got != first {
		t.Fatalf("scim fact rewritten within a minute: %q", got)
	}
	clock.advance(time.Second)
	h.Synced(context.Background())
	if got := store.get(HealthLastSCIMKey); got != clock.Now().Format(time.RFC3339Nano) {
		t.Fatalf("scim fact not refreshed after a minute: %q", got)
	}
	clock.advance(-time.Hour)
	h.Synced(context.Background())
	if got := store.get(HealthLastSCIMKey); got != clock.Now().Format(time.RFC3339Nano) {
		t.Fatalf("scim fact not written after the clock stepped back: %q", got)
	}
}

func statusOf(t *testing.T, h *HealthStatus) SetupStatus {
	t.Helper()
	s, ok := h.Status(context.Background())
	if !ok {
		t.Fatal("no status")
	}
	return s
}

func checkStatus(t *testing.T, s SetupStatus, check, want string) {
	t.Helper()
	for _, c := range s.Checks {
		if c.Check == check {
			if c.Status != want {
				t.Fatalf("%s = %s, want %s (%+v)", check, c.Status, want, s)
			}
			return
		}
	}
	t.Fatalf("%s missing", check)
}

// TestSetupStatusChecks: the four checks in order with their fixed remedies, each status derived from the facts.
func TestSetupStatusChecks(t *testing.T) {
	ok := func(context.Context) error { return nil }
	at := func(d time.Duration) string {
		return time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC).Add(d).Format(time.RFC3339Nano)
	}
	cases := []struct {
		name      string
		facts     map[string]string
		tracked   bool
		discovery func(context.Context) error
		want      map[string]string
		state     string
	}{
		{"nothing recorded", nil, true, ok,
			map[string]string{CheckIssuerDiscovery: StatusOK, CheckGroupsClaim: StatusUnknown, CheckBootstrapGroup: StatusUnknown, CheckSCIMSync: StatusUnknown}, StateOK},
		{"all ok", map[string]string{HealthLastLoginKey: at(0), HealthLastGroupsKey: at(0), HealthLastLoginBootstrapKey: at(0), HealthLastSCIMKey: at(0)}, true, ok,
			map[string]string{CheckIssuerDiscovery: StatusOK, CheckGroupsClaim: StatusOK, CheckBootstrapGroup: StatusOK, CheckSCIMSync: StatusOK}, StateOK},
		{"no groups claim", map[string]string{HealthLastLoginKey: at(0)}, true, ok,
			map[string]string{CheckGroupsClaim: StatusFailing}, StateIncomplete},
		{"grouped sign-in earlier", map[string]string{HealthLastLoginKey: at(time.Hour), HealthLastGroupsKey: at(0)}, true, ok,
			map[string]string{CheckGroupsClaim: StatusOK}, StateOK},
		{"not in bootstrap group", map[string]string{HealthLastLoginKey: at(0), HealthLastLoginNotBootstrapKey: at(0)}, true, ok,
			map[string]string{CheckBootstrapGroup: StatusFailing}, StateIncomplete},
		{"bootstrap admin signed in earlier", map[string]string{HealthLastLoginKey: at(time.Hour), HealthLastGroupsKey: at(0), HealthLastLoginNotBootstrapKey: at(time.Hour), HealthLastLoginBootstrapKey: at(0)}, true, ok,
			map[string]string{CheckBootstrapGroup: StatusOK}, StateOK},
		{"sign-ins only after setup", map[string]string{HealthLastLoginKey: at(0), HealthLastGroupsKey: at(0)}, true, ok,
			map[string]string{CheckBootstrapGroup: StatusUnknown}, StateOK},
		{"bootstrap not tracked", map[string]string{HealthLastLoginKey: at(0), HealthLastGroupsKey: at(0), HealthLastLoginNotBootstrapKey: at(0)}, false, ok,
			map[string]string{CheckBootstrapGroup: StatusUnknown}, StateOK},
		{"issuer failing", nil, true, func(context.Context) error { return errors.New("down") },
			map[string]string{CheckIssuerDiscovery: StatusFailing}, StateIncomplete},
		{"no oidc", nil, true, nil, map[string]string{CheckIssuerDiscovery: StatusFailing}, StateIncomplete},
		{"garbage facts", map[string]string{HealthLastLoginKey: at(0), HealthLastGroupsKey: "x", HealthLastLoginNotBootstrapKey: at(0), HealthLastLoginBootstrapKey: "x", HealthLastSCIMKey: "x"}, true, ok,
			map[string]string{CheckGroupsClaim: StatusUnknown, CheckBootstrapGroup: StatusUnknown, CheckSCIMSync: StatusUnknown}, StateOK},
	}
	remedies := map[string]string{CheckIssuerDiscovery: RemedyIssuerDiscovery, CheckGroupsClaim: RemedyGroupsClaim,
		CheckBootstrapGroup: RemedyBootstrapGroup, CheckSCIMSync: RemedySCIMSync}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newHealthStore()
			for k, v := range tc.facts {
				store.opaque[k] = v
			}
			s := statusOf(t, NewHealthStatus(HealthConfig{Store: store, Discovery: tc.discovery, BootstrapTracked: tc.tracked}))
			if s.State != tc.state {
				t.Fatalf("state = %s, want %s (%+v)", s.State, tc.state, s)
			}
			order := []string{CheckIssuerDiscovery, CheckGroupsClaim, CheckBootstrapGroup, CheckSCIMSync}
			if len(s.Checks) != len(order) {
				t.Fatalf("checks = %+v", s.Checks)
			}
			for i, c := range s.Checks {
				if c.Check != order[i] || c.Remedy != remedies[c.Check] {
					t.Fatalf("check %d = %+v", i, c)
				}
			}
			for check, want := range tc.want {
				checkStatus(t, s, check, want)
			}
		})
	}
	// A session store that cannot answer reads every fact as unknown, never failing.
	store := newHealthStore()
	store.opaque[HealthLastLoginKey] = at(0)
	store.opaque[HealthLastLoginNotBootstrapKey] = at(0)
	store.failGet = true
	s := statusOf(t, NewHealthStatus(HealthConfig{Store: store, Discovery: ok, BootstrapTracked: true}))
	checkStatus(t, s, CheckGroupsClaim, StatusUnknown)
	checkStatus(t, s, CheckBootstrapGroup, StatusUnknown)
	if s.State != StateOK {
		t.Fatalf("store outage made the state %s", s.State)
	}
	// An unreadable good fact is unknown, never read as "not recorded" (failing).
	for key, check := range map[string]string{HealthLastLoginBootstrapKey: CheckBootstrapGroup, HealthLastGroupsKey: CheckGroupsClaim} {
		store = newHealthStore()
		store.opaque[HealthLastLoginKey] = at(0)
		store.opaque[HealthLastLoginNotBootstrapKey] = at(0)
		store.failKey = key
		s = statusOf(t, NewHealthStatus(HealthConfig{Store: store, Discovery: ok, BootstrapTracked: true}))
		checkStatus(t, s, check, StatusUnknown)
	}
	// An unreadable bad fact with no good one recorded is unknown too.
	store = newHealthStore()
	store.opaque[HealthLastLoginNotBootstrapKey] = at(0)
	store.failKey = HealthLastLoginNotBootstrapKey
	s = statusOf(t, NewHealthStatus(HealthConfig{Store: store, Discovery: ok, BootstrapTracked: true}))
	checkStatus(t, s, CheckBootstrapGroup, StatusUnknown)
}

// monotoneService signs in through service.complete with setup open for every tenant and healthGroup as the
// bootstrap group, and reads the status from the same store.
func monotoneService(t *testing.T) (*service, *healthClock, func() SetupStatus) {
	t.Helper()
	store := newHealthStore()
	clock := &healthClock{now: time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)}
	hooks := &HealthHooks{
		SetupOpen: func(context.Context, string) (bool, error) { return true, nil },
		BootstrapAdmin: func(groups []string) bool {
			for _, g := range groups {
				if g == healthGroup {
					return true
				}
			}
			return false
		},
	}
	status := func() SetupStatus {
		return statusOf(t, NewHealthStatus(HealthConfig{Store: store, Discovery: func(context.Context) error { return nil }, BootstrapTracked: true}))
	}
	return newHealthService(store, clock, hooks), clock, status
}

// TestGroupedThenGrouplessSignInStaysOK: once a sign-in carried groups, a later sign-in without groups (a
// guest, a person in no group) never turns groups_claim failing; before any grouped sign-in it is failing.
func TestGroupedThenGrouplessSignInStaysOK(t *testing.T) {
	s, clock, status := monotoneService(t)
	signIn(t, s, healthTenantA)
	checkStatus(t, status(), CheckGroupsClaim, StatusFailing)
	clock.advance(time.Minute)
	signIn(t, s, healthTenantA, healthGroup)
	checkStatus(t, status(), CheckGroupsClaim, StatusOK)
	clock.advance(time.Minute)
	signIn(t, s, healthTenantB)
	got := status()
	checkStatus(t, got, CheckGroupsClaim, StatusOK)
	if got.State != StateOK {
		t.Fatalf("groupless sign-in made the state %s", got.State)
	}
}

// TestBootstrapThenNonBootstrapSignInStaysOK: once a bootstrap admin signed in during setup, a later sign-in
// by someone outside the group never turns bootstrap_group failing; before any bootstrap sign-in it is failing.
func TestBootstrapThenNonBootstrapSignInStaysOK(t *testing.T) {
	s, clock, status := monotoneService(t)
	signIn(t, s, healthTenantA, "placeholder-readers")
	checkStatus(t, status(), CheckBootstrapGroup, StatusFailing)
	clock.advance(time.Minute)
	signIn(t, s, healthTenantA, healthGroup)
	checkStatus(t, status(), CheckBootstrapGroup, StatusOK)
	clock.advance(time.Minute)
	signIn(t, s, healthTenantB, "placeholder-readers")
	got := status()
	checkStatus(t, got, CheckBootstrapGroup, StatusOK)
	if got.State != StateOK {
		t.Fatalf("non-bootstrap sign-in made the state %s", got.State)
	}
}

// TestSetupStatusBoundedCost: the discovery document is fetched at most once per minute (59 s cached, 60 s
// refetched) with a 5 s deadline, the answer is computed at most once per 10 s, and concurrent callers share one
// computation.
func TestSetupStatusBoundedCost(t *testing.T) {
	clock := &healthClock{now: time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)}
	var fetches atomic.Int32
	var deadline atomic.Int64
	release := make(chan struct{})
	discovery := func(ctx context.Context) error {
		fetches.Add(1)
		if d, ok := ctx.Deadline(); ok {
			deadline.Store(int64(time.Until(d)))
		}
		<-release
		return nil
	}
	store := newHealthStore()
	h := NewHealthStatus(HealthConfig{Store: store, Discovery: discovery, BootstrapTracked: true, Now: clock.Now})
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = h.Status(context.Background())
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	if n := fetches.Load(); n != 1 {
		t.Fatalf("discovery fetched %d times for 50 concurrent callers", n)
	}
	if got := time.Duration(deadline.Load()); got <= 0 || got > 5*time.Second {
		t.Fatalf("discovery deadline %v, want within 5s", got)
	}
	if n := store.reads(); n != 5 {
		t.Fatalf("store read %d times for one computation", n)
	}
	clock.advance(9 * time.Second)
	_, _ = h.Status(context.Background())
	if n := store.reads(); n != 5 {
		t.Fatalf("answer recomputed within 10 s (%d reads)", n)
	}
	clock.advance(50 * time.Second) // 59 s
	_, _ = h.Status(context.Background())
	if n := fetches.Load(); n != 1 {
		t.Fatalf("discovery refetched within a minute (%d)", n)
	}
	if n := store.reads(); n != 10 {
		t.Fatalf("answer not recomputed after 10 s (%d reads)", n)
	}
	clock.advance(11 * time.Second) // 70 s since the fetch
	_, _ = h.Status(context.Background())
	if n := fetches.Load(); n != 2 {
		t.Fatalf("discovery not refetched after a minute (%d)", n)
	}
}

// TestSetupStatusComputeBounded: a stalled store (every read waits for its context) costs one computation at most
// the compute timeout: the answer arrives with the store-backed checks unknown, and is reused for StatusTTL.
func TestSetupStatusComputeBounded(t *testing.T) {
	store := newHealthStore()
	store.block = true
	h := NewHealthStatus(HealthConfig{Store: store, Discovery: func(context.Context) error { return nil }, BootstrapTracked: true})
	h.computeTimeout = 200 * time.Millisecond
	answer := make(chan SetupStatus, 1)
	go func() {
		s, _ := h.Status(context.Background())
		answer <- s
	}()
	var s SetupStatus
	select {
	case s = <-answer:
	case <-time.After(2 * time.Second):
		t.Fatal("setup status not bounded by its compute timeout: no answer within 2s")
	}
	for _, check := range []string{CheckGroupsClaim, CheckBootstrapGroup, CheckSCIMSync} {
		checkStatus(t, s, check, StatusUnknown)
	}
	reads := store.reads()
	_, _ = h.Status(context.Background())
	if n := store.reads(); n != reads {
		t.Fatalf("stalled store read again within StatusTTL (%d, then %d)", reads, n)
	}
}

// TestSetupStatusRecoversAfterPanickingCheck: a check that panics caches nothing and leaves no flight behind: the
// next caller computes and answers.
func TestSetupStatusRecoversAfterPanickingCheck(t *testing.T) {
	var calls atomic.Int32
	h := NewHealthStatus(HealthConfig{Store: newHealthStore(), Discovery: func(context.Context) error {
		if calls.Add(1) == 1 {
			panic("placeholder-check-panic")
		}
		return nil
	}})
	func() {
		defer func() { _ = recover() }()
		_, _ = h.Status(context.Background())
	}()
	answer := make(chan SetupStatus, 1)
	go func() {
		s, _ := h.Status(context.Background())
		answer <- s
	}()
	select {
	case s := <-answer:
		checkStatus(t, s, CheckIssuerDiscovery, StatusOK)
	case <-time.After(time.Second):
		t.Fatal("setup status wedged after a panic: no answer within 1s")
	}
}

// TestSetupStatusCallerCannotCancelDiscovery: a caller that goes away while the answer is computed (a readiness
// probe during the discovery fetch, a request during the fact reads) neither cancels that work nor leaves a failing
// or unknown result in the cache.
func TestSetupStatusCallerCannotCancelDiscovery(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	discovery := func(ctx context.Context) error {
		close(started)
		<-release
		return ctx.Err()
	}
	h := NewHealthStatus(HealthConfig{Store: newHealthStore(), Discovery: discovery})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = h.DiscoveryCheck(ctx)
	}()
	<-started
	cancel()
	close(release)
	<-done
	if err := h.DiscoveryCheck(context.Background()); err != nil {
		t.Fatalf("cancelled caller poisoned the discovery cache: %v", err)
	}

	store := newHealthStore()
	store.opaque[HealthLastGroupsKey] = time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC).Format(time.RFC3339Nano)
	started, release = make(chan struct{}), make(chan struct{})
	h = NewHealthStatus(HealthConfig{Store: store, Discovery: func(context.Context) error {
		close(started)
		<-release
		return nil
	}})
	ctx, cancel = context.WithCancel(context.Background())
	done = make(chan struct{})
	go func() {
		defer close(done)
		_, _ = h.Status(ctx)
	}()
	<-started
	cancel()
	close(release)
	<-done
	checkStatus(t, statusOf(t, h), CheckGroupsClaim, StatusOK)
}

// TestSetupStatusHandler: GET only, Cache-Control: no-store, the same body whatever the request carries.
func TestSetupStatusHandler(t *testing.T) {
	h := NewSetupStatusHandler(NewHealthStatus(HealthConfig{Store: newHealthStore(), Discovery: func(context.Context) error { return nil }}))
	var first string
	for i, mutate := range []func(*http.Request){
		func(*http.Request) {},
		func(r *http.Request) {
			r.URL.RawQuery = "verbose=1&tenant=" + healthTenantA
			r.Header.Set("Cookie", "ag_session=placeholder-session")
			r.Header.Set("X-Tenant-ID", healthTenantB)
		},
	} {
		r := httptest.NewRequest(http.MethodGet, "/auth/setup-status", nil)
		mutate(r)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("status %d, Cache-Control %q, Content-Type %q", w.Code, w.Header().Get("Cache-Control"), w.Header().Get("Content-Type"))
		}
		var body SetupStatus
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.State != StateOK {
			t.Fatalf("body %s: %v", w.Body.String(), err)
		}
		if i == 0 {
			first = w.Body.String()
		} else if w.Body.String() != first {
			t.Fatalf("request input changed the answer: %s", w.Body.String())
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/auth/setup-status", nil))
	if w.Code == http.StatusOK {
		t.Fatal("POST answered")
	}
}
