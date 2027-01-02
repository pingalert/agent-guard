package rolemap

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	bootstrap = "platform-bootstrap"
	tenantA   = "01990000-0000-7000-8000-00000000000a"
	tenantB   = "01990000-0000-7000-8000-00000000000b"
	actorA    = "01990000-0000-7000-8000-0000000000a1"
	changeA   = "01990000-0000-7000-8000-0000000000c1"
)

func groups(pairs ...string) map[string]string {
	out := map[string]string{}
	for i := 0; i+1 < len(pairs); i += 2 {
		out[pairs[i]] = pairs[i+1]
	}
	return out
}

// TestValidateRefusesNoAdminWithoutBootstrapGroup (Review Focus 2): without a bootstrap admin group, a document that
// maps no group to admin locks the tenant out and is refused; with one set, the bootstrap group is the admin and the
// same document passes. Only writes are judged: a stored document is not re-checked when the group changes (R-h).
func TestValidateRefusesNoAdminWithoutBootstrapGroup(t *testing.T) {
	for name, doc := range map[string]Document{"operator only": {Groups: groups("ops", "operator")}, "empty": {}} {
		if err := doc.Validate(""); !errors.Is(err, ErrNoAdmin) {
			t.Fatalf("%s without a bootstrap group: %v, want ErrNoAdmin", name, err)
		}
		if err := doc.Validate(bootstrap); err != nil {
			t.Fatalf("%s beside a bootstrap group: %v", name, err)
		}
	}
	if err := (Document{Groups: groups("admins", "admin")}).Validate(""); err != nil {
		t.Fatalf("an admin mapping without a bootstrap group: %v", err)
	}
}

// TestValidateRefusesBootstrapGroupMapping: the bootstrap group is never in a document, whatever role it names;
// group names compare byte for byte.
func TestValidateRefusesBootstrapGroupMapping(t *testing.T) {
	for _, role := range []string{"admin", "auditor"} {
		doc := Document{Groups: groups(bootstrap, role, "admins", "admin")}
		if err := doc.Validate(bootstrap); !errors.Is(err, ErrBootstrapGroupMapped) {
			t.Fatalf("bootstrap group mapped to %s: %v", role, err)
		}
	}
	if err := (Document{Groups: groups("Platform-Bootstrap", "auditor")}).Validate(bootstrap); err != nil {
		t.Fatalf("another spelling is another group: %v", err)
	}
}

// TestValidateRefusesUnknownRoleAndBadPrecedence: every structural fault is ErrInvalid, checked before the
// bootstrap group and the admin; the bounds hold exactly.
func TestValidateRefusesUnknownRoleAndBadPrecedence(t *testing.T) {
	many := func(n int) map[string]string {
		out := map[string]string{"admins": "admin"}
		for i := len(out); i < n; i++ {
			out[fmt.Sprintf("g%03d", i)] = "operator"
		}
		return out
	}
	for name, doc := range map[string]Document{
		"unknown role":          {Groups: groups("admins", "admin", "x", "root")},
		"role case variant":     {Groups: groups("admins", "Admin")},
		"unknown precedence":    {Groups: groups("admins", "admin"), Precedence: []string{"root"}},
		"repeated precedence":   {Groups: groups("admins", "admin"), Precedence: []string{"admin", "admin"}},
		"201 groups":            {Groups: many(201)},
		"257-byte name":         {Groups: groups("admins", "admin", strings.Repeat("g", 257), "operator")},
		"blank name":            {Groups: groups("admins", "admin", "  ", "operator")},
		"control character":     {Groups: groups("admins", "admin", "a\nb", "operator")},
		"not UTF-8":             {Groups: groups("admins", "admin", "a\xffb", "operator")},
		"invalid and bootstrap": {Groups: groups(bootstrap, "admin", "x", "root")},
	} {
		err := doc.Validate(bootstrap)
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: %v, want ErrInvalid", name, err)
		}
		if strings.Contains(err.Error(), "root") || strings.Contains(err.Error(), "Admin") {
			t.Fatalf("%s: the error repeats the input: %q", name, err)
		}
	}
	for name, doc := range map[string]Document{
		"200 groups":    {Groups: many(200)},
		"256-byte name": {Groups: groups("admins", "admin", strings.Repeat("g", 256), "operator")},
		"precedence":    {Groups: groups("admins", "admin"), Precedence: []string{"admin", "operator"}},
	} {
		if err := doc.Validate(""); err != nil {
			t.Fatalf("%s refused: %v", name, err)
		}
	}
}

// TestResolvePrecedence: today's role-map rules (cmd/control-api TestRoleMap): one role, or several the precedence
// orders; no implicit highest role.
func TestResolvePrecedence(t *testing.T) {
	doc := Document{Groups: groups("ops", "operator", "admins", "admin", "rev", "reviewer"), Precedence: []string{"admin", "operator"}}
	for _, tc := range []struct {
		groups []string
		want   string
		ok     bool
	}{
		{[]string{"ops"}, "operator", true},
		{[]string{"ops", "unknown"}, "operator", true},
		{[]string{"ops", "admins"}, "admin", true},
		{[]string{"ops", "rev"}, "", false},
		{[]string{"unknown"}, "", false},
		{nil, "", false},
		{[]string{"admins", "admins", "ops"}, "admin", true},
	} {
		if got, ok := doc.Resolve(tc.groups, ""); got != tc.want || ok != tc.ok {
			t.Fatalf("Resolve(%v) = %q,%v want %q,%v", tc.groups, got, ok, tc.want, tc.ok)
		}
	}
	if _, ok := (Document{Groups: groups("a", "operator", "b", "auditor")}).Resolve([]string{"a", "b"}, ""); ok {
		t.Fatal("conflicting roles without precedence resolved")
	}
}

// TestResolveBootstrapGroupWinsOverPrecedence (P0-8): the bootstrap group is admin ahead of the document, even a
// legacy document that maps it; unset, the same groups resolve by the document.
func TestResolveBootstrapGroupWinsOverPrecedence(t *testing.T) {
	doc := Document{Groups: groups("ops", "operator", "auditors", "auditor"), Precedence: []string{"operator", "admin", "auditor"}}
	if role, ok := doc.Resolve([]string{"ops", bootstrap}, bootstrap); !ok || role != AdminRole {
		t.Fatalf("bootstrap member = %q %v, want admin", role, ok)
	}
	legacy := Document{Groups: groups(bootstrap, "auditor")}
	if role, ok := legacy.Resolve([]string{bootstrap}, bootstrap); !ok || role != AdminRole {
		t.Fatalf("bootstrap member under a legacy mapping = %q %v, want admin", role, ok)
	}
	if role, ok := doc.Resolve([]string{"ops", bootstrap}, ""); !ok || role != "operator" {
		t.Fatalf("no bootstrap group: %q %v, want operator", role, ok)
	}
}

// TestResolveNoRowResolvesBootstrapOnly (P0-4): a tenant with no row, or no store at all, resolves only the
// bootstrap group.
func TestResolveNoRowResolvesBootstrapOnly(t *testing.T) {
	for name, c := range map[string]*Cache{
		"empty store": NewCache(NewMemoryStore(bootstrap), bootstrap, CacheTTL, nil),
		"no store":    NewCache(nil, bootstrap, CacheTTL, nil),
	} {
		if role, ok, err := c.Resolve(context.Background(), tenantA, []string{"ops"}); role != "" || ok || err != nil {
			t.Fatalf("%s: ops = %q %v %v", name, role, ok, err)
		}
		if role, ok, err := c.Resolve(context.Background(), tenantA, []string{bootstrap}); role != AdminRole || !ok || err != nil {
			t.Fatalf("%s: bootstrap = %q %v %v", name, role, ok, err)
		}
	}
}

// TestIsBootstrapAdminNeedsAGroup: with no bootstrap group, nobody is a bootstrap admin, not even an IdP group "".
func TestIsBootstrapAdminNeedsAGroup(t *testing.T) {
	for _, tc := range []struct {
		groups []string
		group  string
		want   bool
	}{
		{[]string{""}, "", false},
		{nil, "x", false},
		{[]string{"X"}, "x", false},
		{[]string{"a", "x"}, "x", true},
	} {
		if got := IsBootstrapAdmin(tc.groups, tc.group); got != tc.want {
			t.Fatalf("IsBootstrapAdmin(%q, %q) = %v", tc.groups, tc.group, got)
		}
	}
}

type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

func seeded(t *testing.T, m *MemoryStore, tenant string, doc Document) {
	t.Helper()
	if ok, err := m.SeedIfEmpty(context.Background(), tenant, doc); !ok || err != nil {
		t.Fatalf("seed %s: %v %v", tenant, ok, err)
	}
}

func resolve(t *testing.T, c *Cache, tenant string, groups ...string) string {
	t.Helper()
	role, _, err := c.Resolve(context.Background(), tenant, groups)
	if err != nil {
		t.Fatal(err)
	}
	return role
}

// TestCacheServesFiveSecondsThenReloads (P0-5): another replica's write is not seen before 5 s and is at 5 s.
func TestCacheServesFiveSecondsThenReloads(t *testing.T) {
	if CacheTTL != 5*time.Second {
		t.Fatalf("CacheTTL = %s", CacheTTL)
	}
	m := NewMemoryStore("")
	seeded(t, m, tenantA, Document{Groups: groups("ops", "operator", "admins", "admin")})
	clk := &clock{now: time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)}
	c := NewCache(m, "", CacheTTL, clk.Now)
	if got := resolve(t, c, tenantA, "ops"); got != "operator" {
		t.Fatalf("first read %q", got)
	}
	actor := actorA
	if _, err := m.Append(context.Background(), tenantA, Document{Groups: groups("ops", "auditor", "admins", "admin")}, SourceSetup, nil, &actor, 1); err != nil {
		t.Fatal(err)
	}
	start := clk.now
	clk.now = start.Add(5*time.Second - time.Millisecond)
	if got := resolve(t, c, tenantA, "ops"); got != "operator" {
		t.Fatalf("at 4.999 s: %q, want the cached operator", got)
	}
	clk.now = start.Add(5 * time.Second)
	if got := resolve(t, c, tenantA, "ops"); got != "auditor" {
		t.Fatalf("at 5 s: %q, want auditor", got)
	}
}

// TestCacheIsPerTenant: each tenant resolves by its own document, in either order.
func TestCacheIsPerTenant(t *testing.T) {
	for _, order := range [][]string{{tenantA, tenantB}, {tenantB, tenantA}} {
		m := NewMemoryStore("")
		seeded(t, m, tenantA, Document{Groups: groups("ops", "operator", "admins", "admin")})
		seeded(t, m, tenantB, Document{Groups: groups("ops", "auditor", "admins", "admin")})
		c := NewCache(m, "", CacheTTL, nil)
		want := map[string]string{tenantA: "operator", tenantB: "auditor"}
		for _, tenant := range order {
			if got := resolve(t, c, tenant, "ops"); got != want[tenant] {
				t.Fatalf("order %v: %s resolved %q, want %q", order, tenant, got, want[tenant])
			}
		}
	}
}

// TestCacheWriteClearsOwnEntry (P0-5): a write through this replica's cache is seen at once.
func TestCacheWriteClearsOwnEntry(t *testing.T) {
	clk := &clock{now: time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)}
	c := NewCache(NewMemoryStore(""), "", CacheTTL, clk.Now)
	if got := resolve(t, c, tenantA, "ops"); got != "" {
		t.Fatalf("no row: %q", got)
	}
	if ok, err := c.SeedIfEmpty(context.Background(), tenantA, Document{Groups: groups("ops", "operator", "admins", "admin")}); !ok || err != nil {
		t.Fatalf("seed: %v %v", ok, err)
	}
	if got := resolve(t, c, tenantA, "ops"); got != "operator" {
		t.Fatalf("after the seed: %q", got)
	}
	actor := actorA
	if _, err := c.Append(context.Background(), tenantA, Document{Groups: groups("ops", "auditor", "admins", "admin")}, SourceSetup, nil, &actor, 1); err != nil {
		t.Fatal(err)
	}
	if got := resolve(t, c, tenantA, "ops"); got != "auditor" {
		t.Fatalf("after the append: %q", got)
	}
}

// TestCacheDoesNotKeepErrors: a store error is returned, never cached; a bootstrap member needs no store.
func TestCacheDoesNotKeepErrors(t *testing.T) {
	m := NewMemoryStore(bootstrap)
	seeded(t, m, tenantA, Document{Groups: groups("ops", "operator")})
	clk := &clock{now: time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)}
	c := NewCache(m, bootstrap, CacheTTL, clk.Now)
	m.Fail = ErrUnavailable
	if _, _, err := c.Resolve(context.Background(), tenantA, []string{"ops"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("store down: %v", err)
	}
	if role, ok, err := c.Resolve(context.Background(), tenantA, []string{bootstrap}); role != AdminRole || !ok || err != nil {
		t.Fatalf("bootstrap member with the store down: %q %v %v", role, ok, err)
	}
	m.Fail = nil
	if got := resolve(t, c, tenantA, "ops"); got != "operator" {
		t.Fatalf("store back at the same instant: %q, want operator", got)
	}
}

// TestMemoryStoreAppliesWriteRules: the lockout guard and the attribution rules hold at the store.
func TestMemoryStoreAppliesWriteRules(t *testing.T) {
	ctx := context.Background()
	actor, change, notV7 := actorA, changeA, "not-a-uuid"
	ok := Document{Groups: groups("admins", "admin")}
	noAdmin := Document{Groups: groups("ops", "operator")}
	// A seed may lack an admin (the file an install already boots with); every later write may not.
	seededNoAdmin := NewMemoryStore("")
	if first, err := seededNoAdmin.SeedIfEmpty(ctx, tenantA, noAdmin); !first || err != nil {
		t.Fatalf("seed without admin: %v %v, want true", first, err)
	}
	if _, err := seededNoAdmin.Append(ctx, tenantA, noAdmin, SourceSetup, nil, &actor, 1); !errors.Is(err, ErrNoAdmin) {
		t.Fatalf("append without admin after the seed: %v", err)
	}
	if _, err := NewMemoryStore("").Append(ctx, tenantA, noAdmin, SourceSetup, nil, &actor, 0); !errors.Is(err, ErrNoAdmin) {
		t.Fatalf("append without admin: %v", err)
	}
	if _, err := NewMemoryStore(bootstrap).SeedIfEmpty(ctx, tenantA, Document{Groups: groups(bootstrap, "admin")}); !errors.Is(err, ErrBootstrapGroupMapped) {
		t.Fatalf("seed mapping the bootstrap group: %v", err)
	}
	if _, err := NewMemoryStore("").SeedIfEmpty(ctx, tenantA, Document{Groups: groups("ops", "root")}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("seed with an unknown role: %v", err)
	}
	if _, err := NewMemoryStore(bootstrap).Append(ctx, tenantA, Document{Groups: groups(bootstrap, "admin")}, SourceSetup, nil, &actor, 0); !errors.Is(err, ErrBootstrapGroupMapped) {
		t.Fatalf("append mapping the bootstrap group: %v", err)
	}
	for name, w := range map[string]struct {
		source         string
		change, author *string
		expect         int64
	}{
		"seed through Append":           {SourceSeed, nil, nil, 0},
		"change request without change": {SourceChangeRequest, nil, &actor, 0},
		"change request without actor":  {SourceChangeRequest, &change, nil, 0},
		"setup without actor":           {SourceSetup, nil, nil, 0},
		"setup with a change":           {SourceSetup, &change, &actor, 0},
		"unknown source":                {"other", nil, &actor, 0},
		"actor not UUIDv7":              {SourceSetup, nil, &notV7, 0},
		"change not UUIDv7":             {SourceChangeRequest, &notV7, &actor, 0},
		"negative revision":             {SourceSetup, nil, &actor, -1},
	} {
		if _, err := NewMemoryStore("").Append(ctx, tenantA, ok, w.source, w.change, w.author, w.expect); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: %v, want ErrInvalid", name, err)
		}
	}
	m := NewMemoryStore("")
	if first, err := m.SeedIfEmpty(ctx, tenantA, ok); !first || err != nil {
		t.Fatalf("first seed: %v %v", first, err)
	}
	if again, err := m.SeedIfEmpty(ctx, tenantA, ok); again || err != nil {
		t.Fatalf("second seed: %v %v", again, err)
	}
	for _, expect := range []int64{0, 2} {
		if _, err := m.Append(ctx, tenantA, ok, SourceChangeRequest, &change, &actor, expect); !errors.Is(err, ErrConflict) {
			t.Fatalf("expect %d after revision 1: %v", expect, err)
		}
	}
	if r, err := m.Append(ctx, tenantA, ok, SourceChangeRequest, &change, &actor, 1); err != nil || r.Revision != 2 {
		t.Fatalf("append: %+v %v", r, err)
	}
}

// TestDigestIsCanonical: the digest is of the canonical JSON: key order and nil-or-empty precedence do not change it,
// the precedence order does; the canonical form itself is pinned (stored digests and audit payloads depend on it).
func TestDigestIsCanonical(t *testing.T) {
	pinned, err := (Document{Groups: map[string]string{"admins": "admin"}}).Digest()
	if err != nil {
		t.Fatal(err)
	}
	if pinned != "f9ff911d81eef41a743db40a52168a9ea78237d5999138f413618b1d076abe42" { // sha256 of {"groups":{"admins":"admin"},"precedence":[]}
		t.Fatalf("pinned digest %s", pinned)
	}
	a, err := (Document{Groups: map[string]string{"b": "admin", "a": "operator"}}).Digest()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := (Document{Groups: map[string]string{"a": "operator", "b": "admin"}, Precedence: []string{}}).Digest()
	c, _ := (Document{Groups: map[string]string{"a": "operator", "b": "admin"}, Precedence: []string{"admin", "operator"}}).Digest()
	d, _ := (Document{Groups: map[string]string{"a": "operator", "b": "admin"}, Precedence: []string{"operator", "admin"}}).Digest()
	if len(a) != 64 || strings.ToLower(a) != a || a != b || c == d || a == c {
		t.Fatalf("digests %s %s %s %s", a, b, c, d)
	}
}

// gatedStore is a Store whose Latest, once armed, reports its call and waits for release (bounded) before
// answering with the document it read on entry.
type gatedStore struct {
	*MemoryStore
	mu      sync.Mutex
	armed   bool
	calls   int
	entered chan struct{}
	release chan struct{}
}

func newGatedStore() *gatedStore {
	return &gatedStore{MemoryStore: NewMemoryStore(""), entered: make(chan struct{}, 64), release: make(chan struct{})}
}

func (g *gatedStore) Latest(ctx context.Context, tenantID string) (Revision, bool, error) {
	rev, found, err := g.MemoryStore.Latest(ctx, tenantID)
	g.mu.Lock()
	armed := g.armed
	g.calls++
	g.mu.Unlock()
	if armed {
		g.entered <- struct{}{}
		select {
		case <-g.release:
		case <-ctx.Done():
			return Revision{}, false, ctx.Err()
		case <-time.After(10 * time.Second):
			return Revision{}, false, ErrUnavailable
		}
	}
	return rev, found, err
}

func (g *gatedStore) arm() {
	g.mu.Lock()
	g.armed, g.calls = true, 0
	g.mu.Unlock()
}

func (g *gatedStore) callCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.calls
}

// TestCacheLoadBeforeWriteIsNotKept: a load that started before a write on this replica answers its
// own caller but is not cached: the next request, at the same instant, reads the written document.
func TestCacheLoadBeforeWriteIsNotKept(t *testing.T) {
	g := newGatedStore()
	seeded(t, g.MemoryStore, tenantA, Document{Groups: groups("ops", "operator", "admins", "admin")})
	clk := &clock{now: time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)}
	c := NewCache(g, "", CacheTTL, clk.Now)
	g.arm()
	stale := make(chan string, 1)
	go func() {
		role, _, _ := c.Resolve(context.Background(), tenantA, []string{"ops"})
		stale <- role
	}()
	select {
	case <-g.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the load never reached the store")
	}
	actor := actorA
	if _, err := c.Append(context.Background(), tenantA, Document{Groups: groups("ops", "auditor", "admins", "admin")}, SourceSetup, nil, &actor, 1); err != nil {
		t.Fatal(err)
	}
	g.mu.Lock()
	g.armed = false
	g.mu.Unlock()
	close(g.release)
	select {
	case role := <-stale:
		if role != "operator" {
			t.Fatalf("the load in flight answered %q, want the operator it read", role)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the load in flight never answered")
	}
	if got := resolve(t, c, tenantA, "ops"); got != "auditor" {
		t.Fatalf("after the write: %q, want auditor (the older load was cached)", got)
	}
}

// TestCacheLoadsOncePerTenant: concurrent misses of one tenant share one store read.
func TestCacheLoadsOncePerTenant(t *testing.T) {
	const n = 8
	g := newGatedStore()
	seeded(t, g.MemoryStore, tenantA, Document{Groups: groups("ops", "operator", "admins", "admin")})
	clk := &clock{now: time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)}
	c := NewCache(g, "", CacheTTL, clk.Now)
	g.arm()
	var started, done sync.WaitGroup
	roles := make(chan string, n)
	for range n {
		started.Add(1)
		done.Add(1)
		go func() {
			defer done.Done()
			started.Done()
			role, _, _ := c.Resolve(context.Background(), tenantA, []string{"ops"})
			roles <- role
		}()
	}
	started.Wait()
	select {
	case <-g.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("no load reached the store")
	}
	deadline := time.After(200 * time.Millisecond) // time for every miss to reach the cache; extra loads arrive at once
	for waiting := true; waiting && g.callCount() < n; {
		select {
		case <-deadline:
			waiting = false
		case <-time.After(5 * time.Millisecond):
		}
	}
	g.mu.Lock()
	g.armed = false
	g.mu.Unlock()
	close(g.release)
	done.Wait()
	close(roles)
	for role := range roles {
		if role != "operator" {
			t.Fatalf("a waiting miss resolved %q", role)
		}
	}
	if calls := g.callCount(); calls != 1 {
		t.Fatalf("%d store reads for %d concurrent misses, want 1", calls, n)
	}
}

// TestCacheLeaderCancelDoesNotFailWaiters: the request that started a shared load ends while the load is running;
// the load goes on, and a waiting request with a live context resolves from it (one store read in all).
func TestCacheLeaderCancelDoesNotFailWaiters(t *testing.T) {
	g := newGatedStore()
	seeded(t, g.MemoryStore, tenantA, Document{Groups: groups("ops", "operator", "admins", "admin")})
	clk := &clock{now: time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)}
	c := NewCache(g, "", CacheTTL, clk.Now)
	g.arm()
	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	defer cancelLeader()
	type answer struct {
		role string
		err  error
	}
	leader, waiter := make(chan answer, 1), make(chan answer, 1)
	go func() {
		role, _, err := c.Resolve(leaderCtx, tenantA, []string{"ops"})
		leader <- answer{role, err}
	}()
	select {
	case <-g.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the load never reached the store")
	}
	go func() {
		role, _, err := c.Resolve(context.Background(), tenantA, []string{"ops"})
		waiter <- answer{role, err}
	}()
	time.Sleep(20 * time.Millisecond) // let the waiter join the load
	cancelLeader()
	time.Sleep(20 * time.Millisecond) // a load tied to the leader would fail now
	g.mu.Lock()
	g.armed = false
	g.mu.Unlock()
	close(g.release)
	select {
	case got := <-waiter:
		if got.err != nil || got.role != "operator" {
			t.Fatalf("the waiter got %q %v after the leader's request ended, want operator", got.role, got.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the waiter never answered")
	}
	select {
	case <-leader:
	case <-time.After(10 * time.Second):
		t.Fatal("the leader never answered")
	}
	if calls := g.callCount(); calls != 1 {
		t.Fatalf("%d store reads, want 1 (the load was restarted)", calls)
	}
}
