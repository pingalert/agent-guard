package toolgw

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/delegation"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

var p6Clock = time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)

func fixedNow() time.Time { return p6Clock }

const (
	grantP6    = "01999999-0000-7000-8000-00000000d601"
	upstreamP6 = "01999999-0000-7000-8000-00000000c600"
)

// memPeerCalls is an in-memory PeerCallResolver that, like RLS, only sees the tenant bound
// to ctx: PeerCalls, Delegations and the agent registry (id -> live).
type memPeerCalls struct {
	mu      sync.Mutex
	rows    map[string]PeerCallRecord   // tenant/id
	grants  map[string]DelegationRecord // tenant/id
	agents  map[string]bool             // tenant/id -> live
	lookups atomic.Int64
	err     error
}

// newMemPeerCalls seeds tenant A: agents A, B, C live, Alice's grant to A (the source) and
// the prod-write PeerCall A->B resting on it.
func newMemPeerCalls() *memPeerCalls {
	m := &memPeerCalls{}
	for _, a := range []string{agentAP6, agentBP6, agentCP6} {
		m.agent(tenantA, a, true)
	}
	m.grant(tenantA, grantP6, DelegationRecord{State: "active", NotBefore: p6Clock.Add(-time.Hour), ExpiresAt: p6Clock.Add(24 * time.Hour)})
	m.put(tenantA, goodPeerRecord("prod-write"))
	return m
}

func (m *memPeerCalls) put(tenant string, r PeerCallRecord) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rows == nil {
		m.rows = map[string]PeerCallRecord{}
	}
	m.rows[tenant+"/"+r.ID] = r
}

func (m *memPeerCalls) grant(tenant, id string, d DelegationRecord) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.grants == nil {
		m.grants = map[string]DelegationRecord{}
	}
	m.grants[tenant+"/"+id] = d
}

func (m *memPeerCalls) agent(tenant, id string, live bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.agents == nil {
		m.agents = map[string]bool{}
	}
	m.agents[tenant+"/"+id] = live
}

func (m *memPeerCalls) scope(ctx context.Context) (string, error) {
	m.lookups.Add(1)
	if m.err != nil {
		return "", m.err
	}
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return "", errors.New("unbound")
	}
	return scope.TenantID, nil
}

func (m *memPeerCalls) PeerCall(ctx context.Context, id string) (PeerCallRecord, bool, error) {
	tenant, err := m.scope(ctx)
	if err != nil {
		return PeerCallRecord{}, false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r, found := m.rows[tenant+"/"+id]
	return r, found, nil
}

func (m *memPeerCalls) Delegation(ctx context.Context, id string) (DelegationRecord, bool, error) {
	tenant, err := m.scope(ctx)
	if err != nil {
		return DelegationRecord{}, false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	d, found := m.grants[tenant+"/"+id]
	return d, found, nil
}

func (m *memPeerCalls) Agent(ctx context.Context, id string) (bool, bool, error) {
	tenant, err := m.scope(ctx)
	if err != nil {
		return false, false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	live, found := m.agents[tenant+"/"+id]
	return found, found && live, nil
}

func goodPeerRecord(tier string) PeerCallRecord {
	return PeerCallRecord{ID: peerIDP6, CallerAgentID: agentAP6, CalleeAgentID: agentBP6, RootPrincipalID: aliceP, Capability: "github.pr.merge",
		Environment: "prod-saas", TrustTier: tier, ChainDepth: 2, State: "active", ExpiresAt: p6Clock.Add(time.Hour),
		SourceKind: "delegation", SourceID: grantP6}
}

func goodPeer() Peer {
	return Peer{Caller: agentAP6, Callee: agentBP6, Root: aliceP, Links: []string{agentAP6}, TrustTier: PeerTierProdWrite, Capability: "github.pr.merge",
		Environment: "prod-saas", ChainDepth: 2, PeerCallID: peerIDP6}
}

func tenantCtx(t *testing.T, tenant string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

func peerDenyReason(err error) string {
	if err == nil {
		return ""
	}
	var d *DeniedError
	if errors.As(err, &d) {
		return "403:" + d.Reason
	}
	var p *PreconditionError
	if errors.As(err, &p) {
		return "412:" + p.Reason
	}
	if errors.Is(err, ErrDependency) {
		return "503"
	}
	return "other:" + err.Error()
}

// TestPeerCallRegisterUsesP6Hooks: InstallPeerCallGuard registers the Postgres-backed shared
// guard through the P6 registrar (never a P3/P4 registrar), refuses a nil database, and the
// registered guard is what the gateway runs for an agent hop when agp.a2a is on.
func TestPeerCallRegisterUsesP6Hooks(t *testing.T) {
	resetP6Hooks()
	t.Cleanup(resetP6Hooks)
	if err := InstallPeerCallGuard(nil); !errors.Is(err, errNilHook) {
		t.Fatalf("nil db = %v", err)
	}
	if _, ok := currentP6().guard.(denyClosedPeerCall); !ok {
		t.Fatalf("default guard = %T", currentP6().guard)
	}
	db, err := sql.Open("postgres", "postgres://invalid.invalid/none?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = InstallPeerCallGuard(db); err != nil {
		t.Fatal(err)
	}
	guard, ok := currentP6().guard.(SharedPeerCallGuard)
	if !ok {
		t.Fatalf("installed guard = %T", currentP6().guard)
	}
	if pg, ok := guard.Resolver.(PostgresPeerCalls); !ok || pg.DB != db || guard.Now == nil {
		t.Fatalf("installed resolver = %#v", guard.Resolver)
	}
	// The P3 and P4 registries are untouched by the P6 install.
	if _, ok := currentP4().delegation.(denyClosedDelegation); !ok {
		t.Fatalf("P4 delegation hook changed: %T", currentP4().delegation)
	}

	// End to end through the gateway: the shared guard, fed by an in-memory resolver, denies
	// a peer call with no PeerCall row and allows the prod-write grant.
	h := newP6Harness(t, trustedAgent(tenantA, agentBP6), true)
	resolver := newMemPeerCalls()
	resolver.mu.Lock()
	delete(resolver.rows, tenantA+"/"+peerIDP6)
	resolver.mu.Unlock()
	if err = RegisterPeerCallGuard(SharedPeerCallGuard{Resolver: resolver, Now: fixedNow}); err != nil {
		t.Fatal(err)
	}
	call := func(key string) int {
		return post(t, h.gw, invocation(peerEnvelope(agentBP6, "github.pr.merge", "prod-saas", key, peerIDP6, aliceP, agentAP6), 1, mergeArgs, false)).Code
	}
	if code := call("reg-unknown"); code != 403 || h.sideEffects() != 0 {
		t.Fatalf("unknown peer call = %d effects=%d", code, h.sideEffects())
	}
	resolver.put(tenantA, goodPeerRecord("prod-write"))
	if code := call("reg-granted"); code != 200 || h.sideEffects() != 2 {
		t.Fatalf("granted peer call = %d effects=%d", code, h.sideEffects())
	}
}

// TestSharedPeerCallGuardFailsClosed: every hop the guard cannot prove is denied before any
// side effect, with a fixed audited reason: depth over the cap (412, before any lookup),
// missing or malformed identity, a root that is a registered agent, a link that is not a
// live registered agent, a missing or malformed PeerCall id, an unknown or other tenant's
// PeerCall, any field mismatch, a revoked or expired PeerCall, an unknown stored tier, a tier
// below what the call requires, and a source chain (Delegation, its parents, upstream
// PeerCalls) that is revoked, expired, not yet valid or missing. Lookup failures and an
// unbound tenant are 503. A direct hop (depth 1) needs only the registry checks.
func TestSharedPeerCallGuardFailsClosed(t *testing.T) {
	resolver := newMemPeerCalls()
	guard := SharedPeerCallGuard{Resolver: resolver, Now: fixedNow}
	ctx := tenantCtx(t, tenantA)
	env := &platformv1.ActionEnvelopeV1{}
	if err := guard.Allow(ctx, env, goodPeer()); err != nil {
		t.Fatalf("granted = %v", err)
	}
	peer := func(fn func(*Peer)) Peer {
		p := goodPeer()
		p.Links = append([]string(nil), p.Links...)
		fn(&p)
		return p
	}
	before := resolver.lookups.Load()
	if got := peerDenyReason(guard.Allow(ctx, env, peer(func(p *Peer) { p.ChainDepth = 4 }))); got != "412:a2a_depth_exceeded" {
		t.Fatalf("depth 4 = %s", got)
	}
	if resolver.lookups.Load() != before {
		t.Fatal("depth 4 reached the resolver")
	}
	direct := Peer{Callee: agentAP6, Root: aliceP, Links: []string{}, TrustTier: PeerTierProdWrite, Capability: "github.pr.merge", Environment: "prod-saas", ChainDepth: 1}
	const unregistered = "01999999-0000-7000-8000-0000000000e0"
	for name, tc := range map[string]struct {
		peer Peer
		want string
	}{
		"direct hop":            {direct, ""},
		"direct root is agent":  {func() Peer { p := direct; p.Root = agentCP6; return p }(), "403:a2a_peer_invalid"},
		"depth 0":               {peer(func(p *Peer) { p.ChainDepth = 0; p.Links = nil }), "403:a2a_peer_invalid"},
		"links/depth disagree":  {peer(func(p *Peer) { p.ChainDepth = 3 }), "403:a2a_peer_invalid"},
		"bad link":              {peer(func(p *Peer) { p.Links = []string{"agent-a"}; p.Caller = "agent-a" }), "403:a2a_peer_invalid"},
		"bad callee":            {peer(func(p *Peer) { p.Callee = "" }), "403:a2a_peer_invalid"},
		"bad root":              {peer(func(p *Peer) { p.Root = "01999999-0000-4000-8000-0000000000a0" }), "403:a2a_peer_invalid"},
		"self call":             {peer(func(p *Peer) { p.Links = []string{agentBP6}; p.Caller = agentBP6 }), "403:a2a_peer_invalid"},
		"caller not last link":  {peer(func(p *Peer) { p.Caller = agentCP6 }), "403:a2a_peer_invalid"},
		"unknown required":      {peer(func(p *Peer) { p.TrustTier = "root" }), "403:a2a_peer_invalid"},
		"root is an agent":      {peer(func(p *Peer) { p.Root = agentCP6 }), "403:a2a_peer_invalid"},
		"link not in registry":  {peer(func(p *Peer) { p.Links = []string{unregistered}; p.Caller = unregistered }), "403:a2a_peer_invalid"},
		"missing peer call":     {peer(func(p *Peer) { p.PeerCallID = "" }), "403:a2a_peer_call_missing"},
		"malformed id":          {peer(func(p *Peer) { p.PeerCallID = "../../etc" }), "403:a2a_peer_call_missing"},
		"unknown id":            {peer(func(p *Peer) { p.PeerCallID = "01999999-0000-7000-8000-00000000c6ff" }), "403:a2a_peer_unknown"},
		"caller mismatch":       {peer(func(p *Peer) { p.Links = []string{agentCP6}; p.Caller = agentCP6 }), "403:a2a_peer_mismatch"},
		"callee mismatch":       {peer(func(p *Peer) { p.Callee = agentCP6 }), "403:a2a_peer_mismatch"},
		"root mismatch":         {peer(func(p *Peer) { p.Root = sponsorP }), "403:a2a_peer_mismatch"},
		"capability":            {peer(func(p *Peer) { p.Capability = "dataset.write" }), "403:a2a_peer_mismatch"},
		"environment":           {peer(func(p *Peer) { p.Environment = "dedicated" }), "403:a2a_peer_mismatch"},
		"granted dry run is ok": {peer(func(p *Peer) { p.TrustTier = PeerTierInternal; p.DryRun = true }), ""},
	} {
		if got := peerDenyReason(guard.Allow(ctx, env, tc.peer)); got != tc.want {
			t.Fatalf("%s = %q, want %q", name, got, tc.want)
		}
	}
	// A deleted (not live) caller agent is not a live link.
	resolver.agent(tenantA, agentAP6, false)
	if got := peerDenyReason(guard.Allow(ctx, env, goodPeer())); got != "403:a2a_peer_invalid" {
		t.Fatalf("deleted caller = %s", got)
	}
	resolver.agent(tenantA, agentAP6, true)
	if got := peerDenyReason(guard.Allow(ctx, nil, goodPeer())); got != "403:a2a_peer_invalid" {
		t.Fatalf("nil envelope = %s", got)
	}
	// Another tenant: its registry does not know the links (RLS) — denied, never allowed.
	if got := peerDenyReason(guard.Allow(tenantCtx(t, tenantB), env, goodPeer())); got != "403:a2a_peer_invalid" {
		t.Fatalf("cross-tenant = %s", got)
	}
	resolver.agent(tenantB, agentAP6, true)
	if got := peerDenyReason(guard.Allow(tenantCtx(t, tenantB), env, goodPeer())); got != "403:a2a_peer_unknown" {
		t.Fatalf("cross-tenant PeerCall = %s", got)
	}
	// Stored PeerCall state.
	for name, tc := range map[string]struct {
		mutate func(*PeerCallRecord)
		want   string
	}{
		"revoked":         {func(r *PeerCallRecord) { r.State = "revoked" }, "403:a2a_peer_call_inactive"},
		"unknown state":   {func(r *PeerCallRecord) { r.State = "paused" }, "403:a2a_peer_call_inactive"},
		"expired":         {func(r *PeerCallRecord) { r.ExpiresAt = p6Clock }, "403:a2a_peer_call_inactive"},
		"internal tier":   {func(r *PeerCallRecord) { r.TrustTier = "internal" }, "403:a2a_trust_tier"},
		"untrusted tier":  {func(r *PeerCallRecord) { r.TrustTier = "untrusted" }, "403:a2a_trust_tier"},
		"unparsable tier": {func(r *PeerCallRecord) { r.TrustTier = "PROD-WRITE" }, "403:a2a_trust_tier"},
		"stored depth 4":  {func(r *PeerCallRecord) { r.ChainDepth = 4 }, "403:a2a_peer_mismatch"},
		"unknown source":  {func(r *PeerCallRecord) { r.SourceKind = "grant" }, "403:a2a_source_inactive"},
		"missing source":  {func(r *PeerCallRecord) { r.SourceID = "01999999-0000-7000-8000-00000000d6ff" }, "403:a2a_source_inactive"},
		"malformed src":   {func(r *PeerCallRecord) { r.SourceID = "" }, "403:a2a_source_inactive"},
	} {
		r := goodPeerRecord("prod-write")
		tc.mutate(&r)
		resolver.put(tenantA, r)
		if got := peerDenyReason(guard.Allow(ctx, env, goodPeer())); got != tc.want {
			t.Fatalf("%s = %s, want %s", name, got, tc.want)
		}
	}
	resolver.put(tenantA, goodPeerRecord("prod-write"))

	// M1: the source Delegation (and its parents) is re-read on every call.
	live := DelegationRecord{State: "active", NotBefore: p6Clock.Add(-time.Hour), ExpiresAt: p6Clock.Add(24 * time.Hour)}
	for name, d := range map[string]DelegationRecord{
		"source revoked":       {State: "revoked", NotBefore: live.NotBefore, ExpiresAt: live.ExpiresAt},
		"source expired":       {State: "active", NotBefore: live.NotBefore, ExpiresAt: p6Clock},
		"source not yet valid": {State: "active", NotBefore: p6Clock.Add(time.Minute), ExpiresAt: live.ExpiresAt},
		"parent missing":       {State: "active", NotBefore: live.NotBefore, ExpiresAt: live.ExpiresAt, ParentID: "01999999-0000-7000-8000-00000000d6fe"},
	} {
		resolver.grant(tenantA, grantP6, d)
		if got := peerDenyReason(guard.Allow(ctx, env, goodPeer())); got != "403:a2a_source_inactive" {
			t.Fatalf("%s = %s", name, got)
		}
	}
	const parent = "01999999-0000-7000-8000-00000000d600"
	resolver.grant(tenantA, grantP6, DelegationRecord{State: "active", NotBefore: live.NotBefore, ExpiresAt: live.ExpiresAt, ParentID: parent})
	resolver.grant(tenantA, parent, live)
	if err := guard.Allow(ctx, env, goodPeer()); err != nil {
		t.Fatalf("live parent chain = %v", err)
	}
	resolver.grant(tenantA, parent, DelegationRecord{State: "revoked", NotBefore: live.NotBefore, ExpiresAt: live.ExpiresAt})
	if got := peerDenyReason(guard.Allow(ctx, env, goodPeer())); got != "403:a2a_source_inactive" {
		t.Fatalf("revoked parent delegation = %s", got)
	}
	resolver.grant(tenantA, grantP6, live)

	// M1: an upstream PeerCall source (X->A) is re-read too: revoking it denies A->B.
	upstream := PeerCallRecord{ID: upstreamP6, CallerAgentID: agentCP6, CalleeAgentID: agentAP6, RootPrincipalID: aliceP, Capability: "github.pr.merge",
		Environment: "prod-saas", TrustTier: "prod-write", ChainDepth: 2, State: "active", ExpiresAt: p6Clock.Add(time.Hour), SourceKind: "delegation", SourceID: grantP6}
	resolver.put(tenantA, upstream)
	derived := goodPeerRecord("prod-write")
	derived.SourceKind, derived.SourceID = "peer_call", upstreamP6
	resolver.put(tenantA, derived)
	if err := guard.Allow(ctx, env, goodPeer()); err != nil {
		t.Fatalf("live upstream PeerCall = %v", err)
	}
	upstream.State = "revoked"
	resolver.put(tenantA, upstream)
	if got := peerDenyReason(guard.Allow(ctx, env, goodPeer())); got != "403:a2a_source_inactive" {
		t.Fatalf("revoked upstream PeerCall = %s", got)
	}
	upstream.State, upstream.ExpiresAt = "active", p6Clock
	resolver.put(tenantA, upstream)
	if got := peerDenyReason(guard.Allow(ctx, env, goodPeer())); got != "403:a2a_source_inactive" {
		t.Fatalf("expired upstream PeerCall = %s", got)
	}
	// A source cycle cannot loop forever.
	loop := goodPeerRecord("prod-write")
	loop.SourceKind, loop.SourceID = "peer_call", peerIDP6
	resolver.put(tenantA, loop)
	if got := peerDenyReason(guard.Allow(ctx, env, goodPeer())); got != "403:a2a_source_inactive" {
		t.Fatalf("source cycle = %s", got)
	}
	resolver.put(tenantA, goodPeerRecord("prod-write"))

	resolver.err = errors.New("db down")
	if got := peerDenyReason(guard.Allow(ctx, env, goodPeer())); got != "503" {
		t.Fatalf("lookup error = %s", got)
	}
	if got := peerDenyReason(guard.Allow(ctx, env, direct)); got != "503" {
		t.Fatalf("registry error on direct hop = %s", got)
	}
	resolver.err = nil
	if got := peerDenyReason(guard.Allow(context.Background(), env, goodPeer())); got != "503" {
		t.Fatalf("unbound tenant = %s", got)
	}
	if got := peerDenyReason((SharedPeerCallGuard{}).Allow(ctx, env, goodPeer())); got != "503" {
		t.Fatalf("unconfigured guard = %s", got)
	}
	// Postgres resolver without a database or tenant is unavailable, never "not found".
	if _, _, err := (PostgresPeerCalls{}).PeerCall(ctx, peerIDP6); err == nil {
		t.Fatal("nil db resolver succeeded")
	}
	if _, _, err := (PostgresPeerCalls{}).Agent(ctx, agentAP6); err == nil {
		t.Fatal("nil db registry succeeded")
	}
	if _, _, err := (PostgresPeerCalls{}).Delegation(ctx, grantP6); err == nil {
		t.Fatal("nil db delegation succeeded")
	}
	// The required tier table: a prod write needs prod-write; a prod dry run or a non-prod
	// write needs internal; a non-prod dry run is open to untrusted; unknown envs are prod.
	for _, tc := range []struct {
		env    string
		dryRun bool
		want   string
	}{
		{"prod-saas", false, PeerTierProdWrite}, {"airgap", false, PeerTierProdWrite}, {"prod-saas", true, PeerTierInternal},
		{"staging", false, PeerTierInternal}, {"staging", true, PeerTierUntrusted}, {"mars", true, PeerTierProdWrite},
	} {
		if got := requiredPeerTier(tc.env, tc.dryRun); got != tc.want {
			t.Fatalf("requiredPeerTier(%s,%t) = %s", tc.env, tc.dryRun, got)
		}
	}
}

// TestPeerCallGuardDeniesSuspended: a PeerCall a kill suspended is denied
// a2a_peer_call_suspended, before the expiry check, and a hop resting on a suspended upstream
// PeerCall a2a_source_suspended. Revoked rows keep the inactive reasons, and the hop is allowed
// again once both rows are active.
func TestPeerCallGuardDeniesSuspended(t *testing.T) {
	resolver := newMemPeerCalls()
	guard := SharedPeerCallGuard{Resolver: resolver, Now: fixedNow}
	ctx := tenantCtx(t, tenantA)
	env := &platformv1.ActionEnvelopeV1{}
	for name, tc := range map[string]struct {
		mutate func(*PeerCallRecord)
		want   string
	}{
		"suspended":         {func(r *PeerCallRecord) { r.State = "suspended" }, "403:a2a_peer_call_suspended"},
		"suspended expired": {func(r *PeerCallRecord) { r.State, r.ExpiresAt = "suspended", p6Clock }, "403:a2a_peer_call_suspended"},
		"revoked":           {func(r *PeerCallRecord) { r.State = "revoked" }, "403:a2a_peer_call_inactive"},
	} {
		r := goodPeerRecord("prod-write")
		tc.mutate(&r)
		resolver.put(tenantA, r)
		if got := peerDenyReason(guard.Allow(ctx, env, goodPeer())); got != tc.want {
			t.Fatalf("%s = %q, want %q", name, got, tc.want)
		}
	}
	// A derived hop A->B resting on the upstream PeerCall X->A.
	upstream := PeerCallRecord{ID: upstreamP6, CallerAgentID: agentCP6, CalleeAgentID: agentAP6, RootPrincipalID: aliceP, Capability: "github.pr.merge",
		Environment: "prod-saas", TrustTier: "prod-write", ChainDepth: 2, State: "active", ExpiresAt: p6Clock.Add(time.Hour), SourceKind: "delegation", SourceID: grantP6}
	derived := goodPeerRecord("prod-write")
	derived.SourceKind, derived.SourceID = "peer_call", upstreamP6
	resolver.put(tenantA, derived)
	for _, tc := range []struct {
		state, want string
	}{
		{"suspended", "403:a2a_source_suspended"},
		{"revoked", "403:a2a_source_inactive"},
		{"active", ""},
	} {
		upstream.State = tc.state
		resolver.put(tenantA, upstream)
		if got := peerDenyReason(guard.Allow(ctx, env, goodPeer())); got != tc.want {
			t.Fatalf("upstream %s = %q, want %q", tc.state, got, tc.want)
		}
	}
	resolver.put(tenantA, goodPeerRecord("prod-write"))
	if err := guard.Allow(ctx, env, goodPeer()); err != nil {
		t.Fatalf("active again = %v", err)
	}
}

// ----: chain_diagnostics ---------------------------------------------------------------------------------

// guardChainCase is one Allow of the shared guard: setup mutates a fresh resolver, peer is the hop, want the list the
// guard records (nil: none) and reason its answer.
type guardChainCase struct {
	name   string
	setup  func(*memPeerCalls)
	peer   Peer
	want   []decisionlog.ChainLink
	reason string
}

// chainLinks numbers links as the guard does.
func chainLinks(links ...decisionlog.ChainLink) []decisionlog.ChainLink {
	for i := range links {
		links[i].Position = i
	}
	return links
}

func lk(kind, id, result string) decisionlog.ChainLink {
	return decisionlog.ChainLink{Kind: kind, ID: id, Result: result}
}

// granted is the head of every list past the named PeerCall: Alice, Agent-A and the PeerCall, all ok.
func granted(rest ...decisionlog.ChainLink) []decisionlog.ChainLink {
	return chainLinks(append([]decisionlog.ChainLink{lk("root", aliceP, "ok"), lk("agent", agentAP6, "ok"), lk("peer_call", peerIDP6, "ok")}, rest...)...)
}

func withRecord(fn func(*PeerCallRecord)) func(*memPeerCalls) {
	return func(m *memPeerCalls) {
		r := goodPeerRecord("prod-write")
		fn(&r)
		m.put(tenantA, r)
	}
}

func withGrant(d DelegationRecord) func(*memPeerCalls) {
	return func(m *memPeerCalls) { m.grant(tenantA, grantP6, d) }
}

// guardChainCases are every 403 path of the guard from the root check on (with the boundaries of spec F12), and
// every path that must record nothing.
func guardChainCases() []guardChainCase {
	peer := func(fn func(*Peer)) Peer {
		p := goodPeer()
		p.Links = append([]string(nil), p.Links...)
		fn(&p)
		return p
	}
	const (
		unregistered = "01999999-0000-7000-8000-0000000000e0"
		unknownPeer  = "01999999-0000-7000-8000-00000000c6ff"
		missingGrant = "01999999-0000-7000-8000-00000000d6ff"
		parent       = "01999999-0000-7000-8000-00000000d600"
		missingPar   = "01999999-0000-7000-8000-00000000d6fe"
	)
	live := DelegationRecord{State: "active", NotBefore: p6Clock.Add(-time.Hour), ExpiresAt: p6Clock.Add(24 * time.Hour)}
	direct := Peer{Callee: agentAP6, Root: aliceP, Links: []string{}, TrustTier: PeerTierProdWrite, Capability: "github.pr.merge", Environment: "prod-saas", ChainDepth: 1}
	upstream := PeerCallRecord{ID: upstreamP6, CallerAgentID: agentCP6, CalleeAgentID: agentAP6, RootPrincipalID: aliceP, Capability: "github.pr.merge",
		Environment: "prod-saas", TrustTier: "prod-write", ChainDepth: 2, State: "active", ExpiresAt: p6Clock.Add(time.Hour), SourceKind: "delegation", SourceID: grantP6}
	onUpstream := func(fn func(*PeerCallRecord)) func(*memPeerCalls) {
		return func(m *memPeerCalls) {
			u := upstream
			fn(&u)
			m.put(tenantA, u)
			derived := goodPeerRecord("prod-write")
			derived.SourceKind, derived.SourceID = "peer_call", upstreamP6
			m.put(tenantA, derived)
		}
	}
	// A depth-3 hop C -> A -> B whose PeerCall rests on itself: the walk passes its bound.
	deep := Peer{Caller: agentAP6, Callee: agentBP6, Root: aliceP, Links: []string{agentCP6, agentAP6}, TrustTier: PeerTierProdWrite, Capability: "github.pr.merge",
		Environment: "prod-saas", ChainDepth: 3, PeerCallID: peerIDP6}
	loop := func(depth int) func(*memPeerCalls) {
		return withRecord(func(r *PeerCallRecord) { r.ChainDepth, r.SourceKind, r.SourceID = depth, "peer_call", peerIDP6 })
	}
	walk := func(head ...decisionlog.ChainLink) []decisionlog.ChainLink {
		links := append([]decisionlog.ChainLink(nil), head...)
		for i := 0; i <= 2*delegation.MaxChainDepth; i++ {
			links = append(links, lk("peer_call", peerIDP6, "ok"))
		}
		return chainLinks(append(links, lk("peer_call", peerIDP6, "invalid"))...)
	}
	mismatch := func(field string) []decisionlog.ChainLink {
		l := lk("peer_call", peerIDP6, "mismatch")
		l.Field = field
		return chainLinks(lk("root", aliceP, "ok"), lk("agent", agentAP6, "ok"), l)
	}
	tier := func(have, need string) []decisionlog.ChainLink {
		l := lk("peer_call", peerIDP6, "tier")
		l.HaveTier, l.NeedTier = have, need
		return chainLinks(lk("root", aliceP, "ok"), lk("agent", agentAP6, "ok"), l)
	}
	named := func(id, result string) []decisionlog.ChainLink {
		return chainLinks(lk("root", aliceP, "ok"), lk("agent", agentAP6, "ok"), lk("peer_call", id, result))
	}
	return []guardChainCase{
		// Root and agent links.
		{"root is an agent", nil, peer(func(p *Peer) { p.Root = agentCP6 }), chainLinks(lk("root", agentCP6, "is_agent")), "403:a2a_peer_invalid"},
		{"direct root is an agent", nil, func() Peer { p := direct; p.Root = agentCP6; return p }(), chainLinks(lk("root", agentCP6, "is_agent")), "403:a2a_peer_invalid"},
		{"link not live", func(m *memPeerCalls) { m.agent(tenantA, agentAP6, false) }, goodPeer(),
			chainLinks(lk("root", aliceP, "ok"), lk("agent", agentAP6, "not_live")), "403:a2a_peer_invalid"},
		{"link not in registry", nil, peer(func(p *Peer) { p.Links = []string{unregistered}; p.Caller = unregistered }),
			chainLinks(lk("root", aliceP, "ok"), lk("agent", unregistered, "not_live")), "403:a2a_peer_invalid"},
		{"second link not live", func(m *memPeerCalls) { m.agent(tenantA, agentAP6, false) }, deep,
			chainLinks(lk("root", aliceP, "ok"), lk("agent", agentCP6, "ok"), lk("agent", agentAP6, "not_live")), "403:a2a_peer_invalid"},
		// The named PeerCall.
		{"missing peer call", nil, peer(func(p *Peer) { p.PeerCallID = "" }), named("", "missing"), "403:a2a_peer_call_missing"},
		{"malformed peer call", nil, peer(func(p *Peer) { p.PeerCallID = "../../etc" }), named("", "missing"), "403:a2a_peer_call_missing"},
		{"unknown peer call", nil, peer(func(p *Peer) { p.PeerCallID = unknownPeer }), named(unknownPeer, "unknown"), "403:a2a_peer_unknown"},
		{"caller mismatch", nil, peer(func(p *Peer) { p.Links = []string{agentCP6}; p.Caller = agentCP6 }),
			chainLinks(lk("root", aliceP, "ok"), lk("agent", agentCP6, "ok"), func() decisionlog.ChainLink {
				l := lk("peer_call", peerIDP6, "mismatch")
				l.Field = "caller_agent_id"
				return l
			}()), "403:a2a_peer_mismatch"},
		{"callee mismatch", nil, peer(func(p *Peer) { p.Callee = agentCP6 }), mismatch("callee_agent_id"), "403:a2a_peer_mismatch"},
		{"root mismatch", nil, peer(func(p *Peer) { p.Root = sponsorP }), chainLinks(lk("root", sponsorP, "ok"), lk("agent", agentAP6, "ok"), func() decisionlog.ChainLink {
			l := lk("peer_call", peerIDP6, "mismatch")
			l.Field = "root_principal_id"
			return l
		}()), "403:a2a_peer_mismatch"},
		{"capability mismatch", nil, peer(func(p *Peer) { p.Capability = "dataset.write" }), mismatch("capability"), "403:a2a_peer_mismatch"},
		{"environment mismatch", nil, peer(func(p *Peer) { p.Environment = "dedicated" }), mismatch("environment"), "403:a2a_peer_mismatch"},
		{"stored depth 4", withRecord(func(r *PeerCallRecord) { r.ChainDepth = 4 }), goodPeer(), mismatch("chain_depth"), "403:a2a_peer_mismatch"},
		{"the first differing field", nil, peer(func(p *Peer) { p.Capability, p.Environment = "dataset.write", "dedicated" }), mismatch("capability"), "403:a2a_peer_mismatch"},
		{"callee before depth", withRecord(func(r *PeerCallRecord) { r.ChainDepth = 4 }), peer(func(p *Peer) { p.Callee = agentCP6 }), mismatch("callee_agent_id"), "403:a2a_peer_mismatch"},
		{"suspended", withRecord(func(r *PeerCallRecord) { r.State = "suspended" }), goodPeer(), named(peerIDP6, "suspended"), "403:a2a_peer_call_suspended"},
		{"suspended and expired", withRecord(func(r *PeerCallRecord) { r.State, r.ExpiresAt = "suspended", p6Clock }), goodPeer(), named(peerIDP6, "suspended"), "403:a2a_peer_call_suspended"},
		{"revoked", withRecord(func(r *PeerCallRecord) { r.State = "revoked" }), goodPeer(), named(peerIDP6, "revoked"), "403:a2a_peer_call_inactive"},
		{"unknown state", withRecord(func(r *PeerCallRecord) { r.State = "paused" }), goodPeer(), named(peerIDP6, "revoked"), "403:a2a_peer_call_inactive"},
		{"expires now", withRecord(func(r *PeerCallRecord) { r.ExpiresAt = p6Clock }), goodPeer(), named(peerIDP6, "expired"), "403:a2a_peer_call_inactive"},
		{"internal tier", withRecord(func(r *PeerCallRecord) { r.TrustTier = "internal" }), goodPeer(), tier("internal", "prod-write"), "403:a2a_trust_tier"},
		{"untrusted tier", withRecord(func(r *PeerCallRecord) { r.TrustTier = "untrusted" }), goodPeer(), tier("untrusted", "prod-write"), "403:a2a_trust_tier"},
		{"unparsable tier", withRecord(func(r *PeerCallRecord) { r.TrustTier = "PROD-WRITE" }), goodPeer(), tier("", "prod-write"), "403:a2a_trust_tier"},
		{"internal for a staging write", withRecord(func(r *PeerCallRecord) { r.TrustTier, r.Environment = "untrusted", "staging" }),
			peer(func(p *Peer) { p.Environment, p.TrustTier = "staging", PeerTierInternal }), tier("untrusted", "internal"), "403:a2a_trust_tier"},
		// The sources.
		{"unknown source kind", withRecord(func(r *PeerCallRecord) { r.SourceKind = "grant" }), goodPeer(), granted(lk("source", grantP6, "invalid")), "403:a2a_source_inactive"},
		{"malformed source id", withRecord(func(r *PeerCallRecord) { r.SourceID = "" }), goodPeer(), granted(lk("delegation", "", "invalid")), "403:a2a_source_inactive"},
		{"malformed upstream id", withRecord(func(r *PeerCallRecord) { r.SourceKind, r.SourceID = "peer_call", "nope" }), goodPeer(), granted(lk("peer_call", "", "invalid")), "403:a2a_source_inactive"},
		{"malformed id of an unknown kind", withRecord(func(r *PeerCallRecord) { r.SourceKind, r.SourceID = "grant", "nope" }), goodPeer(), granted(lk("source", "", "invalid")), "403:a2a_source_inactive"},
		{"missing source", withRecord(func(r *PeerCallRecord) { r.SourceID = missingGrant }), goodPeer(), granted(lk("delegation", missingGrant, "unknown")), "403:a2a_source_inactive"},
		{"source revoked", withGrant(DelegationRecord{State: "revoked", NotBefore: live.NotBefore, ExpiresAt: live.ExpiresAt}), goodPeer(),
			granted(lk("delegation", grantP6, "revoked")), "403:a2a_source_inactive"},
		{"source expires now", withGrant(DelegationRecord{State: "active", NotBefore: live.NotBefore, ExpiresAt: p6Clock}), goodPeer(),
			granted(lk("delegation", grantP6, "expired")), "403:a2a_source_inactive"},
		{"source not yet valid", withGrant(DelegationRecord{State: "active", NotBefore: p6Clock.Add(time.Minute), ExpiresAt: live.ExpiresAt}), goodPeer(),
			granted(lk("delegation", grantP6, "not_yet_valid")), "403:a2a_source_inactive"},
		{"source valid one nanosecond from now", withGrant(DelegationRecord{State: "active", NotBefore: p6Clock.Add(time.Nanosecond), ExpiresAt: live.ExpiresAt}), goodPeer(),
			granted(lk("delegation", grantP6, "not_yet_valid")), "403:a2a_source_inactive"},
		{"parent missing", withGrant(DelegationRecord{State: "active", NotBefore: live.NotBefore, ExpiresAt: live.ExpiresAt, ParentID: missingPar}), goodPeer(),
			granted(lk("delegation", grantP6, "ok"), lk("delegation", missingPar, "unknown")), "403:a2a_source_inactive"},
		{"parent revoked", func(m *memPeerCalls) {
			m.grant(tenantA, grantP6, DelegationRecord{State: "active", NotBefore: live.NotBefore, ExpiresAt: live.ExpiresAt, ParentID: parent})
			m.grant(tenantA, parent, DelegationRecord{State: "revoked", NotBefore: live.NotBefore, ExpiresAt: live.ExpiresAt})
		}, goodPeer(), granted(lk("delegation", grantP6, "ok"), lk("delegation", parent, "revoked")), "403:a2a_source_inactive"},
		{"upstream revoked", onUpstream(func(u *PeerCallRecord) { u.State = "revoked" }), goodPeer(), granted(lk("peer_call", upstreamP6, "revoked")), "403:a2a_source_inactive"},
		{"upstream expires now", onUpstream(func(u *PeerCallRecord) { u.ExpiresAt = p6Clock }), goodPeer(), granted(lk("peer_call", upstreamP6, "expired")), "403:a2a_source_inactive"},
		{"upstream suspended", onUpstream(func(u *PeerCallRecord) { u.State = "suspended" }), goodPeer(), granted(lk("peer_call", upstreamP6, "suspended")), "403:a2a_source_suspended"},
		{"upstream unknown", func(m *memPeerCalls) {
			derived := goodPeerRecord("prod-write")
			derived.SourceKind, derived.SourceID = "peer_call", upstreamP6
			m.put(tenantA, derived)
		}, goodPeer(), granted(lk("peer_call", upstreamP6, "unknown")), "403:a2a_source_inactive"},
		{"upstream's delegation expired", func(m *memPeerCalls) {
			onUpstream(func(*PeerCallRecord) {})(m)
			m.grant(tenantA, grantP6, DelegationRecord{State: "active", NotBefore: live.NotBefore, ExpiresAt: p6Clock})
		}, goodPeer(), granted(lk("peer_call", upstreamP6, "ok"), lk("delegation", grantP6, "expired")), "403:a2a_source_inactive"},
		{"walk past its bound, depth 2", loop(2), goodPeer(), walk(lk("root", aliceP, "ok"), lk("agent", agentAP6, "ok"), lk("peer_call", peerIDP6, "ok")), "403:a2a_source_inactive"},
		{"walk past its bound, depth 3", loop(3), deep,
			walk(lk("root", aliceP, "ok"), lk("agent", agentCP6, "ok"), lk("agent", agentAP6, "ok"), lk("peer_call", peerIDP6, "ok")), "403:a2a_source_inactive"},
		// Nothing recorded: allows, the structural denies before any lookup, the 412, dependency errors.
		{"granted", nil, goodPeer(), nil, ""},
		{"peer call expires in a nanosecond", withRecord(func(r *PeerCallRecord) { r.ExpiresAt = p6Clock.Add(time.Nanosecond) }), goodPeer(), nil, ""},
		{"source expires in a nanosecond", withGrant(DelegationRecord{State: "active", NotBefore: live.NotBefore, ExpiresAt: p6Clock.Add(time.Nanosecond)}), goodPeer(), nil, ""},
		{"source valid from now", withGrant(DelegationRecord{State: "active", NotBefore: p6Clock, ExpiresAt: live.ExpiresAt}), goodPeer(), nil, ""},
		{"live parent chain", func(m *memPeerCalls) {
			m.grant(tenantA, grantP6, DelegationRecord{State: "active", NotBefore: live.NotBefore, ExpiresAt: live.ExpiresAt, ParentID: parent})
			m.grant(tenantA, parent, live)
		}, goodPeer(), nil, ""},
		{"live upstream", onUpstream(func(*PeerCallRecord) {}), goodPeer(), nil, ""},
		{"direct hop", nil, direct, nil, ""},
		{"depth 4", nil, peer(func(p *Peer) { p.ChainDepth = 4 }), nil, "412:a2a_depth_exceeded"},
		{"depth 0", nil, peer(func(p *Peer) { p.ChainDepth = 0; p.Links = nil }), nil, "403:a2a_peer_invalid"},
		{"links/depth disagree", nil, peer(func(p *Peer) { p.ChainDepth = 3 }), nil, "403:a2a_peer_invalid"},
		{"bad link", nil, peer(func(p *Peer) { p.Links = []string{"agent-a"}; p.Caller = "agent-a" }), nil, "403:a2a_peer_invalid"},
		{"duplicate link", nil, peer(func(p *Peer) { p.Links = []string{agentCP6, agentCP6}; p.ChainDepth = 3; p.Caller = agentCP6 }), nil, "403:a2a_peer_invalid"},
		{"bad callee", nil, peer(func(p *Peer) { p.Callee = "" }), nil, "403:a2a_peer_invalid"},
		{"bad root", nil, peer(func(p *Peer) { p.Root = "01999999-0000-4000-8000-0000000000a0" }), nil, "403:a2a_peer_invalid"},
		{"self call", nil, peer(func(p *Peer) { p.Links = []string{agentBP6}; p.Caller = agentBP6 }), nil, "403:a2a_peer_invalid"},
		{"caller not last link", nil, peer(func(p *Peer) { p.Caller = agentCP6 }), nil, "403:a2a_peer_invalid"},
		{"unknown required tier", nil, peer(func(p *Peer) { p.TrustTier = "root" }), nil, "403:a2a_peer_invalid"},
		{"lookup error", func(m *memPeerCalls) { m.err = errors.New("db down") }, goodPeer(), nil, "503"},
	}
}

// diagnose runs one Allow under a fresh decisionState and returns what it recorded and its answer.
func diagnose(t *testing.T, tc guardChainCase, envelope *platformv1.ActionEnvelopeV1) ([]decisionlog.ChainLink, string) {
	t.Helper()
	resolver := newMemPeerCalls()
	if tc.setup != nil {
		tc.setup(resolver)
	}
	ctx := withDecisionState(tenantCtx(t, tenantA), platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT)
	reason := peerDenyReason((SharedPeerCallGuard{Resolver: resolver, Now: fixedNow}).Allow(ctx, envelope, tc.peer))
	st := decisionStateFrom(ctx)
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.facts.ChainDiagnostics, reason
}

// TestPeerCallGuardChainDiagnostics (F12): every 403 the guard returns from the root check on records the exact
// list it examined (the 12-entry walk past the bound included, and the boundaries now == expires_at is expired, one
// nanosecond before is ok, now == not_before is ok); an allow, a structural deny before any lookup, the depth 412
// and a dependency error record none. The answers are the guard's own, unchanged.
func TestPeerCallGuardChainDiagnostics(t *testing.T) {
	env := &platformv1.ActionEnvelopeV1{}
	longest := 0
	for _, tc := range guardChainCases() {
		got, reason := diagnose(t, tc, env)
		if reason != tc.reason {
			t.Errorf("%s: answer %s, want %s", tc.name, reason, tc.reason)
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: recorded\n %+v\nwant\n %+v", tc.name, got, tc.want)
		}
		longest = max(longest, len(got))
	}
	if longest != 12 {
		t.Fatalf("the longest list is %d entries, want 12", longest)
	}
	// A nil envelope is a structural deny: nothing recorded.
	if got, reason := diagnose(t, guardChainCase{peer: goodPeer()}, nil); got != nil || reason != "403:a2a_peer_invalid" {
		t.Fatalf("nil envelope: %+v %s", got, reason)
	}
	// Outside a gateway call (no decisionState) the guard still answers and records nowhere.
	resolver := newMemPeerCalls()
	resolver.grant(tenantA, grantP6, DelegationRecord{State: "revoked", NotBefore: p6Clock.Add(-time.Hour), ExpiresAt: p6Clock.Add(time.Hour)})
	if got := peerDenyReason((SharedPeerCallGuard{Resolver: resolver, Now: fixedNow}).Allow(tenantCtx(t, tenantA), env, goodPeer())); got != "403:a2a_source_inactive" {
		t.Fatalf("no decision state = %s", got)
	}
}

// TestPeerCallGuardListsPassNormalize (F12b): every list the guard records is one the decision log accepts, so a
// 403 never turns into a 503 at the write.
func TestPeerCallGuardListsPassNormalize(t *testing.T) {
	env := &platformv1.ActionEnvelopeV1{}
	lists := 0
	for _, tc := range guardChainCases() {
		got, _ := diagnose(t, tc, env)
		if got == nil {
			continue
		}
		lists++
		if !decisionlog.ValidChainDiagnostics(got) {
			t.Errorf("%s: the decision log refuses the guard's list %+v", tc.name, got)
		}
	}
	if lists < 40 {
		t.Fatalf("only %d lists checked", lists)
	}
}

// TestPeerCallDenyCarriesDiagnosticsToTheRow (F13): through the gateway with the P6 guard, the denied row's facts
// carry the guard's list at stage peer_call, and the 403 body, at none, safe and full, has only its level's keys and
// no link id or field name.
func TestPeerCallDenyCarriesDiagnosticsToTheRow(t *testing.T) {
	closed := map[ExplainLevel][]string{
		ExplainNone: {"code", "decision_id", "details", "message", "request_id"},
		ExplainSafe: {"code", "decision_id", "details", "message", "reason_class", "reason_family", "request_id"},
		ExplainFull: {"code", "decision_id", "details", "message", "reason_class", "reason_code", "reason_family", "request_id"},
	}
	want := granted(lk("delegation", grantP6, "expired"))
	for _, level := range []ExplainLevel{ExplainNone, ExplainSafe, ExplainFull} {
		h, ids := explainedHarness(t, newP6Harness(t, trustedAgent(tenantA, agentBP6), true))
		h.gw.explain = func(string) ExplainLevel { return level }
		resolver := newMemPeerCalls()
		resolver.grant(tenantA, grantP6, DelegationRecord{State: "active", NotBefore: p6Clock.Add(-time.Hour), ExpiresAt: p6Clock})
		if err := RegisterPeerCallGuard(SharedPeerCallGuard{Resolver: resolver, Now: fixedNow}); err != nil {
			t.Fatal(err)
		}
		rec := post(t, h.gw, invocation(peerEnvelope(agentBP6, "github.pr.merge", "prod-saas", "row-"+string(level), peerIDP6, aliceP, agentAP6), 1, mergeArgs, false))
		assertErrorV1(t, rec, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		row := h.recorder.records[len(h.recorder.records)-1]
		if row.Decision.Stage != StagePeerCall || row.Reason != "a2a_source_inactive" || !reflect.DeepEqual(row.Decision.ChainDiagnostics, want) {
			t.Fatalf("%s: row stage %s reason %s list %+v", level, row.Decision.Stage, row.Reason, row.Decision.ChainDiagnostics)
		}
		body := bodyOf(t, rec)
		var keys []string
		for key := range body {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		if !slices.Equal(keys, closed[level]) || body["decision_id"] != ids.last() {
			t.Fatalf("%s: body keys %v, want %v: %s", level, keys, closed[level], rec.Body.String())
		}
		raw := rec.Body.String()
		for _, leak := range []string{aliceP, agentAP6, agentBP6, peerIDP6, grantP6, "chain_diagnostics", "position", "delegation", "expired",
			"caller_agent_id", "need_tier", "have_tier", "prod-write"} {
			if strings.Contains(raw, leak) {
				t.Fatalf("%s: the body carries %q: %s", level, leak, raw)
			}
		}
	}
	// A row that is not a peer_call row carries no list, even when one was recorded during the call.
	ctx := withDecisionState(context.Background(), platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT)
	recordChainDiagnostics(ctx, want)
	if facts := decisionFacts(atStage(ctx, StageKill), AuditRecord{Outcome: outcomeDenied, Reason: "kill_switch"}); facts.ChainDiagnostics != nil {
		t.Fatalf("a kill row carries %+v", facts.ChainDiagnostics)
	}
	if facts := decisionFacts(atStage(ctx, StagePeerCall), AuditRecord{Outcome: outcomeDenied, Reason: "a2a_source_inactive"}); !reflect.DeepEqual(facts.ChainDiagnostics, want) {
		t.Fatalf("a peer_call row carries %+v", facts.ChainDiagnostics)
	}
}
