package toolgw

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/policy"
)

// unit tests for the agp.a2a PeerCallGuard SPI (p6hooks.go, p6register.go,
// p6noop.go) and its single additive gateway.go insertion.

const (
	agentAP6 = "01999999-0000-7000-8000-0000000000f1"
	agentBP6 = "01999999-0000-7000-8000-0000000000f2"
	agentCP6 = "01999999-0000-7000-8000-0000000000f3"
	peerIDP6 = "01999999-0000-7000-8000-00000000c601"
)

// newP6Harness is the P4 harness with agp.identity on (agp.a2a requires it) and an
// allow-all delegation stub (so the P4 checks pass and only P6 decides), the P6 registry
// reset and agp.a2a set as given.
func newP6Harness(t testing.TB, trusted *policy.TrustedContext, a2aOn bool) *harness {
	t.Helper()
	h := newP4Harness(t, trusted, true)
	if err := RegisterDelegationChecker(&countingDelegation{decision: DelegationDecision{Depth: 2}}); err != nil {
		t.Fatal(err)
	}
	resetP6Hooks()
	t.Cleanup(resetP6Hooks)
	if err := RegisterA2APack(func(context.Context) bool { return a2aOn }); err != nil {
		t.Fatal(err)
	}
	return h
}

// peerEnvelope is agent callee acting through the chain (Alice first, the calling agent
// last), optionally naming the PeerCall that authorizes the hop.
func peerEnvelope(callee, capability, environment, key, peerCall string, chain ...string) map[string]any {
	env := delegatedEnvelope(callee, capability, environment, key, chain...)
	if peerCall != "" {
		env["labels"].(map[string]any)[PeerCallLabel] = peerCall
	}
	return env
}

type spyGuard struct {
	mu    sync.Mutex
	calls atomic.Int64
	peers []Peer
	err   error
}

func (s *spyGuard) Allow(_ context.Context, envelope *platformv1.ActionEnvelopeV1, peer Peer) error {
	s.calls.Add(1)
	s.mu.Lock()
	s.peers = append(s.peers, peer)
	s.mu.Unlock()
	if envelope == nil {
		return errors.New("nil envelope handed to guard")
	}
	return s.err
}

func (s *spyGuard) last() Peer {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.peers[len(s.peers)-1]
}

// TestPeerCallGuardNoopWhenPackOff: with agp.a2a off a registered PeerCallGuard never runs
// and the P3/P4 pipeline is unchanged (the peer call executes); with the pack on and no
// guard registered every peer call is deny-closed (503, no side effect); a registered guard
// receives the peer derived from the authenticated principal and the envelope chain and
// its 403/412 denies are audited before any side effect; a direct agent hop reaches the guard
// as depth 1 and a user call never does; nil registrations are refused; the p6noop default
// reads AGP_A2A_ENABLED.
func TestPeerCallGuardNoopWhenPackOff(t *testing.T) {
	spy := &spyGuard{err: errors.New("must not run")}
	off := newP6Harness(t, trustedAgent(tenantA, agentBP6), false)
	if err := RegisterPeerCallGuard(spy); err != nil {
		t.Fatal(err)
	}
	live := func(h *harness, key, peerCall string, dryRun bool) int {
		return post(t, h.gw, invocation(peerEnvelope(agentBP6, "github.pr.merge", "prod-saas", key, peerCall, aliceP, agentAP6), 1, mergeArgs, dryRun)).Code
	}
	if code := live(off, "p6-off-1", peerIDP6, false); code != 200 || spy.calls.Load() != 0 || off.sideEffects() != 2 {
		t.Fatalf("pack off: code=%d guard=%d effects=%d", code, spy.calls.Load(), off.sideEffects())
	}

	// Pack on, nothing registered: deny-closed before execute.
	on := newP6Harness(t, trustedAgent(tenantA, agentBP6), true)
	rec := post(t, on.gw, invocation(peerEnvelope(agentBP6, "github.pr.merge", "prod-saas", "p6-on-1", peerIDP6, aliceP, agentAP6), 1, mergeArgs, false))
	assertErrorV1(t, rec, 503, "ERROR_CODE_V1_UNAVAILABLE")
	if on.sideEffects() != 0 || slices.Contains(on.recorder.outcomes(), outcomeAllowed+":allowed") {
		t.Fatalf("deny-closed default reached execute: effects=%d %v", on.sideEffects(), on.recorder.outcomes())
	}

	// A registered guard sees the derived peer and allows.
	allow := &spyGuard{}
	if err := RegisterPeerCallGuard(allow); err != nil {
		t.Fatal(err)
	}
	if code := live(on, "p6-on-2", peerIDP6, false); code != 200 || allow.calls.Load() != 1 || on.sideEffects() != 2 {
		t.Fatalf("registered guard: code=%d calls=%d effects=%d", code, allow.calls.Load(), on.sideEffects())
	}
	got := allow.last()
	want := Peer{Caller: agentAP6, Callee: agentBP6, Root: aliceP, Links: []string{agentAP6}, TrustTier: PeerTierProdWrite, Capability: "github.pr.merge",
		Environment: "prod-saas", ChainDepth: 2, PeerCallID: peerIDP6, DryRun: false}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("peer = %+v, want %+v", got, want)
	}
	if code := live(on, "p6-on-dry", peerIDP6, true); code != 200 || allow.last().TrustTier != PeerTierInternal || !allow.last().DryRun {
		t.Fatalf("dry-run peer = %d %+v", code, allow.last())
	}
	effects := on.sideEffects()

	// Guard denies are audited and stop before execute: 403 and 412.
	allow.err = deny("a2a_trust_tier")
	assertErrorV1(t, post(t, on.gw, invocation(peerEnvelope(agentBP6, "github.pr.merge", "prod-saas", "p6-deny", peerIDP6, aliceP, agentAP6), 1, mergeArgs, false)),
		403, "ERROR_CODE_V1_PERMISSION_DENIED")
	allow.err = &PreconditionError{Reason: "a2a_depth_exceeded"}
	assertErrorV1(t, post(t, on.gw, invocation(peerEnvelope(agentBP6, "github.pr.merge", "prod-saas", "p6-depth", peerIDP6, aliceP, agentAP6), 1, mergeArgs, false)),
		412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	allow.err = errors.New("resolver down")
	assertErrorV1(t, post(t, on.gw, invocation(peerEnvelope(agentBP6, "github.pr.merge", "prod-saas", "p6-down", peerIDP6, aliceP, agentAP6), 1, mergeArgs, false)),
		503, "ERROR_CODE_V1_UNAVAILABLE")
	if on.sideEffects() != effects {
		t.Fatalf("guard deny reached execute: %d -> %d", effects, on.sideEffects())
	}
	outcomes := strings.Join(on.recorder.outcomes(), ",")
	if !strings.Contains(outcomes, "denied:a2a_trust_tier") || !strings.Contains(outcomes, "denied:a2a_depth_exceeded") {
		t.Fatalf("guard denies not audited: %s", outcomes)
	}

	// An agent acting directly for a human (one chain link) is a direct hop: the guard sees
	// it (to prove the root is not an agent) with no caller; a user principal never reaches it.
	allow.err = nil
	before := allow.calls.Load()
	direct := newP6Harness(t, trustedAgent(tenantA, agentAP6), true)
	if err := RegisterPeerCallGuard(allow); err != nil {
		t.Fatal(err)
	}
	if code := post(t, direct.gw, invocation(delegatedEnvelope(agentAP6, "github.pr.merge", "prod-saas", "p6-direct", aliceP), 1, mergeArgs, false)).Code; code != 200 || allow.calls.Load() != before+1 {
		t.Fatalf("direct agent call: %d guard=%d", code, allow.calls.Load()-before)
	}
	if got := allow.last(); got.ChainDepth != 1 || got.Caller != "" || len(got.Links) != 0 || got.Root != aliceP || got.Callee != agentAP6 {
		t.Fatalf("direct hop peer = %+v", got)
	}
	user := newP6Harness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), true)
	if err := RegisterPeerCallGuard(allow); err != nil {
		t.Fatal(err)
	}
	if code := post(t, user.gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false)).Code; code != 200 || allow.calls.Load() != before+1 {
		t.Fatalf("user call: %d guard=%d", code, allow.calls.Load()-before)
	}
	// A PeerCall label on a call that is not agent-to-agent is a mismatch, denied before the guard.
	allow.err = errors.New("must not run")
	rec = post(t, direct.gw, invocation(peerEnvelope(agentAP6, "github.pr.merge", "prod-saas", "p6-label-direct", peerIDP6, aliceP), 1, mergeArgs, false))
	assertErrorV1(t, rec, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if allow.calls.Load() != before+1 || !strings.Contains(strings.Join(direct.recorder.outcomes(), ","), "denied:a2a_peer_mismatch") {
		t.Fatalf("label on direct call: guard=%d %v", allow.calls.Load()-before, direct.recorder.outcomes())
	}

	for _, err := range []error{RegisterPeerCallGuard(nil), RegisterA2APack(nil)} {
		if !errors.Is(err, errNilHook) {
			t.Fatalf("nil registration = %v", err)
		}
	}

	// p6noop default (installed from init): the pack follows AGP_A2A_ENABLED and the guard is
	// deny-closed.
	t.Setenv("AGP_A2A_ENABLED", "true")
	resetP6Hooks()
	InstallP6Noop()
	if set := currentP6(); !set.pack(context.Background()) {
		t.Fatal("AGP_A2A_ENABLED=true not honored")
	} else if err := set.guard.Allow(context.Background(), &platformv1.ActionEnvelopeV1{}, Peer{}); !errors.Is(err, ErrPeerCallGuardNotConfigured) {
		t.Fatalf("default guard = %v", err)
	}
	t.Setenv("AGP_A2A_ENABLED", "yes")
	resetP6Hooks()
	InstallP6Noop()
	if currentP6().pack(context.Background()) {
		t.Fatal("non-true AGP_A2A_ENABLED enabled the pack")
	}
}

// TestPeerCallDepthFourDeniedBeforeExecute (named failure "Depth 4 that executes fails Depth
// policy"): with the P4 checker stubbed to allow (so the P4 depth cap does not decide) the
// shared P6 guard still refuses a depth-4 peer hop with 412 before any lookup or side effect.
func TestPeerCallDepthFourDeniedBeforeExecute(t *testing.T) {
	h := newP6Harness(t, trustedAgent(tenantA, agentCP6), true)
	resolver := newMemPeerCalls()
	if err := RegisterPeerCallGuard(SharedPeerCallGuard{Resolver: resolver, Now: fixedNow}); err != nil {
		t.Fatal(err)
	}
	before := resolver.lookups.Load()
	const agentDP6 = "01999999-0000-7000-8000-0000000000f4"
	env := peerEnvelope(agentCP6, "github.pr.merge", "prod-saas", "p6-depth4", peerIDP6, aliceP, agentAP6, agentBP6, agentDP6)
	rec := post(t, h.gw, invocation(env, 1, mergeArgs, false))
	assertErrorV1(t, rec, 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	if h.sideEffects() != 0 || resolver.lookups.Load() != before {
		t.Fatalf("depth 4 executed or looked up: effects=%d lookups=%d", h.sideEffects(), resolver.lookups.Load())
	}
	if got := h.recorder.outcomes(); len(got) != 1 || got[0] != "denied:a2a_depth_exceeded" {
		t.Fatalf("depth 4 audit = %v", got)
	}
}

// TestPeerCallGuardLastBeforeExecute (ownership): gateway.go carries exactly one P6
// insertion, after the P4 checks and before the kill re-check and the observe/execute chain (the
// kill stage runs before the first gate); P3 register.go, P4
// p4hooks.go/p4register.go/p4noop.go keep their exported surface; p6register.go exposes only
// the P6 registrars; cmd/tool-gw/main.go is not touched by the P6 SPI.
func TestPeerCallGuardLastBeforeExecute(t *testing.T) {
	src, err := os.ReadFile("gateway.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	if strings.Count(text, "g.runP6(") != 1 {
		t.Fatalf("gateway.go runP6 insertions = %d", strings.Count(text, "g.runP6("))
	}
	p4, p6, hooks := strings.Index(text, "g.runP4("), strings.Index(text, "g.runP6("), strings.Index(text, "g.runHooks(")
	if p4 < 0 || hooks < 0 || !(p4 < p6 && p6 < hooks) {
		t.Fatalf("order runP4=%d runP6=%d runHooks=%d", p4, p6, hooks)
	}
	exported := func(file string) []string {
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, decl := range parsed.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && ast.IsExported(fn.Name.Name) {
				names = append(names, fn.Name.Name)
			}
		}
		slices.Sort(names)
		return names
	}
	if got := exported("p6register.go"); !slices.Equal(got, []string{"RegisterA2APack", "RegisterPeerCallGuard"}) {
		t.Fatalf("p6register.go registrars = %v", got)
	}
	if got := exported("p4register.go"); !slices.Equal(got, []string{"RegisterApprovalGate", "RegisterDelegationChecker", "RegisterIdentityVerifier", "RegisterRetryEmitter", "RegisterRiskGate"}) {
		t.Fatalf("p4register.go registrars = %v", got)
	}
	for _, file := range []string{"p4hooks.go", "p4noop.go", "hooks.go", "register.go"} {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "PeerCall") || strings.Contains(string(raw), "runP6") {
			t.Fatalf("%s references the P6 SPI", file)
		}
	}
	main, err := os.ReadFile("../../../cmd/tool-gw/main.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(main), "PeerCall") || strings.Contains(string(main), "A2A") {
		t.Fatal("cmd/tool-gw/main.go was edited by the P6 SPI")
	}
}

// TestPeerHopClassificationIgnoresAssertedLinkTypes (a regression test): an agent principal
// with two or more chain links is always a peer hop, whatever type the caller link claims.
// With agp.a2a and agp.identity on, no PeerCall and a P4 checker that allows the chain,
// Agent-B's prod write with its caller link typed USER or SERVICE (or a root not typed
// USER) is 403 a2a_peer_invalid with zero side effects, and the guard is never asked to
// treat it as a direct hop. The honest AGENT-typed link reaches the shared guard (403 with no
// PeerCall), and with a prod-write PeerCall it executes (positive control).
func TestPeerHopClassificationIgnoresAssertedLinkTypes(t *testing.T) {
	h := newP6Harness(t, trustedAgent(tenantA, agentBP6), true)
	resolver := newMemPeerCalls()
	resolver.mu.Lock()
	delete(resolver.rows, tenantA+"/"+peerIDP6)
	resolver.mu.Unlock()
	if err := RegisterPeerCallGuard(SharedPeerCallGuard{Resolver: resolver, Now: fixedNow}); err != nil {
		t.Fatal(err)
	}
	relabel := func(key, rootType, callerType string) map[string]any {
		env := peerEnvelope(agentBP6, "github.pr.merge", "prod-saas", key, "", aliceP, agentAP6)
		env["delegation_chain"] = []any{map[string]any{"id": aliceP, "type": rootType}, map[string]any{"id": agentAP6, "type": callerType}}
		return env
	}
	for _, tc := range []struct{ name, root, caller string }{
		{"caller typed USER", "PRINCIPAL_TYPE_V1_USER", "PRINCIPAL_TYPE_V1_USER"},
		{"caller typed SERVICE", "PRINCIPAL_TYPE_V1_USER", "PRINCIPAL_TYPE_V1_SERVICE"},
		{"root typed AGENT", "PRINCIPAL_TYPE_V1_AGENT", "PRINCIPAL_TYPE_V1_AGENT"},
		{"root typed SERVICE", "PRINCIPAL_TYPE_V1_SERVICE", "PRINCIPAL_TYPE_V1_AGENT"},
	} {
		before := len(h.recorder.outcomes())
		rec := post(t, h.gw, invocation(relabel("c1-"+strings.ReplaceAll(tc.name, " ", "-"), tc.root, tc.caller), 1, mergeArgs, false))
		assertErrorV1(t, rec, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		if h.sideEffects() != 0 {
			t.Fatalf("%s executed: effects=%d", tc.name, h.sideEffects())
		}
		if got := h.recorder.outcomes()[before:]; len(got) != 1 || got[0] != "denied:a2a_peer_invalid" {
			t.Fatalf("%s audit = %v", tc.name, got)
		}
	}
	// Honest AGENT link, no PeerCall: 403 a2a_peer_call_missing.
	var rec *httptest.ResponseRecorder
	if rec = post(t, h.gw, invocation(peerEnvelope(agentBP6, "github.pr.merge", "prod-saas", "c1-honest", "", aliceP, agentAP6), 1, mergeArgs, false)); rec.Code != 403 ||
		h.sideEffects() != 0 {
		t.Fatalf("honest link without PeerCall = %d effects=%d", rec.Code, h.sideEffects())
	}
	// Positive control: the prod-write PeerCall lets the honest hop execute.
	resolver.put(tenantA, goodPeerRecord("prod-write"))
	if rec = post(t, h.gw, invocation(peerEnvelope(agentBP6, "github.pr.merge", "prod-saas", "c1-granted", peerIDP6, aliceP, agentAP6), 1, mergeArgs, false)); rec.Code != 200 ||
		h.sideEffects() != 2 {
		t.Fatalf("granted hop = %d effects=%d %s", rec.Code, h.sideEffects(), rec.Body.String())
	}
	// A disguised root: an agent id typed USER at the root of a direct hop is a registered
	// agent, so the guard refuses it.
	disguised := newP6Harness(t, trustedAgent(tenantA, agentBP6), true)
	if err := RegisterPeerCallGuard(SharedPeerCallGuard{Resolver: resolver, Now: fixedNow}); err != nil {
		t.Fatal(err)
	}
	rec = post(t, disguised.gw, invocation(delegatedEnvelope(agentBP6, "github.pr.merge", "prod-saas", "c1-disguised-root", agentAP6), 1, mergeArgs, false))
	assertErrorV1(t, rec, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if disguised.sideEffects() != 0 || !strings.Contains(strings.Join(disguised.recorder.outcomes(), ","), "denied:a2a_peer_invalid") {
		t.Fatalf("disguised root: effects=%d %v", disguised.sideEffects(), disguised.recorder.outcomes())
	}
}

// TestA2ARequiresIdentity: agp.a2a on with agp.identity off denies every
// agent-principal call (412 a2a_requires_identity, audited, no side effect) — including an
// agent that leaves its caller out of the chain or sends no chain — because without the P4
// chain check the hop cannot be classified. A user principal is unaffected, and with
// agp.a2a off the P3 pipeline is unchanged.
func TestA2ARequiresIdentity(t *testing.T) {
	for _, tc := range []struct {
		name  string
		chain []string
	}{{"full chain", []string{aliceP, agentAP6}}, {"caller omitted", []string{aliceP}}, {"no chain", nil}} {
		h := newP4Harness(t, trustedAgent(tenantA, agentBP6), false)
		resetP6Hooks()
		t.Cleanup(resetP6Hooks)
		spy := &spyGuard{err: errors.New("must not run")}
		if err := RegisterPeerCallGuard(spy); err != nil {
			t.Fatal(err)
		}
		if err := RegisterA2APack(func(context.Context) bool { return true }); err != nil {
			t.Fatal(err)
		}
		rec := post(t, h.gw, invocation(peerEnvelope(agentBP6, "github.pr.merge", "prod-saas", "m2-"+strings.ReplaceAll(tc.name, " ", "-"), "", tc.chain...), 1, mergeArgs, false))
		assertErrorV1(t, rec, 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
		if h.sideEffects() != 0 || spy.calls.Load() != 0 {
			t.Fatalf("%s: effects=%d guard=%d", tc.name, h.sideEffects(), spy.calls.Load())
		}
		if got := h.recorder.outcomes(); len(got) != 1 || got[0] != "denied:a2a_requires_identity" {
			t.Fatalf("%s audit = %v", tc.name, got)
		}
	}
	user := newP4Harness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), false)
	resetP6Hooks()
	if err := RegisterA2APack(func(context.Context) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if code := post(t, user.gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false)).Code; code != 200 {
		t.Fatalf("user with identity off = %d", code)
	}
	off := newP4Harness(t, trustedAgent(tenantA, agentBP6), false)
	resetP6Hooks()
	if code := post(t, off.gw, invocation(peerEnvelope(agentBP6, "github.pr.merge", "prod-saas", "m2-a2a-off", "", aliceP, agentAP6), 1, mergeArgs, false)).Code; code != 200 {
		t.Fatalf("a2a off, identity off = %d", code)
	}
}
