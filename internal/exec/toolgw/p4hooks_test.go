package toolgw

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/delegation"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/prometheus/client_golang/prometheus"
)

// unit tests for the P4 registrars. The delegation integration cases in
// delegation_integration_test.go (build tag integration) append themselves to
// integrationDelegationCases so TestGatewayChecksDelegationEveryCall runs them against
// real Postgres under -tags=integration and stays a pure unit test otherwise.

const (
	aliceP   = "01999999-0000-7000-8000-0000000000a0"
	sponsorP = "01999999-0000-7000-8000-0000000000a5"
	agentP4  = "01999999-0000-7000-8000-0000000000e7"
)

var integrationDelegationCases []func(t *testing.T)

// newP4Harness is newHarness with agp.identity on or off and the P4 registry reset.
func newP4Harness(t testing.TB, trusted *policy.TrustedContext, identityOn bool) *harness {
	t.Helper()
	installTestHooks(t)
	resetP4Hooks()
	t.Cleanup(resetP4Hooks)
	h := &harness{caps: standardCaps(), recorder: &fakeRecorder{}, registry: prometheus.NewRegistry(), listener: newSideEffectListener(t)}
	h.executor = &listenerExecutor{url: h.listener.server.URL}
	if err := RegisterExecutor(h.executor); err != nil {
		t.Fatal(err)
	}
	gw, err := New(Options{
		Authenticator: fakeAuth{trusted: trusted}, Capabilities: h.caps, Policy: allowAllPolicy(), Recorder: h.recorder,
		PackEnabled: func(context.Context) bool { return true }, Registerer: h.registry, Logger: quietLogger(),
		IdentityPackEnabled: func(context.Context) bool { return identityOn },
	})
	if err != nil {
		t.Fatal(err)
	}
	h.gw = gw
	return h
}

// delegatedEnvelope is an agent acting for chain (root human first).
func delegatedEnvelope(agent, capability, environment, key string, chain ...string) map[string]any {
	env := agentEnvelope(agent, "")
	env["capability"] = capability
	env["environment"] = environment
	env["idempotency_key"] = key
	links := []any{}
	for i, id := range chain {
		kind := "PRINCIPAL_TYPE_V1_AGENT"
		if i == 0 {
			kind = "PRINCIPAL_TYPE_V1_USER"
		}
		links = append(links, map[string]any{"id": id, "type": kind})
	}
	env["delegation_chain"] = links
	return env
}

var mergeArgs = map[string]any{"owner": "acme", "repo": "platform", "pull_number": 7}

type countingDelegation struct {
	calls    atomic.Int64
	decision DelegationDecision
	err      error
}

func (c *countingDelegation) Check(context.Context, Call, *platformv1.ActionEnvelopeV1) (DelegationDecision, error) {
	c.calls.Add(1)
	return c.decision, c.err
}

type countingP4 struct {
	verify, risk, approve atomic.Int64
	err                   error
}

func (c *countingP4) Verify(context.Context, Call, *platformv1.ActionEnvelopeV1) error {
	c.verify.Add(1)
	return c.err
}
func (c *countingP4) Evaluate(context.Context, Call, *platformv1.ActionEnvelopeV1) error {
	c.risk.Add(1)
	return c.err
}
func (c *countingP4) Authorize(context.Context, Call, *platformv1.ActionEnvelopeV1) error {
	c.approve.Add(1)
	return c.err
}

// TestP4HooksNoopUntilRegister: with agp.identity off every P4 check is skipped (a
// registered checker is never called and P3 capability→OPA→execute proceeds); with it on
// and nothing registered, delegation is deny-closed (503, no side effect) while identity,
// risk and approval are no-ops; nil registrations are refused.
func TestP4HooksNoopUntilRegister(t *testing.T) {
	off := newP4Harness(t, trustedAgent(tenantA, agentP4), false)
	spy := &countingDelegation{err: errors.New("must not run")}
	p4 := &countingP4{err: errors.New("must not run")}
	for _, err := range []error{RegisterDelegationChecker(spy), RegisterIdentityVerifier(p4), RegisterRiskGate(p4), RegisterApprovalGate(p4)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	if rec := post(t, off.gw, invocation(delegatedEnvelope(agentP4, "dataset.read", "staging", "p4-off-1"), 1, readArgs, false)); rec.Code != 200 {
		t.Fatalf("pack off: %d %s", rec.Code, rec.Body.String())
	}
	if spy.calls.Load() != 0 || p4.verify.Load()+p4.risk.Load()+p4.approve.Load() != 0 || off.sideEffects() != 2 {
		t.Fatalf("pack off ran P4 checks: delegation=%d p4=%d effects=%d", spy.calls.Load(), p4.verify.Load(), off.sideEffects())
	}
	// A nil identity pack func is off, exactly like the P3 pack contract.
	nilPack, err := New(Options{Authenticator: fakeAuth{trusted: trustedAgent(tenantA, agentP4)}, Capabilities: off.caps, Policy: allowAllPolicy(),
		Recorder: off.recorder, PackEnabled: func(context.Context) bool { return true }, Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	if rec := post(t, nilPack, invocation(delegatedEnvelope(agentP4, "dataset.read", "staging", "p4-off-2"), 1, readArgs, true)); rec.Code != 200 || spy.calls.Load() != 0 {
		t.Fatalf("nil identity pack: %d calls=%d", rec.Code, spy.calls.Load())
	}

	on := newP4Harness(t, trustedAgent(tenantA, agentP4), true)
	rec := post(t, on.gw, invocation(delegatedEnvelope(agentP4, "dataset.read", "staging", "p4-on-1", aliceP), 1, readArgs, false))
	assertErrorV1(t, rec, 503, "ERROR_CODE_V1_UNAVAILABLE")
	if on.sideEffects() != 0 || strings.Contains(strings.Join(on.recorder.outcomes(), ","), outcomeAllowed) {
		t.Fatalf("deny-closed delegation reached execute: effects=%d records=%v", on.sideEffects(), on.recorder.outcomes())
	}
	allow := &countingDelegation{decision: DelegationDecision{Depth: 2}}
	if err = RegisterDelegationChecker(allow); err != nil {
		t.Fatal(err)
	}
	if rec = post(t, on.gw, invocation(delegatedEnvelope(agentP4, "dataset.read", "staging", "p4-on-2", aliceP), 1, readArgs, false)); rec.Code != 200 {
		t.Fatalf("registered checker, default identity/risk/approval: %d %s", rec.Code, rec.Body.String())
	}
	if allow.calls.Load() != 1 || on.sideEffects() != 2 {
		t.Fatalf("calls=%d effects=%d", allow.calls.Load(), on.sideEffects())
	}
	// Later P4 PRs register identity/risk/approval; each runs after delegation and fails
	// closed before execute.
	gate := &countingP4{err: deny("risk_gate")}
	for _, err := range []error{RegisterIdentityVerifier(gate), RegisterRiskGate(gate), RegisterApprovalGate(gate)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	assertErrorV1(t, post(t, on.gw, invocation(delegatedEnvelope(agentP4, "dataset.read", "staging", "p4-on-3", aliceP), 1, readArgs, false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if gate.verify.Load() != 1 || on.sideEffects() != 2 {
		t.Fatalf("identity gate: verify=%d effects=%d", gate.verify.Load(), on.sideEffects())
	}
	for _, err := range []error{RegisterDelegationChecker(nil), RegisterIdentityVerifier(nil), RegisterRiskGate(nil), RegisterApprovalGate(nil), RegisterRetryEmitter(nil)} {
		if !errors.Is(err, errNilHook) {
			t.Fatalf("nil registration = %v", err)
		}
	}
}

// memDelegations is an in-memory delegation.Resolver for unit tests.
type memDelegations struct {
	mu       sync.Mutex
	grants   []delegation.Delegation
	sponsors map[string]string
	lookups  int
	fail     error
}

func (m *memDelegations) Delegations(_ context.Context, grantor, grantee string) ([]delegation.Delegation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lookups++
	if m.fail != nil {
		return nil, m.fail
	}
	var out []delegation.Delegation
	for _, d := range m.grants {
		if string(d.GrantorPrincipalID) == grantor && string(d.GranteePrincipalID) == grantee {
			out = append(out, d)
		}
	}
	return out, nil
}

func (m *memDelegations) AgentSponsor(_ context.Context, agentID string) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return "", false, m.fail
	}
	s, ok := m.sponsors[agentID]
	return s, ok, nil
}

func unitGrant(id, grantor, grantee string, depth int, parent string, expires time.Time) delegation.Delegation {
	return delegation.Delegation{
		ID: id, TenantID: tenantA, GrantorPrincipalID: types.PrincipalID(grantor), GranteePrincipalID: types.PrincipalID(grantee), ParentID: parent,
		Capabilities: []string{"github.pr.merge", "dataset.read"}, Environments: []string{"staging"},
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), ExpiresAt: expires, ChainDepth: depth,
		SponsorPrincipalID: sponsorP, State: delegation.StateActive, CreatedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
	}
}

// TestGatewayChecksDelegationEveryCall (DoD): with agp.identity on, every invoke runs the
// delegation check after OPA allow and before the kill/observe/pre-execute/execute chain.
// Alice→agent→tool on a valid grant executes; missing, expired, over-depth (412),
// wrong-environment and privileged orphan-sponsor chains deny before any side effect with
// an audited reason; a non-privileged orphan is flagged in audit and proceeds; a lookup
// failure is 503.
func TestGatewayChecksDelegationEveryCall(t *testing.T) {
	now := time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)
	const grantID = "01999999-0000-7000-8000-00000000d001"
	store := &memDelegations{sponsors: map[string]string{agentP4: sponsorP}}
	store.grants = []delegation.Delegation{unitGrant(grantID, aliceP, agentP4, 1, "", now.Add(time.Hour))}
	h := newP4Harness(t, trustedAgent(tenantA, agentP4), true)
	if err := RegisterDelegationChecker(SharedDelegationChecker{Checker: delegation.Checker{Resolver: store, Now: func() time.Time { return now }}}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		key := "every-call-" + string(rune('a'+i))
		if rec := post(t, h.gw, invocation(delegatedEnvelope(agentP4, "github.pr.merge", "staging", key, aliceP), 1, mergeArgs, false)); rec.Code != 200 {
			t.Fatalf("happy path call %d: %d %s", i, rec.Code, rec.Body.String())
		}
	}
	if store.lookups != 3 || h.sideEffects() != 6 {
		t.Fatalf("every call must be checked: lookups=%d effects=%d", store.lookups, h.sideEffects())
	}

	denyCases := []struct {
		name   string
		env    map[string]any
		mutate func()
		status int
		code   string
		reason string
	}{
		{"missing chain", delegatedEnvelope(agentP4, "github.pr.merge", "staging", "deny-missing"), nil, 403, "ERROR_CODE_V1_PERMISSION_DENIED", "delegation_missing"},
		{"unknown grantor", delegatedEnvelope(agentP4, "github.pr.merge", "staging", "deny-grantor", principalB), nil, 403, "ERROR_CODE_V1_PERMISSION_DENIED", "delegation_missing"},
		{"depth 4", delegatedEnvelope(agentP4, "github.pr.merge", "staging", "deny-depth", aliceP, "01999999-0000-7000-8000-0000000000e8", "01999999-0000-7000-8000-0000000000e9"), nil, 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "delegation_depth_exceeded"},
		{"wrong environment", delegatedEnvelope(agentP4, "github.pr.merge", "prod-saas", "deny-env", aliceP), nil, 403, "ERROR_CODE_V1_PERMISSION_DENIED", "delegation_environment"},
		{"capability not delegated", delegatedEnvelope(agentP4, "dataset.write", "staging", "deny-cap", aliceP), nil, 403, "ERROR_CODE_V1_PERMISSION_DENIED", "delegation_capability"},
		{"expired", delegatedEnvelope(agentP4, "github.pr.merge", "staging", "deny-expired", aliceP), func() {
			store.grants[0].ExpiresAt = now
		}, 403, "ERROR_CODE_V1_PERMISSION_DENIED", "delegation_expired"},
		{"privileged orphan sponsor", delegatedEnvelope(agentP4, "github.pr.merge", "staging", "deny-orphan", aliceP), func() {
			store.grants[0].ExpiresAt = now.Add(time.Hour)
			store.sponsors[agentP4] = principalB
		}, 403, "ERROR_CODE_V1_PERMISSION_DENIED", "orphan_sponsor"},
	}
	for _, tc := range denyCases {
		if tc.mutate != nil {
			tc.mutate()
		}
		before, records := h.sideEffects(), len(h.recorder.outcomes())
		args := any(mergeArgs)
		if tc.env["capability"] == "dataset.write" {
			args = map[string]any{"dataset": "support-tickets"}
		}
		rec := post(t, h.gw, invocation(tc.env, 1, args, false))
		assertErrorV1(t, rec, tc.status, tc.code)
		if h.sideEffects() != before {
			t.Fatalf("%s: side effect before deny", tc.name)
		}
		got := h.recorder.outcomes()[records:]
		if len(got) != 1 || got[0] != outcomeDenied+":"+tc.reason {
			t.Fatalf("%s: audit = %v, want denied:%s", tc.name, got, tc.reason)
		}
	}
	if v := counterValue(t, h.registry, "toolgw_invocations_total", map[string]string{"result": "precondition", "stage": "p4"}); v != 1 {
		t.Fatalf("precondition metric = %v", v)
	}

	// Non-privileged tool with an orphan sponsor: flagged in audit, still executes.
	before, records := h.sideEffects(), len(h.recorder.outcomes())
	if rec := post(t, h.gw, invocation(delegatedEnvelope(agentP4, "dataset.read", "staging", "flag-orphan", aliceP), 1, readArgs, false)); rec.Code != 200 {
		t.Fatalf("flagged orphan: %d %s", rec.Code, rec.Body.String())
	}
	got := h.recorder.outcomes()[records:]
	if len(got) != 2 || got[0] != "flagged:orphan_sponsor" || got[1] != outcomeAllowed+":policy_allow" || h.sideEffects() != before+2 {
		t.Fatalf("orphan flag audit = %v effects=%d", got, h.sideEffects()-before)
	}
	// An orphan flag that cannot be audited is never silent: 503 before execute.
	h.recorder.failAll = true
	assertErrorV1(t, post(t, h.gw, invocation(delegatedEnvelope(agentP4, "dataset.read", "staging", "flag-orphan-2", aliceP), 1, readArgs, false)), 503, "ERROR_CODE_V1_UNAVAILABLE")
	h.recorder.failAll = false

	store.fail = errors.New("postgres down")
	before = h.sideEffects()
	assertErrorV1(t, post(t, h.gw, invocation(delegatedEnvelope(agentP4, "github.pr.merge", "staging", "deny-dependency", aliceP), 1, mergeArgs, false)), 503, "ERROR_CODE_V1_UNAVAILABLE")
	if h.sideEffects() != before {
		t.Fatal("lookup failure reached execute")
	}

	for _, run := range integrationDelegationCases {
		run(t)
	}
}
