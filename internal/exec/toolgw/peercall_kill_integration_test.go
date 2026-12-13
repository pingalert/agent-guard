//go:build integration

package toolgw

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kill"
)

// TestKillSuspendsPeerCallAtGateway: end to end against real Postgres. An agent
// kill on Agent-A, engaged through the real kill service, suspends A's prod-write PeerCall to Agent-B
// in the kill's transaction, so B's next call through it is 403 a2a_peer_call_suspended with no side
// effect; acknowledging the kill changes nothing; re-enabling it restores the PeerCall and B's next
// call executes.
func TestKillSuspendsPeerCallAtGateway(t *testing.T) {
	resetHooks()
	resetP4Hooks()
	resetP6Hooks()
	t.Cleanup(func() { resetHooks(); resetP4Hooks(); resetP6Hooks() })
	if err := RegisterLimiter(&allowLimiter{}); err != nil {
		t.Fatal(err)
	}
	s := loadA2AScenario(t)
	fx := startPostgres(t)
	const grantA, grantB, pProd = "01999999-0000-7000-8000-00000000da01", "01999999-0000-7000-8000-00000000da02", "01999999-0000-7000-8000-00000000ca01"
	cap, prod := s.ProdWrite.Capability, s.ProdWrite.Environment
	seedTools(t, fx.app, tenantA, a2aTools)
	seedAgent(t, fx.app, tenantA, s.AgentA, s.Sponsor)
	seedAgent(t, fx.app, tenantA, s.AgentB, s.Sponsor)
	now := time.Now().UTC()
	seedGrant(t, fx.app, tenantA, grantA, s.Alice, s.AgentA, "", s.Sponsor, 1, s.Grant.Capabilities, s.Grant.Environments, now.Add(-time.Hour), now.Add(24*time.Hour))
	// The P4 sub-delegation Alice->A->B lets Agent-B pass the chain check, as in
	// TestAgentBCannotInheritAliceProdWriteIfNotGranted: the PeerCall guard decides.
	seedGrant(t, fx.app, tenantA, grantB, s.AgentA, s.AgentB, grantA, s.Sponsor, 2, []string{cap}, []string{prod}, now.Add(-time.Hour), now.Add(12*time.Hour))
	if err := InstallDelegationChecker(fx.app); err != nil {
		t.Fatal(err)
	}
	if err := InstallPeerCallGuard(fx.app); err != nil {
		t.Fatal(err)
	}
	if err := RegisterA2APack(func(context.Context) bool { return true }); err != nil {
		t.Fatal(err)
	}
	gwB, execB, listenerB := newDelegationGateway(t, fx, trustedAgent(tenantA, s.AgentB), true)
	effects := func() int64 { return execB.calls.Load() + listenerB.hits.Load() }
	callB := func(key string) int {
		return post(t, gwB, invocation(peerEnvelope(s.AgentB, cap, prod, key, pProd, s.Alice, s.AgentA), 1, mergeArgs, false)).Code
	}
	lastAudit := func() string {
		rows := delegationAudit(t, fx.admin, tenantA)
		return rows[len(rows)-1]
	}
	const suspended = "agp.tool.invoke:denied:a2a_peer_call_suspended"
	seedPeerCall(t, fx.app, tenantA, pProd, s.AgentA, s.AgentB, s.Alice, cap, prod, "prod-write", s.Expect.PeerCallDepth, "delegation", grantA)

	// The real kill service over the application pool; the signing key is generated here.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // generated per test; never committed
	if err != nil {
		t.Fatal(err)
	}
	signer, err := kill.NewSigner("kill-peercall-test", priv)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := kill.NewVerifier(map[string]*ecdsa.PublicKey{"kill-peercall-test": &priv.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	primary, err := kill.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fallback, err := kill.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pub, err := kill.NewPublisher(kill.PublisherConfig{Records: kill.PostgresRecords{DB: fx.app}, Primary: primary, Fallback: fallback,
		Signer: signer, Verifier: verifier, TTL: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	kills := kill.NewService(fx.app, pub)
	operator := func(key string) context.Context {
		t.Helper()
		principal, err := kill.NewID()
		if err != nil {
			t.Fatal(err)
		}
		request, err := kill.NewID()
		if err != nil {
			t.Fatal(err)
		}
		return kill.WithActor(tenantScope(t, tenantA), kill.Actor{PrincipalID: principal, Role: "operator", RequestID: request,
			TraceID: "4bf92f3577b34da6a3ce929d0e0e4736", SpanID: "00f067aa0ba902b7", IdempotencyKey: key})
	}

	// 1. Before the kill B's call through A's PeerCall executes.
	if code := callB("b-before-kill"); code != 200 || effects() == 0 {
		t.Fatalf("B before the kill = %d effects=%d %s", code, effects(), lastAudit())
	}
	perCall := effects()

	// 2. The agent kill on A suspends the PeerCall: B is denied before any side effect.
	scope, scopeID, reason := "agent", s.AgentA, "runaway"
	record, created, err := kills.Engage(operator("kill-a"), kill.EngageInput{Scope: &scope, ScopeID: &scopeID, Reason: &reason})
	if err != nil || !created {
		t.Fatalf("engage = %v created=%v", err, created)
	}
	if code := callB("b-killed"); code != 403 || effects() != perCall || lastAudit() != suspended {
		t.Fatalf("B after the kill = %d effects=%d %s", code, effects(), lastAudit())
	}

	// 3. Acknowledging the kill restores nothing.
	if _, err = kills.Acknowledge(operator("kill-a-ack"), record.ID); err != nil {
		t.Fatal(err)
	}
	if code := callB("b-acknowledged"); code != 403 || effects() != perCall || lastAudit() != suspended {
		t.Fatalf("B after acknowledge = %d effects=%d %s", code, effects(), lastAudit())
	}

	// 4. Re-enabling the kill restores the PeerCall.
	if _, _, err = kills.Reenable(operator("kill-a-reenable"), record.ID, kill.ReenableInput{Scope: &scope, ScopeID: &scopeID}); err != nil {
		t.Fatal(err)
	}
	if code := callB("b-recovered"); code != 200 || effects() != 2*perCall {
		t.Fatalf("B after re-enable = %d effects=%d", code, effects())
	}
}
