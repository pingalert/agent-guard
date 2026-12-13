//go:build integration

package toolgw

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

func tenantScope(t *testing.T, tenant string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

// gateway A2A integration against real Postgres: governance 0001 agents,
// 0005 delegations and 0007 a2a_peer_calls applied by the real migration runner, tenant RLS
// as the application role, the audit chain, the real P4 delegation checker and the real
// Postgres-backed PeerCallGuard.

// a2aScenario is the governance module's recorded fixture (read as data; exec never imports
// internal/modules).
type a2aScenario struct {
	Alice     string `json:"alice_principal_id"`
	Sponsor   string `json:"sponsor_principal_id"`
	AgentA    string `json:"agent_a_id"`
	AgentB    string `json:"agent_b_id"`
	ProdWrite struct {
		Capability  string `json:"capability"`
		Environment string `json:"environment"`
	} `json:"prod_write"`
	Grant struct {
		Capabilities []string `json:"capabilities"`
		Environments []string `json:"environments"`
	} `json:"alice_grants_agent_a"`
	Expect struct {
		Status        int    `json:"agent_b_prod_write_status"`
		NoPeerCall    string `json:"agent_b_prod_write_reason_no_peer_call"`
		InternalTier  string `json:"agent_b_prod_write_reason_internal_tier"`
		SideEffects   int64  `json:"side_effects"`
		PeerCallDepth int    `json:"peer_call_depth"`
	} `json:"expect"`
}

func loadA2AScenario(t *testing.T) a2aScenario {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "modules", "governance", "a2a", "testdata", "alice-agent-b-prod-write.json"))
	if err != nil {
		t.Fatal(err)
	}
	var s a2aScenario
	if err = json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

var a2aTools = []toolFixture{
	{Name: "github.pr.merge", Description: "Merge a pull request", JSONSchema: mergeSchema, BaseRisk: "high", Reversibility: "irreversible", Environments: []string{"staging", "prod-saas"}},
}

func seedPeerCall(t *testing.T, db *sql.DB, tenant, id, caller, callee, root, capability, environment, tier string, depth int, sourceKind, sourceID string) {
	t.Helper()
	inTenant(t, db, tenant, func(ctx context.Context, tx *sql.Tx) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO a2a_peer_calls (id, tenant_id, caller_agent_id, callee_agent_id, root_principal_id, capability,
			environment, trust_tier, chain_depth, created_at, expires_at, idempotency_key, source_kind, source_id)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,now(),now()+interval '1 hour',$10,$11,$12)`,
			id, tenant, caller, callee, root, capability, environment, tier, depth, "seed-peer-"+id, sourceKind, sourceID); err != nil {
			t.Fatal(err)
		}
	})
}

// TestAgentBCannotInheritAliceProdWriteIfNotGranted (integration DoD): Alice grants Agent-A
// prod-write (a delegation covering github.pr.merge in prod-saas) and does not grant
// Agent-B. Even with a P4 sub-delegation that lets Agent-B pass the chain check, Agent-B's
// prod write through A2A (chain [Alice, Agent-A]) is denied 403 before any side effect: with
// no PeerCall, with a PeerCall at internal (no inheritance of A's tier), with another
// tenant's PeerCall, and after the prod-write PeerCall is revoked; every deny is audited in
// the caller's tenant; relabelling Agent-A as USER or SERVICE in the chain is still a peer
// hop (403); revoking the Delegation a PeerCall rests on denies it. Positive controls:
// Agent-A's own prod write and Agent-B with an explicit prod-write PeerCall execute. With
// agp.identity off and agp.a2a on every agent call is 412 (A2A requires identity); with
// agp.a2a off the guard never runs.
func TestAgentBCannotInheritAliceProdWriteIfNotGranted(t *testing.T) {
	resetHooks()
	resetP4Hooks()
	resetP6Hooks()
	t.Cleanup(func() { resetHooks(); resetP4Hooks(); resetP6Hooks() })
	if err := RegisterLimiter(&allowLimiter{}); err != nil {
		t.Fatal(err)
	}
	s := loadA2AScenario(t)
	fx := startPostgres(t)
	const grantA, grantB = "01999999-0000-7000-8000-00000000d901", "01999999-0000-7000-8000-00000000d902"
	const pInternal, pProd, pForeign = "01999999-0000-7000-8000-00000000c901", "01999999-0000-7000-8000-00000000c902", "01999999-0000-7000-8000-00000000c903"
	cap, prod := s.ProdWrite.Capability, s.ProdWrite.Environment
	for _, tenant := range []string{tenantA, tenantB} {
		seedTools(t, fx.app, tenant, a2aTools)
	}
	seedAgent(t, fx.app, tenantA, s.AgentA, s.Sponsor)
	seedAgent(t, fx.app, tenantA, s.AgentB, s.Sponsor)
	now := time.Now().UTC()
	seedGrant(t, fx.app, tenantA, grantA, s.Alice, s.AgentA, "", s.Sponsor, 1, s.Grant.Capabilities, s.Grant.Environments, now.Add(-time.Hour), now.Add(24*time.Hour))
	// A P4 sub-delegation Alice->A->B lets Agent-B pass the chain check: the deny below is the
	// A2A trust tier, not a missing delegation.
	seedGrant(t, fx.app, tenantA, grantB, s.AgentA, s.AgentB, grantA, s.Sponsor, 2, []string{cap}, []string{prod}, now.Add(-time.Hour), now.Add(12*time.Hour))
	if err := InstallDelegationChecker(fx.app); err != nil {
		t.Fatal(err)
	}
	if err := InstallPeerCallGuard(fx.app); err != nil {
		t.Fatal(err)
	}
	a2aOn := true
	if err := RegisterA2APack(func(context.Context) bool { return a2aOn }); err != nil {
		t.Fatal(err)
	}

	gwB, execB, listenerB := newDelegationGateway(t, fx, trustedAgent(tenantA, s.AgentB), true)
	effects := func() int64 { return execB.calls.Load() + listenerB.hits.Load() }
	callB := func(key, peerCall string, dryRun bool) (int, string) {
		rec := post(t, gwB, invocation(peerEnvelope(s.AgentB, cap, prod, key, peerCall, s.Alice, s.AgentA), 1, mergeArgs, dryRun))
		return rec.Code, rec.Body.String()
	}
	lastAudit := func() string {
		rows := delegationAudit(t, fx.admin, tenantA)
		return rows[len(rows)-1]
	}
	denied := func(reason string) string { return "agp.tool.invoke:denied:" + reason }

	// 1. No PeerCall grants Agent-B anything: 403, no side effect.
	if code, body := callB("b-no-peer", "", false); code != s.Expect.Status || effects() != s.Expect.SideEffects || !strings.Contains(body, "ERROR_CODE_V1_PERMISSION_DENIED") {
		t.Fatalf("B without PeerCall = %d effects=%d %s", code, effects(), body)
	}
	if got := lastAudit(); got != denied(s.Expect.NoPeerCall) {
		t.Fatalf("B without PeerCall audit = %s", got)
	}
	// 2. A PeerCall from Agent-A at internal: B does not inherit A's prod-write.
	seedPeerCall(t, fx.app, tenantA, pInternal, s.AgentA, s.AgentB, s.Alice, cap, prod, "internal", s.Expect.PeerCallDepth, "delegation", grantA)
	if code, _ := callB("b-internal", pInternal, false); code != 403 || effects() != 0 {
		t.Fatalf("B at internal = %d effects=%d", code, effects())
	}
	if got := lastAudit(); got != denied(s.Expect.InternalTier) {
		t.Fatalf("B at internal audit = %s", got)
	}
	// internal does cover a production dry run.
	if code, body := callB("b-internal-dry", pInternal, true); code != 200 {
		t.Fatalf("B dry run at internal = %d %s", code, body)
	}
	dryEffects := effects()
	// 3. Another tenant's identical PeerCall is invisible: the same deny as an unknown id.
	seedPeerCall(t, fx.app, tenantB, pForeign, s.AgentA, s.AgentB, s.Alice, cap, prod, "prod-write", s.Expect.PeerCallDepth, "delegation", grantA)
	if code, _ := callB("b-foreign", pForeign, false); code != 403 || lastAudit() != denied("a2a_peer_unknown") {
		t.Fatalf("B with foreign PeerCall = %d %s", code, lastAudit())
	}
	if code, _ := callB("b-missing", "01999999-0000-7000-8000-00000000c9ff", false); code != 403 || lastAudit() != denied("a2a_peer_unknown") {
		t.Fatalf("B with unknown PeerCall = %d %s", code, lastAudit())
	}
	if effects() != dryEffects {
		t.Fatalf("a denied prod write reached execute: %d -> %d", dryEffects, effects())
	}
	for _, row := range delegationAudit(t, fx.admin, tenantB) {
		if strings.Contains(row, "a2a") {
			t.Fatalf("deny audited in the foreign tenant: %s", row)
		}
	}

	// Positive controls: Agent-A's own prod write under Alice's grant, and Agent-B with an
	// explicit prod-write PeerCall.
	gwA, execA, _ := newDelegationGateway(t, fx, trustedAgent(tenantA, s.AgentA), true)
	if rec := post(t, gwA, invocation(delegatedEnvelope(s.AgentA, cap, prod, "a-direct", s.Alice), 1, mergeArgs, false)); rec.Code != 200 || execA.calls.Load() != 1 {
		t.Fatalf("Agent-A prod write = %d %s", rec.Code, rec.Body.String())
	}
	gwB, execB, listenerB = newDelegationGateway(t, fx, trustedAgent(tenantA, s.AgentB), true)
	seedPeerCall(t, fx.app, tenantA, pProd, s.AgentA, s.AgentB, s.Alice, cap, prod, "prod-write", s.Expect.PeerCallDepth, "delegation", grantA)
	if code, body := callB("b-granted", pProd, false); code != 200 || effects() != 2 {
		t.Fatalf("B with prod-write PeerCall = %d effects=%d %s", code, effects(), body)
	}
	// Revoking the PeerCall denies the very next call (read every call, no caching).
	inTenant(t, fx.app, tenantA, func(ctx context.Context, tx *sql.Tx) {
		if _, err := tx.ExecContext(ctx, "UPDATE a2a_peer_calls SET state = 'revoked', revoked_at = now() WHERE id = $1", pProd); err != nil {
			t.Fatal(err)
		}
	})
	if code, _ := callB("b-revoked", pProd, false); code != 403 || effects() != 2 || lastAudit() != denied("a2a_peer_call_inactive") {
		t.Fatalf("B after revoke = %d effects=%d %s", code, effects(), lastAudit())
	}

	// Agent-A relabelled USER or SERVICE in B's chain is still a peer hop: 403
	// a2a_peer_invalid with zero side effects (the P4 sub-delegation would have passed).
	for _, kind := range []string{"PRINCIPAL_TYPE_V1_USER", "PRINCIPAL_TYPE_V1_SERVICE"} {
		env := peerEnvelope(s.AgentB, cap, prod, "b-relabel-"+strings.ToLower(kind[len(kind)-4:]), "", s.Alice, s.AgentA)
		env["delegation_chain"] = []any{map[string]any{"id": s.Alice, "type": "PRINCIPAL_TYPE_V1_USER"}, map[string]any{"id": s.AgentA, "type": kind}}
		if rec := post(t, gwB, invocation(env, 1, mergeArgs, false)); rec.Code != 403 || effects() != 2 || lastAudit() != denied("a2a_peer_invalid") {
			t.Fatalf("caller link typed %s = %d effects=%d %s", kind, rec.Code, effects(), lastAudit())
		}
	}

	// agp.a2a off: the guard never runs; with the P4 sub-delegation Agent-B's call is the
	// unchanged P3/P4 pipeline.
	a2aOn = false
	before := len(delegationAudit(t, fx.admin, tenantA))
	if code, body := callB("b-a2a-off", "", false); code != 200 {
		t.Fatalf("a2a off = %d %s", code, body)
	}
	for _, row := range delegationAudit(t, fx.admin, tenantA)[before:] {
		if strings.Contains(row, "a2a") {
			t.Fatalf("a2a off still ran the guard: %s", row)
		}
	}
	a2aOn = true

	// The guard re-reads the grant chain a PeerCall rests on. A fresh prod-write
	// PeerCall works until Alice's grant to Agent-A (its source) is revoked; the guard, run
	// directly against Postgres so the P4 check does not decide first, then denies it.
	const pFresh = "01999999-0000-7000-8000-00000000c904"
	seedPeerCall(t, fx.app, tenantA, pFresh, s.AgentA, s.AgentB, s.Alice, cap, prod, "prod-write", s.Expect.PeerCallDepth, "delegation", grantA)
	guard := SharedPeerCallGuard{Resolver: PostgresPeerCalls{DB: fx.app}, Now: time.Now}
	peer := Peer{Caller: s.AgentA, Callee: s.AgentB, Root: s.Alice, Links: []string{s.AgentA}, TrustTier: PeerTierProdWrite, Capability: cap,
		Environment: prod, ChainDepth: 2, PeerCallID: pFresh}
	scoped := tenantScope(t, tenantA)
	if err := guard.Allow(scoped, &platformv1.ActionEnvelopeV1{}, peer); err != nil {
		t.Fatalf("live source = %v", err)
	}
	// Registry-based classification against real Postgres: an agent id at the root is refused.
	if err := guard.Allow(scoped, &platformv1.ActionEnvelopeV1{}, Peer{Callee: s.AgentB, Root: s.AgentA, Links: []string{}, TrustTier: PeerTierProdWrite,
		Capability: cap, Environment: prod, ChainDepth: 1}); err == nil || err.Error() != deny("a2a_peer_invalid").Error() {
		t.Fatalf("agent as root = %v", err)
	}
	inTenant(t, fx.app, tenantA, func(ctx context.Context, tx *sql.Tx) {
		if _, err := tx.ExecContext(ctx, "UPDATE delegations SET state = 'revoked', revoked_at = now() WHERE id = $1", grantA); err != nil {
			t.Fatal(err)
		}
	})
	if err := guard.Allow(scoped, &platformv1.ActionEnvelopeV1{}, peer); err == nil || err.Error() != deny("a2a_source_inactive").Error() {
		t.Fatalf("revoked source = %v", err)
	}
	settled := effects()
	if rec := post(t, gwB, invocation(peerEnvelope(s.AgentB, cap, prod, "b-source-revoked", pFresh, s.Alice, s.AgentA), 1, mergeArgs, false)); rec.Code != 403 || effects() != settled {
		t.Fatalf("revoked source through the gateway = %d effects=%d", rec.Code, effects())
	}

	// agp.identity off with agp.a2a on denies every agent-principal call (412
	// a2a_requires_identity), including one that omits the caller from its chain.
	offP4, offExec, _ := newDelegationGateway(t, fx, trustedAgent(tenantA, s.AgentB), false)
	for key, chain := range map[string][]string{"b-p4-off": {s.Alice, s.AgentA}, "b-p4-off-omit": {s.Alice}, "b-p4-off-none": nil} {
		rec := post(t, offP4, invocation(peerEnvelope(s.AgentB, cap, prod, key, pInternal, chain...), 1, mergeArgs, false))
		assertErrorV1(t, rec, 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
		if offExec.calls.Load() != 0 || lastAudit() != denied("a2a_requires_identity") {
			t.Fatalf("%s: executed %d audit %s", key, offExec.calls.Load(), lastAudit())
		}
	}

}
