//go:build integration

package a2a

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kill"
)

// tenantK is this test's own tenant: the kills it inserts never reach another test of the shared fixture.
const tenantK = "01999999-0000-7000-8000-000000000006"

// erroringChecker never decides.
type erroringChecker struct{}

func (erroringChecker) Check(context.Context, kill.Subject) (kill.Decision, error) {
	return kill.Decision{}, errors.New("kills unreadable")
}

// TestPeerCallCreateRefusedWhenKilled: over the migrated database and the real
// kill.PostgresChecker, a kill in another tenant does not refuse the hop (201); an agent kill on the
// callee in this tenant refuses it 403 with no row and no audit row; a guard that cannot decide refuses
// it 503 with no row.
func TestPeerCallCreateRefusedWhenKilled(t *testing.T) {
	fx := mustFixture(t)
	s := loadScenario(t)
	const agentA, agentB, agentC = "01999999-0000-7000-8000-0000000006f1", "01999999-0000-7000-8000-0000000006f2", "01999999-0000-7000-8000-0000000006f3"
	const p1, p2, p3 = "01999999-0000-7000-8000-00000000c6a1", "01999999-0000-7000-8000-00000000c6a2", "01999999-0000-7000-8000-00000000c6a3"
	const killOther, killCallee = "01999999-0000-7000-8000-0000000006e1", "01999999-0000-7000-8000-0000000006e2"
	e := newEnv(t, fx.app, true, agentA, agentB, agentC, "01999999-0000-7000-8000-00000000da61", p1, p2)
	s.AgentA, s.AgentB, s.AgentC = agentA, agentB, agentC
	s.AgentA0, s.AgentB0, s.AgentC0 = renamed(t, s.AgentA0, "kill-a"), renamed(t, s.AgentB0, "kill-b"), renamed(t, s.AgentC0, "kill-c")
	s.Grant["grantee_principal_id"] = agentA
	alice := seedScenario(t, e, s, tenantK, "kill")
	cap, prod := s.ProdWrite.Capability, s.ProdWrite.Environment
	insertKill := func(id, tenant, scope, scopeID string) {
		t.Helper()
		if _, err := fx.admin.Exec(`INSERT INTO kill_records (id, tenant_id, scope, scope_id, reason, actor_principal_id, created_at, idempotency_key, request_sha256)
			VALUES ($1,$2,$3,$4,'peer-call kill test',$5,$6,$7,$8)`, id, tenant, scope, scopeID, operator, time.Now().Add(-time.Minute).UTC(), "kill-"+id, strings.Repeat("c", 64)); err != nil {
			t.Fatalf("insert kill: %v", err)
		}
	}
	rows := func() int {
		return rowCount(t, fx.admin, `SELECT count(*) FROM a2a_peer_calls WHERE tenant_id = $1`, tenantK)
	}
	audits := func() int {
		return rowCount(t, fx.admin, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'agp.a2a.peer-call.create'`, tenantK)
	}

	// 1. A kill of the caller agent in another tenant: the hop is created.
	insertKill(killOther, tenantB, "agent", agentA)
	if rec := e.call(t, withKey(alice, "kill-create-1"), http.MethodPost, "/v1/a2a/peer-calls", peerBody(agentA, agentB, cap, prod, "prod-write")); rec.Code != 201 || decodePeer(t, rec).ID != p1 {
		t.Fatalf("hop with a kill in another tenant = %d %s", rec.Code, rec.Body.String())
	}

	// 2. An agent kill on the callee in this tenant: 403, no row and no audit row.
	insertKill(killCallee, tenantK, "agent", agentC)
	beforeRows, beforeAudits := rows(), audits()
	wantStatus(t, e.call(t, withKey(alice, "kill-create-2"), http.MethodPost, "/v1/a2a/peer-calls", peerBody(agentA, agentC, cap, prod, "internal")),
		403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if r, a := rows(), audits(); r != beforeRows || a != beforeAudits {
		t.Fatalf("refused hop wrote rows %d -> %d, audit rows %d -> %d", beforeRows, r, beforeAudits, a)
	}

	// 3. A service built like newEnv whose guard cannot decide: 503 and no row.
	guard, err := kill.NewGuard(erroringChecker{})
	if err != nil {
		t.Fatal(err)
	}
	on := func(context.Context) bool { return true }
	blind := NewService(fx.app, WithPack(on), WithIDs(func() (string, error) { return p3, nil }), WithClock(func() time.Time { return clock }),
		WithAgents(AgentRegistry{Agents: e.agents}), WithGrants(DelegationRegistry{Delegations: e.grants}), WithKillGuard(guard))
	before := rows()
	wantStatus(t, serveReq(t, NewHandler(blind), withKey(alice, "kill-create-3"), http.MethodPost, "/v1/a2a/peer-calls", peerBody(agentA, agentC, cap, prod, "internal")),
		503, "ERROR_CODE_V1_UNAVAILABLE")
	if after := rows(); after != before {
		t.Fatalf("hop without a decision wrote rows: %d -> %d", before, after)
	}
}
