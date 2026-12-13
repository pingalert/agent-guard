//go:build integration

package a2a

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kill"
)

// tenantLC is this file's own tenant: its lifecycle state changes never reach another test of the shared fixture.
const tenantLC = "01999999-0000-7000-8000-000000000007"

// allowChecker decides that no kill applies, so only the create's own lifecycle admission can refuse.
type allowChecker struct{}

func (allowChecker) Check(context.Context, kill.Subject) (kill.Decision, error) {
	return kill.Decision{}, nil
}

// TestPeerCallCreateAdmission: over the migrated database, a PeerCall create reads its tenant's
// lifecycle state on its own transaction: while the tenant is suspended a create, and the replay of a created
// one, are refused 403 with no row and no audit row even under a guard that sees no kill, and the composed
// guard refuses it too; once the tenant is active again the create succeeds.
func TestPeerCallCreateAdmission(t *testing.T) {
	fx := mustFixture(t)
	s := loadScenario(t)
	const agentA, agentB, agentC = "01999999-0000-7000-8000-0000000007f1", "01999999-0000-7000-8000-0000000007f2", "01999999-0000-7000-8000-0000000007f3"
	const p1, p2, p3 = "01999999-0000-7000-8000-00000000c7a1", "01999999-0000-7000-8000-00000000c7a2", "01999999-0000-7000-8000-00000000c7a3"
	e := newEnv(t, fx.app, true, agentA, agentB, agentC, "01999999-0000-7000-8000-00000000da71", p1)
	s.AgentA, s.AgentB, s.AgentC = agentA, agentB, agentC
	s.AgentA0, s.AgentB0, s.AgentC0 = renamed(t, s.AgentA0, "lc-a"), renamed(t, s.AgentB0, "lc-b"), renamed(t, s.AgentC0, "lc-c")
	s.Grant["grantee_principal_id"] = agentA
	alice := seedScenario(t, e, s, tenantLC, "lc")
	cap, prod := s.ProdWrite.Capability, s.ProdWrite.Environment
	const org = "01999999-0000-7000-8000-0000000007e0"
	if _, err := fx.admin.Exec(`INSERT INTO organizations (id, name, tenant_id) VALUES ($1, 'a2a-lifecycle', $2)`, org, tenantLC); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.admin.Exec(`INSERT INTO tenants (id, organization_id, slug, state, tenant_id) VALUES ($1, $2, 'a2a-lifecycle', 'active', $1)`, tenantLC, org); err != nil {
		t.Fatal(err)
	}
	setState := func(state string) {
		t.Helper()
		if _, err := fx.admin.Exec(`UPDATE tenants SET state = $2, state_changed_at = now() WHERE id = $1`, tenantLC, state); err != nil {
			t.Fatal(err)
		}
	}
	rows := func() int {
		return rowCount(t, fx.admin, `SELECT count(*) FROM a2a_peer_calls WHERE tenant_id = $1`, tenantLC)
	}
	audits := func() int {
		return rowCount(t, fx.admin, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'agp.a2a.peer-call.create'`, tenantLC)
	}
	guard, err := kill.NewGuard(allowChecker{})
	if err != nil {
		t.Fatal(err)
	}
	on := func(context.Context) bool { return true }
	ids := []string{p2, p3}
	next := func() (string, error) {
		id := ids[0]
		ids = ids[1:]
		return id, nil
	}
	blind := NewHandler(NewService(fx.app, WithPack(on), WithIDs(next), WithClock(func() time.Time { return clock }),
		WithAgents(AgentRegistry{Agents: e.agents}), WithGrants(DelegationRegistry{Delegations: e.grants}), WithKillGuard(guard)))
	create := func(h http.Handler, key string) (int, string) {
		t.Helper()
		rec := serveReq(t, h, withKey(alice, key), http.MethodPost, "/v1/a2a/peer-calls", peerBody(agentA, agentB, cap, prod, "prod-write"))
		return rec.Code, rec.Body.String()
	}

	// 1. Active: the create succeeds.
	if code, body := create(blind, "lc-create-1"); code != http.StatusCreated {
		t.Fatalf("1: active create = %d %s", code, body)
	}

	// 2. Suspended: refused 403 under a guard that sees no kill (a new key and the replay), and by the composed guard.
	setState("suspended")
	beforeRows, beforeAudits := rows(), audits()
	for _, key := range []string{"lc-create-2", "lc-create-1"} {
		if code, body := create(blind, key); code != http.StatusForbidden {
			t.Fatalf("2: suspended create %s = %d %s", key, code, body)
		}
	}
	wantStatus(t, e.call(t, withKey(alice, "lc-create-3"), http.MethodPost, "/v1/a2a/peer-calls", peerBody(agentA, agentB, cap, prod, "prod-write")),
		403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if r, a := rows(), audits(); r != beforeRows || a != beforeAudits {
		t.Fatalf("2: refused creates wrote rows %d -> %d, audit rows %d -> %d", beforeRows, r, beforeAudits, a)
	}

	// 3. Active again: the create succeeds.
	setState("active")
	if code, body := create(blind, "lc-create-4"); code != http.StatusCreated {
		t.Fatalf("3: resumed create = %d %s", code, body)
	}
}
