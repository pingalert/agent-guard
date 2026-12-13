//go:build integration

package a2a

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

// tenantS is this file's own tenant, so coverage counts only its PeerCalls.
const tenantS = "01999999-0000-7000-8000-000000000005"

// TestSuspendedPeerCallLifecycle: a PeerCall a kill suspended (governance 0036) is
// shown with state suspended and suspended_at, is neither covered nor a source for an onward hop,
// and may be revoked: the revoke is terminal, clears suspended_at and replays byte for byte.
func TestSuspendedPeerCallLifecycle(t *testing.T) {
	fx := mustFixture(t)
	s := loadScenario(t)
	const agentA, agentB, agentC = "01999999-0000-7000-8000-0000000005f1", "01999999-0000-7000-8000-0000000005f2", "01999999-0000-7000-8000-0000000005f3"
	const p1, p2 = "01999999-0000-7000-8000-00000000c601", "01999999-0000-7000-8000-00000000c602"
	e := newEnv(t, fx.app, true, agentA, agentB, agentC, "01999999-0000-7000-8000-00000000da01", p1, p2,
		"01999999-0000-7000-8000-00000000c603", "01999999-0000-7000-8000-00000000c604")
	s.AgentA, s.AgentB, s.AgentC = agentA, agentB, agentC
	s.AgentA0, s.AgentB0, s.AgentC0 = renamed(t, s.AgentA0, "susp-a"), renamed(t, s.AgentB0, "susp-b"), renamed(t, s.AgentC0, "susp-c")
	s.Grant["grantee_principal_id"] = agentA
	alice := seedScenario(t, e, s, tenantS, "susp")
	cap, prod := s.ProdWrite.Capability, s.ProdWrite.Environment
	if rec := e.call(t, withKey(alice, "susp-create-1"), http.MethodPost, "/v1/a2a/peer-calls", peerBody(agentA, agentB, cap, prod, "prod-write")); rec.Code != 201 || decodePeer(t, rec).ID != p1 {
		t.Fatalf("create p1 = %d %s", rec.Code, rec.Body.String())
	}
	if rec := e.call(t, withKey(alice, "susp-create-2"), http.MethodPost, "/v1/a2a/peer-calls", peerBody(agentA, agentC, cap, prod, "internal")); rec.Code != 201 || decodePeer(t, rec).ID != p2 {
		t.Fatalf("create p2 = %d %s", rec.Code, rec.Body.String())
	}

	// 1. A kill suspends p1 (as the kill service would, in its own transaction).
	since := clock.Add(5 * time.Minute)
	if _, err := fx.admin.Exec(`UPDATE a2a_peer_calls SET state = 'suspended', suspended_at = $1 WHERE id = $2`, since, p1); err != nil {
		t.Fatal(err)
	}

	// 2. The API shows the state and suspended_at; p2 has no suspended_at.
	got := e.call(t, alice, http.MethodGet, "/v1/a2a/peer-calls/"+p1, nil)
	if p := decodePeer(t, got); got.Code != 200 || p.State != StateSuspended || p.SuspendedAt == nil || !p.SuspendedAt.Equal(since) || p.RevokedAt != nil {
		t.Fatalf("get suspended = %d %s", got.Code, got.Body.String())
	}
	listed := e.call(t, alice, http.MethodGet, "/v1/a2a/peer-calls", nil)
	var page struct {
		Items []PeerCall `json:"items"`
	}
	if err := json.Unmarshal(listed.Body.Bytes(), &page); err != nil || listed.Code != 200 {
		t.Fatalf("list = %d %s", listed.Code, listed.Body.String())
	}
	seen := 0
	for _, p := range page.Items {
		switch p.ID {
		case p1:
			seen++
			if p.State != StateSuspended || p.SuspendedAt == nil || !p.SuspendedAt.Equal(since) {
				t.Fatalf("listed p1 = %+v", p)
			}
		case p2:
			seen++
			if p.State != StateActive || p.SuspendedAt != nil {
				t.Fatalf("listed p2 = %+v", p)
			}
		}
	}
	if seen != 2 {
		t.Fatalf("list lacks p1 or p2: %s", listed.Body.String())
	}
	if other := e.call(t, alice, http.MethodGet, "/v1/a2a/peer-calls/"+p2, nil); other.Code != 200 || strings.Contains(other.Body.String(), "suspended_at") {
		t.Fatalf("get p2 = %d %s", other.Code, other.Body.String())
	}

	// 3. A suspended PeerCall is not covered.
	cov := e.call(t, alice, http.MethodGet, "/v1/a2a/coverage", nil)
	var coverage Coverage
	if err := json.Unmarshal(cov.Body.Bytes(), &coverage); err != nil || cov.Code != 200 {
		t.Fatalf("coverage = %d %s", cov.Code, cov.Body.String())
	}
	if coverage.Total != 1 || len(coverage.Items) != 1 || coverage.Items[0].PeerCallID != p2 {
		t.Fatalf("coverage with p1 suspended = %s", cov.Body.String())
	}

	// 4. A suspended PeerCall is no source: B's onward hop has none.
	rows := func() int {
		return rowCount(t, fx.admin, `SELECT count(*) FROM a2a_peer_calls WHERE tenant_id = $1`, tenantS)
	}
	before := rows()
	wantStatus(t, e.call(t, withKey(alice, "susp-onward"), http.MethodPost, "/v1/a2a/peer-calls", peerBody(agentB, agentC, cap, prod, "internal")),
		403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if after := rows(); after != before {
		t.Fatalf("onward hop on a suspended source added rows: %d -> %d", before, after)
	}

	// 5. Revoking a suspended PeerCall is terminal and clears suspended_at.
	revoked := e.call(t, withKey(alice, "susp-revoke"), http.MethodPost, "/v1/a2a/peer-calls/"+p1+"/revoke", nil)
	if p := decodePeer(t, revoked); revoked.Code != 200 || p.State != StateRevoked || p.RevokedAt == nil || strings.Contains(revoked.Body.String(), "suspended_at") {
		t.Fatalf("revoke suspended = %d %s", revoked.Code, revoked.Body.String())
	}
	if again := e.call(t, withKey(alice, "susp-revoke"), http.MethodPost, "/v1/a2a/peer-calls/"+p1+"/revoke", nil); again.Code != 200 || again.Body.String() != revoked.Body.String() {
		t.Fatalf("revoke replay = %d %s", again.Code, again.Body.String())
	}
	wantStatus(t, e.call(t, withKey(alice, "susp-revoke-2"), http.MethodPost, "/v1/a2a/peer-calls/"+p1+"/revoke", nil), 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	if n := rowCount(t, fx.admin, `SELECT count(*) FROM a2a_peer_calls WHERE id = $1 AND state = 'revoked' AND suspended_at IS NULL`, p1); n != 1 {
		t.Fatalf("revoked p1 rows with suspended_at NULL = %d", n)
	}
}
