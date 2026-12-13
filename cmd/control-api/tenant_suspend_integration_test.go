//go:build integration

// a tenant suspended through the composed lifecycle API is refused at control-api's points through
// the kill guard, over PostgreSQL and Valkey (Testcontainers).

package main

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
)

// tsSeedTenant registers tenant as active (the lifecycle API reads and moves this row).
func tsSeedTenant(t *testing.T, fx *aeFx, tenant, org, slug string) {
	t.Helper()
	if _, err := fx.admin.Exec(`INSERT INTO organizations (id, name, tenant_id) VALUES ($1, 'suspend-test', $2)`, org, tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.admin.Exec(`INSERT INTO tenants (id, organization_id, slug, state, tenant_id) VALUES ($1, $2, $3, 'active', $1)`, tenant, org, slug); err != nil {
		t.Fatal(err)
	}
}

// TestTenantSuspendRefusesControlAPIPoints: through the composed control API, a
// suspend of tenant B refuses nothing in tenant A; a suspend of A republishes A's snapshot and then refuses A's
// run starts (403, no run row, no audit row), its completions (403, tenant_suspended on the audit row, nothing
// spent) and its PeerCall creates (403 PERMISSION_DENIED), while A's admin still reads A's lifecycle; the resume
// republishes again and A's starts, completions and PeerCall creates go on. The PeerCall agents are not seeded,
// so an admitted create passes the kill check and admission and is answered 404 at the agent lookup (not 403).
func TestTenantSuspendRefusesControlAPIPoints(t *testing.T) {
	pub := &fakeSnapshotPublisher{}
	fx := newRunTaintFx(t, true, withCompletion(t, func(c *completionConfig) { c.gatewayMock = true }), func(d *deps) { d.lifecyclePub = pub })
	tsSeedTenant(t, fx, tenantA, "01900000-0000-7000-8000-0000000f0a01", "suspend-a")
	tsSeedTenant(t, fx, tenantB, "01900000-0000-7000-8000-0000000f0a02", "suspend-b")
	if err := fx.objects.Put(object.ObjectRef{TenantID: tenantA, Key: "prompts/demo.txt"}, []byte("hello gateway")); err != nil {
		t.Fatal(err)
	}
	v := fx.version(t, "tenant-suspend", nil)
	idem := 0
	complete := func(trace string) itResp {
		idem++
		body := fmt.Sprintf(`{"purpose":"evaluate","classification":["internal"],"model":"%s","prompt_ref":"prompts/demo.txt","idempotency_key":"ts-%d","trace_id":"%s"}`,
			mockModelName, idem, trace)
		return fx.call(t, http.MethodPost, "/api/v1/model-gateway/completions", body, sessionA, csrfA, "")
	}
	lifecycle := func(session, csrf, tenant, action, key string) itResp {
		return fx.call(t, http.MethodPost, "/api/v1/tenants/"+tenant+"/"+action, "", session, csrf, key)
	}
	peerCall := func(key string) itResp {
		body := `{"caller_agent_id":"01900000-0000-7000-8000-0000000a9e11","callee_agent_id":"01900000-0000-7000-8000-0000000a9e12",` +
			`"capability":"github.pr.merge","environment":"prod-saas","trust_tier":"internal"}`
		return fx.call(t, http.MethodPost, "/v1/a2a/peer-calls", body, sessionA, csrfA, key)
	}

	// 1. Tenant B suspended: A's start and completion go on.
	if got := lifecycle(sessB, csrfB, tenantB, "suspend", "ts-suspend-b"); got.code != http.StatusOK || !strings.Contains(got.body, `"state":"suspended"`) {
		t.Fatalf("1: suspend B = %d %s", got.code, got.body)
	}
	if got := fx.start(t, v.id, "ts-start-1"); got.code != http.StatusCreated {
		t.Fatalf("1: A's start under B's suspension = %d %s", got.code, got.body)
	}
	if got := complete("b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1"); got.code != http.StatusOK {
		t.Fatalf("1: A's completion under B's suspension = %d %s", got.code, got.body)
	}
	if got := peerCall("ts-peer-1"); got.code != http.StatusNotFound {
		t.Fatalf("1: A's PeerCall create under B's suspension = %d %s, want 404 (past the kill check and admission, at the unseeded agents)", got.code, got.body)
	}

	// 2. A suspended: the snapshot is republished and every point refuses A.
	if got := lifecycle(sessionA, csrfA, tenantA, "suspend", "ts-suspend-a"); got.code != http.StatusOK || !strings.Contains(got.body, `"state":"suspended"`) {
		t.Fatalf("2: suspend A = %d %s", got.code, got.body)
	}
	if got := pub.published(); len(got) != 2 || got[0] != tenantB || got[1] != tenantA {
		t.Fatalf("2: republished %v, want B then A", got)
	}
	runs, starts := fx.runs(t, v.id), fx.audits(t, "agp.agent.run.start")
	if got := fx.start(t, v.id, "ts-start-2"); got.code != http.StatusForbidden || !strings.Contains(got.body, `"ERROR_CODE_V1_PERMISSION_DENIED"`) {
		t.Fatalf("2: suspended start = %d %s", got.code, got.body)
	}
	if fx.runs(t, v.id) != runs || fx.audits(t, "agp.agent.run.start") != starts {
		t.Fatalf("2: refused start wrote runs %d -> %d, audit rows %d -> %d", runs, fx.runs(t, v.id), starts, fx.audits(t, "agp.agent.run.start"))
	}
	const suspendedTrace = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"
	if got := complete(suspendedTrace); got.code != http.StatusForbidden {
		t.Fatalf("2: suspended completion = %d %s", got.code, got.body)
	}
	var outcome, reason string
	if err := fx.admin.QueryRow(`SELECT outcome, payload_redacted->>'reason' FROM audit_events WHERE tenant_id = $1 AND action = 'agp.model.complete'
		AND trace_id = $2`, tenantA, suspendedTrace).Scan(&outcome, &reason); err != nil || outcome != "failed" || reason != kill.ReasonTenantSuspended {
		t.Fatalf("2: suspended completion audit = %s %s %v", outcome, reason, err)
	}
	if got := peerCall("ts-peer-2"); got.code != http.StatusForbidden || !strings.Contains(got.body, `"ERROR_CODE_V1_PERMISSION_DENIED"`) {
		t.Fatalf("2: suspended PeerCall create = %d %s", got.code, got.body)
	}
	if got := fx.call(t, http.MethodGet, "/api/v1/tenants/"+tenantA+"/lifecycle", "", sessionA, csrfA, ""); got.code != http.StatusOK || !strings.Contains(got.body, `"state":"suspended"`) {
		t.Fatalf("2: suspended tenant's lifecycle read = %d %s", got.code, got.body)
	}

	// 3. A resumed: republished, and A's start and completion go on.
	if got := lifecycle(sessionA, csrfA, tenantA, "resume", "ts-resume-a"); got.code != http.StatusOK || !strings.Contains(got.body, `"state":"active"`) {
		t.Fatalf("3: resume A = %d %s", got.code, got.body)
	}
	if got := pub.published(); len(got) != 3 || got[2] != tenantA {
		t.Fatalf("3: republished %v, want A again", got)
	}
	if got := fx.start(t, v.id, "ts-start-3"); got.code != http.StatusCreated {
		t.Fatalf("3: resumed start = %d %s", got.code, got.body)
	}
	if got := complete("b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3"); got.code != http.StatusOK {
		t.Fatalf("3: resumed completion = %d %s", got.code, got.body)
	}
	if got := peerCall("ts-peer-3"); got.code != http.StatusNotFound {
		t.Fatalf("3: resumed PeerCall create = %d %s, want 404 (past the kill check and admission, at the unseeded agents)", got.code, got.body)
	}
}
