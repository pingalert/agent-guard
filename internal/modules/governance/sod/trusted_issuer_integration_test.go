//go:build integration

package sod

// the trusted_issuer change request kind. An admin files a put or remove, a
// change-approver approves it, and the execute step writes trusted_issuers under governance 0041's
// guard; filing and approving refuse a change that could not apply (412), the reserved tool-gw:
// audience of another tenant is 400, and a change 0041 refuses at execute is recorded failed.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

const (
	tiTenantT = "01900000-0000-7000-8000-0000000071a1"
	tiTenantU = "01900000-0000-7000-8000-0000000071a2"
	tiTenantV = "01900000-0000-7000-8000-0000000071a3"
	tiTenantW = "01900000-0000-7000-8000-0000000071a4"
	tiTenantX = "01900000-0000-7000-8000-0000000071a5"
	tiSubject = "repo:acme/app:ref:refs/heads/main"
)

var tiAgentSeq int

// seedTIAgent writes one live agent of tenant as the owner.
func seedTIAgent(t *testing.T, fx *pgFixture, tenant string) string {
	t.Helper()
	tiAgentSeq++
	id := fmt.Sprintf("01900000-0000-7000-8000-%012x", 0x710000+tiAgentSeq)
	if _, err := fx.admin.Exec(`INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces,
		sponsor_principal_id, qualify_eligible, created_at, updated_at, idempotency_key)
		VALUES ($1, $2, $3, 'hosted', 'hosted', 'enforce', 'optional', $4, true, now(), now(), $3)`, id, tenant, "ti-agent-"+id, admin1); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	return id
}

func deleteTIAgent(t *testing.T, fx *pgFixture, id string) {
	t.Helper()
	if _, err := fx.admin.Exec(`UPDATE agents SET deleted_at = now() WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
}

func tiPayload(name, audience string, subjects map[string]any) map[string]any {
	return map[string]any{"action": "put", "name": name, "issuer": "https://idp.example.com/" + name, "audience": audience,
		"jwks_uri": "https://idp.example.com/" + name + "/keys", "agent_claim": "sub", "max_lifetime_seconds": 900, "subjects": subjects}
}

// fileTI posts a trusted_issuer change request and returns the status and body.
func (h *harness) fileTI(t *testing.T, tenant, role, maker string, payload map[string]any) (int, map[string]any) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"kind": KindTrustedIssuer, "payload": payload})
	return h.do(t, as(t, tenant, role, maker), http.MethodPost, "/v1/change-requests", string(body))
}

// approveTI files payload as an admin and approves it as a change-approver.
func (h *harness) approveTI(t *testing.T, tenant string, payload map[string]any) string {
	t.Helper()
	id := h.create(t, tenant, "admin", admin1, KindTrustedIssuer, payload, "")
	if code, out := h.decide(t, tenant, "change-approver", approver1, id, "approve"); code != http.StatusOK || out["state"] != StateApproved {
		t.Fatalf("approve %v = %d %v", payload["name"], code, out)
	}
	return id
}

func (h *harness) executeTI(t *testing.T, tenant, id string) string {
	t.Helper()
	outcome, err := (WorkflowActivities{Service: h.svc}).ExecuteChange(context.Background(), tenant, id)
	if err != nil {
		t.Fatalf("execute %s: %v", id, err)
	}
	return outcome
}

// registerTI files, approves and executes a put; it must be executed.
func (h *harness) registerTI(t *testing.T, tenant string, payload map[string]any) {
	t.Helper()
	if outcome := h.executeTI(t, tenant, h.approveTI(t, tenant, payload)); outcome != ExecExecuted {
		t.Fatalf("execute put %v = %s, want executed", payload["name"], outcome)
	}
}

// tiRow reads one registration as the owner: its revision and audience, or found false.
func tiRow(t *testing.T, fx *pgFixture, tenant, name string) (revision int, audience string, found bool) {
	t.Helper()
	err := fx.admin.QueryRow(`SELECT revision, audience FROM trusted_issuers WHERE tenant_id = $1 AND name = $2`, tenant, name).Scan(&revision, &audience)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	return revision, audience, true
}

func tiRows(t *testing.T, fx *pgFixture, tenant string) int {
	t.Helper()
	var n int
	if err := fx.admin.QueryRow(`SELECT count(*) FROM trusted_issuers WHERE tenant_id = $1`, tenant).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func executionState(t *testing.T, fx *pgFixture, id string) string {
	t.Helper()
	var state string
	if err := fx.admin.QueryRow(`SELECT execution_state FROM sod_change_requests WHERE id = $1`, id).Scan(&state); err != nil {
		t.Fatal(err)
	}
	return state
}

func requireNotApplicable(t *testing.T, what string, code int, out map[string]any) {
	t.Helper()
	requireDetails(t, what, code, out, http.StatusPreconditionFailed, ReasonTrustedIssuerNotApplicable)
}

// TestTrustedIssuerChangeRequests: filing, deciding and executing trusted_issuer changes.
func TestTrustedIssuerChangeRequests(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx)
	agentT, agentT2, deletedT, agentU := seedTIAgent(t, fx, tiTenantT), seedTIAgent(t, fx, tiTenantT), seedTIAgent(t, fx, tiTenantT), seedTIAgent(t, fx, tiTenantU)
	deleteTIAgent(t, fx, deletedT)
	subjects := map[string]any{tiSubject: agentT}

	// An admin files a put and a change-approver approves it; execution writes revision 1.
	put := tiPayload("ci", "https://github.com/acme-t", subjects)
	h.registerTI(t, tiTenantT, put)
	if revision, audience, found := tiRow(t, fx, tiTenantT, "ci"); !found || revision != 1 || audience != "https://github.com/acme-t" {
		t.Fatalf("registration after the put = %d %q %t, want revision 1", revision, audience, found)
	}
	// A second put of the name with another audience replaces it at revision 2.
	h.registerTI(t, tiTenantT, tiPayload("ci", "https://github.com/acme-t2", subjects))
	if revision, audience, found := tiRow(t, fx, tiTenantT, "ci"); !found || revision != 2 || audience != "https://github.com/acme-t2" {
		t.Fatalf("registration after the replacement = %d %q %t, want revision 2", revision, audience, found)
	}

	// Roles: an operator cannot file, and the maker cannot approve.
	code, out := h.fileTI(t, tiTenantT, "operator", operator1, tiPayload("ops", "https://github.com/ops", subjects))
	requireDetails(t, "operator filing", code, out, http.StatusForbidden, ReasonConflictingRoles)
	pending := h.create(t, tiTenantT, "admin", admin1, KindTrustedIssuer, tiPayload("self", "https://github.com/self", subjects), "")
	code, out = h.decide(t, tiTenantT, "change-approver", admin1, pending, "approve")
	requireDetails(t, "the maker approving", code, out, http.StatusForbidden, ReasonSelfApproval)

	// 400 invalid for another tenant's reserved audience: no row and no deny audit; T's own is 201.
	denies, requests := len(denyRows(t, fx, tiTenantT)), changeRows(t, fx, tiTenantT)
	code, out = h.fileTI(t, tiTenantT, "admin", admin1, tiPayload("squat", "tool-gw:"+tiTenantU, subjects))
	if code != http.StatusBadRequest || !strings.Contains(fmt.Sprint(out["code"]), "INVALID_ARGUMENT") {
		t.Fatalf("T's admin naming tool-gw:<U> = %d %v, want 400 invalid", code, out)
	}
	if len(denyRows(t, fx, tiTenantT)) != denies || changeRows(t, fx, tiTenantT) != requests {
		t.Fatal("a 400 filing left a deny audit row or a change request")
	}
	if code, out = h.fileTI(t, tiTenantT, "admin", admin1, tiPayload("own", "tool-gw:"+tiTenantT, subjects)); code != http.StatusCreated {
		t.Fatalf("T's own reserved audience = %d %v, want 201", code, out)
	}

	// 412 at filing: an agent deleted or of another tenant, a pair another tenant holds, a remove of nothing,
	// U removing T's name.
	code, out = h.fileTI(t, tiTenantT, "admin", admin1, tiPayload("deleted", "https://github.com/del", map[string]any{tiSubject: deletedT}))
	requireNotApplicable(t, "a deleted agent", code, out)
	code, out = h.fileTI(t, tiTenantT, "admin", admin1, tiPayload("foreign", "https://github.com/foreign", map[string]any{tiSubject: agentU}))
	requireNotApplicable(t, "another tenant's agent", code, out)
	uPair := tiPayload("u-pair", "https://github.com/shared", map[string]any{tiSubject: agentU})
	h.registerTI(t, tiTenantU, uPair)
	taken := tiPayload("t-pair", "https://github.com/shared", subjects)
	taken["issuer"] = uPair["issuer"]
	code, out = h.fileTI(t, tiTenantT, "admin", admin1, taken)
	requireNotApplicable(t, "a pair another tenant registered", code, out)
	code, out = h.fileTI(t, tiTenantT, "admin", admin1, map[string]any{"action": "remove", "name": "unknown"})
	requireNotApplicable(t, "a remove of an unknown name", code, out)
	code, out = h.fileTI(t, tiTenantU, "admin", admin1, map[string]any{"action": "remove", "name": "ci"})
	requireNotApplicable(t, "U removing T's name", code, out)

	// 412 at approval for a put whose agent was deleted after filing; rejecting it is 200.
	late := h.create(t, tiTenantT, "admin", admin1, KindTrustedIssuer, tiPayload("late", "https://github.com/late", map[string]any{tiSubject: agentT2}), "")
	deleteTIAgent(t, fx, agentT2)
	code, out = h.decide(t, tiTenantT, "change-approver", approver1, late, "approve")
	requireNotApplicable(t, "approving after the agent was deleted", code, out)
	if code, out = h.decide(t, tiTenantT, "change-approver", approver1, late, "reject"); code != http.StatusOK {
		t.Fatalf("rejecting it = %d %v, want 200", code, out)
	}

	// An eleventh name is 412.
	for i := 2; i <= MaxTrustedIssuers; i++ {
		h.registerTI(t, tiTenantT, tiPayload(fmt.Sprintf("n%02d", i), fmt.Sprintf("https://github.com/n%02d", i), subjects))
	}
	if n := tiRows(t, fx, tiTenantT); n != MaxTrustedIssuers {
		t.Fatalf("T holds %d registrations, want %d", n, MaxTrustedIssuers)
	}
	code, out = h.fileTI(t, tiTenantT, "admin", admin1, tiPayload("eleventh", "https://github.com/eleventh", subjects))
	requireNotApplicable(t, "an eleventh name", code, out)

	// A remove is executed and the row is gone.
	if outcome := h.executeTI(t, tiTenantT, h.approveTI(t, tiTenantT, map[string]any{"action": "remove", "name": "ci"})); outcome != ExecExecuted {
		t.Fatalf("execute remove = %s", outcome)
	}
	if _, _, found := tiRow(t, fx, tiTenantT, "ci"); found {
		t.Fatal("the removed registration is still there")
	}

	// The audit and outbox rows carry no subject value and no URL.
	for _, tenant := range []string{tiTenantT, tiTenantU} {
		var audits, events string
		if err := fx.admin.QueryRow(`SELECT coalesce(string_agg(payload_redacted::text, ' '), '') FROM audit_events WHERE tenant_id = $1`,
			tenant).Scan(&audits); err != nil {
			t.Fatal(err)
		}
		// The event data (the envelope's own dataschema is the platform's schema URL).
		if err := fx.admin.QueryRow(`SELECT coalesce(string_agg((payload->'data')::text, ' '), '') FROM outbox_events WHERE tenant_id = $1`,
			tenant).Scan(&events); err != nil {
			t.Fatal(err)
		}
		if audits == "" || events == "" {
			t.Fatalf("tenant %s has no audit or outbox rows", tenant)
		}
		for _, leak := range []string{tiSubject, "https://", "idp.example.com", "github.com"} {
			for what, text := range map[string]string{"audit": audits, "outbox": events} {
				if i := strings.Index(text, leak); i >= 0 {
					t.Fatalf("tenant %s: %s rows carry %q: ...%s...", tenant, what, leak, text[max(0, i-200):min(len(text), i+100)])
				}
			}
		}
	}
}

// TestTrustedIssuerExecuteInapplicable: an approved change that can no longer apply at execute is
// recorded failed with its audit row, never retried or stranded, and changes no registration.
func TestTrustedIssuerExecuteInapplicable(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx)
	acts := WorkflowActivities{Service: h.svc}
	requireFailed := func(what, tenant, id string) {
		t.Helper()
		outcome, err := acts.ExecuteChange(context.Background(), tenant, id)
		if err != nil || outcome != ExecFailed {
			t.Fatalf("%s: ExecuteChange = %q %v, want failed and no error", what, outcome, err)
		}
		if state := executionState(t, fx, id); state != ExecFailed {
			t.Fatalf("%s: execution_state = %s, want failed", what, state)
		}
		if rows := auditRows(t, fx, tenant, "agp.change.execute"); len(rows) == 0 || rows[len(rows)-1]["_outcome"] != "failed" {
			t.Fatalf("%s: last execute audit row = %v, want failed", what, rows)
		}
	}

	// (i) a put whose agent is soft-deleted after approval.
	agentW := seedTIAgent(t, fx, tiTenantW)
	gone := h.approveTI(t, tiTenantW, tiPayload("gone", "https://github.com/gone", map[string]any{tiSubject: agentW}))
	deleteTIAgent(t, fx, agentW)
	requireFailed("agent deleted after approval", tiTenantW, gone)
	if n := tiRows(t, fx, tiTenantW); n != 0 {
		t.Fatalf("tenant W holds %d registrations after the failed put", n)
	}

	// (ii) T and U each approve a put of one (issuer, audience); T executes first, U fails and T's row stands.
	agentT, agentU := seedTIAgent(t, fx, tiTenantX), seedTIAgent(t, fx, tiTenantV)
	pairT := tiPayload("race", "https://github.com/race", map[string]any{tiSubject: agentT})
	pairU := tiPayload("race-u", "https://github.com/race", map[string]any{tiSubject: agentU})
	pairU["issuer"] = pairT["issuer"]
	first := h.approveTI(t, tiTenantX, pairT)
	second := h.approveTI(t, tiTenantV, pairU)
	if outcome := h.executeTI(t, tiTenantX, first); outcome != ExecExecuted {
		t.Fatalf("first execute = %s", outcome)
	}
	requireFailed("a pair another tenant executed first", tiTenantV, second)
	if _, _, found := tiRow(t, fx, tiTenantX, "race"); !found {
		t.Fatal("the first tenant's registration is gone")
	}
	if n := tiRows(t, fx, tiTenantV); n != 0 {
		t.Fatalf("tenant V holds %d registrations after the failed put", n)
	}

	// (iii) at 9 registrations two new names are approved; the first executes, the second fails.
	agentV := seedTIAgent(t, fx, tiTenantV)
	subjects := map[string]any{tiSubject: agentV}
	for i := 1; i < MaxTrustedIssuers; i++ {
		h.registerTI(t, tiTenantV, tiPayload(fmt.Sprintf("v%02d", i), fmt.Sprintf("https://github.com/v%02d", i), subjects))
	}
	tenth := h.approveTI(t, tiTenantV, tiPayload("v10", "https://github.com/v10", subjects))
	eleventh := h.approveTI(t, tiTenantV, tiPayload("v11", "https://github.com/v11", subjects))
	if outcome := h.executeTI(t, tiTenantV, tenth); outcome != ExecExecuted {
		t.Fatalf("the tenth execute = %s", outcome)
	}
	requireFailed("an eleventh registration", tiTenantV, eleventh)
	if n := tiRows(t, fx, tiTenantV); n != MaxTrustedIssuers {
		t.Fatalf("tenant V holds %d registrations, want %d", n, MaxTrustedIssuers)
	}
}
