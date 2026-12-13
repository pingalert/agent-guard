//go:build integration

package hitl

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"reflect"
	"testing"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
)

// review F1 and F2 against Postgres: who may file which envelope, and whose score and
// breakdown an approval stores.

// auditOfRequest returns reported_score and recomputed_score of the newest
// agp.approval.request audit row of tenant.
func (s *stack) auditOfRequest(t *testing.T, tenant string) (reported, recomputed sql.NullString) {
	t.Helper()
	if err := s.admin.QueryRow(`SELECT payload_redacted->>'reported_score', payload_redacted->>'recomputed_score' FROM audit_events
		WHERE tenant_id = $1 AND action = 'agp.approval.request' ORDER BY sequence DESC LIMIT 1`, tenant).Scan(&reported, &recomputed); err != nil {
		t.Fatal(err)
	}
	return reported, recomputed
}

// TestCreateEnvelopeTypeIsTheCallersOwn (F1): the fixture's AGENT-typed envelope is filed by
// the agent only. A person presenting the agent's id with any role, typed USER or not typed
// at all, is 403 and nothing is written; so is the agent filing a USER-typed envelope. A
// person's USER-typed envelope for their own id is accepted as before.
func TestCreateEnvelopeTypeIsTheCallersOwn(t *testing.T) {
	s := mustStack(t)
	fx := s.fx
	objectCount := func() int {
		s.objects.mu.Lock()
		defer s.objects.mu.Unlock()
		return len(s.objects.objects)
	}
	typed := func(principal, kind string, run string) map[string]any {
		var body map[string]any
		if err := json.Unmarshal(s.createBody(t, "rf_f1_"+testHex(3), 11, run), &body); err != nil {
			t.Fatal(err)
		}
		body["invocation"].(map[string]any)["envelope"].(map[string]any)["principal"] = map[string]any{"id": principal, "type": kind}
		return body
	}
	caller := func(principal, role, key string, kind platformv1.PrincipalTypeV1) *Actor {
		return &Actor{PrincipalID: principal, Role: role, RequestID: itRequestID, TraceID: itTrace, SpanID: itSpan, IdempotencyKey: key, Environment: "staging", PrincipalType: kind}
	}
	file := func(actor *Actor, body map[string]any) int {
		t.Helper()
		ctx := actorCtx(t, fx.TenantID, actor.PrincipalID, actor.Role, actor.IdempotencyKey)
		return serve(t, s.handler, WithActor(ctx, *actor), http.MethodPost, "/v1/approvals", body).Code
	}
	before, objects := s.writeCounts(t), objectCount()
	run := newID(t)
	for name, tc := range map[string]struct {
		actor *Actor
		body  map[string]any
	}{
		// The reviewer's chain stops here: there is no approval to approve or to resume.
		"person_untyped_agent_envelope_admin":       {caller(fx.Requester, "admin", "f1-a-"+run, 0), typed(fx.Requester, "PRINCIPAL_TYPE_V1_AGENT", run)},
		"person_untyped_agent_envelope_agent_owner": {caller(fx.Requester, "agent-owner", "f1-b-"+run, 0), typed(fx.Requester, "PRINCIPAL_TYPE_V1_AGENT", run)},
		"person_user_agent_envelope":                {caller(fx.Requester, "operator", "f1-c-"+run, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER), typed(fx.Requester, "PRINCIPAL_TYPE_V1_AGENT", run)},
		"another_person_agent_envelope_own_id":      {caller(fx.Approver, "admin", "f1-d-"+run, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER), typed(fx.Approver, "PRINCIPAL_TYPE_V1_AGENT", run)},
		"service_agent_envelope":                    {caller(fx.Requester, "admin", "f1-e-"+run, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE), typed(fx.Requester, "PRINCIPAL_TYPE_V1_AGENT", run)},
		"agent_user_envelope":                       {caller(fx.Requester, "agent", "f1-f-"+run, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT), typed(fx.Requester, "PRINCIPAL_TYPE_V1_USER", run)},
		"agent_service_envelope":                    {caller(fx.Requester, "agent", "f1-g-"+run, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT), typed(fx.Requester, "PRINCIPAL_TYPE_V1_SERVICE", run)},
	} {
		if code := file(tc.actor, tc.body); code != http.StatusForbidden {
			t.Fatalf("%s = %d, want 403", name, code)
		}
	}
	if after := s.writeCounts(t); after != before || objectCount() != objects {
		t.Fatalf("a refused filing wrote: %v -> %v, objects %d -> %d", before, after, objects, objectCount())
	}

	// Controls: the agent's own AGENT-typed envelope, and a person's own USER-typed one.
	if code := file(caller(fx.Requester, "agent", "f1-ok-agent-"+run, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT), typed(fx.Requester, "PRINCIPAL_TYPE_V1_AGENT", run)); code != http.StatusCreated {
		t.Fatalf("the agent's own filing = %d, want 201", code)
	}
	for name, kind := range map[string]platformv1.PrincipalTypeV1{"untyped": 0, "user": platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER} {
		if code := file(caller(fx.Sponsor, "agent-owner", "f1-ok-"+name+"-"+run, kind), typed(fx.Sponsor, "PRINCIPAL_TYPE_V1_USER", newID(t))); code != http.StatusCreated {
			t.Fatalf("a person's own USER-typed filing (%s) = %d, want 201", name, code)
		}
	}
}

// TestAgentFilingStoresTheRecompute (F2): what an agent-filed approval stores, and every
// reader is shown, is the platform's recomputed score and breakdown, whatever lines the agent
// filed. A person's filed score and breakdown are stored as filed.
func TestAgentFilingStoresTheRecompute(t *testing.T) {
	s := mustStack(t)
	fx := s.fx
	// The gateway's own lines for the fixture call (the fixture files them honestly).
	var honest struct {
		RiskScore     int          `json:"risk_score"`
		RiskBreakdown []RiskFactor `json:"risk_breakdown"`
	}
	if err := json.Unmarshal(fx.Create, &honest); err != nil || honest.RiskScore != 85 || len(honest.RiskBreakdown) != 7 {
		t.Fatalf("fixture: %+v %v", honest, err)
	}
	fabricated := []RiskFactor{{Factor: "base_risk", Points: 2}, {Factor: "trust", Points: -30}}
	body := func(run string, score int, breakdown []RiskFactor) map[string]any {
		var b map[string]any
		if err := json.Unmarshal(s.createBody(t, "rf_f2_"+testHex(3), 12, run), &b); err != nil {
			t.Fatal(err)
		}
		b["risk_score"], b["risk_breakdown"] = score, breakdown
		return b
	}
	read := func(id string) ApprovalRequest {
		t.Helper()
		rec := serve(t, s.handler, actorCtx(t, fx.TenantID, fx.Approver, "admin", ""), http.MethodGet, "/v1/approvals/"+id, nil)
		wantStatus(t, rec, http.StatusOK, "")
		return decodeRequest(t, rec)
	}
	listed := func(id string) ApprovalRequest {
		t.Helper()
		rec := serve(t, s.handler, actorCtx(t, fx.TenantID, fx.Approver, "admin", ""), http.MethodGet, "/v1/approvals?state=pending", nil)
		wantStatus(t, rec, http.StatusOK, "")
		var page struct {
			Items []ApprovalRequest `json:"items"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		for _, item := range page.Items {
			if item.ID == id {
				return item
			}
		}
		t.Fatalf("approval %s is not in the inbox", id)
		return ApprovalRequest{}
	}

	for name, tc := range map[string]struct {
		score     int
		breakdown []RiskFactor
	}{
		"right_score_fabricated_breakdown": {85, fabricated},
		"right_score_empty_breakdown":      {85, []RiskFactor{}},
		"overstated_score":                 {100, fabricated},
		"honest":                           {85, honest.RiskBreakdown},
	} {
		t.Run("agent/"+name, func(t *testing.T) {
			run := newID(t)
			filed := body(run, tc.score, tc.breakdown)
			agent := filerCtx(t, fx.TenantID, fx.Requester, "agent", "f2-"+run)
			rec := serve(t, s.handler, agent, http.MethodPost, "/v1/approvals", filed)
			wantStatus(t, rec, http.StatusCreated, "")
			created := decodeRequest(t, rec)
			for where, got := range map[string]ApprovalRequest{"create response": created, "GET /v1/approvals/{id}": read(created.ID), "the inbox": listed(created.ID),
				"an idempotent retry": decodeRequest(t, serve(t, s.handler, agent, http.MethodPost, "/v1/approvals", filed))} {
				if got.ID != created.ID || got.RiskScore != honest.RiskScore || !reflect.DeepEqual(got.RiskBreakdown, honest.RiskBreakdown) {
					t.Fatalf("%s shows %d %+v, want the recompute %d %+v", where, got.RiskScore, got.RiskBreakdown, honest.RiskScore, honest.RiskBreakdown)
				}
			}
			// The audit row keeps what was filed next to what was computed.
			reported, recomputed := s.auditOfRequest(t, fx.TenantID)
			if reported.String != jsonInt(tc.score) || recomputed.String != jsonInt(honest.RiskScore) {
				t.Fatalf("audit: reported_score %q recomputed_score %q, want %d and %d", reported.String, recomputed.String, tc.score, honest.RiskScore)
			}
		})
	}
	// An understated score is still refused, whatever the breakdown says.
	run := newID(t)
	before := s.writeCounts(t)
	rec := serve(t, s.handler, filerCtx(t, fx.TenantID, fx.Requester, "agent", "f2-low-"+run), http.MethodPost, "/v1/approvals", body(run, 84, honest.RiskBreakdown))
	wantStatus(t, rec, http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT")
	if after := s.writeCounts(t); after != before {
		t.Fatalf("an understated filing wrote: %v -> %v", before, after)
	}

	// A person: the filed score and breakdown are stored as filed, and nothing is recomputed.
	t.Run("person", func(t *testing.T) {
		run := newID(t)
		filed := body(run, 1, fabricated)
		filed["invocation"].(map[string]any)["envelope"].(map[string]any)["principal"] = map[string]any{"id": fx.Sponsor, "type": "PRINCIPAL_TYPE_V1_USER"}
		rec := serve(t, s.handler, actorCtx(t, fx.TenantID, fx.Sponsor, "agent-owner", "f2-person-"+run), http.MethodPost, "/v1/approvals", filed)
		wantStatus(t, rec, http.StatusCreated, "")
		created := decodeRequest(t, rec)
		for where, got := range map[string]ApprovalRequest{"create response": created, "GET /v1/approvals/{id}": read(created.ID), "the inbox": listed(created.ID)} {
			if got.RiskScore != 1 || !reflect.DeepEqual(got.RiskBreakdown, fabricated) || got.RequesterPrincipalID != fx.Sponsor {
				t.Fatalf("%s shows %d %+v, want the filed 1 %+v", where, got.RiskScore, got.RiskBreakdown, fabricated)
			}
		}
		reported, recomputed := s.auditOfRequest(t, fx.TenantID)
		if reported.String != "1" || recomputed.Valid {
			t.Fatalf("audit: reported_score %q, recomputed_score present %v (want 1 and none)", reported.String, recomputed.Valid)
		}
	})
}

func jsonInt(n int) string {
	raw, _ := json.Marshal(n)
	return string(raw)
}
