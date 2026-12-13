//go:build integration

package riskcontext

// an agent-owner rejects only a trust proposal of an agent it covers; a blast-radius
// proposal names a tool, which no agent set holds (F11).

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/rbac/binding"
	"github.com/lib/pq"
)

// seedSponsoredAgent registers an agent sponsored by sponsor and returns its id.
func seedSponsoredAgent(t *testing.T, db *sql.DB, sponsor string) string {
	t.Helper()
	id := newUUID(t)
	inTenant(t, db, tenantA, func(ctx context.Context, tx *sql.Tx) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces,
			sponsor_principal_id, qualify_eligible, created_at, updated_at, idempotency_key)
			VALUES ($1,$2,$3,'hosted','hosted','enforce','optional',$4,true,now(),now(),$5)`, id, tenantA, "rc-scoped-"+id, sponsor, "rc-scoped-"+id); err != nil {
			t.Fatal(err)
		}
	})
	return id
}

// bindScoped binds a fresh SCIM user (external id subject) as agent-owner on an owner group holding sponsor.
func bindScoped(t *testing.T, admin *sql.DB, subject, sponsor string) {
	t.Helper()
	user, group := newUUID(t), newUUID(t)
	if _, err := admin.Exec(`INSERT INTO principals (id, tenant_id, external_id, kind, user_name, active) VALUES ($1, $2, $3, 'user', $4, true)`,
		user, tenantA, subject, "rc-"+user); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(`INSERT INTO principals (id, tenant_id, external_id, kind, active, members) VALUES ($1, $2, $3, 'group', true, $4::uuid[])`,
		group, tenantA, "owners-"+group, pq.Array([]string{sponsor})); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(`INSERT INTO role_bindings (id, tenant_id, subject_kind, subject_id, role, scope_kind, scope_group_id, created_by)
		VALUES ($1, $2, 'principal', $3, 'agent-owner', 'agent_set', $4, $5)`, newUUID(t), tenantA, user, group, bob); err != nil {
		t.Fatal(err)
	}
}

// rejectAs posts a reject as caller c, with the bridge's binding Actor carrying subject when it is set.
func (h *pgHarness) rejectAs(c caller, subject, id string) *httptest.ResponseRecorder {
	h.t.Helper()
	ctx := c.ctx(h.t)
	if subject != "" {
		ctx = binding.WithActor(ctx, binding.Actor{PrincipalID: c.principal, Role: c.role, Subject: subject})
	}
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, rejectPath(id), strings.NewReader("")).WithContext(ctx))
	return rec
}

func wantCode(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	var e struct {
		Code string `json:"code"`
	}
	if rec.Code != status || json.Unmarshal(rec.Body.Bytes(), &e) != nil || e.Code != code {
		t.Fatalf("status %d body %s, want %d %s", rec.Code, rec.Body.String(), status, code)
	}
}

// TestRiskContextScopedRejectIntegration (F11).
func TestRiskContextScopedRejectIntegration(t *testing.T) {
	h := newPGHarness(t)
	hh := h.harness()
	login, boundSponsor, subject := newUUID(t), newUUID(t), "rc-sub-"+newUUID(t)
	bindScoped(t, h.fx.admin, subject, boundSponsor)
	ownAgent := seedSponsoredAgent(t, h.fx.app, login)
	boundAgent := seedSponsoredAgent(t, h.fx.app, boundSponsor)
	outsideAgent := seedSponsoredAgent(t, h.fx.app, newUUID(t))
	tool := seedTool(t, h.fx.app, tenantA, uniqueTool(t, "payments.scoped"), 1)
	propose := func(body string) Proposal {
		p, rec := hh.propose(human(alice, key(t, "rc-scoped")), body)
		mustStatus(t, rec, http.StatusCreated, "")
		return p
	}
	owner := caller{principal: login, role: "agent-owner", kind: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER, tenant: tenantA}

	// Covered: the sponsor itself, and a binding of the caller's SCIM user on the owner group.
	if rec := h.rejectAs(owner, "", propose(trustBody(ownAgent, 40, 0)).ID); rec.Code != http.StatusOK {
		t.Fatalf("sponsor reject = %d %s", rec.Code, rec.Body.String())
	}
	if rec := h.rejectAs(owner, subject, propose(trustBody(boundAgent, 40, 0)).ID); rec.Code != http.StatusOK {
		t.Fatalf("bound reject = %d %s", rec.Code, rec.Body.String())
	}
	// Uncovered: a trust proposal outside every set, and any blast-radius proposal, are 403 (not 503).
	outside := propose(trustBody(outsideAgent, 40, 0))
	blast := propose(blastBody(tool, 1, 3, 0))
	audits := h.count(`SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'agp.risk.context.reject'`, tenantA)
	for _, p := range []Proposal{outside, blast} {
		wantCode(t, h.rejectAs(owner, subject, p.ID), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
		if h.count(`SELECT count(*) FROM risk_context_proposals WHERE id = $1 AND state = 'pending'`, p.ID) != 1 {
			t.Fatalf("%s is no longer pending after a refused reject", p.ID)
		}
	}
	if h.count(`SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'agp.risk.context.reject'`, tenantA) != audits {
		t.Fatal("a refused reject was audited")
	}
	// An operator rejects both.
	for _, p := range []Proposal{outside, blast} {
		if rec := h.rejectAs(human(bob, ""), "", p.ID); rec.Code != http.StatusOK {
			t.Fatalf("operator reject = %d %s", rec.Code, rec.Body.String())
		}
	}
}
