//go:build integration

package hitl

// an agent-owner denies only a held call of an agent it covers (F6, F30). Every request
// of the shared stack is filed by the fixture's refund agent, whose sponsor is fx.Sponsor, so the callers
// vary: the sponsor itself, a login whose SCIM user a role binding names on an owner group holding the
// sponsor, and a login that covers nothing.

import (
	"context"
	"net/http"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/rbac/binding"
	"github.com/lib/pq"
)

// scopedPrincipal inserts a SCIM principal row as the admin role and returns its id.
func (s *stack) scopedPrincipal(t *testing.T, kind, external string, members ...string) string {
	t.Helper()
	id := newID(t)
	userName := ""
	if kind == "user" {
		userName = "scoped-" + id
	}
	if members == nil {
		members = []string{}
	}
	if _, err := s.admin.Exec(`INSERT INTO principals (id, tenant_id, external_id, kind, user_name, active, members) VALUES ($1, $2, $3, $4, $5, true, $6::uuid[])`,
		id, s.fx.TenantID, external, kind, userName, pq.Array(members)); err != nil {
		t.Fatal(err)
	}
	return id
}

// scopedBinding binds a fresh SCIM user (external id subject) as agent-owner on an owner group holding the
// fixture agent's sponsor; it returns the binding id.
func (s *stack) scopedBinding(t *testing.T, subject string) string {
	t.Helper()
	user := s.scopedPrincipal(t, "user", subject)
	group := s.scopedPrincipal(t, "group", "owners-"+newID(t), s.fx.Sponsor)
	id := newID(t)
	if _, err := s.admin.Exec(`INSERT INTO role_bindings (id, tenant_id, subject_kind, subject_id, role, scope_kind, scope_group_id, created_by)
		VALUES ($1, $2, 'principal', $3, 'agent-owner', 'agent_set', $4, $5)`, id, s.fx.TenantID, user, group, s.fx.Approver); err != nil {
		t.Fatal(err)
	}
	return id
}

// pendingRequest files a fresh approval request of the fixture agent and returns its id.
func (s *stack) pendingRequest(t *testing.T, refund string) string {
	t.Helper()
	run := newID(t)
	rec := serve(t, s.handler, filerCtx(t, s.fx.TenantID, s.fx.Requester, "agent-owner", "scoped-create-"+run), http.MethodPost, "/v1/approvals",
		s.createBody(t, refund, 77, run))
	wantStatus(t, rec, 201, "")
	return decodeRequest(t, rec).ID
}

func (s *stack) requestState(t *testing.T, id string) string {
	t.Helper()
	var state string
	if err := s.admin.QueryRow(`SELECT state FROM hitl_approval_requests WHERE id = $1`, id).Scan(&state); err != nil {
		t.Fatal(err)
	}
	return state
}

func (s *stack) keyWrites(t *testing.T, key string) int {
	t.Helper()
	var n int
	if err := s.admin.QueryRow(`SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND idempotency_key = $2`, s.fx.TenantID, key).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (s *stack) denyAudits(t *testing.T) int {
	t.Helper()
	var n int
	if err := s.admin.QueryRow(`SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'agp.approval.deny'`, s.fx.TenantID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// boundCtx is a login principal acting as agent-owner whose bridge Actor carries the SCIM subject.
func boundCtx(t *testing.T, tenant, login, subject, key string) context.Context {
	t.Helper()
	return binding.WithActor(actorCtx(t, tenant, login, "agent-owner", key), binding.Actor{PrincipalID: login, Role: "agent-owner", Subject: subject,
		RequestID: itRequestID, TraceID: itTrace, SpanID: itSpan, IdempotencyKey: key, Environment: "staging"})
}

// TestHITLScopedDeny (F6, F30).
func TestHITLScopedDeny(t *testing.T) {
	s := mustStack(t)
	fx := s.fx
	deny := func(id string) string { return "/v1/approvals/" + id + "/deny" }

	// The sponsor denies its own agent's held call, with no binding.
	id := s.pendingRequest(t, "rf_s001")
	rec := serve(t, s.handler, actorCtx(t, fx.TenantID, fx.Sponsor, "agent-owner", "scoped-sponsor-"+id), http.MethodPost, deny(id), nil)
	wantStatus(t, rec, 200, "")
	if got := decodeRequest(t, rec).State; got != StateDenied {
		t.Fatalf("sponsor deny state = %s", got)
	}

	// A login whose SCIM user a binding names on the owner group denies.
	subject := "scoped-sub-" + newID(t)
	s.scopedBinding(t, subject)
	login := newID(t)
	id = s.pendingRequest(t, "rf_s002")
	rec = serve(t, s.handler, boundCtx(t, fx.TenantID, login, subject, "scoped-bound-"+id), http.MethodPost, deny(id), nil)
	wantStatus(t, rec, 200, "")
	// Without the bridge's subject the same login covers nothing.
	id = s.pendingRequest(t, "rf_s003")
	audits := s.denyAudits(t)
	key := "scoped-nosubject-" + id
	wantStatus(t, serve(t, s.handler, actorCtx(t, fx.TenantID, login, "agent-owner", key), http.MethodPost, deny(id), nil), 403, "ERROR_CODE_V1_PERMISSION_DENIED")

	// An agent-owner that covers nothing: 403, still pending, nothing audited.
	outsider := newID(t)
	key2 := "scoped-outsider-" + id
	wantStatus(t, serve(t, s.handler, actorCtx(t, fx.TenantID, outsider, "agent-owner", key2), http.MethodPost, deny(id), nil), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if s.requestState(t, id) != StatePending || s.keyWrites(t, key)+s.keyWrites(t, key2) != 0 || s.denyAudits(t) != audits {
		t.Fatal("a refused deny changed the request or wrote an audit row or event")
	}
	// The agent-owner's approve stays refused, even by the sponsor.
	wantStatus(t, serve(t, s.handler, actorCtx(t, fx.TenantID, fx.Sponsor, "agent-owner", "scoped-approve-"+id), http.MethodPost, "/v1/approvals/"+id+"/approve", nil),
		403, "ERROR_CODE_V1_PERMISSION_DENIED")
	// An operator denies any.
	rec = serve(t, s.handler, actorCtx(t, fx.TenantID, outsider, "operator", "scoped-operator-"+id), http.MethodPost, deny(id), nil)
	wantStatus(t, rec, 200, "")

	// Replay after losing coverage: deny under K through a binding, revoke the binding, replay K: 403.
	subject2 := "scoped-sub2-" + newID(t)
	bindingID := s.scopedBinding(t, subject2)
	login2 := newID(t)
	id = s.pendingRequest(t, "rf_s004")
	k := "scoped-replay-" + id
	wantStatus(t, serve(t, s.handler, boundCtx(t, fx.TenantID, login2, subject2, k), http.MethodPost, deny(id), nil), 200, "")
	wantStatus(t, serve(t, s.handler, boundCtx(t, fx.TenantID, login2, subject2, k), http.MethodPost, deny(id), nil), 200, "")
	if _, err := s.admin.Exec(`UPDATE role_bindings SET revoked_by = $2, revoked_at = now() WHERE id = $1`, bindingID, fx.Approver); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, serve(t, s.handler, boundCtx(t, fx.TenantID, login2, subject2, k), http.MethodPost, deny(id), nil), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
}
