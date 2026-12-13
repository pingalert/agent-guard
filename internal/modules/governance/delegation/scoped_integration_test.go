//go:build integration

package delegation

// an agent-owner revokes only a delegation to an agent it covers (F9, F29, F30).

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/shared/rbac/binding"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
)

func scopedID(t *testing.T) string {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// scopedAgent registers an agent sponsored by sponsor and returns its id.
func (e *env) scopedAgent(t *testing.T, s scenario, sponsor string) string {
	t.Helper()
	var in agent.AgentInput
	if err := json.Unmarshal(s.Agent, &in); err != nil {
		t.Fatal(err)
	}
	id := scopedID(t)
	in.Name = "scoped-" + id[len(id)-12:]
	raw, _ := json.Marshal(in)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	body["sponsor_principal_id"] = sponsor
	raw, _ = json.Marshal(body)
	e.ids <- id
	e.createAgent(t, tenantA, s.Alice, raw, "scoped-agent-"+id)
	return id
}

// scopedGrant creates an active delegation from Alice to grantee (sponsored by sponsor), as an operator.
func (e *env) scopedGrant(t *testing.T, s scenario, grantee, sponsor string) string {
	t.Helper()
	id := scopedID(t)
	body := map[string]any{}
	for k, v := range s.Delegation {
		body[k] = v
	}
	body["grantee_principal_id"], body["sponsor_principal_id"] = grantee, sponsor
	e.ids <- id
	rec := e.call(t, actorCtx(t, tenantA, s.Alice, "operator", "scoped-grant-"+id), http.MethodPost, "/v1/delegations", body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("grant = %d %s", rec.Code, rec.Body.String())
	}
	return id
}

// scopedBind binds a fresh SCIM user (external id subject) as agent-owner on an owner group holding sponsor.
func scopedBind(t *testing.T, fx *pgFixture, subject, sponsor string) string {
	t.Helper()
	user, group, id := scopedID(t), scopedID(t), scopedID(t)
	if _, err := fx.admin.Exec(`INSERT INTO principals (id, tenant_id, external_id, kind, user_name, active) VALUES ($1, $2, $3, 'user', $4, true)`,
		user, tenantA, subject, "scoped-"+user); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.admin.Exec(`INSERT INTO principals (id, tenant_id, external_id, kind, active, members) VALUES ($1, $2, $3, 'group', true, $4::uuid[])`,
		group, tenantA, "owners-"+group, pq.Array([]string{sponsor})); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.admin.Exec(`INSERT INTO role_bindings (id, tenant_id, subject_kind, subject_id, role, scope_kind, scope_group_id, created_by)
		VALUES ($1, $2, 'principal', $3, 'agent-owner', 'agent_set', $4, $5)`, id, tenantA, user, group, operator); err != nil {
		t.Fatal(err)
	}
	return id
}

// scopedCtx is an agent-owner login whose bridge Actor carries the SCIM subject.
func scopedCtx(t *testing.T, login, subject, key string) context.Context {
	t.Helper()
	return binding.WithActor(actorCtx(t, tenantA, login, "agent-owner", key), binding.Actor{PrincipalID: login, Role: "agent-owner", Subject: subject,
		RequestID: requestID, TraceID: traceID, SpanID: spanID, IdempotencyKey: key, Environment: "local"})
}

func grantState(t *testing.T, fx *pgFixture, id string) string {
	t.Helper()
	var state string
	if err := fx.admin.QueryRow(`SELECT state FROM delegations WHERE id = $1`, id).Scan(&state); err != nil {
		t.Fatal(err)
	}
	return state
}

func keyWrites(t *testing.T, fx *pgFixture, key string) int {
	t.Helper()
	var n int
	if err := fx.admin.QueryRow(`SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND idempotency_key = $2`, tenantA, key).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func revokeAudits(t *testing.T, fx *pgFixture) int {
	t.Helper()
	var n int
	if err := fx.admin.QueryRow(`SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'agp.delegation.revoke'`, tenantA).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func revokePath(id string) string { return "/v1/delegations/" + id + "/revoke" }

// TestDelegationScopedRevoke (F9, F30).
func TestDelegationScopedRevoke(t *testing.T) {
	fx := mustFixture(t)
	s := loadScenario(t, "alice-agent-tool.json")
	e := newEnv(t, fx.app, true)
	sponsorLogin, boundSponsor, outsideSponsor := scopedID(t), scopedID(t), scopedID(t)
	own := e.scopedAgent(t, s, sponsorLogin)
	bound := e.scopedAgent(t, s, boundSponsor)
	outside := e.scopedAgent(t, s, outsideSponsor)
	subject, login, uncovered := "scoped-sub-"+scopedID(t), scopedID(t), scopedID(t)
	scopedBind(t, fx, subject, boundSponsor)

	// The sponsor revokes a delegation to its own agent, with no binding.
	d := e.scopedGrant(t, s, own, sponsorLogin)
	wantOK(t, e.call(t, actorCtx(t, tenantA, sponsorLogin, "agent-owner", "scoped-own-"+d), http.MethodPost, revokePath(d), nil))
	// A login whose SCIM user a binding names on the owner group revokes.
	d = e.scopedGrant(t, s, bound, boundSponsor)
	wantOK(t, e.call(t, scopedCtx(t, login, subject, "scoped-bound-"+d), http.MethodPost, revokePath(d), nil))
	// An agent outside every set: 403, still active, nothing written.
	d = e.scopedGrant(t, s, outside, outsideSponsor)
	audits := revokeAudits(t, fx)
	key := "scoped-outside-" + d
	wantStatus(t, e.call(t, scopedCtx(t, login, subject, key), http.MethodPost, revokePath(d), nil), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if grantState(t, fx, d) != "active" || keyWrites(t, fx, key) != 0 || revokeAudits(t, fx) != audits {
		t.Fatal("a refused revoke changed the delegation or wrote an audit row or event")
	}
	// An operator revokes any.
	wantOK(t, e.call(t, actorCtx(t, tenantA, uncovered, "operator", "scoped-operator-"+d), http.MethodPost, revokePath(d), nil))
	// The agent-owner still cannot grant.
	body := map[string]any{}
	for k, v := range s.Delegation {
		body[k] = v
	}
	body["grantee_principal_id"], body["sponsor_principal_id"] = own, sponsorLogin
	wantStatus(t, e.call(t, actorCtx(t, tenantA, sponsorLogin, "agent-owner", "scoped-grant-owner"), http.MethodPost, "/v1/delegations", body), 403,
		"ERROR_CODE_V1_PERMISSION_DENIED")

	// Replay by an uncovered caller: an admin revokes under K; an agent-owner covering nothing replays K: 403.
	d = e.scopedGrant(t, s, bound, boundSponsor)
	k := "scoped-replay-" + d
	wantOK(t, e.call(t, actorCtx(t, tenantA, operator, "admin", k), http.MethodPost, revokePath(d), nil))
	wantStatus(t, e.call(t, actorCtx(t, tenantA, uncovered, "agent-owner", k), http.MethodPost, revokePath(d), nil), 403, "ERROR_CODE_V1_PERMISSION_DENIED")

	// An absent grantee agent has no owner: the agent-owner's revoke is 403 and the delegation stays active;
	// an operator's is then 200.
	d = e.scopedGrant(t, s, own, sponsorLogin)
	absent := NewHandler(NewService(fx.app, WithPack(func(context.Context) bool { return true }), WithClock(func() time.Time { return clock }),
		WithSponsors(fixedSponsors{})))
	wantStatus(t, serve(t, absent, actorCtx(t, tenantA, sponsorLogin, "agent-owner", "scoped-absent-"+d), http.MethodPost, revokePath(d), nil), 403,
		"ERROR_CODE_V1_PERMISSION_DENIED")
	if grantState(t, fx, d) != "active" {
		t.Fatal("a revoke of a delegation to an absent agent by an agent-owner revoked it")
	}
	wantOK(t, serve(t, absent, actorCtx(t, tenantA, uncovered, "operator", "scoped-absent-op-"+d), http.MethodPost, revokePath(d), nil))
}

// unavailableSponsors fails every sponsor lookup.
type unavailableSponsors struct{}

func (unavailableSponsors) AgentSponsor(context.Context, string) (string, bool, error) {
	return "", false, ErrUnavailable
}

// TestDelegationScopedRevokeSponsorUnavailable (F29): when the sponsor port fails, an agent-owner's revoke is
// 503 ERROR_CODE_V1_UNAVAILABLE; the delegation stays active; no audit row and no event are written.
func TestDelegationScopedRevokeSponsorUnavailable(t *testing.T) {
	fx := mustFixture(t)
	s := loadScenario(t, "alice-agent-tool.json")
	e := newEnv(t, fx.app, true)
	sponsorLogin := scopedID(t)
	d := e.scopedGrant(t, s, e.scopedAgent(t, s, sponsorLogin), sponsorLogin)
	failing := NewHandler(NewService(fx.app, WithPack(func(context.Context) bool { return true }), WithClock(func() time.Time { return clock }),
		WithSponsors(unavailableSponsors{})))
	audits := revokeAudits(t, fx)
	key := "scoped-unavailable-" + d
	wantStatus(t, serve(t, failing, actorCtx(t, tenantA, sponsorLogin, "agent-owner", key), http.MethodPost, revokePath(d), nil), 503, "ERROR_CODE_V1_UNAVAILABLE")
	if grantState(t, fx, d) != "active" || keyWrites(t, fx, key) != 0 || revokeAudits(t, fx) != audits {
		t.Fatal("a revoke with a failing sponsor lookup changed the delegation or wrote an audit row or event")
	}
}

// wantOK asserts a 200 whose body is the revoked delegation.
func wantOK(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if v := decodeView(t, rec); v.State != "revoked" {
		t.Fatalf("view = %+v, want revoked", v)
	}
}
