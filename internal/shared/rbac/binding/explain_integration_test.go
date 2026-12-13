//go:build integration

package binding

// GET /v1/rbac/effective against Postgres 18.6 as tenancy_app (spec F5 to F8, F10 integration
// half, F11, F17). Fixtures are inserted as the admin role through the package's pgFixture helpers.

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
)

// explainAs is a bridged caller of tenant: principal acting in role, with the session subject.
func explainAs(t *testing.T, tenant, principal, role, subject string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: principal, Role: role, Subject: subject, RequestID: newID(t),
		TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", Environment: "local"})
}

// explain runs Explain on the tenancy_app pool and requires an answer with a coverage.
func (fx *pgFixture) explain(t *testing.T, ctx context.Context, in ExplainQuery) Effective {
	t.Helper()
	out, err := NewService(fx.app).Explain(ctx, in)
	if err != nil {
		t.Fatalf("Explain(%+v): %v", in, err)
	}
	if out.Coverage == nil || out.Coverage.Sponsors == nil || out.Coverage.Bindings == nil {
		t.Fatalf("Explain(%+v): no coverage: %+v", in, out.Coverage)
	}
	return out
}

// members reads a SCIM group's members as the admin role.
func (fx *pgFixture) members(t *testing.T, group string) []string {
	t.Helper()
	var out []string
	if err := fx.admin.QueryRow(`SELECT members::text[] FROM principals WHERE id = $1`, group).Scan(pq.Array(&out)); err != nil {
		t.Fatal(err)
	}
	return out
}

func bindingIDs(cov *Coverage) []string {
	ids := []string{}
	for _, b := range cov.Bindings {
		ids = append(ids, b.ID)
	}
	return ids
}

func sortedIDs(ids ...string) []string {
	out := slices.Clone(ids)
	if out == nil {
		out = []string{}
	}
	sort.Strings(out)
	return out
}

// TestExplainCoversParity (F5, F6): for the caller itself, the explanation is Covers' CTE read out. Every owner of the
// fixture is covered exactly when it is in sponsors or a member of a listed binding's owner group; the lists are
// exact (the login id and the SCIM self as sponsors; the principal and group bindings that count, none of the
// inactive, revoked, other-role, other-user or login-id ones); coverage.resolved is session.
func TestExplainCoversParity(t *testing.T) {
	fx := mustFixture(t)
	const role = "agent-owner"
	login, subject := newID(t), "sub-xp-"+newID(t)
	user := fx.scimUser(t, itTenantA, subject, true)
	other := fx.scimUser(t, itTenantA, "sub-xp-other-"+newID(t), true)
	stranger := fx.scimUser(t, itTenantA, "ext-xp-stranger-"+newID(t), true)
	owners := map[string]string{"login id": login, "SCIM self": user, "another SCIM user": stranger, "unknown": newID(t)}
	owner := func(label string) string {
		id := newID(t)
		owners[label] = id
		return id
	}
	g1 := fx.scimGroup(t, itTenantA, true, owner("principal binding"))
	b1 := fx.bindRow(t, itTenantA, SubjectPrincipal, user, role, g1, false)
	subjectGroup := fx.scimGroup(t, itTenantA, true, other, user)
	g2 := fx.scimGroup(t, itTenantA, true, owner("group binding"))
	b2 := fx.bindRow(t, itTenantA, SubjectGroup, subjectGroup, role, g2, false)
	fx.bindRow(t, itTenantA, SubjectPrincipal, user, role, fx.scimGroup(t, itTenantA, false, owner("inactive owner group")), false)
	fx.bindRow(t, itTenantA, SubjectGroup, fx.scimGroup(t, itTenantA, false, user), role,
		fx.scimGroup(t, itTenantA, true, owner("inactive subject group")), false)
	fx.bindRow(t, itTenantA, SubjectPrincipal, user, role, fx.scimGroup(t, itTenantA, true, owner("revoked binding")), true)
	fx.bindRow(t, itTenantA, SubjectPrincipal, user, "operator", fx.scimGroup(t, itTenantA, true, owner("another role")), false)
	fx.bindRow(t, itTenantA, SubjectPrincipal, stranger, role, fx.scimGroup(t, itTenantA, true, owner("another user's binding")), false)
	fx.bindRow(t, itTenantA, SubjectGroup, fx.scimGroup(t, itTenantA, true, other), role,
		fx.scimGroup(t, itTenantA, true, owner("group without the caller")), false)
	fx.bindRow(t, itTenantA, SubjectGroup, fx.scimGroup(t, itTenantA, true, login), role,
		fx.scimGroup(t, itTenantA, true, owner("group holding the login id")), false)
	// A second caller whose SCIM user is inactive: it is no SCIM self, and its binding does not count.
	login2, subject2 := newID(t), "sub-xp-inactive-"+newID(t)
	inactive := fx.scimUser(t, itTenantA, subject2, false)
	fx.bindRow(t, itTenantA, SubjectPrincipal, inactive, role, fx.scimGroup(t, itTenantA, true, owner("inactive subject user")), false)
	owners["inactive SCIM self"] = inactive
	owners["second caller's login id"] = login2

	for _, c := range []struct {
		label, login, subject string
		sponsors, bindings    []string
		covered               []string
	}{
		{"self with SCIM self", login, subject, sortedIDs(login, user), sortedIDs(b1, b2),
			[]string{"login id", "SCIM self", "principal binding", "group binding"}},
		{"self without a session subject", login, "", sortedIDs(login), sortedIDs(), []string{"login id"}},
		{"self with an inactive SCIM user", login2, subject2, sortedIDs(login2), sortedIDs(), []string{"second caller's login id"}},
	} {
		out := fx.explain(t, explainAs(t, itTenantA, c.login, role, c.subject), ExplainQuery{})
		cov := out.Coverage
		if out.Principal != (ExplainedPrincipal{ID: c.login, Role: role, RoleSource: RoleFromSession}) || cov.Resolved != ResolvedSession || cov.Truncated {
			t.Errorf("%s: principal %+v resolved %q truncated %v, want the caller, session", c.label, out.Principal, cov.Resolved, cov.Truncated)
		}
		if !slices.Equal(cov.Sponsors, c.sponsors) || !slices.Equal(bindingIDs(cov), c.bindings) {
			t.Errorf("%s: sponsors %v bindings %v, want %v %v", c.label, cov.Sponsors, bindingIDs(cov), c.sponsors, c.bindings)
		}
		groups := map[string][]string{}
		for _, b := range cov.Bindings {
			want := map[string]CountedBinding{
				b1: {ID: b1, Subject: SubjectRef{Kind: SubjectPrincipal, ID: user}, Scope: ScopeRef{Kind: ScopeAgentSet, OwnerGroupID: g1}},
				b2: {ID: b2, Subject: SubjectRef{Kind: SubjectGroup, ID: subjectGroup}, Scope: ScopeRef{Kind: ScopeAgentSet, OwnerGroupID: g2}},
			}[b.ID]
			if b != want {
				t.Errorf("%s: binding %+v, want %+v", c.label, b, want)
			}
			groups[b.Scope.OwnerGroupID] = fx.members(t, b.Scope.OwnerGroupID)
		}
		var covered []string
		for label, id := range owners {
			decided := fx.covers(t, caller(c.login, role, c.subject), itTenantA, c.login, role, id)
			explained := slices.Contains(cov.Sponsors, id)
			for _, members := range groups {
				explained = explained || slices.Contains(members, id)
			}
			if decided != explained {
				t.Errorf("%s: owner %q: Covers %v, explanation %v", c.label, label, decided, explained)
			}
			if decided {
				covered = append(covered, label)
			}
		}
		sort.Strings(covered)
		want := sortedIDs(c.covered...)
		if !slices.Equal(sortedIDs(covered...), want) {
			t.Errorf("%s: covered %v, want %v", c.label, covered, want)
		}
	}
}

// TestExplainOtherSCIMUser (F7, F17): an admin or auditor with its own SCIM self and binding explains another
// principal by its SCIM user id: the target's id, asserted, exactly [target] as sponsors, only the target's binding,
// resolved scim_user. The same person named by a login id (a principal with no row) is resolved none, no bindings.
func TestExplainOtherSCIMUser(t *testing.T) {
	fx := mustFixture(t)
	const role = "agent-owner"
	target := fx.scimUser(t, itTenantA, "sub-xo-target-"+newID(t), true)
	gT := fx.scimGroup(t, itTenantA, true, newID(t))
	bT := fx.bindRow(t, itTenantA, SubjectPrincipal, target, role, gT, false)
	targetLogin := newID(t)
	for _, asker := range []string{"admin", "auditor"} {
		askerLogin, askerSubject := newID(t), "sub-xo-asker-"+newID(t)
		askerUser := fx.scimUser(t, itTenantA, askerSubject, true)
		fx.bindRow(t, itTenantA, SubjectPrincipal, askerUser, role, fx.scimGroup(t, itTenantA, true, newID(t)), false)
		ctx := explainAs(t, itTenantA, askerLogin, asker, askerSubject)

		out := fx.explain(t, ctx, ExplainQuery{Principal: target, Role: role})
		cov := out.Coverage
		if out.Principal != (ExplainedPrincipal{ID: target, Role: role, RoleSource: RoleAsserted}) || cov.Resolved != ResolvedSCIMUser ||
			!slices.Equal(cov.Sponsors, []string{target}) || !slices.Equal(bindingIDs(cov), []string{bT}) || cov.Truncated {
			t.Errorf("%s, other by scim id: %+v %+v, want the target, asserted, [target], [%s], scim_user", asker, out.Principal, *cov, bT)
		}
		if len(cov.Bindings) == 1 && cov.Bindings[0] != (CountedBinding{ID: bT, Subject: SubjectRef{Kind: SubjectPrincipal, ID: target},
			Scope: ScopeRef{Kind: ScopeAgentSet, OwnerGroupID: gT}}) {
			t.Errorf("%s: binding %+v", asker, cov.Bindings[0])
		}

		out = fx.explain(t, ctx, ExplainQuery{Principal: targetLogin, Role: role})
		cov = out.Coverage
		if out.Principal != (ExplainedPrincipal{ID: targetLogin, Role: role, RoleSource: RoleAsserted}) || cov.Resolved != ResolvedNone ||
			!slices.Equal(cov.Sponsors, []string{targetLogin}) || len(cov.Bindings) != 0 || cov.Truncated {
			t.Errorf("%s, other by login id: %+v %+v, want [login], no bindings, none", asker, out.Principal, *cov)
		}
	}
}

// TestExplainTenantIsolation (F8, F17): tenant B's bound SCIM user, asked from tenant A, reads exactly like a random
// id: 200, sponsors [id], no bindings, resolved none, the same body but for the id. In tenant B it is a SCIM user with
// its binding (the positive control).
func TestExplainTenantIsolation(t *testing.T) {
	fx := mustFixture(t)
	const role = "agent-owner"
	userB := fx.scimUser(t, itTenantB, "sub-xt-"+newID(t), true)
	bB := fx.bindRow(t, itTenantB, SubjectPrincipal, userB, role, fx.scimGroup(t, itTenantB, true, newID(t)), false)
	inB := fx.explain(t, explainAs(t, itTenantB, newID(t), "admin", ""), ExplainQuery{Principal: userB, Role: role})
	if inB.Coverage.Resolved != ResolvedSCIMUser || !slices.Equal(bindingIDs(inB.Coverage), []string{bB}) {
		t.Fatalf("in tenant B: %+v, want scim_user with [%s]", *inB.Coverage, bB)
	}
	admin := newID(t)
	h := fx.handler()
	bodies := map[string]string{}
	for label, id := range map[string]string{"tenant B's user": userB, "a random id": newID(t)} {
		ctx := explainAs(t, itTenantA, admin, "admin", "")
		out := fx.explain(t, ctx, ExplainQuery{Principal: id, Role: role})
		cov := out.Coverage
		if out.Principal.ID != id || cov.Resolved != ResolvedNone || !slices.Equal(cov.Sponsors, []string{id}) || len(cov.Bindings) != 0 || cov.Truncated {
			t.Errorf("%s from tenant A: %+v %+v, want [id], no bindings, none", label, out.Principal, *cov)
		}
		rec := do(t, h, ctx, http.MethodGet, explainPathFor(id, role), "")
		if rec.Code != http.StatusOK {
			t.Fatalf("%s from tenant A: %d %s", label, rec.Code, rec.Body.String())
		}
		var doc map[string]any
		strictJSON(t, rec.Body.Bytes(), &doc)
		bodies[label] = strings.ReplaceAll(rec.Body.String(), id, "<id>")
	}
	if bodies["tenant B's user"] != bodies["a random id"] {
		t.Errorf("tenant B's user and a random id differ:\n%s\n%s", bodies["tenant B's user"], bodies["a random id"])
	}
}

func explainPathFor(principal, role string) string {
	return "/v1/rbac/effective?principal=" + principal + "&role=" + role
}

func strictJSON(t *testing.T, raw []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatalf("body is not JSON: %v: %s", err, raw)
	}
}

// TestExplainTruncatesBindings (F11): 201 counted bindings list the first 200 by id with truncated true; exactly 200
// list all 200 with truncated false.
func TestExplainTruncatesBindings(t *testing.T) {
	fx := mustFixture(t)
	const role = "agent-owner"
	for _, c := range []struct {
		count     int
		truncated bool
	}{{201, true}, {200, false}} {
		login, subject := newID(t), "sub-xtr-"+newID(t)
		user := fx.scimUser(t, itTenantA, subject, true)
		var ids []string
		for i := 0; i < c.count; i++ {
			ids = append(ids, fx.bindRow(t, itTenantA, SubjectPrincipal, user, role, fx.scimGroup(t, itTenantA, true, newID(t)), false))
		}
		sort.Strings(ids)
		cov := fx.explain(t, explainAs(t, itTenantA, login, role, subject), ExplainQuery{}).Coverage
		if got := bindingIDs(cov); !slices.Equal(got, ids[:maxCoverageBindings]) || cov.Truncated != c.truncated {
			t.Errorf("%d bindings: %d listed (first 200 by id: %v), truncated %v; want 200, %v", c.count, len(got),
				slices.Equal(got, ids[:min(len(ids), maxCoverageBindings)]), cov.Truncated, c.truncated)
		}
	}
}

// TestExplainUnavailable (F10 integration half): with SELECT on role_bindings revoked from tenancy_app, a scoped
// explanation is 503 UNAVAILABLE and no partial answer; the same call answers 200 before the revoke.
func TestExplainUnavailable(t *testing.T) {
	fx := mustFixture(t)
	h := fx.handler()
	ctx := explainAs(t, itTenantA, newID(t), "agent-owner", "")
	if rec := do(t, h, ctx, http.MethodGet, "/v1/rbac/effective", ""); rec.Code != http.StatusOK {
		t.Fatalf("before the revoke: %d %s", rec.Code, rec.Body.String())
	}
	if _, err := fx.admin.Exec(`REVOKE SELECT ON role_bindings FROM tenancy_app`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fx.admin.Exec(`GRANT SELECT ON role_bindings TO tenancy_app`); err != nil {
			t.Errorf("re-grant SELECT on role_bindings: %v", err)
		}
	})
	rec := do(t, h, ctx, http.MethodGet, "/v1/rbac/effective", "")
	wantError(t, rec, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
	if strings.Contains(rec.Body.String(), "actions") {
		t.Errorf("a partial explanation: %s", rec.Body.String())
	}
}
