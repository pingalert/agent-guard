package binding

// GET /v1/rbac/effective without a database (spec F1 to F4, F9, F10 unit half, F12, F14, F15, F5
// unit half). Every case is a table row, never a subtest whose name extends a killing test's name.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"gopkg.in/yaml.v3"
)

const (
	explainOther = "0199b156-0000-7000-8000-0000000000e1"
	explainPath  = "/v1/rbac/effective"
)

// forbiddenAskers are the matrix roles without entitlement.manage and audit.read: they explain only themselves.
var forbiddenAskers = []string{"operator", "agent-owner", "security-lead", "change-approver", "reviewer", "adjudicator"}

// explainCtx is a bridged caller of role in testTenant, as principal.
func explainCtx(t *testing.T, role, principal string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), testTenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: principal, Role: role, RequestID: testRequest,
		TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", Environment: "local"})
}

// getEffective sends GET /v1/rbac/effective with the raw query through NewHandler(NewService(nil)); the raw query is
// set on the URL as given, so a bad escape or a ';' reaches the handler unchanged.
func getEffective(t *testing.T, ctx context.Context, rawQuery string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, explainPath, nil).WithContext(ctx)
	req.URL.RawQuery = rawQuery
	rec := httptest.NewRecorder()
	NewHandler(NewService(nil)).ServeHTTP(rec, req)
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("GET ?%s: Cache-Control %q, want no-store", rawQuery, got)
	}
	return rec
}

// wantErrorV1 asserts the status and the ErrorV1 code of a response.
func wantErrorV1(t *testing.T, rec *httptest.ResponseRecorder, label string, status int, code string) {
	t.Helper()
	var e struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		RequestID string `json:"request_id"`
	}
	if rec.Code != status {
		t.Errorf("%s: status %d, want %d: %s", label, rec.Code, status, rec.Body.String())
		return
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil || e.Code != code || e.Message == "" || e.RequestID == "" {
		t.Errorf("%s: ErrorV1 %+v (%v), want code %s", label, e, err, code)
	}
}

// matrixFixture is the reviewed testdata/matrix.yaml, read independently of the authorizer.
type matrixFixture struct {
	Actions []string            `yaml:"actions"`
	Roles   map[string][]string `yaml:"roles"`
	Scoped  map[string][]string `yaml:"scoped"`
}

func readMatrix(t *testing.T) matrixFixture {
	t.Helper()
	raw, err := os.ReadFile("../testdata/matrix.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var m matrixFixture
	if err := yaml.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Actions) == 0 || len(m.Roles) == 0 || len(m.Scoped) == 0 {
		t.Fatalf("matrix fixture is empty: %+v", m)
	}
	return m
}

// TestExplainMatrixParity (F1): every role's decisions, in matrix order, against the reviewed testdata/matrix.yaml:
// allow for a tenant-wide grant (roles), scoped for a scoped grant (scoped), deny otherwise; a grant names the role
// and its scope, a deny carries not_granted and no grant. A role outside the matrix is denied everything.
func TestExplainMatrixParity(t *testing.T) {
	m := readMatrix(t)
	roles := make([]string, 0, len(m.Roles)+1)
	for r := range m.Roles {
		roles = append(roles, r)
	}
	sort.Strings(roles)
	for _, r := range append(roles, "agent") {
		got := decisions(r, "")
		if len(got) != len(m.Actions) {
			t.Errorf("%s: %d decisions, want %d", r, len(got), len(m.Actions))
			continue
		}
		for i, a := range m.Actions {
			d := got[i]
			want := ActionDecision{Action: a, Decision: DecisionDeny, Reason: ReasonNotGranted}
			switch {
			case slices.Contains(m.Roles[r], a):
				want = ActionDecision{Action: a, Decision: DecisionAllow, Grant: &Grant{Role: r, Scope: GrantTenant}}
			case slices.Contains(m.Scoped[r], a):
				want = ActionDecision{Action: a, Decision: DecisionScoped, Grant: &Grant{Role: r, Scope: GrantCovered}}
			}
			if d.Action != want.Action || d.Decision != want.Decision || d.Reason != want.Reason ||
				(d.Grant == nil) != (want.Grant == nil) || (d.Grant != nil && *d.Grant != *want.Grant) {
				t.Errorf("%s %s: %+v grant %+v, want %+v grant %+v", r, a, d, d.Grant, want, want.Grant)
			}
		}
	}
	// Every scoped grant of the fixture is explained as scoped, so the explanation shows each one at least once.
	scoped := 0
	for r, actions := range m.Scoped {
		for _, d := range decisions(r, "") {
			if slices.Contains(actions, d.Action) && d.Decision == DecisionScoped {
				scoped++
			}
		}
	}
	if want := len(m.Scoped["agent-owner"]); scoped < want || want == 0 {
		t.Errorf("scoped decisions %d, want at least %d", scoped, want)
	}
}

// TestExplainActionFilter (F2): with an action named, exactly that one decision, for every role and action; with none,
// every action in matrix order.
func TestExplainActionFilter(t *testing.T) {
	for _, r := range rbac.Roles() {
		all := decisions(r, "")
		var order []string
		for _, d := range all {
			order = append(order, d.Action)
		}
		if !slices.Equal(order, rbac.Actions()) {
			t.Errorf("%s: actions %v, want matrix order %v", r, order, rbac.Actions())
			continue
		}
		for i, a := range rbac.Actions() {
			one := decisions(r, a)
			if len(one) != 1 || one[0].Action != a || one[0].Decision != all[i].Decision {
				t.Errorf("%s action=%s: %+v, want exactly the one decision %+v", r, a, one, all[i])
			}
		}
	}
	out, err := NewService(nil).Explain(explainCtx(t, "auditor", testPrincipal), ExplainQuery{Action: rbac.AuditRead})
	if err != nil || len(out.Actions) != 1 || out.Actions[0].Action != rbac.AuditRead || out.Actions[0].Decision != DecisionAllow {
		t.Errorf("auditor action=audit.read: %+v %v", out.Actions, err)
	}
}

// TestExplainWhoMayAsk (F3, F4, F15): another principal only to entitlement.manage or audit.read, judged on the
// asker's own role and never on the asserted one; a role is required for another principal and refused for the
// caller (also by its own id); the caller's own id is the caller; an identity without a matrix role is forbidden and
// a missing identity or tenant unauthenticated. Every refusal is also sent through the handler.
func TestExplainWhoMayAsk(t *testing.T) {
	svc := NewService(nil)
	type refusal struct {
		label    string
		ctx      context.Context
		in       ExplainQuery
		query    string
		want     error
		status   int
		httpCode string
	}
	var refusals []refusal
	forbidden := func(label string, ctx context.Context, in ExplainQuery, query string) {
		refusals = append(refusals, refusal{label, ctx, in, query, ErrForbidden, 403, "ERROR_CODE_V1_PERMISSION_DENIED"})
	}
	unauthenticated := func(label string, ctx context.Context) {
		refusals = append(refusals, refusal{label, ctx, ExplainQuery{}, "", ErrUnauthenticated, 401, "ERROR_CODE_V1_UNAUTHENTICATED"})
	}
	// F3: each role without entitlement.manage or audit.read asserts admin and auditor for another principal.
	for _, asker := range forbiddenAskers {
		for _, asserted := range []string{"admin", "auditor"} {
			forbidden(asker+" asserts "+asserted, explainCtx(t, asker, testPrincipal), ExplainQuery{Principal: explainOther, Role: asserted},
				"principal="+explainOther+"&role="+asserted)
		}
	}
	// F15: an identity without a matrix role, explaining itself.
	for _, r := range []string{"agent", "system", "ADMIN", "unknown"} {
		forbidden("role "+r, explainCtx(t, r, testPrincipal), ExplainQuery{}, "")
	}
	tenantOnly, err := tenancy.WithTenant(context.Background(), testTenant)
	if err != nil {
		t.Fatal(err)
	}
	unauthenticated("no actor", tenantOnly)
	unauthenticated("no role", explainCtx(t, "", testPrincipal))
	unauthenticated("no tenant", WithActor(context.Background(), Actor{PrincipalID: testPrincipal, Role: "admin", RequestID: testRequest,
		TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", Environment: "local"}))
	unauthenticated("no tenant at all", context.Background())
	for _, c := range refusals {
		if _, err := svc.Explain(c.ctx, c.in); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.label, err, c.want)
		}
		wantErrorV1(t, getEffective(t, c.ctx, c.query), c.label+" over HTTP", c.status, c.httpCode)
	}

	// F3: admin and auditor assert operator (no scoped decision: answered without a database) and agent-owner (scoped:
	// past the check to the database, ErrUnavailable with none).
	for _, asker := range []string{"admin", "auditor"} {
		ctx := explainCtx(t, asker, testPrincipal)
		out, err := svc.Explain(ctx, ExplainQuery{Principal: explainOther, Role: "operator"})
		if err != nil || out.Principal != (ExplainedPrincipal{ID: explainOther, Role: "operator", RoleSource: RoleAsserted}) || out.Coverage != nil {
			t.Errorf("%s asserts operator: %+v %v", asker, out.Principal, err)
		}
		if rec := getEffective(t, ctx, "principal="+explainOther+"&role=operator"); rec.Code != http.StatusOK {
			t.Errorf("%s asserts operator over HTTP: %d %s", asker, rec.Code, rec.Body.String())
		}
		if _, err := svc.Explain(ctx, ExplainQuery{Principal: explainOther, Role: "agent-owner"}); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s asserts agent-owner: %v, want ErrUnavailable (past the check)", asker, err)
		}
	}

	// F4: a role with the caller itself (absent principal or its own id) and another principal without a role are
	// ErrInvalid, for an admin and for a role that may not ask about others.
	for _, asker := range []string{"admin", "auditor", "operator", "agent-owner"} {
		ctx := explainCtx(t, asker, testPrincipal)
		for label, in := range map[string]ExplainQuery{
			"self with role":           {Role: "operator"},
			"own id with role":         {Principal: testPrincipal, Role: "operator"},
			"own id with its own role": {Principal: testPrincipal, Role: asker},
		} {
			if _, err := svc.Explain(ctx, in); !errors.Is(err, ErrInvalid) {
				t.Errorf("%s %s: %v, want ErrInvalid", asker, label, err)
			}
		}
	}
	for _, asker := range []string{"admin", "auditor"} {
		if _, err := svc.Explain(explainCtx(t, asker, testPrincipal), ExplainQuery{Principal: explainOther}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: another principal without a role: %v, want ErrInvalid", asker, err)
		}
		if rec := getEffective(t, explainCtx(t, asker, testPrincipal), "principal="+explainOther); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: another principal without a role over HTTP: %d", asker, rec.Code)
		}
	}
	// F4: naming its own id with no role is the caller itself, in its session role.
	for _, c := range []struct {
		role string
		in   ExplainQuery
	}{
		{"operator", ExplainQuery{Principal: testPrincipal}},
		{"agent-owner", ExplainQuery{Principal: testPrincipal, Action: rbac.AgentManage}},
	} {
		out, err := svc.Explain(explainCtx(t, c.role, testPrincipal), c.in)
		if err != nil || out.Principal != (ExplainedPrincipal{ID: testPrincipal, Role: c.role, RoleSource: RoleFromSession}) {
			t.Errorf("%s naming its own id: %+v %v, want itself (session)", c.role, out.Principal, err)
		}
	}
}

// TestExplainDatabaseOnlyWhenScoped (F9): with no database, a role holding a scoped action (agent-owner, every
// action) needs the coverage and is ErrUnavailable; every other role, and agent-owner asking one tenant-wide action,
// is answered without a database and with no coverage.
func TestExplainDatabaseOnlyWhenScoped(t *testing.T) {
	svc := NewService(nil)
	for _, r := range rbac.Roles() {
		out, err := svc.Explain(explainCtx(t, r, testPrincipal), ExplainQuery{})
		if len(rbac.ScopedActions()) == 0 {
			t.Fatal("the matrix has no scoped action")
		}
		holdsScoped := false
		for _, a := range rbac.ScopedActions() {
			holdsScoped = holdsScoped || (!rbac.Allowed(r, a) && rbac.AllowedScoped(r, a))
		}
		switch {
		case holdsScoped && !errors.Is(err, ErrUnavailable):
			t.Errorf("%s (scoped): %v, want ErrUnavailable (the coverage needs the database)", r, err)
		case !holdsScoped && (err != nil || out.Coverage != nil || len(out.Actions) != len(rbac.Actions())):
			t.Errorf("%s: %v coverage %+v, want an answer without the database", r, err, out.Coverage)
		}
	}
	for _, c := range []struct {
		role, action string
		scoped       bool
	}{
		{"agent-owner", "", true}, {"agent-owner", rbac.ApprovalDeny, true}, {"agent-owner", rbac.AgentManage, false},
		{"admin", "", false}, {"operator", "", false}, {"auditor", "", false},
	} {
		out, err := svc.Explain(explainCtx(t, c.role, testPrincipal), ExplainQuery{Action: c.action})
		if c.scoped != errors.Is(err, ErrUnavailable) || (!c.scoped && (err != nil || out.Coverage != nil)) {
			t.Errorf("%s action=%q: %v coverage %+v, scoped %v", c.role, c.action, err, out.Coverage, c.scoped)
		}
	}
}

// TestExplainSharesCoversCTE (F5 unit half): Covers' query and the explanation's both begin with the one CTE, and the
// explanation's tail reads only the CTE's own sets, never a table.
func TestExplainSharesCoversCTE(t *testing.T) {
	if !strings.HasPrefix(selfAndBindingsCTE, "WITH scim_me AS (") || !strings.Contains(selfAndBindingsCTE, "FROM role_bindings b") {
		t.Fatalf("selfAndBindingsCTE is not the coverage CTE: %q", selfAndBindingsCTE)
	}
	for name, q := range map[string]string{"coversQuery": coversQuery, "coverageQuery": coverageQuery} {
		if !strings.HasPrefix(q, selfAndBindingsCTE) || len(q) == len(selfAndBindingsCTE) {
			t.Errorf("%s does not start with selfAndBindingsCTE and add a tail", name)
		}
	}
	sets := map[string]bool{}
	for _, m := range regexp.MustCompile(`\b([a-z_]+) AS \(`).FindAllStringSubmatch(selfAndBindingsCTE, -1) {
		sets[m[1]] = true
	}
	if !sets["scim_me"] || !sets["me"] || !sets["owner_groups"] {
		t.Fatalf("CTE sets %v, want scim_me, me and owner_groups", sets)
	}
	tail := strings.TrimPrefix(coverageQuery, selfAndBindingsCTE)
	reads := regexp.MustCompile(`(?i)\b(?:FROM|JOIN)\s+([a-z_][a-z0-9_.]*)`).FindAllStringSubmatch(tail, -1)
	if len(reads) == 0 {
		t.Fatalf("the coverage tail reads nothing: %q", tail)
	}
	for _, m := range reads {
		if !sets[m[1]] {
			t.Errorf("the coverage tail reads %q, not a set of the CTE", m[1])
		}
	}
}

// failingQuerier fails every query; calls counts them.
type failingQuerier struct{ calls *int }

var errExplainQuery = errors.New("explain query failed")

func (f failingQuerier) QueryContext(context.Context, string, ...any) (*sql.Rows, error) {
	*f.calls++
	return nil, errExplainQuery
}

// TestCoverageQueryErrorReturned (F10 unit half): a failing read is returned as an error, never as an empty coverage;
// a role no binding may name and a malformed id are ErrInvalid without a query.
func TestCoverageQueryErrorReturned(t *testing.T) {
	calls := 0
	q := failingQuerier{&calls}
	cov, err := coverage(context.Background(), q, testTenant, testPrincipal, "sub", "agent-owner")
	if !errors.Is(err, errExplainQuery) || cov.Sponsors != nil || cov.Bindings != nil || calls != 1 {
		t.Errorf("failing query: %+v %v (calls %d), want the error", cov, err, calls)
	}
	for label, c := range map[string][3]string{
		"operator":            {testTenant, testPrincipal, "operator"},
		"admin":               {testTenant, testPrincipal, "admin"},
		"no role":             {testTenant, testPrincipal, ""},
		"malformed tenant":    {"tenant", testPrincipal, "agent-owner"},
		"malformed principal": {testTenant, strings.ToUpper(testPrincipal), "agent-owner"},
	} {
		before := calls
		if _, err := coverage(context.Background(), q, c[0], c[1], "sub", c[2]); !errors.Is(err, ErrInvalid) || calls != before {
			t.Errorf("%s: %v (query ran: %v), want ErrInvalid without a query", label, err, calls != before)
		}
	}
}

// TestExplainParseQuery (F12): through the handler as an admin, every malformed query is 400 INVALID_ARGUMENT, never
// a silent default to the caller; a well-formed query is answered.
func TestExplainParseQuery(t *testing.T) {
	admin := explainCtx(t, "admin", testPrincipal)
	for _, ok := range []string{"", "action=audit.read", "principal=" + testPrincipal, "principal=" + explainOther + "&role=operator",
		"principal=" + explainOther + "&role=auditor&action=audit.read"} {
		if rec := getEffective(t, admin, ok); rec.Code != http.StatusOK {
			t.Errorf("?%s: %d %s, want 200", ok, rec.Code, rec.Body.String())
		}
	}
	for _, bad := range []string{
		"x=1",
		"action=audit.read&action=audit.read",
		"principal=" + explainOther + "&principal=" + explainOther + "&role=operator",
		"principal=",
		"role=",
		"action=",
		"principal=%zz",
		"principal=" + explainOther + ";role=admin",
		"principal=ABC",
		"principal=" + strings.ToUpper(explainOther) + "&role=operator",
		"principal=" + strings.ToUpper(testPrincipal),
		"principal=" + explainOther + "&role=root",
		"action=dataset.read",
	} {
		wantErrorV1(t, getEffective(t, admin, bad), "?"+bad, http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT")
	}
}

// object fails the test unless v is a JSON object.
func object(t *testing.T, label string, v any) map[string]any {
	t.Helper()
	obj, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("%s is not an object: %#v", label, v)
	}
	return obj
}

// array fails the test unless v is a non-empty JSON array.
func array(t *testing.T, label string, v any) []any {
	t.Helper()
	arr, ok := v.([]any)
	if !ok || len(arr) == 0 {
		t.Fatalf("%s is not a non-empty array: %#v", label, v)
	}
	return arr
}

func jsonKeys(t *testing.T, label string, v any) []string {
	t.Helper()
	obj := object(t, label, v)
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func wantKeys(t *testing.T, label string, v any, want ...string) {
	t.Helper()
	sort.Strings(want)
	if got := jsonKeys(t, label, v); !slices.Equal(got, want) {
		t.Errorf("%s keys %v, want %v", label, got, want)
	}
}

// TestExplainWireShape (F14): the exact JSON keys of each object, bundle_id the reviewed matrix's, a deny with a
// reason and no grant, an allow and a scoped decision with a grant and no reason, coverage null when no decision is
// scoped, and the coverage's own keys.
func TestExplainWireShape(t *testing.T) {
	rec := getEffective(t, explainCtx(t, "admin", testPrincipal), "")
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("admin: %d %q %s", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	wantKeys(t, "effective", doc, "matrix_version", "bundle_id", "principal", "actions", "coverage")
	if doc["bundle_id"] != rbac.BundleID() || doc["matrix_version"] != rbac.MatrixVersion || doc["coverage"] != nil {
		t.Errorf("bundle_id %v matrix_version %v coverage %v, want %s %s null", doc["bundle_id"], doc["matrix_version"], doc["coverage"],
			rbac.BundleID(), rbac.MatrixVersion)
	}
	wantKeys(t, "principal", doc["principal"], "id", "role", "role_source")
	if p := object(t, "principal", doc["principal"]); p["id"] != testPrincipal || p["role"] != "admin" || p["role_source"] != "session" {
		t.Errorf("principal %v", p)
	}
	actions := array(t, "actions", doc["actions"])
	if len(actions) != len(rbac.Actions()) {
		t.Fatalf("actions %d, want %d", len(actions), len(rbac.Actions()))
	}
	seen := map[string]bool{}
	for _, raw := range actions {
		a := object(t, "action", raw)
		decision, _ := a["decision"].(string)
		seen[decision] = true
		switch a["decision"] {
		case DecisionAllow:
			wantKeys(t, "allow", a, "action", "decision", "grant")
			wantKeys(t, "grant", a["grant"], "role", "scope")
		case DecisionDeny:
			wantKeys(t, "deny", a, "action", "decision", "reason")
			if a["reason"] != "not_granted" {
				t.Errorf("deny reason %v", a["reason"])
			}
		default:
			t.Errorf("admin decision %v", a["decision"])
		}
	}
	if !seen[DecisionAllow] || !seen[DecisionDeny] {
		t.Errorf("admin decisions %v, want allow and deny", seen)
	}
	// A scoped decision and a coverage, as Explain returns them.
	raw, err := json.Marshal(Effective{MatrixVersion: rbac.MatrixVersion, BundleID: rbac.BundleID(),
		Principal: ExplainedPrincipal{ID: testPrincipal, Role: "agent-owner", RoleSource: RoleAsserted},
		Actions:   decisions("agent-owner", rbac.ApprovalDeny),
		Coverage: &Coverage{Sponsors: []string{testPrincipal}, Bindings: []CountedBinding{{ID: testBinding,
			Subject: SubjectRef{Kind: SubjectPrincipal, ID: testSubject}, Scope: ScopeRef{Kind: ScopeAgentSet, OwnerGroupID: testGroup}}},
			Resolved: ResolvedSCIMUser}})
	if err != nil {
		t.Fatal(err)
	}
	var scoped map[string]any
	if err := json.Unmarshal(raw, &scoped); err != nil {
		t.Fatal(err)
	}
	a := object(t, "scoped", array(t, "scoped actions", scoped["actions"])[0])
	wantKeys(t, "scoped", a, "action", "decision", "grant")
	if g := object(t, "scoped grant", a["grant"]); g["scope"] != "covered_agents" || g["role"] != "agent-owner" ||
		a["decision"] != "scoped" {
		t.Errorf("scoped decision %v", a)
	}
	wantKeys(t, "coverage", scoped["coverage"], "sponsors", "bindings", "truncated", "resolved")
	cov := object(t, "coverage", scoped["coverage"])
	if cov["resolved"] != "scim_user" || cov["truncated"] != false {
		t.Errorf("coverage %v", cov)
	}
	b := object(t, "binding", array(t, "bindings", cov["bindings"])[0])
	wantKeys(t, "binding", b, "id", "subject", "scope")
	wantKeys(t, "binding subject", b["subject"], "kind", "id")
	wantKeys(t, "binding scope", b["scope"], "kind", "owner_group_id")
	if p := object(t, "principal", scoped["principal"]); p["role_source"] != "asserted" {
		t.Errorf("asserted principal %v", p)
	}
	for _, c := range [][2]string{{ResolvedSession, "session"}, {ResolvedSCIMUser, "scim_user"}, {ResolvedNone, "none"},
		{RoleFromSession, "session"}, {RoleAsserted, "asserted"}, {GrantTenant, "tenant"}, {GrantCovered, "covered_agents"}} {
		if c[0] != c[1] {
			t.Errorf("constant %q, want %q", c[0], c[1])
		}
	}
}
