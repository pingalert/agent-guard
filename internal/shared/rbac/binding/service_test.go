package binding

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const (
	testTenant    = "0199b144-0000-7000-8000-00000000000a"
	testPrincipal = "0199b144-0000-7000-8000-0000000000a1"
	testRequest   = "0199b144-0000-7000-8000-0000000000f1"
	testSubject   = "0199b144-0000-7000-8000-0000000000b1"
	testGroup     = "0199b144-0000-7000-8000-0000000000c1"
	testBinding   = "0199b144-0000-7000-8000-0000000000d1"
)

func strPtr(s string) *string { return &s }

func validInput() CreateInput {
	return CreateInput{Subject: &SubjectRef{Kind: SubjectPrincipal, ID: testSubject}, Role: strPtr("agent-owner"),
		Scope: &ScopeRef{Kind: ScopeAgentSet, OwnerGroupID: testGroup}}
}

// TestValidateCreate (F22): every part present, a known subject kind, a bindable role (agent-owner only), the
// agent_set scope and canonical ids; anything else is ErrInvalid before the database.
func TestValidateCreate(t *testing.T) {
	b, err := validateCreate(validInput())
	if err != nil || b.Role != "agent-owner" || b.Subject.ID != testSubject || b.Scope.OwnerGroupID != testGroup {
		t.Fatalf("agent-owner body: %+v %v", b, err)
	}
	group := validInput()
	group.Subject.Kind = SubjectGroup
	if _, err := validateCreate(group); err != nil {
		t.Fatalf("group subject: %v", err)
	}
	cases := map[string]func(*CreateInput){
		"no subject":        func(in *CreateInput) { in.Subject = nil },
		"no role":           func(in *CreateInput) { in.Role = nil },
		"no scope":          func(in *CreateInput) { in.Scope = nil },
		"subject kind user": func(in *CreateInput) { in.Subject.Kind = "user" },
		"subject kind ''":   func(in *CreateInput) { in.Subject.Kind = "" },
		"scope tool_set":    func(in *CreateInput) { in.Scope.Kind = "tool_set" },
		"scope tenant":      func(in *CreateInput) { in.Scope.Kind = "tenant" },
		"malformed subject": func(in *CreateInput) { in.Subject.ID = "not-a-uuid" },
		"upper-case group":  func(in *CreateInput) { in.Scope.OwnerGroupID = "0199B144-0000-7000-8000-0000000000C1" },
		"empty group":       func(in *CreateInput) { in.Scope.OwnerGroupID = "" },
	}
	for _, role := range append(rbac.Roles(), "", "agent", "AGENT-OWNER", "agent_owner") {
		if role == "agent-owner" {
			continue
		}
		cases["role "+role] = func(in *CreateInput) { in.Role = strPtr(role) }
	}
	for name, mutate := range cases {
		in := validInput()
		mutate(&in)
		if _, err := validateCreate(in); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
}

// ctxFor is a bridged caller of role in testTenant, with a valid key.
func ctxFor(t *testing.T, role string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), testTenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: testPrincipal, Role: role, RequestID: testRequest,
		TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", IdempotencyKey: "binding-test-1", Environment: "local"})
}

// TestRoleBindingV2Actions (F21): with no database, a write is ErrForbidden exactly without entitlement.manage, a
// read exactly without entitlement.manage and audit.read; an admitted role reaches ErrUnavailable. No role is
// ErrUnauthenticated; an agent principal or an unknown role is ErrForbidden.
func TestRoleBindingV2Actions(t *testing.T) {
	svc := NewService(nil)
	for _, role := range append(rbac.Roles(), "agent", "system", "ADMIN", "unknown") {
		ctx := ctxFor(t, role)
		writer := rbac.Allowed(role, rbac.EntitlementManage)
		reader := writer || rbac.Allowed(role, rbac.AuditRead)
		check := func(op string, admitted bool, err error) {
			t.Helper()
			want := ErrForbidden
			if admitted {
				want = ErrUnavailable
			}
			if !errors.Is(err, want) {
				t.Errorf("%s %s: %v, want %v", role, op, err, want)
			}
		}
		_, err := svc.Create(ctx, validInput())
		check("Create", writer, err)
		check("Revoke", writer, svc.Revoke(ctx, testBinding))
		_, err = svc.List(ctx, DefaultPage, "")
		check("List", reader, err)
		_, err = svc.Get(ctx, testBinding)
		check("Get", reader, err)
	}
	for _, want := range []string{"admin"} {
		if !permitted(want, true) || !permitted(want, false) {
			t.Fatalf("%s is not permitted", want)
		}
	}
	if permitted("auditor", true) || !permitted("auditor", false) {
		t.Fatal("auditor: reads only")
	}
	for _, role := range []string{"operator", "agent-owner", "security-lead", "change-approver", "reviewer", "adjudicator"} {
		if permitted(role, true) || permitted(role, false) {
			t.Errorf("%s is permitted", role)
		}
	}
	// No role, no actor or no tenant: unauthenticated, before anything else.
	noRole := ctxFor(t, "")
	if _, err := svc.Create(noRole, validInput()); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("no role Create: %v", err)
	}
	if _, err := svc.List(noRole, DefaultPage, ""); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("no role List: %v", err)
	}
	if _, err := svc.Get(context.Background(), testBinding); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("no tenant Get: %v", err)
	}
	tenantOnly, _ := tenancy.WithTenant(context.Background(), testTenant)
	if err := svc.Revoke(tenantOnly, testBinding); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("no actor Revoke: %v", err)
	}
	// An admin without a usable key is ErrInvalid before the database; a malformed id is ErrNotFound.
	admin := ctxFor(t, "admin")
	actor, _ := actorFrom(admin)
	for _, key := range []string{"", "has space", "my-secret-key"} {
		actor.IdempotencyKey = key
		if _, err := svc.Create(WithActor(admin, actor), validInput()); !errors.Is(err, ErrInvalid) {
			t.Errorf("key %q Create: %v", key, err)
		}
		if err := svc.Revoke(WithActor(admin, actor), testBinding); !errors.Is(err, ErrInvalid) {
			t.Errorf("key %q Revoke: %v", key, err)
		}
	}
	if err := svc.Revoke(admin, "not-a-uuid"); !errors.Is(err, ErrNotFound) {
		t.Errorf("malformed Revoke: %v", err)
	}
	if _, err := svc.Get(admin, testBinding+"0"); !errors.Is(err, ErrNotFound) {
		t.Errorf("malformed Get: %v", err)
	}
	bad := validInput()
	bad.Role = strPtr("operator")
	if _, err := svc.Create(admin, bad); !errors.Is(err, ErrInvalid) {
		t.Errorf("operator binding: %v", err)
	}
}

// panicQuerier fails the test if Covers runs a query.
type panicQuerier struct{ t *testing.T }

func (p panicQuerier) QueryRowContext(context.Context, string, ...any) *sql.Row {
	p.t.Fatal("Covers ran a query")
	return nil
}

// TestCoversShortCircuits (F14 unit half): no owner, a malformed owner, tenant or principal, and a role that may
// not be bound answer false and no error without a query.
func TestCoversShortCircuits(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		tenant, principal, role string
		owners                  []string
	}{
		"no owner":            {testTenant, testPrincipal, "agent-owner", nil},
		"empty owners":        {testTenant, testPrincipal, "agent-owner", []string{}},
		"malformed owner":     {testTenant, testPrincipal, "agent-owner", []string{testSubject, "x"}},
		"malformed tenant":    {"tenant", testPrincipal, "agent-owner", []string{testSubject}},
		"malformed principal": {testTenant, "TESTPRINCIPAL", "agent-owner", []string{testSubject}},
		"operator":            {testTenant, testPrincipal, "operator", []string{testSubject}},
		"admin":               {testTenant, testPrincipal, "admin", []string{testSubject}},
		"auditor":             {testTenant, testPrincipal, "auditor", []string{testSubject}},
		"no role":             {testTenant, testPrincipal, "", []string{testSubject}},
		"agent":               {testTenant, testPrincipal, "agent", []string{testSubject}},
	} {
		covered, err := Covers(ctx, panicQuerier{t}, c.tenant, c.principal, c.role, c.owners)
		if covered || err != nil {
			t.Errorf("%s: covered %v err %v", name, covered, err)
		}
	}
}

// TestStatusOf: every sentinel maps to its status and ErrorV1 code; there is no 413 or 429.
func TestStatusOf(t *testing.T) {
	for err, want := range map[error]int{ErrInvalid: 400, ErrUnauthenticated: 401, ErrForbidden: 403, ErrNotFound: 404,
		ErrConflict: 409, ErrUnavailable: 503, errors.New("other"): 503} {
		if got, _ := StatusOf(err); got != want {
			t.Errorf("%v: %d, want %d", err, got, want)
		}
	}
}
