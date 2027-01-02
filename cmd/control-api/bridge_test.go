package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// contextValues walks a context chain and returns every value bound with WithValue, keyed by
// the value's type ("<import path>.<Name>").
func contextValues(ctx context.Context) map[string]reflect.Value {
	out := map[string]reflect.Value{}
	v := reflect.ValueOf(ctx)
	for v.IsValid() {
		if v.Kind() == reflect.Interface {
			v = v.Elem()
		}
		if v.Kind() != reflect.Pointer || v.IsNil() {
			break
		}
		e := v.Elem()
		if e.Kind() != reflect.Struct {
			break
		}
		if val := e.FieldByName("val"); val.IsValid() && e.FieldByName("key").IsValid() {
			inner := val
			if inner.Kind() == reflect.Interface {
				inner = inner.Elem()
			}
			if inner.IsValid() {
				name := inner.Type().PkgPath() + "." + inner.Type().Name()
				if _, seen := out[name]; !seen { // innermost-last binding wins: keep the outermost (latest)
					out[name] = inner
				}
			}
		}
		next := e.FieldByName("Context")
		if !next.IsValid() {
			break
		}
		v = next
	}
	return out
}

// moduleActors are every actor binder the bridge must fill (spec §1 list plus the operator
// journey, routing, qualification and lifecycle modules on main).
var moduleActors = []string{
	"github.com/pingalert/agent-guard/internal/modules/governance/contextfw.Actor", "github.com/pingalert/agent-guard/internal/modules/governance/a2a.Actor",
	"github.com/pingalert/agent-guard/internal/modules/governance/shadow.Actor", "github.com/pingalert/agent-guard/internal/modules/governance/marketplace.Actor",
	"github.com/pingalert/agent-guard/internal/modules/governance/graph.Actor", "github.com/pingalert/agent-guard/internal/modules/governance/hitl.Actor",
	"github.com/pingalert/agent-guard/internal/modules/governance/bundle.Actor", "github.com/pingalert/agent-guard/internal/modules/governance/delegation.Actor",
	"github.com/pingalert/agent-guard/internal/modules/governance/agent.Actor", "github.com/pingalert/agent-guard/internal/modules/governance/tool.Actor",
	"github.com/pingalert/agent-guard/internal/modules/governance/autonomy.Actor", "github.com/pingalert/agent-guard/internal/modules/governance/riskcontext.Actor",
	"github.com/pingalert/agent-guard/internal/modules/governance/sod.Actor", "github.com/pingalert/agent-guard/internal/modules/governance/sre.Actor",
	"github.com/pingalert/agent-guard/internal/shared/kill.Actor", "github.com/pingalert/agent-guard/internal/shared/tenancy.LifecycleActor",
	"github.com/pingalert/agent-guard/internal/modules/governance/eventsub.Actor",
	"github.com/pingalert/agent-guard/internal/modules/governance/trustedissuer.Actor",
	"github.com/pingalert/agent-guard/internal/shared/rbac/binding.Actor",
}

// TestBridgeBindsEveryModuleActor: one verified identity becomes identical actor values in
// every module (plus tenancy, principal type and the audit identity),
// and nothing about tenant or principal comes from the request.
func TestBridgeBindsEveryModuleActor(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/v1/agents", strings.NewReader(`{"tenant_id":"`+tenantB+`","principal_id":"x"}`))
	r.Header.Set("Idempotency-Key", "key-1")
	r.Header.Set(serviceTenantHeader, tenantB)
	r.Header.Set(localTenantHeader, tenantB)
	v := verified{TenantID: tenantA, PrincipalID: principalA, Role: "operator", PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER}
	b, err := newBridged(r.Context(), v, r, "staging")
	if err != nil {
		t.Fatal(err)
	}
	if !uuidV7.MatchString(b.RequestID) || len(b.TraceID) != 32 || len(b.SpanID) != 16 || b.IdempotencyKey != "key-1" || b.Environment != "staging" {
		t.Fatalf("bridged values %+v", b)
	}
	ctx, err := bindActors(r.Context(), b)
	if err != nil {
		t.Fatal(err)
	}
	if scope, ok := tenancy.FromContext(ctx); !ok || scope.TenantID != tenantA {
		t.Fatalf("tenant = %+v", scope)
	}
	values := contextValues(ctx)
	want := map[string]string{"PrincipalID": principalA, "Role": "operator", "RequestID": b.RequestID, "TraceID": b.TraceID,
		"SpanID": b.SpanID, "IdempotencyKey": "key-1", "Environment": "staging"}
	var missing []string
	for _, name := range moduleActors {
		actor, ok := values[name]
		if !ok {
			missing = append(missing, name)
			continue
		}
		for field, expect := range want {
			f := actor.FieldByName(field)
			if !f.IsValid() {
				continue // e.g. kill.Actor has no Environment, graph.Actor no IdempotencyKey
			}
			if got := f.String(); got != expect {
				t.Fatalf("%s.%s = %q, want %q", name, field, got, expect)
			}
		}
		if pt := actor.FieldByName("PrincipalType"); pt.IsValid() && platformv1.PrincipalTypeV1(pt.Int()) != v.PrincipalType {
			t.Fatalf("%s.PrincipalType = %v", name, pt.Int())
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Fatalf("bridge did not bind: %v", missing)
	}
	// Exported readers agree.
	if role, principal, ok := audit.VerifiedIdentityFrom(ctx); !ok || role != "operator" || principal != principalA {
		t.Fatalf("audit identity = %q %q %v", role, principal, ok)
	}
	// Request IDs are minted per request, never reused.
	b2, _ := newBridged(r.Context(), v, r, "staging")
	if b2.RequestID == b.RequestID {
		t.Fatal("request id reused")
	}
}

// TestBridgeBindsBindingActor: the binding actor carries the session's subject from
// verified with every other bridged value; a mock identity leaves it empty.
func TestBridgeBindsBindingActor(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/v1/approvals/x/deny", nil)
	r.Header.Set("Idempotency-Key", "key-0144")
	for _, tc := range []struct {
		name string
		v    verified
		want string
	}{
		{"session", verified{TenantID: tenantA, PrincipalID: principalA, Role: "agent-owner", Subject: "idp-subject-0144",
			PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER}, "idp-subject-0144"},
		{"mock", verified{TenantID: tenantA, PrincipalID: principalA, Role: "agent-owner", Mock: true,
			PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER}, ""},
	} {
		b, err := newBridged(r.Context(), tc.v, r, "staging")
		if err != nil {
			t.Fatal(err)
		}
		ctx, err := bindActors(r.Context(), b)
		if err != nil {
			t.Fatal(err)
		}
		actor, ok := contextValues(ctx)["github.com/pingalert/agent-guard/internal/shared/rbac/binding.Actor"]
		if !ok {
			t.Fatalf("%s: no binding.Actor", tc.name)
		}
		for field, want := range map[string]string{"PrincipalID": principalA, "Role": "agent-owner", "Subject": tc.want,
			"RequestID": b.RequestID, "TraceID": b.TraceID, "SpanID": b.SpanID, "IdempotencyKey": "key-0144", "Environment": "staging"} {
			if got := actor.FieldByName(field).String(); got != want {
				t.Fatalf("%s: binding.Actor.%s = %q, want %q", tc.name, field, got, want)
			}
		}
	}
}

// TestBridgeGivesApprovalsTheSignIn: the approval actor carries the session's subject and login name, by which a
// sponsor is recognised when they approve under their sign-in id. No other module gets the login name, and a mock
// identity has neither.
func TestBridgeGivesApprovalsTheSignIn(t *testing.T) {
	for _, tc := range []struct {
		name          string
		subject, user string
	}{{"session", "idp-subject-approver", "person@example.test"}, {"mock", "", ""}} {
		r := httptest.NewRequest(http.MethodPost, "/v1/approvals/x/co-approve", nil)
		b, err := newBridged(r.Context(), verified{TenantID: tenantA, PrincipalID: principalA, Role: "operator", Subject: tc.subject, UserName: tc.user,
			PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER}, r, "staging")
		if err != nil {
			t.Fatal(err)
		}
		ctx, err := bindActors(r.Context(), b)
		if err != nil {
			t.Fatal(err)
		}
		values := contextValues(ctx)
		const approvals = "github.com/pingalert/agent-guard/internal/modules/governance/hitl.Actor"
		for field, want := range map[string]string{"PrincipalID": principalA, "Subject": tc.subject, "UserName": tc.user} {
			if got := values[approvals].FieldByName(field); !got.IsValid() || got.String() != want {
				t.Fatalf("%s: hitl.Actor.%s = %v, want %q", tc.name, field, got, want)
			}
		}
		for _, name := range moduleActors {
			if name != approvals && values[name].FieldByName("UserName").IsValid() {
				t.Fatalf("%s carries the login name", name)
			}
		}
	}
}
