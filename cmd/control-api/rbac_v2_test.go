package main

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/rbac"

	"github.com/prometheus/client_golang/prometheus"
)

// TestServiceGuardV2Action (Decided 13): the service guard checks audit.read. A service
// identity whose effective role is auditor passes it on an allowlisted route and stops at the
// audit write (503: the guard has no database); the same identity with the effective role
// operator is refused in full: a permission-denied ErrorV1, next never called, no read counted
// and no audit write attempted (403, never the nil database's 503).
func TestServiceGuardV2Action(t *testing.T) {
	serve := func(role string) (*httptest.ResponseRecorder, int, *prometheus.CounterVec) {
		reads := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "test_service_reads_total", Help: "test"}, []string{"route"})
		g := serviceGuard{reads: reads}
		calls := 0
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, goldPolicyOf, nil)
		r.Pattern = svcRouteList
		v := verified{TenantID: tenantA, Role: role, Service: &serviceCaller{IDDigest: "d", Role: "injection-classifier",
			routes: map[string]string{svcRouteList: "review-read"}}}
		g.wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls++ })).ServeHTTP(rec, r.WithContext(withVerified(r.Context(), v)))
		return rec, calls, reads
	}
	rec, calls, reads := serve("auditor")
	if rec.Code != http.StatusServiceUnavailable || calls != 0 {
		t.Fatalf("auditor service = %d (calls %d), want 503 at the audit write", rec.Code, calls)
	}
	for _, role := range []string{"operator", "agent-owner", "reviewer", "adjudicator", "change-approver", "security-lead"} {
		rec, calls, reads = serve(role)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s service = %d, want 403 (no audit write attempted)", role, rec.Code)
		}
		e, err := contracts.ParseErrorJSON(rec.Body.Bytes())
		if err != nil || e.GetCode().String() != "ERROR_CODE_V1_PERMISSION_DENIED" {
			t.Fatalf("%s service: 403 body %s (%v)", role, rec.Body.String(), err)
		}
		if n := samples(t, reads); calls != 0 || n != 0 {
			t.Fatalf("%s service: next called %d times, %d read samples", role, calls, n)
		}
	}
	if !rbac.Allowed(serviceRoles[injectionClassifierRole], rbac.AuditRead) {
		t.Fatal("the service role's effective role does not hold audit.read")
	}
}

// samples counts the series reads has collected.
func samples(t *testing.T, reads *prometheus.CounterVec) int {
	t.Helper()
	reg := prometheus.NewRegistry()
	reg.MustRegister(reads)
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, family := range families {
		n += len(family.GetMetric())
	}
	return n
}

// TestRBACRolesFromMatrix: the boot role set is rbac.Roles(), every value true, so a
// role map naming reviewer or adjudicator (which hold nothing in rbac.matrix.v2) still boots.
func TestRBACRolesFromMatrix(t *testing.T) {
	var accepted []string
	for role, ok := range rbacRoles {
		if ok {
			accepted = append(accepted, role)
		}
	}
	for _, role := range rbac.Roles() {
		if !rbacRoles[role] {
			t.Errorf("rbacRoles[%q] = false", role)
		}
	}
	want := rbac.Roles()
	sort.Strings(accepted)
	sort.Strings(want)
	if !slices.Equal(accepted, want) {
		t.Fatalf("accepted roles %v, want %v", accepted, want)
	}
	m, err := parseRoleMap([]byte(`{"groups":{"rev":"reviewer","adj":"adjudicator","ops":"operator"},"precedence":["operator","reviewer","adjudicator"]}`), testBootstrapGroup)
	if err != nil {
		t.Fatalf("a role map naming reviewer and adjudicator is refused: %v", err)
	}
	if got, ok := m.Resolve([]string{"rev"}, testBootstrapGroup); !ok || got != "reviewer" {
		t.Fatalf("resolve(rev) = %q,%v, want reviewer", got, ok)
	}
	if got, ok := m.Resolve([]string{"adj"}, testBootstrapGroup); !ok || got != "adjudicator" {
		t.Fatalf("resolve(adj) = %q,%v, want adjudicator", got, ok)
	}
}
