package sod

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

// row builds one tenant matrix row as the HTTP decoder delivers it (makers as []any, the count as json.Number).
func row(makers []string, required string) map[string]any {
	list := []any{}
	for _, r := range makers {
		list = append(list, r)
	}
	return map[string]any{"makers": list, "required_checkers": json.Number(required)}
}

// TestFloorMatrixIsTheFloor: the floor matrix is matrix.go's table with one required checker per kind, its
// source is floor and its version 0, and an empty tenant document has the floor's rows and digest.
func TestFloorMatrixIsTheFloor(t *testing.T) {
	floor := FloorMatrix()
	if floor.Source != MatrixSourceFloor || floor.Version != 0 {
		t.Fatalf("floor source %q version %d", floor.Source, floor.Version)
	}
	for _, kind := range Kinds {
		rule, ok := floor.Rule(kind)
		want := matrix[kind]
		if !ok || !slices.Equal(rule.Makers, sortedCopy(want.Makers)) || !slices.Equal(rule.Checkers, sortedCopy(want.Checkers)) ||
			!slices.Equal(rule.BeyondCapCheckers, sortedCopy(want.BeyondCapCheckers)) || rule.RequiredCheckers != 1 || floor.Required(kind) != 1 {
			t.Fatalf("%s: floor row %+v, matrix.go %+v", kind, rule, want)
		}
	}
	empty, err := ParseTenantMatrix(map[string]any{})
	if err != nil || empty.Source != MatrixSourceTenant {
		t.Fatalf("empty document: %+v %v", empty, err)
	}
	if digest := floor.Digest(); len(digest) != 64 || strings.Trim(digest, "0123456789abcdef") != "" || empty.Digest() != digest {
		t.Fatalf("floor digest %q, empty document digest %q", digest, empty.Digest())
	}
	if (Matrix{}).Required(KindPolicyChange) != FloorRequiredCheckers {
		t.Fatal("a matrix without a row requires fewer than the floor's one checker")
	}
}

// TestTenantMatrixOnlyTightens: a document is valid only when every row it names is a stricter version of
// the floor's row for that kind; anything a tenant could use to loosen the floor, to name a checker, or to
// name what the platform does not know is ErrInvalid, through ParseTenantMatrix, the payload field and
// validatePayload.
func TestTenantMatrixOnlyTightens(t *testing.T) {
	valid := []map[string]any{
		{},
		{"policy_change": row([]string{"admin"}, "2")},
		{"policy_change": row([]string{"operator", "admin"}, "3")},
		{"break_glass": row([]string{"operator"}, "2")},
		{"sod_matrix": row([]string{"admin"}, "2"), "tool_attributes": row([]string{"admin"}, "1")},
	}
	for i, doc := range valid {
		if _, err := ParseTenantMatrix(doc); err != nil {
			t.Fatalf("valid document %d: %v", i, err)
		}
		if _, ok := tenantMatrixValue(doc); !ok {
			t.Fatalf("valid document %d refused as a payload field", i)
		}
	}
	withChecker := row([]string{"admin"}, "2")
	withChecker["checkers"] = []any{"change-approver"}
	invalid := map[string]map[string]any{
		"unknown kind":                {"badge_grant": row([]string{"admin"}, "1")},
		"removed data-plane kind":     {"benchmark_change": row([]string{"admin"}, "1")},
		"row not an object":           {"policy_change": []any{}},
		"row naming checkers":         {"policy_change": withChecker},
		"row without makers":          {"policy_change": map[string]any{"required_checkers": json.Number("2")}},
		"row without the count":       {"policy_change": map[string]any{"makers": []any{"admin"}}},
		"maker the floor refuses":     {"policy_change": row([]string{"agent-owner"}, "1")},
		"auditor as maker":            {"audit_admin": row([]string{"auditor"}, "1")},
		"change-approver as maker":    {"audit_admin": row([]string{"change-approver"}, "1")},
		"operator makes sod_matrix":   {"sod_matrix": row([]string{"operator"}, "1")},
		"no makers":                   {"policy_change": row([]string{}, "1")},
		"repeated maker":              {"policy_change": row([]string{"admin", "admin"}, "1")},
		"zero checkers required":      {"policy_change": row([]string{"admin"}, "0")},
		"more than the maximum":       {"policy_change": row([]string{"admin"}, "4")},
		"fractional required":         {"policy_change": row([]string{"admin"}, "1.5")},
		"negative required":           {"policy_change": row([]string{"admin"}, "-1")},
		"makers as a string":          {"policy_change": map[string]any{"makers": "admin", "required_checkers": json.Number("1")}},
		"required as a string":        {"policy_change": map[string]any{"makers": []any{"admin"}, "required_checkers": "2"}},
		"a role that is not a string": {"policy_change": map[string]any{"makers": []any{1}, "required_checkers": json.Number("1")}},
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for name, doc := range invalid {
		if _, err := ParseTenantMatrix(doc); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: ParseTenantMatrix %v, want ErrInvalid", name, err)
		}
		if _, ok := tenantMatrixValue(doc); ok {
			t.Errorf("%s: accepted as a payload field", name)
		}
		if _, err := validatePayload(KindSoDMatrix, map[string]any{"matrix": doc, "base_version": json.Number("0")}, now); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: validatePayload %v, want ErrInvalid", name, err)
		}
	}
	if _, ok := tenantMatrixValue([]any{}); ok {
		t.Error("a list accepted as a matrix")
	}
}

// TestTenantMatrixNeverLooserThanFloor: for every row a tenant may set (every kind, every non-empty subset
// of its floor makers, 1 to 3 checkers), the effective matrix never lets a maker role through that the floor
// refuses, keeps the floor's checkers, and never requires fewer than one checker.
func TestTenantMatrixNeverLooserThanFloor(t *testing.T) {
	for _, kind := range Kinds {
		floor := matrix[kind]
		for mask := 1; mask < 1<<len(floor.Makers); mask++ {
			var makers []string
			for i, role := range floor.Makers {
				if mask&(1<<i) != 0 {
					makers = append(makers, role)
				}
			}
			for _, required := range []string{"1", "2", "3"} {
				m, err := ParseTenantMatrix(map[string]any{string(kind): row(makers, required)})
				if err != nil {
					t.Fatalf("%s %v %s: %v", kind, makers, required, err)
				}
				rule, _ := m.Rule(kind)
				if m.Required(kind) < FloorRequiredCheckers || m.Required(kind) > MaxRequiredCheckers ||
					!slices.Equal(rule.Checkers, sortedCopy(floor.Checkers)) || !slices.Equal(rule.BeyondCapCheckers, sortedCopy(floor.BeyondCapCheckers)) {
					t.Fatalf("%s: effective row %+v", kind, rule)
				}
				for _, role := range allRoles {
					if m.AllowMaker(kind, role) == nil && CheckMaker(kind, Party{PrincipalID: principalA, Role: role}) != nil {
						t.Fatalf("%s: tenant allows maker %s the floor refuses", kind, role)
					}
				}
			}
		}
	}
}

// TestTenantMatrixNarrows: a narrowed row refuses the makers it drops and keeps the others, and sets its
// required count; a kind the document does not name keeps its floor row.
func TestTenantMatrixNarrows(t *testing.T) {
	m, err := ParseTenantMatrix(map[string]any{"policy_change": row([]string{"admin"}, "2"), "break_glass": row([]string{"operator"}, "3")})
	if err != nil {
		t.Fatal(err)
	}
	if err = m.AllowMaker(KindPolicyChange, "operator"); !errors.Is(err, ErrConflictingRoles) {
		t.Fatalf("narrowed policy_change maker operator: %v", err)
	}
	if m.AllowMaker(KindPolicyChange, "admin") != nil || m.AllowMaker(KindToolAttributes, "operator") != nil {
		t.Fatal("a kept or unnamed kind's maker refused")
	}
	if m.Required(KindPolicyChange) != 2 || m.Required(KindBreakGlass) != 3 || m.Required(KindToolAttributes) != 1 {
		t.Fatalf("required %d %d %d", m.Required(KindPolicyChange), m.Required(KindBreakGlass), m.Required(KindToolAttributes))
	}
	if (Matrix{}).AllowMaker(KindPolicyChange, "admin") == nil {
		t.Fatal("a matrix without rows allows a maker")
	}
}

// TestMatrixDigestBindsEveryRow: the digest changes with the required count and with a narrowed list, is
// the same for the same rows written in another order, and differs from the floor once a row is stricter.
func TestMatrixDigestBindsEveryRow(t *testing.T) {
	digest := func(doc map[string]any) string {
		t.Helper()
		m, err := ParseTenantMatrix(doc)
		if err != nil {
			t.Fatal(err)
		}
		return m.Digest()
	}
	two := digest(map[string]any{"policy_change": row([]string{"admin", "operator"}, "2")})
	three := digest(map[string]any{"policy_change": row([]string{"admin", "operator"}, "3")})
	narrow := digest(map[string]any{"policy_change": row([]string{"admin"}, "2")})
	reordered := digest(map[string]any{"policy_change": row([]string{"operator", "admin"}, "2")})
	floorSame := digest(map[string]any{"policy_change": row([]string{"operator", "admin"}, "1")})
	if two == three || two == narrow || two != reordered || two == FloorMatrix().Digest() || floorSame != FloorMatrix().Digest() {
		t.Fatalf("digests two %s three %s narrow %s reordered %s floor-same %s floor %s", two, three, narrow, reordered, floorSame, FloorMatrix().Digest())
	}
}

// TestSoDMatrixPayload: the sod_matrix payload is the canonical document (sorted makers, whole numbers) and
// the version it replaces; its subject is the tenant's one matrix; reordered makers file the same digest.
func TestSoDMatrixPayload(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	v, err := validatePayload(KindSoDMatrix, validPayload(KindSoDMatrix, now), now)
	if err != nil || v.subject != "sod-matrix:tenant" {
		t.Fatalf("subject %q err %v", v.subject, err)
	}
	got, _ := json.Marshal(v.payload["matrix"])
	if string(got) != `{"policy_change":{"makers":["admin"],"required_checkers":2}}` {
		t.Fatalf("canonical document %s", got)
	}
	a := map[string]any{"matrix": map[string]any{"policy_change": row([]string{"admin", "operator"}, "2")}, "base_version": json.Number("3")}
	b := map[string]any{"matrix": map[string]any{"policy_change": row([]string{"operator", "admin"}, "2")}, "base_version": json.Number("3")}
	va, errA := validatePayload(KindSoDMatrix, a, now)
	vb, errB := validatePayload(KindSoDMatrix, b, now)
	if errA != nil || errB != nil || va.digest != vb.digest {
		t.Fatalf("reordered makers: %v %v %s %s", errA, errB, va.digest, vb.digest)
	}
	for _, base := range []any{json.Number("-1"), json.Number("1.5"), "0", nil} {
		p := maps.Clone(a)
		p["base_version"] = base
		if _, err := validatePayload(KindSoDMatrix, p, now); !errors.Is(err, ErrInvalid) {
			t.Fatalf("base_version %v: %v", base, err)
		}
	}
}

// TestSoDMatrixOpen: a sod_matrix change applies only to the version it names.
func TestSoDMatrixOpen(t *testing.T) {
	m := FloorMatrix()
	m.Version = 2
	if err := sodMatrixOpen(m, map[string]any{"base_version": 2}); err != nil {
		t.Fatalf("current base: %v", err)
	}
	for _, payload := range []map[string]any{{"base_version": 1}, {"base_version": 3}, {}, {"base_version": "2"}} {
		err := sodMatrixOpen(m, payload)
		if reason, _ := reasonFrom(err); reason != ReasonSoDMatrixNotApplicable || !errors.Is(err, ErrPrecondition) {
			t.Fatalf("%v: %v, want 412 %s", payload, err, ReasonSoDMatrixNotApplicable)
		}
	}
}

// TestQualifyingApprovals: an earlier approval counts once per principal (case-insensitively) and only when
// it is neither the maker nor the deciding checker and the floor accepts its recorded role as checker for
// this decision; beyond the break-glass cap only security leads count. Each counted approval keeps its role.
func TestQualifyingApprovals(t *testing.T) {
	maker := Party{PrincipalID: principalA, Role: "admin"}
	checker := Party{PrincipalID: principalB, Role: "change-approver"}
	c1, c2 := "01900000-0000-7000-8000-00000000c001", "01900000-0000-7000-8000-00000000c002"
	recorded := []approval{{PrincipalID: c1, Role: "change-approver"}, {PrincipalID: strings.ToUpper(c1), Role: "change-approver"},
		{PrincipalID: principalA, Role: "change-approver"}, {PrincipalID: principalB, Role: "change-approver"},
		{PrincipalID: c2, Role: "auditor"}, {PrincipalID: "", Role: "change-approver"}}
	if got, want := qualifyingApprovals(KindPolicyChange, maker, checker, false, recorded), []CoChecker{{PrincipalID: c1, Role: "change-approver"}}; !slices.Equal(got, want) {
		t.Fatalf("policy_change qualifying %v, want %v", got, want)
	}
	lead := []approval{{PrincipalID: c1, Role: "change-approver"}, {PrincipalID: c2, Role: "security-lead"}}
	opMaker := Party{PrincipalID: principalA, Role: "operator"}
	if got, want := qualifyingApprovals(KindBreakGlass, opMaker, checker, false, lead), []CoChecker{{PrincipalID: c1, Role: "change-approver"}}; !slices.Equal(got, want) {
		t.Fatalf("break_glass within the cap %v, want %v", got, want)
	}
	beyond := Party{PrincipalID: principalB, Role: "security-lead"}
	if got, want := qualifyingApprovals(KindBreakGlass, opMaker, beyond, true, lead), []CoChecker{{PrincipalID: c2, Role: "security-lead"}}; !slices.Equal(got, want) {
		t.Fatalf("break_glass beyond the cap %v, want %v", got, want)
	}
}

// TestStoredMatrixPerRow: a stored document is read row by row. A strict row applies as written. A row that no
// longer parses strictly marks the matrix tenant_degraded and (a) is ignored when its kind is gone, (b) keeps
// only the stored makers the floor still lists, sorted and unique (none left: no maker), (c) has its count
// clamped to 1..MaxRequiredCheckers, 1 when it is not a whole number, and (d) is the floor row when it is not
// an object, unknown keys ignored. Whatever is stored, no maker passes that the floor refuses, the checkers
// are the floor's and no kind needs fewer than one checker.
func TestStoredMatrixPerRow(t *testing.T) {
	strict, degraded := storedMatrix(map[string]any{"policy_change": map[string]any{"makers": []any{"admin"}, "required_checkers": float64(2)}})
	if strict.Source != MatrixSourceTenant || len(degraded) != 0 || strict.Required(KindPolicyChange) != 2 {
		t.Fatalf("strict document: source %s, degraded %v, required %d", strict.Source, degraded, strict.Required(KindPolicyChange))
	}
	stored := map[string]any{
		"benchmark_change": map[string]any{"makers": []any{"admin"}, "required_checkers": float64(1)},
		"policy_change":    map[string]any{"makers": []any{"agent-owner", "operator", "admin", "admin"}, "required_checkers": float64(2)},
		"audit_admin":      map[string]any{"makers": []any{"auditor"}, "required_checkers": float64(1)},
		"kill_recovery":    map[string]any{"makers": []any{"operator"}, "required_checkers": float64(5)},
		"break_glass":      map[string]any{"makers": []any{"operator", 7}, "required_checkers": "two", "checkers": []any{"auditor"}},
		"tool_attributes":  []any{"admin"},
		"sod_matrix":       map[string]any{"makers": []any{"admin"}, "required_checkers": float64(2)},
	}
	m, degraded := storedMatrix(stored)
	if m.Source != MatrixSourceDegraded || !slices.Equal(degraded, []string{"audit_admin", "benchmark_change", "break_glass", "kill_recovery", "policy_change", "tool_attributes"}) {
		t.Fatalf("degraded document: source %s, degraded rows %v", m.Source, degraded)
	}
	if _, ok := m.Rule(KindBenchmarkChange); ok {
		t.Fatal("a row of a kind the platform no longer knows was read")
	}
	for kind, want := range map[Kind]TenantRule{
		KindPolicyChange:    {Makers: []string{"admin", "operator"}, RequiredCheckers: 2},
		KindAuditAdmin:      {Makers: []string{}, RequiredCheckers: 1},
		KindKillRecovery:    {Makers: []string{"operator"}, RequiredCheckers: 3},
		KindBreakGlass:      {Makers: []string{"operator"}, RequiredCheckers: 1},
		KindToolAttributes:  {Makers: floorRule(KindToolAttributes).Makers, RequiredCheckers: 1},
		KindSoDMatrix:       {Makers: []string{"admin"}, RequiredCheckers: 2},
		KindEntitlementProd: {Makers: floorRule(KindEntitlementProd).Makers, RequiredCheckers: 1},
	} {
		rule, _ := m.Rule(kind)
		if !slices.Equal(rule.Makers, want.Makers) || rule.RequiredCheckers != want.RequiredCheckers {
			t.Fatalf("%s: read %+v, want makers %v and %d checkers", kind, rule, want.Makers, want.RequiredCheckers)
		}
	}
	if m.AllowMaker(KindAuditAdmin, "admin") == nil {
		t.Fatal("a row with no maker left allows the floor's maker")
	}
	rows := []any{nil, "admin", []any{}, map[string]any{}, map[string]any{"makers": []any{"agent-owner", "auditor", "change-approver", "security-lead"}},
		map[string]any{"makers": "admin", "required_checkers": float64(-4)}, map[string]any{"makers": []any{"admin", "operator"}, "required_checkers": float64(99)},
		map[string]any{"makers": []any{"admin"}, "required_checkers": float64(1.5)}, map[string]any{"makers": []any{"operator"}, "required_checkers": float64(0)}}
	for _, kind := range Kinds {
		for _, raw := range rows {
			m, _ := storedMatrix(map[string]any{string(kind): raw})
			rule, _ := m.Rule(kind)
			if m.Required(kind) < FloorRequiredCheckers || m.Required(kind) > MaxRequiredCheckers || !slices.Equal(rule.Checkers, floorRule(kind).Checkers) ||
				!slices.Equal(rule.BeyondCapCheckers, floorRule(kind).BeyondCapCheckers) {
				t.Fatalf("%s %v: read %+v", kind, raw, rule)
			}
			for _, role := range allRoles {
				if m.AllowMaker(kind, role) == nil && CheckMaker(kind, Party{PrincipalID: principalA, Role: role}) != nil {
					t.Fatalf("%s %v: maker %s allowed, which the floor refuses", kind, raw, role)
				}
			}
		}
	}
}

// TestBindMatrixKeys (L-0008): bindMatrix adds exactly the four matrix keys, with the digest, source,
// version and required count of the matrix the decision used, and keeps the caller's keys.
func TestBindMatrixKeys(t *testing.T) {
	m, err := ParseTenantMatrix(map[string]any{"audit_admin": row([]string{"admin"}, "3")})
	if err != nil {
		t.Fatal(err)
	}
	m.Version = 4
	data := bindMatrix(map[string]string{"kind": "audit_admin", "reason": "conflicting_roles"}, m, KindAuditAdmin)
	want := map[string]string{"kind": "audit_admin", "reason": "conflicting_roles", "sod_matrix_digest": m.Digest(),
		"sod_matrix_source": MatrixSourceTenant, "sod_matrix_version": "4", "required_checkers": "3"}
	if !maps.Equal(data, want) {
		t.Fatalf("bound data %v, want %v", data, want)
	}
}
