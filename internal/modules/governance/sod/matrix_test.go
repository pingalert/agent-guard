package sod

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/rbac"
)

var allRoles = []string{"admin", "operator", "reviewer", "adjudicator", "agent-owner", "auditor", "security-lead", "change-approver"}

const (
	principalA = "01900000-0000-7000-8000-00000000a001"
	principalB = "01900000-0000-7000-8000-00000000a002"
)

// TestSelfApprovalDenied: for every kind and every role pair, a checker who is the maker
// (compared case-insensitively, whatever role either side claims, before or beyond the cap)
// is denied self_approval.
func TestSelfApprovalDenied(t *testing.T) {
	for _, kind := range Kinds {
		for _, makerRole := range allRoles {
			for _, checkerRole := range allRoles {
				for _, beyond := range []bool{false, true} {
					for _, checkerID := range []string{principalA, strings.ToUpper(principalA)} {
						err := CheckPair(kind, Party{PrincipalID: principalA, Role: makerRole}, Party{PrincipalID: checkerID, Role: checkerRole}, beyond)
						if !errors.Is(err, ErrForbidden) {
							t.Fatalf("%s %s/%s beyond=%v: self-approval = %v, want 403", kind, makerRole, checkerRole, beyond, err)
						}
						if reason, _ := reasonFrom(err); reason != ReasonSelfApproval {
							t.Fatalf("%s %s/%s: reason %q, want %q", kind, makerRole, checkerRole, reason, ReasonSelfApproval)
						}
					}
				}
			}
		}
	}
}

// TestConflictingRolesDenied: every role pair outside the kind's allowlists is denied
// conflicting_roles; auditor, security-lead and change-approver are never makers; an unknown
// kind or role never matches.
func TestConflictingRolesDenied(t *testing.T) {
	for _, kind := range Kinds {
		rule := matrix[kind]
		for _, makerRole := range allRoles {
			makerOK := slices.Contains(rule.Makers, makerRole)
			if err := CheckMaker(kind, Party{PrincipalID: principalA, Role: makerRole}); (err == nil) != makerOK {
				t.Fatalf("%s maker %s: %v, want allowed=%v", kind, makerRole, err, makerOK)
			}
			for _, checkerRole := range allRoles {
				for _, beyond := range []bool{false, true} {
					checkerOK := slices.Contains(rule.Checkers, checkerRole)
					if kind == KindBreakGlass {
						checkerOK = (!beyond && checkerRole == "change-approver") || (beyond && slices.Contains(rule.BeyondCapCheckers, checkerRole))
					}
					err := CheckPair(kind, Party{PrincipalID: principalA, Role: makerRole}, Party{PrincipalID: principalB, Role: checkerRole}, beyond)
					if makerOK && checkerOK {
						if err != nil {
							t.Fatalf("%s %s/%s beyond=%v: %v, want allowed", kind, makerRole, checkerRole, beyond, err)
						}
						continue
					}
					if err == nil {
						t.Fatalf("%s %s/%s beyond=%v: allowed, want deny", kind, makerRole, checkerRole, beyond)
					}
					reason, _ := reasonFrom(err)
					if makerOK && kind == KindBreakGlass && beyond && checkerRole == "change-approver" {
						if reason != ReasonRenewalCap || !errors.Is(err, ErrPrecondition) {
							t.Fatalf("break_glass beyond cap with change-approver: %v (%s), want 412 %s", err, reason, ReasonRenewalCap)
						}
						continue
					}
					if reason != ReasonConflictingRoles || !errors.Is(err, ErrForbidden) {
						t.Fatalf("%s %s/%s beyond=%v: %v (%s), want 403 %s", kind, makerRole, checkerRole, beyond, err, reason, ReasonConflictingRoles)
					}
				}
			}
		}
		for _, never := range []string{"auditor", "security-lead", "change-approver"} {
			if slices.Contains(rule.Makers, never) {
				t.Fatalf("%s lists %s as a maker", kind, never)
			}
		}
	}
	for _, bad := range []Party{{PrincipalID: principalA, Role: ""}, {PrincipalID: principalA, Role: "ADMIN"}, {PrincipalID: "", Role: "admin"}, {PrincipalID: "not-a-uuid", Role: "admin"}} {
		if err := CheckMaker(KindPolicyChange, bad); !errors.Is(err, ErrForbidden) {
			t.Fatalf("maker %+v: %v, want 403", bad, err)
		}
	}
	if err := CheckPair("badge_grant", Party{PrincipalID: principalA, Role: "admin"}, Party{PrincipalID: principalB, Role: "change-approver"}, false); !errors.Is(err, ErrForbidden) {
		t.Fatalf("unknown kind: %v", err)
	}
}

// TestSinglePrincipalBreakGlassDenied: a break-glass grant never completes with one
// principal: the maker cannot check (in any role, before or beyond the cap, including as a
// security lead), a missing checker never completes, and only a distinct change-approver (or a
// distinct security lead beyond the cap) does.
func TestSinglePrincipalBreakGlassDenied(t *testing.T) {
	maker := Party{PrincipalID: principalA, Role: "operator"}
	for _, role := range allRoles {
		for _, beyond := range []bool{false, true} {
			if err := CheckPair(KindBreakGlass, maker, Party{PrincipalID: principalA, Role: role}, beyond); !errors.Is(err, ErrForbidden) {
				t.Fatalf("single principal as %s beyond=%v: %v", role, beyond, err)
			}
		}
	}
	if err := CheckPair(KindBreakGlass, maker, Party{}, false); err == nil {
		t.Fatal("break-glass completed without a checker")
	}
	if err := CheckPair(KindBreakGlass, maker, Party{PrincipalID: principalB, Role: "change-approver"}, false); err != nil {
		t.Fatalf("independent change-approver: %v", err)
	}
	if err := CheckPair(KindBreakGlass, maker, Party{PrincipalID: principalB, Role: "security-lead"}, true); err != nil {
		t.Fatalf("independent security lead beyond cap: %v", err)
	}
}

type matrixFixture struct {
	Roles []string `json:"roles"`
	Kinds map[Kind]struct {
		Makers            []string `json:"makers"`
		Checkers          []string `json:"checkers"`
		BeyondCapCheckers []string `json:"beyond_cap_checkers"`
	} `json:"kinds"`
	Cases []struct {
		Name      string `json:"name"`
		Kind      Kind   `json:"kind"`
		Maker     Party  `json:"maker"`
		Checker   Party  `json:"checker"`
		BeyondCap bool   `json:"beyond_cap"`
		Want      string `json:"want"`
		Reason    string `json:"reason"`
	} `json:"cases"`
}

func loadMatrixFixture(t *testing.T) matrixFixture {
	t.Helper()
	raw, err := os.ReadFile("testdata/role-pair-matrix.json")
	if err != nil {
		t.Fatal(err)
	}
	var f matrixFixture
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err = dec.Decode(&f); err != nil {
		t.Fatal(err)
	}
	if len(f.Cases) == 0 || len(f.Kinds) != len(Kinds) {
		t.Fatal("incomplete role-pair matrix fixture")
	}
	return f
}

// TestRolePairMatrixFixture: matrix.go equals testdata/role-pair-matrix.json, and every
// fixture case evaluates to its expected decision and reason.
func TestRolePairMatrixFixture(t *testing.T) {
	f := loadMatrixFixture(t)
	if !slices.Equal(f.Roles, allRoles) {
		t.Fatalf("fixture roles %v", f.Roles)
	}
	for _, kind := range Kinds {
		want, ok := f.Kinds[kind]
		got := matrix[kind]
		if !ok || !slices.Equal(want.Makers, got.Makers) || !slices.Equal(want.Checkers, got.Checkers) ||
			!slices.Equal(want.BeyondCapCheckers, got.BeyondCapCheckers) {
			t.Fatalf("%s: fixture %+v, matrix.go %+v", kind, want, got)
		}
	}
	for _, c := range f.Cases {
		err := CheckPair(c.Kind, c.Maker, c.Checker, c.BeyondCap)
		reason, _ := reasonFrom(err)
		if (c.Want == "allow") != (err == nil) || reason != c.Reason {
			t.Errorf("%s: err=%v reason=%q, want %s %q", c.Name, err, reason, c.Want, c.Reason)
		}
	}
}

type capCase struct {
	Name         string         `json:"name"`
	Config       map[string]any `json:"config"`
	Grants       []capGrant     `json:"grants"`
	Now          time.Time      `json:"now"`
	RequestedEnd time.Time      `json:"requested_end"`
	Want         struct {
		ActiveChain          bool `json:"active_chain"`
		Renewal              int  `json:"renewal"`
		RequiresSecurityLead bool `json:"requires_security_lead"`
	} `json:"want"`
}

type capGrant struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
	Reset bool      `json:"reset"`
}

func loadCapCases(t *testing.T) []capCase {
	t.Helper()
	raw, err := os.ReadFile("testdata/renewal-cap-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cases []capCase `json:"cases"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err = dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Cases) < 20 {
		t.Fatalf("only %d renewal-cap cases", len(doc.Cases))
	}
	return doc.Cases
}

func (c capCase) grants() []Grant {
	out := make([]Grant, 0, len(c.Grants))
	for _, g := range c.Grants {
		out = append(out, Grant{Start: g.Start, End: g.End, Reset: g.Reset})
	}
	return out
}

func capCaseNamed(t *testing.T, name string) capCase {
	t.Helper()
	for _, c := range loadCapCases(t) {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no renewal-cap case %q", name)
	return capCase{}
}

func checkCapCase(t *testing.T, c capCase) CapCheck {
	t.Helper()
	got := EvaluateCap(ParseCapValues(c.Config), c.grants(), c.Now, c.RequestedEnd)
	if got.ActiveChain != c.Want.ActiveChain || got.Renewal != c.Want.Renewal || got.RequiresSecurityLead != c.Want.RequiresSecurityLead {
		t.Fatalf("%s: got %+v, want %+v", c.Name, got, c.Want)
	}
	return got
}

// TestBreakGlassRenewalCap (spec addendum table): the cap boundaries, and what a checker may
// do beyond them.
func TestBreakGlassRenewalCap(t *testing.T) {
	t.Run("second_renewal_at_21d", func(t *testing.T) {
		c := checkCapCase(t, capCaseNamed(t, "second_renewal_at_21d"))
		if _, err := DecideBreakGlass(c, Party{PrincipalID: principalB, Role: "change-approver"}); err != nil {
			t.Fatalf("change-approver at exactly 21 days: %v", err)
		}
	})
	t.Run("third_without_security_lead", func(t *testing.T) {
		c := checkCapCase(t, capCaseNamed(t, "third_without_security_lead"))
		_, err := DecideBreakGlass(c, Party{PrincipalID: principalB, Role: "change-approver"})
		if !errors.Is(err, ErrPrecondition) || !errors.Is(err, ErrRenewalCap) {
			t.Fatalf("third renewal with a change-approver: %v, want 412 %s", err, ReasonRenewalCap)
		}
	})
	t.Run("third_with_security_lead", func(t *testing.T) {
		c := checkCapCase(t, capCaseNamed(t, "third_without_security_lead"))
		reset, err := DecideBreakGlass(c, Party{PrincipalID: principalB, Role: "security-lead"})
		if err != nil || !reset {
			t.Fatalf("third renewal with a security lead: reset=%v err=%v, want a new chain", reset, err)
		}
		next := checkCapCase(t, capCaseNamed(t, "chain_reset_starts_new_chain"))
		if _, err = DecideBreakGlass(next, Party{PrincipalID: principalB, Role: "change-approver"}); err != nil {
			t.Fatalf("first renewal of the reset chain: %v", err)
		}
	})
	t.Run("total_21d_plus_1s", func(t *testing.T) {
		c := checkCapCase(t, capCaseNamed(t, "total_21d_plus_1s"))
		if _, err := DecideBreakGlass(c, Party{PrincipalID: principalB, Role: "change-approver"}); !errors.Is(err, ErrRenewalCap) {
			t.Fatalf("21 days + 1s with a change-approver: %v", err)
		}
	})
	t.Run("configured", func(t *testing.T) {
		for _, name := range []string{"configured_1_14_3_renewal_ok", "configured_1_14_3_second_renewal", "configured_1_14_3_total_plus_1s", "configured_1_14_3_after_gap"} {
			checkCapCase(t, capCaseNamed(t, name))
		}
	})
	t.Run("security_lead_before_cap_refused", func(t *testing.T) {
		c := checkCapCase(t, capCaseNamed(t, "first_renewal"))
		if _, err := DecideBreakGlass(c, Party{PrincipalID: principalB, Role: "security-lead"}); !errors.Is(err, ErrForbidden) {
			t.Fatalf("security lead before the cap: %v, want 403 (its only capability is beyond the cap)", err)
		}
	})
	t.Run("golden", func(t *testing.T) {
		for _, c := range loadCapCases(t) {
			checkCapCase(t, c)
		}
	})
}

// TestBreakGlassChainDerived: chain membership comes from the subject's grants alone; the
// requester's renewal_of is never an input (DecideBreakGlass has no such parameter, and the
// service drops it before deciding: TestCreateIgnoresRenewalOf).
func TestBreakGlassChainDerived(t *testing.T) {
	t.Run("omitted_renewal_of", func(t *testing.T) {
		got := checkCapCase(t, capCaseNamed(t, "omitted_renewal_of"))
		if !got.ActiveChain || got.Renewal != 1 {
			t.Fatalf("lapsed grant re-issued inside the gap: %+v, want renewal 1", got)
		}
	})
	t.Run("renewal_of_ignored", func(t *testing.T) {
		c := capCaseNamed(t, "third_without_security_lead")
		with := normalizeCreate(CreateInput{RenewalOf: ptr("01900000-0000-7000-8000-0000000000ff")})
		without := normalizeCreate(CreateInput{})
		if with.renewalOfPresent != true || without.renewalOfPresent != false || with.renewalOf != "" {
			t.Fatalf("renewal_of must be recorded as present only: %+v / %+v", with, without)
		}
		checkCapCase(t, c)
	})
	t.Run("lapse_and_reissue", func(t *testing.T) {
		checkCapCase(t, capCaseNamed(t, "lapse_and_reissue"))
		checkCapCase(t, capCaseNamed(t, "lapse_just_inside_gap"))
	})
	t.Run("after_gap", func(t *testing.T) {
		got := checkCapCase(t, capCaseNamed(t, "after_gap"))
		if got.ActiveChain || got.Renewal != 0 {
			t.Fatalf("grant 7 days after expiry: %+v, want a new chain", got)
		}
	})
	t.Run("unsorted_grants", func(t *testing.T) {
		c := capCaseNamed(t, "third_without_security_lead")
		g := c.grants()
		slices.Reverse(g)
		if got := EvaluateCap(ParseCapValues(c.Config), g, c.Now, c.RequestedEnd); got.Renewal != 3 || !got.RequiresSecurityLead {
			t.Fatalf("reversed grants: %+v", got)
		}
	})
}

// TestBreakGlassCapConfigFailClosed: a missing, non-integer, negative or zero value makes the
// configuration invalid, and then every grant on an active chain needs security-lead.
func TestBreakGlassCapConfigFailClosed(t *testing.T) {
	for _, values := range []map[string]any{
		{}, {"max_renewals": 2, "max_total_days": 21}, {"max_renewals": 0, "max_total_days": 21, "chain_gap_days": 7},
		{"max_renewals": -1, "max_total_days": 21, "chain_gap_days": 7}, {"max_renewals": 2, "max_total_days": 2.5, "chain_gap_days": 7},
		{"max_renewals": "2", "max_total_days": 21, "chain_gap_days": 7}, {"max_renewals": 2, "max_total_days": 21, "chain_gap_days": nil},
		{"max_renewals": json.Number("2.0"), "max_total_days": 21, "chain_gap_days": 7}, {"max_renewals": true, "max_total_days": 21, "chain_gap_days": 7},
		{"max_renewals": 2, "max_total_days": 21, "chain_gap_days": 7, "extra": 1},
	} {
		cfg := ParseCapValues(values)
		if cfg.Valid {
			t.Fatalf("%v parsed as valid", values)
		}
		start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		got := EvaluateCap(cfg, []Grant{{Start: start, End: start.Add(7 * day)}}, start.Add(day), start.Add(2*day))
		if !got.ActiveChain || !got.RequiresSecurityLead {
			t.Fatalf("%v: %+v, want an active chain needing security-lead", values, got)
		}
	}
	for _, name := range []string{"config_zero_renewals", "config_negative_total", "config_non_integer", "config_string", "config_missing",
		"config_invalid_gap_uses_default", "config_invalid_fresh_grant"} {
		checkCapCase(t, capCaseNamed(t, name))
	}
	if !DefaultCapConfig().Valid || DefaultCapConfig().MaxRenewals != 2 || DefaultCapConfig().MaxTotalDays != 21 || DefaultCapConfig().ChainGapDays != 7 {
		t.Fatalf("defaults %+v", DefaultCapConfig())
	}
}

// TestCapFragmentReader: the Helm fragment is the configuration source; its integers are
// read strictly and anything else is invalid (fail closed).
func TestCapFragmentReader(t *testing.T) {
	raw, err := os.ReadFile("../../../../deploy/helm/platform/values-fragments/maker-checker.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg := ParseCapFragment(raw)
	if cfg != DefaultCapConfig() {
		t.Fatalf("fragment %+v, want the defaults %+v", cfg, DefaultCapConfig())
	}
	for _, bad := range []string{
		"agp:\n  makerChecker:\n    breakGlass:\n      maxRenewals: 2\n      maxTotalDays: 21\n",
		"agp:\n  makerChecker:\n    breakGlass:\n      maxRenewals: 0\n      maxTotalDays: 21\n      chainGapDays: 7\n",
		"agp:\n  makerChecker:\n    breakGlass:\n      maxRenewals: 2.0\n      maxTotalDays: 21\n      chainGapDays: 7\n",
		"agp:\n  makerChecker:\n    breakGlass:\n      maxRenewals: \"2\"\n      maxTotalDays: 21\n      chainGapDays: 7\n",
		"agp:\n  makerChecker:\n    breakGlass:\n      maxRenewals: -2\n      maxTotalDays: 21\n      chainGapDays: 7\n",
		"not: [yaml",
		"",
	} {
		if cfg := ParseCapFragment([]byte(bad)); cfg.Valid {
			t.Fatalf("fragment %q parsed as valid: %+v", bad, cfg)
		}
	}
	if cfg := ParseCapFragment([]byte("agp:\n  makerChecker:\n    breakGlass:\n      maxRenewals: 1\n      maxTotalDays: 14\n      chainGapDays: 3\n")); !cfg.Valid ||
		cfg.MaxRenewals != 1 || cfg.MaxTotalDays != 14 || cfg.ChainGapDays != 3 {
		t.Fatalf("configured fragment: %+v", cfg)
	}
}

func ptr[T any](v T) *T { return &v }

// parityChains are the break-glass chains of the parity tests: no grant (before the cap) and
// three renewals (beyond it), decided at start+18d for a grant ending at start+20d.
func parityChains() (time.Time, map[bool][]Grant) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	return start, map[bool][]Grant{
		false: nil,
		true:  {{Start: start, End: start.Add(7 * day)}, {Start: start.Add(6 * day), End: start.Add(13 * day)}, {Start: start.Add(12 * day), End: start.Add(19 * day)}},
	}
}

// regoReason is the second check's decision for one pair on the parity chains.
func regoReason(t *testing.T, policy *Policy, kind Kind, maker, checker Party, beyond, reject bool) string {
	t.Helper()
	start, chains := parityChains()
	in := PolicyInput{Kind: kind, Maker: maker, Checker: checker, Reject: reject, Grants: chains[beyond], Now: start.Add(18 * day), RequestedEnd: start.Add(20 * day)}
	reason, err := policy.Decide(t.Context(), DefaultCapConfig(), in)
	if err != nil {
		t.Fatalf("%s %s/%s beyond=%v reject=%v: rego %v", kind, maker.Role, checker.Role, beyond, reject, err)
	}
	return reason
}

// TestAuditorNeverChecks: no kind lists auditor as a checker, the auditor
// holds no decide capability, and for every kind and maker an auditor checker is refused
// conflicting_roles by the Go matrix and by the Rego second check, approving or (break_glass)
// rejecting, before and beyond the cap.
func TestAuditorNeverChecks(t *testing.T) {
	for _, kind := range Kinds {
		rule := matrix[kind]
		if slices.Contains(rule.Checkers, "auditor") || slices.Contains(rule.BeyondCapCheckers, "auditor") {
			t.Fatalf("%s lists auditor as a checker: %+v", kind, rule)
		}
	}
	if rbac.Allowed("auditor", rbac.ChangeRequestDecide) {
		t.Fatal("auditor holds change_request.decide")
	}
	policy, err := NewPolicy(policySource(t), DefaultCapConfig())
	if err != nil {
		t.Fatal(err)
	}
	auditor := Party{PrincipalID: principalB, Role: "auditor"}
	for _, kind := range Kinds {
		for _, makerRole := range matrix[kind].Makers {
			maker := Party{PrincipalID: principalA, Role: makerRole}
			for _, beyond := range []bool{false, true} {
				err := CheckPair(kind, maker, auditor, beyond)
				if reason, _ := reasonFrom(err); reason != ReasonConflictingRoles || !errors.Is(err, ErrForbidden) {
					t.Fatalf("%s %s/auditor beyond=%v: go %v (%s), want 403 %s", kind, makerRole, beyond, err, reason, ReasonConflictingRoles)
				}
				rejects := []bool{false}
				if kind == KindBreakGlass {
					rejects = []bool{false, true}
				}
				for _, reject := range rejects {
					if reason := regoReason(t, policy, kind, maker, auditor, beyond, reject); reason != ReasonConflictingRoles {
						t.Fatalf("%s %s/auditor beyond=%v reject=%v: rego %q, want %s", kind, makerRole, beyond, reject, reason, ReasonConflictingRoles)
					}
				}
			}
		}
	}
}

// TestChangeApproverChecksEveryKind: a change-approver checks every kind for every
// maker of it, in Go and Rego; beyond the break-glass cap it is 412 break_glass_renewal_cap in
// both, and it never makes.
func TestChangeApproverChecksEveryKind(t *testing.T) {
	policy, err := NewPolicy(policySource(t), DefaultCapConfig())
	if err != nil {
		t.Fatal(err)
	}
	approver := Party{PrincipalID: principalB, Role: "change-approver"}
	for _, kind := range Kinds {
		if len(matrix[kind].Makers) == 0 {
			t.Fatalf("%s has no maker", kind)
		}
		for _, makerRole := range matrix[kind].Makers {
			maker := Party{PrincipalID: principalA, Role: makerRole}
			if err := CheckPair(kind, maker, approver, false); err != nil {
				t.Fatalf("%s %s/change-approver: go %v, want allowed", kind, makerRole, err)
			}
			if reason := regoReason(t, policy, kind, maker, approver, false, false); reason != "" {
				t.Fatalf("%s %s/change-approver: rego %q, want allowed", kind, makerRole, reason)
			}
			if kind != KindBreakGlass {
				continue
			}
			err := CheckPair(kind, maker, approver, true)
			if reason, _ := reasonFrom(err); reason != ReasonRenewalCap || !errors.Is(err, ErrPrecondition) {
				t.Fatalf("break_glass beyond cap with change-approver: go %v (%s), want 412 %s", err, reason, ReasonRenewalCap)
			}
			if reason := regoReason(t, policy, kind, maker, approver, true, false); reason != ReasonRenewalCap {
				t.Fatalf("break_glass beyond cap with change-approver: rego %q, want %s", reason, ReasonRenewalCap)
			}
		}
		err := CheckMaker(kind, Party{PrincipalID: principalA, Role: "change-approver"})
		if reason, _ := reasonFrom(err); reason != ReasonConflictingRoles || !errors.Is(err, ErrForbidden) {
			t.Fatalf("%s: change-approver as maker %v (%s), want 403 %s", kind, err, reason, ReasonConflictingRoles)
		}
	}
}

// TestCheckerNeedsDecideCapability: a role in a kind's checker allowlist that does
// not hold change_request.decide still cannot decide; change-approver still can.
func TestCheckerNeedsDecideCapability(t *testing.T) {
	saved := map[Kind]Rule{KindPolicyChange: matrix[KindPolicyChange], KindBreakGlass: matrix[KindBreakGlass]}
	t.Cleanup(func() {
		for kind, rule := range saved {
			matrix[kind] = rule
		}
	})
	matrix[KindPolicyChange] = Rule{Makers: []string{"admin", "operator"}, Checkers: []string{"change-approver", "auditor", "admin"}, BeyondCapCheckers: []string{}}
	matrix[KindBreakGlass] = Rule{Makers: []string{"operator"}, Checkers: []string{"change-approver", "auditor", "admin"}, BeyondCapCheckers: []string{"security-lead"}}
	for _, kind := range []Kind{KindPolicyChange, KindBreakGlass} {
		maker := Party{PrincipalID: principalA, Role: "operator"}
		for _, role := range []string{"auditor", "admin"} {
			for _, beyond := range []bool{false, true} {
				err := CheckPair(kind, maker, Party{PrincipalID: principalB, Role: role}, beyond)
				if reason, _ := reasonFrom(err); reason != ReasonConflictingRoles || !errors.Is(err, ErrForbidden) {
					t.Fatalf("%s %s listed as checker beyond=%v: %v (%s), want 403 %s", kind, role, beyond, err, reason, ReasonConflictingRoles)
				}
			}
		}
		if err := CheckPair(kind, maker, Party{PrincipalID: principalB, Role: "change-approver"}, false); err != nil {
			t.Fatalf("%s change-approver: %v, want allowed", kind, err)
		}
	}
}

// TestHelmPolicyCopyMatches: the policy the chart ships is byte-identical to the reviewed one.
func TestHelmPolicyCopyMatches(t *testing.T) {
	chart, err := os.ReadFile("../../../../deploy/helm/platform/files/policies/governance/maker_checker.rego")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(chart, []byte(policySource(t))) {
		t.Fatal("deploy/helm/platform/files/policies/governance/maker_checker.rego differs from policies/governance/maker_checker.rego")
	}
}

func policySource(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../../../../policies/governance/maker_checker.rego")
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// TestMatrixRegoParity: the second evaluation (maker_checker.rego) decides every fixture
// case, and every kind x role x role x cap combination, exactly as the Go matrix.
func TestMatrixRegoParity(t *testing.T) {
	policy, err := NewPolicy(policySource(t), DefaultCapConfig())
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	for _, c := range loadMatrixFixture(t).Cases {
		if c.Kind == KindBreakGlass {
			continue // the cap needs a chain; covered below
		}
		reason, err := policy.Decide(ctx, DefaultCapConfig(), PolicyInput{Kind: c.Kind, Maker: c.Maker, Checker: c.Checker})
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if reason != c.Reason {
			t.Errorf("%s: rego reason %q, want %q", c.Name, reason, c.Reason)
		}
	}
	start, chains := parityChains()
	for _, kind := range Kinds {
		for _, makerRole := range allRoles {
			for _, checkerRole := range allRoles {
				for _, beyond := range []bool{false, true} {
					for _, checkerID := range []string{principalA, principalB} {
						maker, checker := Party{PrincipalID: principalA, Role: makerRole}, Party{PrincipalID: checkerID, Role: checkerRole}
						in := PolicyInput{Kind: kind, Maker: maker, Checker: checker, Grants: chains[beyond], Now: start.Add(18 * day), RequestedEnd: start.Add(20 * day)}
						goReason, _ := reasonFrom(CheckPair(kind, maker, checker, beyond && kind == KindBreakGlass))
						regoReason, err := policy.Decide(ctx, DefaultCapConfig(), in)
						if err != nil {
							t.Fatal(err)
						}
						if goReason != regoReason {
							t.Fatalf("%s %s/%s beyond=%v self=%v: go %q rego %q", kind, makerRole, checkerRole, beyond, checkerID == principalA, goReason, regoReason)
						}
					}
				}
			}
		}
	}
	if _, err = NewPolicy("package broken\nnot rego", DefaultCapConfig()); err == nil {
		t.Fatal("an unparseable policy compiled")
	}
}

// TestBreakGlassCapParity: the Go reader, the Rego reader and the Helm fragment agree on
// every golden renewal-cap case (the DEP reader has the same test over the same file).
func TestBreakGlassCapParity(t *testing.T) {
	ctx := t.Context()
	source := policySource(t)
	for _, c := range loadCapCases(t) {
		policy, err := NewPolicyWithValues(source, c.Config)
		if err != nil {
			t.Fatal(err)
		}
		goCheck := EvaluateCap(ParseCapValues(c.Config), c.grants(), c.Now, c.RequestedEnd)
		regoCheck, err := policy.Renewal(ctx, c.grants(), c.Now, c.RequestedEnd)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if goCheck.ActiveChain != regoCheck.ActiveChain || goCheck.Renewal != regoCheck.Renewal || goCheck.RequiresSecurityLead != regoCheck.RequiresSecurityLead {
			t.Fatalf("%s: go %+v rego %+v", c.Name, goCheck, regoCheck)
		}
		if goCheck.ActiveChain != c.Want.ActiveChain || goCheck.Renewal != c.Want.Renewal || goCheck.RequiresSecurityLead != c.Want.RequiresSecurityLead {
			t.Fatalf("%s: go %+v want %+v", c.Name, goCheck, c.Want)
		}
	}
	raw, err := os.ReadFile("../../../../deploy/helm/platform/values-fragments/maker-checker.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if ParseCapFragment(raw) != DefaultCapConfig() {
		t.Fatalf("fragment %+v differs from the defaults", ParseCapFragment(raw))
	}
}
