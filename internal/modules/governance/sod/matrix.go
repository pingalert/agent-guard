package sod

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/storage/inmem"
	"gopkg.in/yaml.v3"
)

// Rule is one kind's role allowlists (testdata/role-pair-matrix.json and
// policies/governance/maker_checker.rego hold the same table).
type Rule struct {
	Makers   []string
	Checkers []string
	// BeyondCapCheckers may check a break-glass grant only beyond the renewal cap.
	BeyondCapCheckers []string
}

// matrix is the spec role-pair matrix. change-approver checks every kind and
// is the only checker of tool_classification, which admin and operator make (
//); auditor and security-lead are never makers, an auditor never checks, and
// security-lead checks only break_glass beyond the renewal cap. tool_attributes is made by admin
// and operator (tool.classify) and checked by change-approver only. This matrix is the platform floor: a
// tenant's own matrix (tenant_matrix.go) may only narrow it and require more checkers.
var matrix = map[Kind]Rule{
	KindPolicyChange:       {Makers: []string{"admin", "operator"}, Checkers: []string{"change-approver"}, BeyondCapCheckers: []string{}},
	KindBreakGlass:         {Makers: []string{"operator"}, Checkers: []string{"change-approver"}, BeyondCapCheckers: []string{"security-lead"}},
	KindEntitlementProd:    {Makers: []string{"admin"}, Checkers: []string{"change-approver"}, BeyondCapCheckers: []string{}},
	KindKillRecovery:       {Makers: []string{"operator"}, Checkers: []string{"change-approver"}, BeyondCapCheckers: []string{}},
	KindAuditAdmin:         {Makers: []string{"admin"}, Checkers: []string{"change-approver"}, BeyondCapCheckers: []string{}},
	KindToolClassification: {Makers: []string{"admin", "operator"}, Checkers: []string{"change-approver"}, BeyondCapCheckers: []string{}},
	// a trusted issuer is made by an admin only.
	KindTrustedIssuer: {Makers: []string{"admin"}, Checkers: []string{"change-approver"}, BeyondCapCheckers: []string{}},
	// tool_attributes is made by admin and operator (tool.classify) and checked by change-approver only.
	KindToolAttributes: {Makers: []string{"admin", "operator"}, Checkers: []string{"change-approver"}, BeyondCapCheckers: []string{}},
	// the tenant's own matrix (sod_matrix) is made by an admin and checked by change-approver only.
	KindSoDMatrix: {Makers: []string{"admin"}, Checkers: []string{"change-approver"}, BeyondCapCheckers: []string{}},
	// the tenant's role mapping (role_mapping) is made by an admin and checked by change-approver only.
	KindRoleMapping: {Makers: []string{"admin"}, Checkers: []string{"change-approver"}, BeyondCapCheckers: []string{}},
}

// makerActions binds the makers of a kind to an rbac.matrix.v2 action, as CheckChecker binds the
// checkers to change_request.decide: a role added to a maker allowlist without the action
// still cannot make. break_glass and audit_admin have no maker action; their allowlists alone decide.
var makerActions = map[Kind]string{
	KindPolicyChange:       rbac.PolicyPropose,
	KindEntitlementProd:    rbac.EntitlementManage,
	KindKillRecovery:       rbac.KillRecoverMake,
	KindToolClassification: rbac.ToolClassify,
	KindTrustedIssuer:      rbac.EntitlementManage,
	KindToolAttributes:     rbac.ToolClassify,
	KindSoDMatrix:          rbac.EntitlementManage,
	KindRoleMapping:        rbac.EntitlementManage,
}

// Party is one side of a change: the authenticated principal and its RBAC role.
type Party struct {
	PrincipalID string `json:"id"`
	Role        string `json:"role"`
}

func validParty(p Party) bool {
	return p.Role != "" && types.Valid(types.PrincipalID(strings.ToLower(p.PrincipalID)))
}

// CheckMaker allows a maker only with a role in the kind's maker allowlist that also holds the
// kind's maker action, when the kind has one.
func CheckMaker(kind Kind, maker Party) error {
	rule, ok := matrix[kind]
	if !ok || !validParty(maker) || !slices.Contains(rule.Makers, maker.Role) {
		return ErrConflictingRoles
	}
	if action, bound := makerActions[kind]; bound && !rbac.Allowed(maker.Role, action) {
		return ErrConflictingRoles
	}
	return nil
}

// CheckChecker allows a checker role for kind. A checker must be in the kind's checker allowlist
// and hold change_request.decide: a role added to the allowlist without the RBAC
// capability still cannot decide. beyondCap says the break-glass renewal cap is reached: then a
// break-glass checker must hold security-lead (with its RBAC capability), and before it a
// security lead may not check.
func CheckChecker(kind Kind, checker Party, beyondCap bool) error {
	rule, ok := matrix[kind]
	if !ok || !validParty(checker) {
		return ErrConflictingRoles
	}
	securityLead := slices.Contains(rule.BeyondCapCheckers, checker.Role) && rbac.Allowed(checker.Role, rbac.BreakGlassApproveBeyondCap)
	approver := slices.Contains(rule.Checkers, checker.Role) && rbac.Allowed(checker.Role, rbac.ChangeRequestDecide)
	if kind == KindBreakGlass {
		switch {
		case beyondCap && securityLead:
			return nil
		case beyondCap && approver:
			return ErrRenewalCap
		case !beyondCap && approver:
			return nil
		}
		return ErrConflictingRoles
	}
	if !approver {
		return ErrConflictingRoles
	}
	return nil
}

// CheckPair is the whole role-pair rule: different principals first (self-approval is
// denied whatever the roles), then the maker and checker allowlists.
func CheckPair(kind Kind, maker, checker Party, beyondCap bool) error {
	if maker.PrincipalID != "" && strings.EqualFold(maker.PrincipalID, checker.PrincipalID) {
		return ErrSelfApproval
	}
	if err := CheckMaker(kind, maker); err != nil {
		return err
	}
	return CheckChecker(kind, checker, beyondCap)
}

// ---- break-glass renewal cap (spec addendum) -----------------------------

const day = 24 * time.Hour

// CapConfig is the policy configuration (values-fragments/maker-checker.yaml
// agp.makerChecker.breakGlass). Valid is false for a missing, non-integer, negative or zero
// value; then every grant on an active chain needs security-lead.
type CapConfig struct {
	MaxRenewals  int
	MaxTotalDays int
	ChainGapDays int
	Valid        bool
}

// DefaultChainGapDays is the chain lookback used for membership when the configured gap is
// invalid (the configuration as a whole is then invalid, so the cap fails closed anyway).
const DefaultChainGapDays = 7

// DefaultCapConfig is the spec default (2 renewals, 21 days, 7-day gap).
func DefaultCapConfig() CapConfig {
	return CapConfig{MaxRenewals: 2, MaxTotalDays: 21, ChainGapDays: DefaultChainGapDays, Valid: true}
}

var capKeys = []string{"max_renewals", "max_total_days", "chain_gap_days"}

// ParseCapValues reads exactly the three snake_case keys, each a positive integer.
func ParseCapValues(values map[string]any) CapConfig {
	cfg := CapConfig{ChainGapDays: DefaultChainGapDays}
	if len(values) != len(capKeys) {
		return cfg
	}
	ints := make([]int, len(capKeys))
	for i, key := range capKeys {
		raw, present := values[key]
		n, ok := positiveInt(raw)
		if !present || !ok {
			if key == "chain_gap_days" {
				return cfg
			}
			return withGap(cfg, values)
		}
		ints[i] = n
	}
	return CapConfig{MaxRenewals: ints[0], MaxTotalDays: ints[1], ChainGapDays: ints[2], Valid: true}
}

// withGap keeps a valid configured gap for chain membership when another value is invalid.
func withGap(cfg CapConfig, values map[string]any) CapConfig {
	if n, ok := positiveInt(values["chain_gap_days"]); ok {
		cfg.ChainGapDays = n
	}
	return cfg
}

// positiveInt accepts an integer numeral only: Go ints, a JSON integer literal or a YAML
// integer; floats (even 2.0), strings, booleans and null are rejected.
func positiveInt(raw any) (int, bool) {
	var n int64
	switch v := raw.(type) {
	case int:
		n = int64(v)
	case int64:
		n = v
	case json.Number:
		parsed, err := strconv.ParseInt(string(v), 10, 64)
		if err != nil {
			return 0, false
		}
		n = parsed
	default:
		return 0, false
	}
	if n < 1 || n > 3650 {
		return 0, false
	}
	return int(n), true
}

// ParseCapFragment reads agp.makerChecker.breakGlass {maxRenewals, maxTotalDays,
// chainGapDays} from the Helm fragment; anything unreadable is invalid (fail closed).
func ParseCapFragment(raw []byte) CapConfig {
	var doc struct {
		AGP struct {
			MakerChecker struct {
				BreakGlass map[string]yaml.Node `yaml:"breakGlass"`
			} `yaml:"makerChecker"`
		} `yaml:"agp"`
	}
	if err := yaml.NewDecoder(bytes.NewReader(raw)).Decode(&doc); err != nil {
		return CapConfig{ChainGapDays: DefaultChainGapDays}
	}
	names := map[string]string{"maxRenewals": "max_renewals", "maxTotalDays": "max_total_days", "chainGapDays": "chain_gap_days"}
	values := map[string]any{}
	for key, node := range doc.AGP.MakerChecker.BreakGlass {
		name, ok := names[key]
		if !ok {
			values[key] = nil
			continue
		}
		if node.Kind == yaml.ScalarNode && node.Tag == "!!int" {
			if n, err := strconv.ParseInt(node.Value, 10, 64); err == nil {
				values[name] = n
				continue
			}
		}
		values[name] = node.Value
	}
	return ParseCapValues(values)
}

// Grant is one earlier break-glass grant of a subject: from its decision to its expiry.
// Reset marks a grant a security lead approved beyond the cap (it starts a new chain).
type Grant struct {
	Start, End time.Time
	Reset      bool
}

// CapCheck is the server-derived chain state of one requested grant.
type CapCheck struct {
	// ActiveChain: the request joins the subject's current chain (an earlier grant expired
	// less than the gap before now, or has not expired).
	ActiveChain bool
	// Renewal is the renewal number this grant would be on the chain (0: a new chain).
	Renewal int
	// ChainStart is the first grant of the active chain.
	ChainStart time.Time
	// RequiresSecurityLead: beyond the cap (or the configuration is invalid on an active chain).
	RequiresSecurityLead bool
}

// EvaluateCap derives the subject's chain from its grants alone (never from the request) and
// checks the cap for a grant requested at now that would expire at requestedEnd.
func EvaluateCap(cfg CapConfig, grants []Grant, now, requestedEnd time.Time) CapCheck {
	gapDays := cfg.ChainGapDays
	if gapDays < 1 {
		gapDays = DefaultChainGapDays
	}
	gap := time.Duration(gapDays) * day
	sorted := slices.Clone(grants)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Start.Before(sorted[j].Start) })
	if len(sorted) == 0 {
		return CapCheck{}
	}
	start := 0
	frontier := sorted[0].End
	for i := 1; i < len(sorted); i++ {
		if sorted[i].Reset || !sorted[i].Start.Before(frontier.Add(gap)) {
			start, frontier = i, sorted[i].End
		} else if sorted[i].End.After(frontier) {
			frontier = sorted[i].End
		}
	}
	if !now.Before(frontier.Add(gap)) {
		return CapCheck{}
	}
	chain := sorted[start:]
	check := CapCheck{ActiveChain: true, Renewal: len(chain), ChainStart: chain[0].Start}
	withinCap := cfg.Valid && check.Renewal <= cfg.MaxRenewals &&
		!requestedEnd.After(check.ChainStart.Add(time.Duration(cfg.MaxTotalDays)*day))
	check.RequiresSecurityLead = !withinCap
	return check
}

// DecideBreakGlass applies the checker rule to a derived chain: beyond the cap only a
// security lead may check, and its approval starts a new chain (reset); within the cap the
// normal independent checker applies and a security lead may not check.
func DecideBreakGlass(check CapCheck, checker Party) (reset bool, err error) {
	if err = CheckChecker(KindBreakGlass, checker, check.RequiresSecurityLead); err != nil {
		return false, err
	}
	return check.RequiresSecurityLead, nil
}

// ---- policies/governance/maker_checker.rego (second, independent evaluation) ---------------

const (
	policyDecisionQuery = "data.governance.maker_checker.decision"
	policyRenewalQuery  = "data.governance.maker_checker.renewal_state"
	policyTimeout       = time.Second
)

// Policy is the prepared maker_checker.rego with its break-glass configuration as OPA data
// (the same values the Go matrix reads).
type Policy struct {
	decision rego.PreparedEvalQuery
	renewal  rego.PreparedEvalQuery
}

// NewPolicy compiles the policy source with the cap configuration as
// data.maker_checker.break_glass. An invalid configuration is passed as an empty object, so
// the policy fails closed exactly like the Go reader.
func NewPolicy(source string, cfg CapConfig) (*Policy, error) {
	values := map[string]any{}
	if cfg.Valid {
		values = map[string]any{"max_renewals": cfg.MaxRenewals, "max_total_days": cfg.MaxTotalDays, "chain_gap_days": cfg.ChainGapDays}
	}
	return NewPolicyWithValues(source, values)
}

// NewPolicyWithValues compiles the policy with raw configuration values (parity tests feed
// the golden configurations, including invalid ones, verbatim).
func NewPolicyWithValues(source string, values map[string]any) (*Policy, error) {
	store := inmem.NewFromObject(map[string]any{"maker_checker": map[string]any{"break_glass": values}})
	prepare := func(query string) (rego.PreparedEvalQuery, error) {
		return rego.New(rego.Query(query), rego.SetRegoVersion(ast.RegoV1), rego.Module("maker_checker.rego", source),
			rego.Store(store)).PrepareForEval(context.Background())
	}
	decision, err := prepare(policyDecisionQuery)
	if err != nil {
		return nil, err
	}
	renewal, err := prepare(policyRenewalQuery)
	if err != nil {
		return nil, err
	}
	return &Policy{decision: decision, renewal: renewal}, nil
}

// PolicyInput is one decision. Grants, Now and RequestedEnd are the break-glass chain inputs
// (the same server-derived grants the Go reader used); Reject marks a rejection.
type PolicyInput struct {
	Kind         Kind
	Maker        Party
	Checker      Party
	Reject       bool
	Grants       []Grant
	Now          time.Time
	RequestedEnd time.Time
}

func (in PolicyInput) opaInput() map[string]any {
	out := map[string]any{
		"kind":    string(in.Kind),
		"maker":   map[string]any{"id": in.Maker.PrincipalID, "role": in.Maker.Role},
		"checker": map[string]any{"id": in.Checker.PrincipalID, "role": in.Checker.Role},
	}
	if in.Kind == KindBreakGlass {
		sorted := slices.Clone(in.Grants)
		sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Start.Before(sorted[j].Start) })
		grants := make([]any, 0, len(sorted))
		for _, g := range sorted {
			grants = append(grants, map[string]any{"start": g.Start.UTC().Format(time.RFC3339Nano), "end": g.End.UTC().Format(time.RFC3339Nano), "reset": g.Reset})
		}
		out["reject"] = in.Reject
		out["chain"] = map[string]any{"grants": grants, "now": in.Now.UTC().Format(time.RFC3339Nano),
			"requested_end": in.RequestedEnd.UTC().Format(time.RFC3339Nano)}
	}
	return out
}

// Decide returns "" when the policy allows, otherwise its deny reason. An evaluation error or
// an undefined result is an error (the caller answers 503: fail closed).
func (p *Policy) Decide(ctx context.Context, _ CapConfig, in PolicyInput) (string, error) {
	if p == nil {
		return "", ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, policyTimeout)
	defer cancel()
	results, err := p.decision.Eval(ctx, rego.EvalInput(in.opaInput()))
	if err != nil || len(results) != 1 || len(results[0].Expressions) != 1 {
		return "", ErrUnavailable
	}
	out, ok := results[0].Expressions[0].Value.(map[string]any)
	if !ok {
		return "", ErrUnavailable
	}
	allow, _ := out["allow"].(bool)
	reason, _ := out["reason"].(string)
	if allow && reason == "" {
		return "", nil
	}
	if reason == "" {
		reason = ReasonConflictingRoles
	}
	return reason, nil
}

// Renewal evaluates the policy's own chain derivation (parity with EvaluateCap).
func (p *Policy) Renewal(ctx context.Context, grants []Grant, now, requestedEnd time.Time) (CapCheck, error) {
	if p == nil {
		return CapCheck{}, ErrUnavailable
	}
	in := PolicyInput{Kind: KindBreakGlass, Grants: grants, Now: now, RequestedEnd: requestedEnd}.opaInput()
	results, err := p.renewal.Eval(ctx, rego.EvalInput(in))
	if err != nil || len(results) != 1 || len(results[0].Expressions) != 1 {
		return CapCheck{}, ErrUnavailable
	}
	out, ok := results[0].Expressions[0].Value.(map[string]any)
	if !ok {
		return CapCheck{}, ErrUnavailable
	}
	active, _ := out["active_chain"].(bool)
	required, _ := out["requires_security_lead"].(bool)
	renewal, err := strconv.Atoi(fmt.Sprint(out["renewal"]))
	if err != nil {
		return CapCheck{}, ErrUnavailable
	}
	return CapCheck{ActiveChain: active, Renewal: renewal, RequiresSecurityLead: required}, nil
}
