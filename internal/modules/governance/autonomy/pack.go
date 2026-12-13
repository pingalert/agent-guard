// Package autonomy is the named deterministic policy pack l4-autonomy-v1
// (pack agp.autonomy.l4). It maps the existing risk decision (internal/modules/governance/risk
// scored, policies/governance/risk_map.rego mapped) and the HITL decision
// (internal/modules/governance/hitl) to the autonomy labels L3 and L4 with an ordered,
// first-match decision table:
//
//	risk_deny         risk deny                                   -> no label, deny
//	bounded_l4_allow  risk allow, score < l4_max_score, no HITL   -> L4, allow
//	l3_hitl_approved  allow/step_up/approve, HITL approved        -> L3, allow
//	l3_hitl_refused   allow/step_up/approve, HITL denied/expired  -> L3, deny
//	l3_hitl_required  allow/step_up/approve, HITL none/pending    -> L3, hitl_required
//
// L4 is bounded: it exists only inside the risk allow band and below a configured threshold
// (1..40, default DefaultL4MaxScore). Everything else that is not denied is L3 and goes
// through the HITL approval path. policies/autonomy/l4.rego holds the same table and the Go
// tests prove parity.
//
// HITL and maker-checker are distinct controls. maker_checker_required is copied from the
// caller's high_consequence classification on every row and never depends on the label, the
// rule or a HITL approval; no input field can assert or waive maker-checker
// (ErrMakerCheckerBypass), and the decision has no field that marks it satisfied. The
// maker-checker workflow itself is.
//
// Unknown or missing input fails closed (ErrInvalid), including a score that does not match
// its risk band and any call that is not mediated by the Tool Gateway (tools the platform
// only observes, such as third-party assistants, are never labeled). This package is pure: no
// clock, randomness, I/O, model or network call.
package autonomy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/pingalert/agent-guard/internal/shared/kernel"
)

const (
	// ID is the named policy pack.
	ID = "l4-autonomy-v1"
	// PackID is the entitlement pack that exposes it.
	PackID kernel.PackID = "agp.autonomy.l4"
	// Route is the read-only definition route.
	Route = "/api/v1/policy/autonomy-pack"
	// PolicyPath is the OPA policy that mirrors the table.
	PolicyPath = "policies/autonomy/l4.rego"
	// EnforcementToolGateway is the only enforcement point the pack labels.
	EnforcementToolGateway = "tool_gateway"

	// DefaultL4MaxScore is the default bound: L4 needs a risk score strictly below it.
	DefaultL4MaxScore = 20
	// MaxL4MaxScore is the top of the risk allow band (risk_map.rego allow is 0-39), so a
	// configured threshold can never stretch L4 beyond an allow decision.
	MaxL4MaxScore = 40
	minL4MaxScore = 1
	maxRiskScore  = 100
	maxInputBytes = 4096
)

var (
	ErrInvalid       = errors.New("autonomy: invalid input")
	ErrUnknownLabel  = errors.New("autonomy: unknown autonomy label")
	ErrInvalidConfig = errors.New("autonomy: invalid pack configuration")
	// ErrMakerCheckerBypass is an input that tries to assert, waive or supply maker-checker.
	// It is also ErrInvalid.
	ErrMakerCheckerBypass = fmt.Errorf("%w: maker-checker cannot be asserted or waived by input", ErrInvalid)
)

// Label is an autonomy label. LabelNone (no label) is used only for a risk deny.
type Label string

const (
	LabelNone Label = ""
	L3        Label = "L3"
	L4        Label = "L4"
)

// ParseLabel accepts exactly L3 or L4.
func ParseLabel(raw string) (Label, error) {
	switch Label(raw) {
	case L3, L4:
		return Label(raw), nil
	}
	return LabelNone, ErrUnknownLabel
}

// MarshalJSON writes LabelNone as null.
func (l Label) MarshalJSON() ([]byte, error) {
	if l == LabelNone {
		return []byte("null"), nil
	}
	if _, err := ParseLabel(string(l)); err != nil {
		return nil, err
	}
	return json.Marshal(string(l))
}

// UnmarshalJSON accepts null (no label), "L3" or "L4"; anything else is ErrUnknownLabel.
func (l *Label) UnmarshalJSON(raw []byte) error {
	if string(raw) == "null" {
		*l = LabelNone
		return nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return ErrUnknownLabel
	}
	parsed, err := ParseLabel(s)
	if err != nil {
		return err
	}
	*l = parsed
	return nil
}

// Outcome is what the caller must do with the call.
type Outcome string

const (
	OutcomeAllow        Outcome = "allow"
	OutcomeHITLRequired Outcome = "hitl_required"
	OutcomeDeny         Outcome = "deny"
)

var (
	riskDecisionSet = []string{"allow", "step_up", "approve", "deny"}
	hitlDecisionSet = []string{"not_requested", "pending", "approved", "denied", "expired"}
	enforcementSet  = []string{EnforcementToolGateway}
	inputFields     = []string{"risk_decision", "risk_score", "hitl_decision", "high_consequence", "enforcement_point"}
)

// Input is one call's risk and HITL state. Pointers make presence explicit: a nil score or
// high_consequence is missing input, never zero.
type Input struct {
	RiskDecision     string `json:"risk_decision"`
	RiskScore        *int   `json:"risk_score"`
	HITLDecision     string `json:"hitl_decision"`
	HighConsequence  *bool  `json:"high_consequence"`
	EnforcementPoint string `json:"enforcement_point"`
}

// Decision is the pack result. MakerCheckerRequired is the only maker-checker field: it
// says maker-checker applies, never that it is satisfied.
type Decision struct {
	Pack                 string  `json:"autonomy_pack"`
	Label                Label   `json:"autonomy_label"`
	Outcome              Outcome `json:"outcome"`
	Rule                 string  `json:"rule"`
	MakerCheckerRequired bool    `json:"maker_checker_required"`
}

// OPAInput is the fragment a caller merges into its OPA input: the label travels next to
// the maker-checker requirement so a policy can never read one without the other.
func (d Decision) OPAInput() map[string]any {
	return map[string]any{"autonomy_pack": d.Pack, "autonomy_label": string(d.Label), "maker_checker_required": d.MakerCheckerRequired}
}

// Rule is one row of the ordered table. ScoreBelowL4Max nil matches any score.
type Rule struct {
	ID              string   `json:"id"`
	RiskDecisions   []string `json:"risk_decisions"`
	ScoreBelowL4Max *bool    `json:"score_below_l4_max,omitempty"`
	HITLDecisions   []string `json:"hitl_decisions"`
	Label           Label    `json:"autonomy_label"`
	Outcome         Outcome  `json:"outcome"`
}

func rules() []Rule {
	below := true
	labeled := []string{"allow", "step_up", "approve"}
	return []Rule{
		{ID: "risk_deny", RiskDecisions: []string{"deny"}, HITLDecisions: slices.Clone(hitlDecisionSet), Label: LabelNone, Outcome: OutcomeDeny},
		{ID: "bounded_l4_allow", RiskDecisions: []string{"allow"}, ScoreBelowL4Max: &below, HITLDecisions: []string{"not_requested"}, Label: L4, Outcome: OutcomeAllow},
		{ID: "l3_hitl_approved", RiskDecisions: slices.Clone(labeled), HITLDecisions: []string{"approved"}, Label: L3, Outcome: OutcomeAllow},
		{ID: "l3_hitl_refused", RiskDecisions: slices.Clone(labeled), HITLDecisions: []string{"denied", "expired"}, Label: L3, Outcome: OutcomeDeny},
		{ID: "l3_hitl_required", RiskDecisions: slices.Clone(labeled), HITLDecisions: []string{"not_requested", "pending"}, Label: L3, Outcome: OutcomeHITLRequired},
	}
}

// InputDomain publishes the accepted input values.
type InputDomain struct {
	RiskDecisions     []string `json:"risk_decisions"`
	RiskScoreMin      int      `json:"risk_score_min"`
	RiskScoreMax      int      `json:"risk_score_max"`
	HITLDecisions     []string `json:"hitl_decisions"`
	EnforcementPoints []string `json:"enforcement_points"`
}

// Controls states how the label relates to HITL and maker-checker.
type Controls struct {
	HITL         HITLControl         `json:"hitl"`
	MakerChecker MakerCheckerControl `json:"maker_checker"`
}

type HITLControl struct {
	RequiredForLabel Label  `json:"required_for_label"`
	Source           string `json:"source"`
}

type MakerCheckerControl struct {
	Source         string `json:"source"`
	ClearedByLabel bool   `json:"cleared_by_label"`
	ClearedByHITL  bool   `json:"cleared_by_hitl"`
	// Owner names the governance workflow that owns the control.
	Owner string `json:"owner"`
}

// Definition is the published pack (GET Route).
type Definition struct {
	ID         string      `json:"id"`
	Pack       string      `json:"pack"`
	Labels     []Label     `json:"labels"`
	L4MaxScore int         `json:"l4_max_score"`
	Inputs     InputDomain `json:"inputs"`
	Rules      []Rule      `json:"rules"`
	Controls   Controls    `json:"controls"`
	Policy     string      `json:"policy"`
}

// Option configures a Pack.
type Option func(*Pack)

// WithL4MaxScore sets the L4 bound (1..40): L4 needs a risk score strictly below it.
func WithL4MaxScore(n int) Option { return func(p *Pack) { p.l4MaxScore = n } }

// Pack is an immutable, validated l4-autonomy-v1 instance.
type Pack struct {
	l4MaxScore int
	rules      []Rule
}

// NewPack validates the configuration; an out-of-range threshold is ErrInvalidConfig.
func NewPack(opts ...Option) (*Pack, error) {
	p := &Pack{l4MaxScore: DefaultL4MaxScore}
	for _, opt := range opts {
		opt(p)
	}
	if p.l4MaxScore < minL4MaxScore || p.l4MaxScore > MaxL4MaxScore {
		return nil, ErrInvalidConfig
	}
	p.rules = rules()
	return p, nil
}

// Definition returns a fresh copy of the published pack.
func (p *Pack) Definition() Definition {
	return Definition{
		ID: ID, Pack: string(PackID), Labels: []Label{L3, L4}, L4MaxScore: p.l4MaxScore,
		Inputs: InputDomain{RiskDecisions: slices.Clone(riskDecisionSet), RiskScoreMin: 0, RiskScoreMax: maxRiskScore,
			HITLDecisions: slices.Clone(hitlDecisionSet), EnforcementPoints: slices.Clone(enforcementSet)},
		Rules: rules(),
		Controls: Controls{
			HITL:         HITLControl{RequiredForLabel: L3, Source: "hitl_decision"},
			MakerChecker: MakerCheckerControl{Source: "high_consequence", Owner: "change_requests"},
		},
		Policy: PolicyPath,
	}
}

// Evaluate maps one input through the ordered table. Invalid input returns a zero Decision
// and ErrInvalid; it is never mapped to a label.
func (p *Pack) Evaluate(in Input) (Decision, error) {
	if p == nil || p.rules == nil {
		return Decision{}, ErrInvalidConfig
	}
	if err := validate(in); err != nil {
		return Decision{}, err
	}
	below := *in.RiskScore < p.l4MaxScore
	for _, rule := range p.rules {
		if !slices.Contains(rule.RiskDecisions, in.RiskDecision) || !slices.Contains(rule.HITLDecisions, in.HITLDecision) {
			continue
		}
		if rule.ScoreBelowL4Max != nil && *rule.ScoreBelowL4Max != below {
			continue
		}
		return Decision{Pack: ID, Label: rule.Label, Outcome: rule.Outcome, Rule: rule.ID, MakerCheckerRequired: *in.HighConsequence}, nil
	}
	return Decision{}, ErrInvalid // unreachable for a valid input: the table is total
}

func validate(in Input) error {
	switch {
	case !slices.Contains(riskDecisionSet, in.RiskDecision),
		in.RiskScore == nil || *in.RiskScore < 0 || *in.RiskScore > maxRiskScore,
		!slices.Contains(hitlDecisionSet, in.HITLDecision),
		in.HighConsequence == nil,
		!slices.Contains(enforcementSet, in.EnforcementPoint):
		return ErrInvalid
	}
	if riskBand(*in.RiskScore) != in.RiskDecision {
		return ErrInvalid
	}
	return nil
}

// riskBand is policies/governance/risk_map.rego: a decision that does not match its score
// is caller-asserted and rejected.
func riskBand(score int) string {
	switch {
	case score < 40:
		return "allow"
	case score < 70:
		return "step_up"
	case score < 90:
		return "approve"
	}
	return "deny"
}

// ParseInput decodes one strict JSON object: every field present and non-null, exact-case
// keys only, no duplicates, no unknown keys, no trailing data. A key naming maker-checker (or
// a change request) is ErrMakerCheckerBypass.
func ParseInput(raw []byte) (Input, error) {
	if len(raw) > maxInputBytes {
		return Input{}, ErrInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return Input{}, ErrInvalid
	}
	values := map[string]json.RawMessage{}
	var bypass bool
	for dec.More() {
		tok, err := dec.Token()
		key, ok := tok.(string)
		if err != nil || !ok {
			return Input{}, ErrInvalid
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return Input{}, ErrInvalid
		}
		lower := strings.ToLower(key)
		if strings.Contains(lower, "maker") || strings.Contains(lower, "checker") || lower == "change_request" {
			bypass = true
		}
		if _, dup := values[key]; dup {
			return Input{}, ErrInvalid
		}
		values[key] = value
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return Input{}, ErrInvalid
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Input{}, ErrInvalid
	}
	if bypass {
		return Input{}, ErrMakerCheckerBypass
	}
	if len(values) != len(inputFields) {
		return Input{}, ErrInvalid
	}
	for _, field := range inputFields {
		if _, ok := values[field]; !ok {
			return Input{}, ErrInvalid
		}
	}
	var in Input
	var ok bool
	if in.RiskDecision, ok = rawString(values["risk_decision"]); !ok {
		return Input{}, ErrInvalid
	}
	if in.HITLDecision, ok = rawString(values["hitl_decision"]); !ok {
		return Input{}, ErrInvalid
	}
	if in.EnforcementPoint, ok = rawString(values["enforcement_point"]); !ok {
		return Input{}, ErrInvalid
	}
	score, err := strconv.Atoi(string(values["risk_score"]))
	if err != nil {
		return Input{}, ErrInvalid
	}
	in.RiskScore = &score
	switch string(values["high_consequence"]) {
	case "true":
		in.HighConsequence = new(bool)
		*in.HighConsequence = true
	case "false":
		in.HighConsequence = new(bool)
	default:
		return Input{}, ErrInvalid
	}
	if err := validate(in); err != nil {
		return Input{}, err
	}
	return in, nil
}

func rawString(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}

// KernelPack registers the definition route when agp.autonomy.l4 is enabled. It depends on
// agp.identity, which owns the risk gate and HITL approval it reads decisions from.
type KernelPack struct{}

func (KernelPack) ID() kernel.PackID             { return PackID }
func (KernelPack) Dependencies() []kernel.PackID { return []kernel.PackID{"agp.identity"} }
func (KernelPack) Register(r *kernel.Registration) {
	r.Routes = append(r.Routes, Route)
}
