package policystudio

import (
	"context"
	"database/sql"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
)

// Replay of a recorded run against a draft: POST /v1/policy/drafts/{id}/testruns with
// {"source":"run","run_id":...} turns each decision the decision log recorded for that agent
// run of the tenant into a test case, evaluates it against the draft through the evaluator entry
// of a decision replay (storedEvaluator, EvaluateStored's), and stores the result with the
// draft's ordinary test run (the template's tests and the tenant's cases, run as POST .../test
// runs them). A decision is evaluated only when its verdict signature verifies with the verdict
// public keyring (WithVerdictKeyring, or WithVerdictKey's one key), as the decision replay of requires. Passed, and so can_propose, is the ordinary run's: a replay reports how the draft
// would have answered the run, it does not gate a proposal.

// Test run sources.
const (
	SourceCases = "cases"
	SourceRun   = "run"
)

const (
	// MaxRunDecisions bounds the decisions of one replayed run; a run with more is 400.
	MaxRunDecisions = 500
	// ReasonRunTooLarge: the run recorded more than MaxRunDecisions decisions.
	ReasonRunTooLarge = "run_too_large"
	// ReasonRunNotFound: no agent run of the tenant has that id (404).
	ReasonRunNotFound = "run_not_found"
	// ReasonInputUnavailable: the decision stored no policy input (recorded before, or not a
	// decision of the policy gate), or one that is not a canonical input, so it is not evaluated.
	ReasonInputUnavailable = "input_unavailable"
	// ReplayBudget bounds the evaluation of a run's decisions. It follows the ordinary run
	// (TestRunBudget) in the same request, and the two stay under control-api's 30 s
	// WriteTimeout; decisions left when it ends are not_run.
	ReplayBudget = 10 * time.Second
)

// A recorded decision is trusted only when its verdict signature verifies; otherwise it is
// not evaluated and its recorded values are not shown. The reasons are the decision replay's.
const (
	ReasonUnsigned              = "unsigned"
	ReasonSignatureInvalid      = "signature_invalid"
	ReasonUnknownKey            = "unknown_key"
	ReasonVerdictKeyUnavailable = "verdict_key_unavailable"
	// ReasonKeyExpired: decided after its key's not_after in the verdict public keyring.
	ReasonKeyExpired = "key_expired"
	// ReasonVerdictV1Retired: only a v1 signature (stage not signed), decided after the v1
	// compatibility window closed.
	ReasonVerdictV1Retired = "verdict_v1_retired"
)

// TestRunInput is the body of POST /v1/policy/drafts/{id}/testruns.
type TestRunInput struct {
	Source string `json:"source"`
	RunID  string `json:"run_id"`
}

// RunReplay is the replay of a recorded run: one row per decision, oldest first, and totals.
type RunReplay struct {
	// Decisions is left out of a list of drafts (the totals stay).
	Decisions []ReplayedDecision `json:"decisions,omitempty"`
	Totals    ReplayTotals       `json:"totals"`
	// TimedOut: the run's time budget ended before every decision was evaluated.
	TimedOut bool `json:"timed_out"`
}

// ReplayedDecision compares one recorded decision with the draft's answer to its stored input.
// Same: the outcomes are equal and, for a steer, so are the alternative tool, its arguments and
// its reason. Reason is set
// only on a decision that was not evaluated: input_unavailable, unsigned, verdict_key_unavailable,
// unknown_key, key_expired, signature_invalid, input_invalid or not_run; the recorded values are then null
// unless the signature verified.
type ReplayedDecision struct {
	DecisionID          string  `json:"decision_id"`
	RecordedOutcome     *string `json:"recorded_outcome"`
	RecordedAlternative *string `json:"recorded_alternative"`
	DraftOutcome        *string `json:"draft_outcome"`
	DraftAlternative    *string `json:"draft_alternative"`
	// DraftReason is the first reason of the draft's answer.
	DraftReason string `json:"draft_reason,omitempty"`
	Same        bool   `json:"same"`
	Reason      string `json:"reason,omitempty"`
}

// ReplayTotals counts the decisions: Same + Different + NotEvaluated = Decisions.
type ReplayTotals struct {
	Decisions    int `json:"decisions"`
	Same         int `json:"same"`
	Different    int `json:"different"`
	NotEvaluated int `json:"not_evaluated"`
}

// TestRunDraft runs the draft's tests with a recorded run as input (200, whether the run passed
// or not). The run must be one of the tenant's agent runs (404 run_not_found otherwise) with at most
// MaxRunDecisions decisions (400 run_too_large).
func (s *Service) TestRunDraft(ctx context.Context, id string, in TestRunInput) (Draft, error) {
	if _, _, err := s.authorize(ctx, true); err != nil {
		return Draft{}, err
	}
	if in.Source != SourceRun || !validUUID(in.RunID) {
		return Draft{}, ErrInvalid
	}
	return s.testDraft(ctx, id, in.RunID)
}

// recordedDecision is what a run replay reads of one decision log row: what it compares and what
// its verdict signature covers.
type recordedDecision struct {
	ID, TenantID, Outcome, PolicyBundle, Stage string
	OccurredAt                                 time.Time
	Input, PolicyOutcome, Alternative          sql.NullString
	Signature, KeyID                           sql.NullString
	// AlternativeArgs and AlternativeReason are the steer's replacement arguments (canonical
	// JSON text) and reason, which the verdict signs when present.
	AlternativeArgs, AlternativeReason sql.NullString
}

// runDecisions reads the decisions the tenant's run recorded, oldest first. The tenant predicates
// are explicit as well as enforced by row-level security.
func runDecisions(ctx context.Context, tx *sql.Tx, tenantID, runID string) ([]recordedDecision, error) {
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM agent_runs WHERE id = $1::uuid AND tenant_id = $2::uuid)`,
		runID, tenantID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, reasonErr(ErrNotFound, ReasonRunNotFound)
	}
	rows, err := tx.QueryContext(ctx, `SELECT d.id::text, d.tenant_id::text, d.occurred_at, d.outcome, d.policy_bundle, d.input_json::text,
		d.policy_outcome, d.alternative_tool, d.signature, d.key_id, d.alternative_args, d.alternative_reason, d.stage FROM policy_decisions d
		WHERE d.tenant_id = $1::uuid AND d.agent_run_id = $2::uuid ORDER BY d.occurred_at, d.id LIMIT $3`, tenantID, runID, MaxRunDecisions+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []recordedDecision{}
	for rows.Next() {
		var d recordedDecision
		if err = rows.Scan(&d.ID, &d.TenantID, &d.OccurredAt, &d.Outcome, &d.PolicyBundle, &d.Input, &d.PolicyOutcome, &d.Alternative,
			&d.Signature, &d.KeyID, &d.AlternativeArgs, &d.AlternativeReason, &d.Stage); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(out) > MaxRunDecisions {
		return nil, reasonErr(ErrInvalid, ReasonRunTooLarge)
	}
	return out, nil
}

// verified checks d's verdict signature over its canonical input exactly as the decision
// replay does (verdicts.Service.verify): "" when it verifies, else the reason.
func (s *Service) verified(d recordedDecision, input []byte) string {
	switch {
	case !d.Signature.Valid:
		return ReasonUnsigned
	case s.verdictRing == nil:
		return ReasonVerdictKeyUnavailable
	}
	// The decision's key_id resolves against the keyring: a retired key's signature is trusted.
	verdict := decisionlog.NewVerdictWithAlternative(d.ID, d.TenantID, d.OccurredAt, input, d.PolicyBundle, d.Outcome, d.PolicyOutcome.String,
		decisionlog.Alternative{Tool: d.Alternative.String, Args: []byte(d.AlternativeArgs.String), Reason: d.AlternativeReason.String})
	// A v2 verdict signs the stage too; a row signed before v2 verifies as v1.
	switch reason, _ := s.verdictRing.VerifyRow(verdict, d.Stage, d.KeyID.String, d.Signature.String); reason {
	case decisionlog.VerdictVerified, decisionlog.VerdictRetiredKey:
		return ""
	case decisionlog.VerdictUnknownKey:
		return ReasonUnknownKey
	case decisionlog.VerdictKeyExpired:
		return ReasonKeyExpired
	case decisionlog.VerdictV1Retired:
		return ReasonVerdictV1Retired
	}
	return ReasonSignatureInvalid
}

// replayRun evaluates the verified decisions' stored inputs against source (the draft's content)
// within ReplayBudget. An error means the draft could not be compiled at all.
func (s *Service) replayRun(ctx context.Context, source content, decisions []recordedDecision) (*RunReplay, error) {
	evaluate, err := s.storedEvaluator(source, "draft:"+source.ContentDigest)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, ReplayBudget)
	defer cancel()
	out := &RunReplay{Decisions: make([]ReplayedDecision, 0, len(decisions))}
	for _, d := range decisions {
		row := ReplayedDecision{DecisionID: d.ID}
		row.Reason = s.evaluateRecorded(ctx, evaluate, d, &row)
		if row.Reason == CaseNotRun {
			out.TimedOut = true
		}
		out.Totals.Decisions++
		switch {
		case row.Reason != "":
			out.Totals.NotEvaluated++
		case row.Same:
			out.Totals.Same++
		default:
			out.Totals.Different++
		}
		out.Decisions = append(out.Decisions, row)
	}
	return out, nil
}

// evaluateRecorded fills row for one decision and returns why it was not evaluated ("" when it
// was). The order is the decision replay's: no usable input, then the signature; only a verified
// decision shows its recorded values.
func (s *Service) evaluateRecorded(ctx context.Context, evaluate func(context.Context, []byte, string) (Evaluation, error), d recordedDecision, row *ReplayedDecision) string {
	if !d.Input.Valid || !d.PolicyOutcome.Valid {
		return ReasonInputUnavailable
	}
	input, ok := decisionlog.CanonicalInput([]byte(d.Input.String))
	if !ok {
		return ReasonInputUnavailable
	}
	if reason := s.verified(d, input); reason != "" {
		return reason
	}
	row.RecordedOutcome = &d.PolicyOutcome.String
	if d.Alternative.Valid {
		row.RecordedAlternative = &d.Alternative.String
	}
	if ctx.Err() != nil {
		return CaseNotRun
	}
	evaluation, err := evaluate(ctx, input, d.Alternative.String)
	// The evaluator answers a cancelled evaluation with a deny (evaluator_error), not an error.
	if ctx.Err() != nil {
		return CaseNotRun
	}
	if err != nil {
		return ReasonInputInvalid
	}
	outcome := evaluation.Outcome
	row.DraftOutcome = &outcome
	if evaluation.Alternative != "" {
		alternative := evaluation.Alternative
		row.DraftAlternative = &alternative
	}
	if len(evaluation.Reasons) > 0 {
		row.DraftReason = evaluation.Reasons[0]
	}
	row.Same = outcome == d.PolicyOutcome.String && evaluation.Alternative == d.Alternative.String &&
		string(evaluation.AlternativeArgs) == d.AlternativeArgs.String && evaluation.AlternativeReason == d.AlternativeReason.String
	return ""
}
