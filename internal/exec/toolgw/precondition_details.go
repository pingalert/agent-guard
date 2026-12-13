package toolgw

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"

	"github.com/pingalert/agent-guard/internal/shared/delegation"
)

// 412 details. A 412 FAILED_PRECONDITION is the one refusal the caller can act
// on, so it, and only it, says why in ErrorV1.details. The type of details stays what the
// contract defines (a list of strings); each entry is "<key>=<value>", split on the first
// "=":
//
//	reason=<reason>            the audit row's reason, exactly: hitl_required,
//	                           step_up_required or delegation_depth_exceeded
//	risk_score=<0..100>        hitl_required only: the score the risk gate computed
//	risk_breakdown=<JSON>      hitl_required only: a compact JSON array of
//	                           {"factor":"<name>","points":<int>} in the scorer's order,
//	                           the shape POST /v1/approvals takes as risk_breakdown
//
// Keys appear at most once and in that order. A requester files the approval with the
// score and breakdown the gateway decided on instead of guessing them.
//
// Nothing else carries details. A 403 never does (a deny reason stays in the audit row
// only; the response says only decision_id and reason_class, error_explain.go), and neither
// does any other status. A 412 whose reason is not one of the three above
// (the agp.a2a and agp.hybrid preconditions) keeps an empty list: those reasons describe the
// platform's own state, not something the caller can repair by asking a human.

// Detail keys of a 412.
const (
	DetailReason        = "reason"
	DetailRiskScore     = "risk_score"
	DetailRiskBreakdown = "risk_breakdown"

	// maxRiskBreakdownPoints bounds a disclosed breakdown (hitl's maxBreakdownFactors).
	maxRiskBreakdownPoints = 16
)

// RiskPoint is one line of the risk gate's score breakdown. It mirrors
// internal/modules/governance/risk.Factor with the field name the approval API uses.
type RiskPoint struct {
	Factor string `json:"factor"`
	Points int    `json:"points"`
}

// RiskExplainer returns the breakdown of the score RiskScorer returns for the same factors
// (risk.Score(...).Breakdown in production). It is optional: without it a hitl_required 412
// carries the score and no breakdown.
type RiskExplainer func(RiskFactors) []RiskPoint

// RiskExplanation is a computed risk score and its breakdown.
type RiskExplanation struct {
	Score     int
	Breakdown []RiskPoint
}

// disclosedPreconditions are the 412 reasons a response names.
var disclosedPreconditions = map[string]bool{
	reasonHITLRequired: true, reasonStepUp: true, delegation.ErrDepthExceeded.Reason: true,
}

// riskPointName is the factor grammar the approval API accepts (hitl factorName).
var riskPointName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// explainRisk runs the explainer for a present score. It returns nil when there is no
// explainer, when it panics, or when its lines do not add up to score (clamped like the
// scorer clamps): a breakdown that disagrees with the score the gate acted on is never shown.
func explainRisk(explain RiskExplainer, factors RiskFactors, score int) (explanation *RiskExplanation) {
	explanation = &RiskExplanation{Score: score}
	if explain == nil {
		return explanation
	}
	defer func() {
		if recover() != nil {
			explanation = &RiskExplanation{Score: score}
		}
	}()
	points := explain(factors)
	if len(points) == 0 || len(points) > maxRiskBreakdownPoints {
		return explanation
	}
	total := 0
	for _, p := range points {
		if !riskPointName.MatchString(p.Factor) || p.Points < -maxRiskScore || p.Points > maxRiskScore {
			return explanation
		}
		total += p.Points
	}
	if min(max(total, 0), maxRiskScore) != score {
		return explanation
	}
	explanation.Breakdown = append([]RiskPoint(nil), points...)
	return explanation
}

// recordRiskExplanation keeps the risk gate's explanation for a later gate of the same call
// (the autonomy gate's hitl_required).
func recordRiskExplanation(ctx context.Context, explanation *RiskExplanation) {
	if st := callStateFrom(ctx); st != nil {
		st.mu.Lock()
		st.explanation = explanation
		st.mu.Unlock()
	}
}

// hitlRequired is the 412 hitl_required of a gate that runs after the risk gate, carrying the
// score that gate computed for this call (nil when it computed none).
func hitlRequired(ctx context.Context) *PreconditionError {
	pre := &PreconditionError{Reason: reasonHITLRequired}
	if st := callStateFrom(ctx); st != nil {
		st.mu.Lock()
		pre.Risk = st.explanation
		st.mu.Unlock()
	}
	return pre
}

// preconditionDetails is the details list of a response: non-empty only for status 412
// caused by a PreconditionError with a disclosed reason.
func preconditionDetails(status int, err error) []string {
	var pre *PreconditionError
	if status != http.StatusPreconditionFailed || !errors.As(err, &pre) || pre == nil || !disclosedPreconditions[pre.Reason] {
		return nil
	}
	details := []string{DetailReason + "=" + pre.Reason}
	if pre.Reason != reasonHITLRequired || pre.Risk == nil || pre.Risk.Score < 0 || pre.Risk.Score > maxRiskScore {
		return details
	}
	details = append(details, DetailRiskScore+"="+strconv.Itoa(pre.Risk.Score))
	if len(pre.Risk.Breakdown) == 0 {
		return details
	}
	raw, marshalErr := json.Marshal(pre.Risk.Breakdown)
	if marshalErr != nil {
		return details
	}
	return append(details, DetailRiskBreakdown+"="+string(raw))
}
