package hitl

// Agent requesters (C3). An agent whose tool call the Tool Gateway held with 412
// hitl_required files the approval of that call itself, polls it and reads its result. An
// agent holds no RBAC role, so it is never authorized through rbac: Service.authorizeAs
// admits an agent principal on exactly three operations, and each binds it to the requester:
//
//	Create   the envelope's principal must be this agent, as an agent (the rule every
//	         requester is held to: the envelope names the caller's own id and the caller's
//	         own principal type), the run it names must not be another agent's, the filed
//	         risk score must not be lower than the recomputed one, and the approval stores
//	         the recomputed score and breakdown, never the filed ones
//	Get      only a request this agent filed; anyone else's is 404
//	Result   the same (result.go)
//
// Every other operation (list, arguments, approve, deny, co-approve) is 403 for an agent.
// The composition root decides who is an agent: Actor.PrincipalType comes from verified
// authentication only (cmd/control-api agent_identity.go), never from a request.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const (
	// understatedMessage is the public ErrorV1 message of a filed score below the recomputed one.
	understatedMessage = "risk_score_understated"
	// maxRiskScore is the top of the risk scale (risk.MaxScore; validateCreate's bound).
	maxRiskScore = 100
)

// errRiskUnderstated is the 400 for an agent that files a lower risk score than the platform
// computes for the invocation it filed.
var errRiskUnderstated = fmt.Errorf("%s: %w", understatedMessage, ErrInvalid)

// ReasonRunNotFound is the reason of the 412 for an approval that names an agent run with no row.
const ReasonRunNotFound = "run_not_found"

// errRunNotFound is that 412: the create path fails closed on a run id it cannot find (or another tenant's).
var errRunNotFound = fmt.Errorf("%s: %w", ReasonRunNotFound, ErrPrecondition)

// agent reports whether the verified caller is an agent principal.
func (a Actor) agent() bool {
	return a.PrincipalType == platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT
}

// callerPrincipalType is the principal type written into the audit envelope of a caller's
// mutation: an agent as an agent, anyone else as a user (emit sets the workflow's own).
func callerPrincipalType(actor Actor) platformv1.PrincipalTypeV1 {
	if actor.agent() {
		return platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT
	}
	return platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER
}

// requesterPrincipalType is the principal type the envelope of a filed approval must carry:
// the authenticated caller's own. An agent files an AGENT-typed envelope, a service a
// SERVICE-typed one, a person a USER-typed one. The zero value (a composition that sets no
// type) and any value this build does not know count as a person, so the only way to file an
// AGENT-typed envelope is to be authenticated as an agent. The resume credential is minted
// from the stored envelope's type (localresume.go), which is why this is checked for every
// requester and not only for agents (review F1).
func requesterPrincipalType(actor Actor) platformv1.PrincipalTypeV1 {
	switch actor.PrincipalType {
	case platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE:
		return actor.PrincipalType
	}
	return platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER
}

// principalTypeAgent is the recorded requester type of an agent's approval.
const principalTypeAgent = "agent"

// principalTypeName is the value stored in hitl_approval_requests.requester_principal_type.
func principalTypeName(t platformv1.PrincipalTypeV1) string {
	switch t {
	case platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT:
		return principalTypeAgent
	case platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE:
		return "service"
	}
	return "user"
}

// visibleTo reports whether actor may read r: an agent only what it filed. For any other
// caller tenant RLS and agent.manage already decided.
func visibleTo(actor Actor, r row) bool {
	return !actor.agent() || r.RequesterPrincipalID == actor.PrincipalID
}

// RiskAssessment is a recomputed risk score and the lines that add up to it.
type RiskAssessment struct {
	Score     int
	Breakdown []RiskFactor
}

// RiskScorer recomputes the risk score of the tool call in envelope, and its breakdown, from
// trusted server-side state: the tool registry's base risk and reversibility for (capability,
// toolVersion), the governance risk context (blast radius, trust), the envelope's
// environment, delegation chain and labels. It is the Tool Gateway's own scoring
// (cmd/control-api composes it from the gateway's factor derivation and risk.Score), so with
// the same data it returns the score and the lines the gateway's 412 reported. An unknown
// tool scores the maximum. It never reads the envelope's caller-asserted risk.
type RiskScorer func(ctx context.Context, tenantID string, envelope *platformv1.ActionEnvelopeV1, toolVersion int) (RiskAssessment, error)

// WithRiskScorer supplies the recompute for agent-filed approvals. Without it an agent's
// create is 503: an agent's reported score is never taken on trust.
func WithRiskScorer(scorer RiskScorer) Option { return func(s *Service) { s.scorer = scorer } }

// agentCreateGuard holds the create rules that apply to an agent requester only; any other
// requester passes untouched (its reported score and breakdown are kept, as before). It runs
// inside the create transaction, after the idempotent replay check and before anything is
// written, and returns the request to store: for an agent, with the recomputed score and
// breakdown in place of the filed ones.
func (s *Service) agentCreateGuard(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, n normalized) (normalized, error) {
	if !actor.agent() {
		return n, nil
	}
	owner, found, err := runAgent(ctx, tx, n.agentRun)
	if err != nil {
		return normalized{}, ErrUnavailable
	}
	// A run that exists belongs to one agent: an agent cannot attach its approval to another
	// agent's run. A run id with no row is refused later by Create (errRunNotFound), for every requester.
	if found && owner != actor.PrincipalID {
		return normalized{}, ErrForbidden
	}
	n.runChecked, n.runFound = true, found
	return s.agentScoreGuard(ctx, scope, actor, n)
}

// agentScoreGuard recomputes the risk of an agent's filed invocation. A filed score lower
// than the recomputed one is refused. Otherwise the returned request carries the recomputed
// score and breakdown: what the approval stores, and so what the human approver is shown, is
// the platform's own assessment, never the lines the agent chose (review F2). A missing
// or failing scorer, a score it returns outside 0..100, or a breakdown that is not a valid
// one for that score, is 503: nothing the agent reported is ever the fallback.
func (s *Service) agentScoreGuard(ctx context.Context, scope tenancy.Scope, actor Actor, n normalized) (normalized, error) {
	if !actor.agent() {
		return n, nil
	}
	if s.scorer == nil {
		return normalized{}, ErrUnavailable
	}
	recomputed, err := s.scorer(ctx, scope.TenantID, n.envelope, n.toolVer)
	if err != nil || !validAssessment(recomputed) {
		return normalized{}, ErrUnavailable
	}
	if n.riskScore < recomputed.Score {
		return normalized{}, errRiskUnderstated
	}
	n.riskScore, n.breakdown, n.recomputed = recomputed.Score, append([]RiskFactor{}, recomputed.Breakdown...), true
	return n, nil
}

// validAssessment reports whether a recomputed assessment may be stored and shown: a score
// on the scale, and a breakdown in the grammar the approval API accepts whose lines add up
// to that score (clamped to the scale, as the scorer clamps).
func validAssessment(a RiskAssessment) bool {
	if a.Score < 0 || a.Score > maxRiskScore || len(a.Breakdown) == 0 || len(a.Breakdown) > maxBreakdownFactors {
		return false
	}
	total := 0
	for _, f := range a.Breakdown {
		if !factorName.MatchString(f.Factor) || f.Points < -maxRiskScore || f.Points > maxRiskScore {
			return false
		}
		total += f.Points
	}
	return min(max(total, 0), maxRiskScore) == a.Score
}

// runAgent returns the agent that owns agent run id, if the run exists (tenant RLS applies).
func runAgent(ctx context.Context, tx *sql.Tx, runID string) (agentID string, found bool, err error) {
	err = tx.QueryRowContext(ctx, `SELECT av.agent_id::text FROM agent_runs ar
		JOIN agent_versions av ON av.id = ar.agent_version_id AND av.tenant_id = ar.tenant_id WHERE ar.id = $1::uuid`, runID).Scan(&agentID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return agentID, true, nil
}
