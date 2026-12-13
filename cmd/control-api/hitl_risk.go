package main

// The risk recompute for agent-filed approvals. An agent files the score the Tool
// Gateway's 412 reported; hitl refuses a filed score lower than this function's, so an agent
// cannot understate the risk of the call a human is asked to approve, and stores this
// function's score and breakdown in place of the filed ones, so the approver is shown the
// platform's own lines and never the agent's. The assessment is the gateway's own: the
// registry row the gateway reads (toolgw.PostgresCapabilities), the gateway's factor
// derivation (toolgw.RiskFactorsFor), the governance risk context (riskcontext.Source) and
// risk.Score, over the envelope that was filed.
//
// The risk context here is always the trusted one. A gateway started without
// AGP_RISK_CONTEXT=enabled scores with the worst case instead, which is never lower, so the
// score it reported still passes; one started with it reads the same rows and reports the
// same score and lines. A capability the registry does not hold, or one not usable in the
// envelope's environment, scores the maximum with one line saying which: the gateway answers
// 403 for those, never a 412, so no honest filing exists for them.

import (
	"context"
	"errors"
	"slices"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/modules/governance/hitl"
	"github.com/pingalert/agent-guard/internal/modules/governance/risk"
	"github.com/pingalert/agent-guard/internal/modules/governance/riskcontext"
)

// Breakdown lines of a call the gateway would never hold (the whole score, one line).
const (
	hitlRiskUnknownCapability     = "unknown_capability"
	hitlRiskEnvironmentNotAllowed = "environment_not_allowed"
)

// hitlRiskMaximum is the assessment of a call the registry cannot describe.
func hitlRiskMaximum(factor string) hitl.RiskAssessment {
	return hitl.RiskAssessment{Score: risk.MaxScore, Breakdown: []hitl.RiskFactor{{Factor: factor, Points: risk.MaxScore}}}
}

// hitlRiskAssessment is risk.Score's result in the approval API's shape (the mapping
// cmd/tool-gw's riskExplainer applies for the 412).
func hitlRiskAssessment(result risk.RiskResult) hitl.RiskAssessment {
	out := hitl.RiskAssessment{Score: result.Score, Breakdown: make([]hitl.RiskFactor, 0, len(result.Breakdown))}
	for _, factor := range result.Breakdown {
		out.Breakdown = append(out.Breakdown, hitl.RiskFactor{Factor: factor.Name, Points: factor.Points})
	}
	return out
}

// hitlRiskScorer composes the recompute over the control-api database.
func (d *deps) hitlRiskScorer() hitl.RiskScorer {
	capabilities := toolgw.PostgresCapabilities{DB: d.db}
	source := riskcontext.NewSource(d.db)
	return func(ctx context.Context, tenantID string, envelope *platformv1.ActionEnvelopeV1, toolVersion int) (hitl.RiskAssessment, error) {
		environment := envelope.GetEnvironment()
		if environment == "prod" {
			environment = "prod-saas"
		}
		capability, err := capabilities.Lookup(ctx, envelope.GetCapability(), toolVersion)
		if errors.Is(err, toolgw.ErrCapabilityNotFound) {
			return hitlRiskMaximum(hitlRiskUnknownCapability), nil
		}
		if err != nil {
			return hitl.RiskAssessment{}, err
		}
		if !slices.Contains(capability.Environments, environment) {
			return hitlRiskMaximum(hitlRiskEnvironmentNotAllowed), nil
		}
		agentID := ""
		if p := envelope.GetPrincipal(); p.GetType() == platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT {
			agentID = p.GetId()
		}
		blast, trust := source.Resolve(ctx, tenantID, agentID, capability.Name, capability.ToolVersion)
		f := toolgw.RiskFactorsFor(toolgw.Call{TenantID: tenantID, Capability: capability.Name, ToolVersion: capability.ToolVersion,
			BaseRisk: capability.BaseRisk, Reversibility: capability.Reversibility, Environment: environment},
			envelope, toolgw.RiskContext{BlastRadius: blast, TrustScore: trust})
		return hitlRiskAssessment(risk.Score(risk.RiskInput{ToolName: f.ToolName, BaseRisk: f.BaseRisk, Labels: f.Labels, Environment: f.Environment,
			BlastRadius: f.BlastRadius, Reversible: f.Reversible, TrustScore: f.TrustScore, ChainDepth: f.ChainDepth})), nil
	}
}
