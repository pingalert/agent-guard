// Package invoke enforces run-start preconditions for AGP agent runs.
//
// When the tenant is entitled to dep.promotion, every run start, whichever route starts it,
// requires a current, unexpired QUALIFIED qualification for the agent version unless the
// caller uses audited break-glass. Qualifications are read only through a QualificationReader
// over the public qualification contract (the P2 HTTP list shape); this package never
// imports internal/modules/dataeval and never queries DEP tables. The gate is installed on
// governance/agent through agent.WithStartGuard, so it runs inside StartRun's
// transaction before the run, its audit row or its event is written, and therefore before
// any model or tool call the run could make.
package invoke

import (
	"context"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// StartRequest is the run start an AttestationChecker sees, after the qualification decision.
type StartRequest struct {
	TenantID       types.TenantID
	AgentID        types.AgentID
	AgentVersionID types.AgentVersionID
	Purpose        string
	Environment    string
	PrincipalID    types.PrincipalID
	// BreakGlass is true when the start bypasses the qualification requirement through the
	// audited break-glass route; Qualifications is then empty.
	BreakGlass bool
	// Qualifications are the current, unexpired QUALIFIED heads that admitted the start.
	Qualifications []Qualification
}

// AttestationChecker is the extension SPI for invoke-time attestation checks
// (implements it in attestation.go and registers it from
// attestation_register.go). The gate calls the registered checker once the qualification
// decision admits the start (QUALIFIED, or audited break-glass) and dep.promotion is
// entitled; a rejection (BLOCKED, missing, expired) never reaches it. To deny, return an
// error wrapping agent.ErrPrecondition (412); any error that does not wrap an agent
// sentinel fails closed as 503. Check runs inside the run-start transaction, before
// anything is written.
type AttestationChecker interface {
	Check(ctx context.Context, req StartRequest) error
}

// AttestationCheckerFunc adapts a function to AttestationChecker.
type AttestationCheckerFunc func(ctx context.Context, req StartRequest) error

func (f AttestationCheckerFunc) Check(ctx context.Context, req StartRequest) error {
	return f(ctx, req)
}
