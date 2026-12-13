package a2a

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/pingalert/agent-guard/internal/shared/kill"
)

// ErrKilled is PERMISSION_DENIED: a live kill applies to the hop (the tenant, the calling
// agent, the called agent or the capability). It wraps the guard's *kill.DeniedError, so the reason and
// the kill id stay inspectable.
var ErrKilled = fmt.Errorf("a2a killed: %w", ErrForbidden)

// killCheck decides both agents of a hop through the shared kill guard, each as the subject
// with the hop's capability as its tool. A PeerCall names agents, never versions, and has no purpose, so
// both scopes are not applicable: an owned agent_version kill of either agent still refuses the hop
// (version_unproven), as suspends that agent's PeerCalls.
func (s *Service) killCheck(ctx context.Context, tenantID string, n normalized) error {
	if s.kill == nil {
		return ErrUnavailable // no guard composed
	}
	for _, agentID := range []string{n.caller, n.callee} {
		err := s.kill.Check(ctx, kill.Subject{TenantID: tenantID, AgentID: agentID, Tool: n.capability,
			NotApplicable: []kill.Scope{kill.ScopeAgentVersion, kill.ScopePurpose}})
		switch {
		case err == nil:
		case errors.Is(err, kill.ErrKilled):
			return fmt.Errorf("%w: %w", ErrKilled, err)
		default:
			return ErrUnavailable // the guard could not decide
		}
	}
	return nil
}

// admitTx is lifecycle admission on the create's own transaction (kill.AdmitTx): a tenant that is not
// active is refused ErrKilled wrapping the *kill.DeniedError (tenant_suspended); a check that cannot decide is
// ErrUnavailable.
func admitTx(ctx context.Context, tx *sql.Tx, tenantID string) error {
	err := kill.AdmitTx(ctx, tx, tenantID)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, kill.ErrKilled):
		return fmt.Errorf("%w: %w", ErrKilled, err)
	default:
		return ErrUnavailable
	}
}
