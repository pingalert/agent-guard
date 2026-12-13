package runtime

import (
	"context"
	"errors"
	"fmt"

	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// AgentOf resolves the agent of a version in the tenant bound to ctx: an AgentRun names its
// version only. A version the tenant does not have is ErrNotFound; any other failure is an error the
// Manager refuses with (ErrUnavailable).
type AgentOf func(ctx context.Context, version types.AgentVersionID) (types.AgentID, error)

// WithKillGuard installs the kill check at the runtime's start points: Start before a run is
// persisted, Adopt before the adapter starts a run another component persisted (the re-check after the
// start's own check), and Resume before the adapter takes input. Without it nothing is checked;
// control-api always installs it.
func WithKillGuard(guard *kill.Guard, agentOf AgentOf) Option {
	return func(m *Manager) { m.kill, m.agentOf = guard, agentOf }
}

// killCheck decides a run's agent, version and purpose. A run is not a tool call, so tool kills do not
// apply. nil: no kill applies; an error wrapping ErrForbidden and the *kill.DeniedError: killed;
// ErrNotFound: the version is not the tenant's; ErrUnavailable: no decision.
func (m *Manager) killCheck(ctx context.Context, tenant types.TenantID, version types.AgentVersionID, purpose string) error {
	if m.kill == nil {
		return nil // not installed
	}
	if m.agentOf == nil {
		return ErrUnavailable // installed without an agent lookup
	}
	agentID, err := m.agentOf(ctx, version)
	switch {
	case errors.Is(err, ErrNotFound):
		return ErrNotFound
	case err != nil || !types.Valid(agentID):
		return ErrUnavailable // the agent of the version could not be read
	}
	err = m.kill.Check(ctx, kill.Subject{TenantID: string(tenant), AgentID: string(agentID), AgentVersionID: string(version),
		Purpose: purpose, NotApplicable: []kill.Scope{kill.ScopeTool}})
	switch {
	case err == nil:
		return nil
	case errors.Is(err, kill.ErrKilled):
		return fmt.Errorf("%w: %w", ErrForbidden, err)
	default:
		return ErrUnavailable // the guard could not decide
	}
}
