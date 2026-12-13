package contextfw

import (
	"context"
	"errors"
	"fmt"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// the kill switch at the context firewall. Retrieve and Deliver decide the envelope through the
// shared kill guard (internal/shared/kill) the mediator's composer supplies (WithKillGuard): the
// signed snapshot (*kill.Poller) for a data-plane process, kill.PostgresChecker inside control-api.

// agentVersionLabel is the envelope label that carries the agent version id (the Tool
// Gateway's AgentVersionLabel).
const agentVersionLabel = "agent_version_id"

// killSubject is the kill subject of a mediated call, built from the envelope as the Tool Gateway builds
// its own (toolgw killSubjectFields and delegationChainIDs): the agent when the principal is an agent, the
// version label when it is a UUIDv7, the capability, the purpose and the id of every delegation link.
// Nothing is marked not applicable: an envelope carries every field, so holds as at the gateway.
func killSubject(tenant string, envelope *platformv1.ActionEnvelopeV1) kill.Subject {
	s := kill.Subject{TenantID: tenant, Tool: envelope.GetCapability(), Purpose: envelope.GetPurpose()}
	if p := envelope.GetPrincipal(); p.GetType() == platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT {
		s.AgentID = p.GetId()
	}
	if v := envelope.GetLabels()[agentVersionLabel]; types.Valid(types.AgentVersionID(v)) {
		s.AgentVersionID = v
	}
	for _, link := range envelope.GetDelegationChain() {
		s.Chain = append(s.Chain, link.GetId())
	}
	return s
}

// killCheck refuses a killed call with a *DenyError carrying the guard's reason (kill_switch,
// killed_upstream, version_unproven), which also matches kill.ErrKilled; it is ErrUnavailable when no
// guard is installed or the guard cannot decide.
func (m *Mediator) killCheck(ctx context.Context, tenant string, envelope *platformv1.ActionEnvelopeV1) error {
	if m.kill == nil {
		return fmt.Errorf("%w: kill switch not configured", ErrUnavailable)
	}
	err := m.kill.Check(ctx, killSubject(tenant, envelope))
	var killed *kill.DeniedError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &killed):
		return m.deny(ctx, killed.Reason, killed)
	default:
		return fmt.Errorf("%w: kill", ErrUnavailable)
	}
}
