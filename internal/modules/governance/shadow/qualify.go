package shadow

import (
	"context"

	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
)

// requireQualifiable is the QUALIFY guard for anything shadow inventory holds. A shadow
// item is a discovered observation, so it is refused whatever its agent later claims: an
// item or agent with origin or attachment mode discovered is FAILED_PRECONDITION, and any
// other agent must still pass the registry's own guard (agent.RequireQualifyEligible).
// It runs before any qualification write or qualification HTTP call.
func requireQualifiable(item ShadowItem, a *agent.Agent) error {
	if item.Origin == agent.AttachmentDiscovered || item.AttachmentMode == agent.AttachmentDiscovered ||
		item.CoveragePercent == CoverageDiscovered || item.QualifyEligible {
		return ErrDiscoveredCannotQualify
	}
	if a == nil || a.Origin == agent.AttachmentDiscovered || a.AttachmentMode == agent.AttachmentDiscovered {
		return ErrDiscoveredCannotQualify
	}
	return agent.RequireQualifyEligible(*a)
}

// Qualify is the only qualification path shadow inventory exposes, and for a discovered
// item it always fails with 412 FAILED_PRECONDITION before the registry lookup and before
// the qualification writer (the qualification HTTP client) is reached. Pack, identity,
// RBAC and tenant checks run first, so a foreign or unknown item is the usual 404.
func (s *Service) Qualify(ctx context.Context, id string) error {
	_, actor, err := s.authorize(ctx, true)
	if err != nil {
		return err
	}
	item, err := s.readItem(ctx, id)
	if err != nil {
		return err
	}
	if err = requireQualifiable(item, nil); err != nil {
		return err
	}
	// Unreachable for a stored shadow item (shadow_items_observe_only CHECK); kept so the
	// guard, not the absence of a writer, is what blocks the write.
	a, err := s.registry.Get(registryCtx(ctx, actor, actor.IdempotencyKey), item.AgentID)
	if err != nil {
		return storeErr(err)
	}
	if err = requireQualifiable(item, &a); err != nil {
		return err
	}
	if s.writer == nil {
		return ErrUnavailable
	}
	return s.writer.WriteQualification(ctx, item.AgentID)
}
