package modelgw

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/pingalert/agent-guard/internal/shared/kill"
)

// the model gateway's kill stage. Complete decides every completion through the shared kill
// guard (internal/shared/kill) once its attribution is resolved and before the run taint, the
// provider key, the prompt and the budget are read: a killed caller spends nothing and sends nothing to a
// provider. A refusal is 403 (ErrDenied, one body for every reason) with its reason on the audit row and
// the result label; a guard that cannot decide is 503.

// ErrKillUnavailable: the kill guard could not decide for the completion's tenant (no kills readable):
// 503, and nothing is spent.
var ErrKillUnavailable = errors.New("modelgw: kill switch unavailable")

// killSubject is the kill subject of a completion: the tenant, the purpose, and the agent and version the
// attribution resolved to (none for an unattributed completion, so only tenant and purpose kills apply).
// A completion is not a tool call, so tool kills do not apply. An agent named without a run has no
// version, so the version is not applicable either; an owned version kill of that agent still refuses it
// (version_unproven).
func killSubject(tenantID string, link Link, purpose string) kill.Subject {
	s := kill.Subject{TenantID: tenantID, AgentID: link.AgentID, AgentVersionID: link.AgentVersionID, Purpose: purpose,
		NotApplicable: []kill.Scope{kill.ScopeTool}}
	if link.AgentID != "" && link.AgentVersionID == "" {
		s.NotApplicable = append(s.NotApplicable, kill.ScopeAgentVersion) // an agent named without a run
	}
	return s
}

// killIDDigest is the hex SHA-256 of a kill id: logs name a kill by its digest, never the id.
func killIDDigest(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

// killStage runs the kill guard (Options.Kill; not installed: nothing is checked).
func (g *Gateway) killStage(ctx context.Context, tenantID string, link Link, purpose string) error {
	if g.kill == nil {
		return nil
	}
	err := g.kill.Check(ctx, killSubject(tenantID, link, purpose))
	var killed *kill.DeniedError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &killed):
		g.logger.InfoContext(ctx, "modelgw.kill_denied", "reason", killed.Reason, "kill_id_sha256", killIDDigest(killed.KillID))
		return &deniedError{reason: killed.Reason}
	default:
		g.logger.WarnContext(ctx, "modelgw.kill_unavailable")
		return ErrKillUnavailable
	}
}
