package toolgw

import (
	"context"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/policy"
)

// the agent version an SVID proves. An agent SVID whose SPIFFE ID names a version,
// spiffe://<td>/tenant/<tenant>/agent/<agent>/version/<version> (internal/shared/wim), proves that
// version: only an issuer that vouches for the version mints it (the local issuer when it is given one;
// SPIRE entries per version are a follow-up, so a hosted SVID names the agent only). For such a call:
//
//   - the kill stage evaluates the proven version, never the agent_version_id label, with
//     kill.Subject.VersionProven set (kill_register.go): a kill of that version denies kill_switch, an
//     owned kill of another version of the agent no longer stops it (version_unproven applies
//     only to unproven versions), and its kill row names the proven version;
//   - the run-token stage (runtoken_register.go) denies a label naming another version
//     (workload_identity_version_mismatch, stage run_token), sets a missing label to the proven version,
//     and then compares a run token's version with it (run_token_label_mismatch), so a token of a run of
//     another version is refused.
//
// An SVID that names no version, a call without a verified identity, and an identity of another tenant
// or agent than the call's prove nothing: the label stays the caller's word, as before.

// ReasonVersionMismatch is the deny reason of an agent call whose agent_version_id label names another
// version than the one its SVID proves. Its workload_identity_ prefix gives it the identity
// reason class (error_explain.go denyClass).
const ReasonVersionMismatch = "workload_identity_version_mismatch"

// provenVersion returns the version the call's verified SVID proves, when the SVID names one and its
// tenant and agent are the call's; ok is false otherwise.
func provenVersion(ctx context.Context, tenantID, agentID string) (string, bool) {
	id, verified := identityFrom(ctx)
	if !verified || id.Workload.AgentVersionID == "" || id.Workload.TenantID != tenantID || id.Workload.AgentID != agentID {
		return "", false
	}
	return id.Workload.AgentVersionID, true
}

// applyProvenVersion makes the proven version the call's version label and the version of its rows:
// a label naming another version is denied, a missing one is set. A call whose SVID proves no version is
// left as it is.
func applyProvenVersion(ctx context.Context, trusted *policy.TrustedContext, envelope *platformv1.ActionEnvelopeV1, rec *AuditRecord) error {
	version, ok := provenVersion(ctx, trusted.TenantID, trusted.PrincipalID)
	if !ok {
		return nil
	}
	if label, set := envelope.GetLabels()[AgentVersionLabel]; set && label != version {
		rec.AgentVersionID = version // the row names the version the SVID proves, not the label's
		runTokenTotal.WithLabelValues(runTokenVersionMismatch).Inc()
		return deny(ReasonVersionMismatch)
	}
	if envelope.Labels == nil {
		envelope.Labels = map[string]string{}
	}
	envelope.Labels[AgentVersionLabel], rec.AgentVersionID = version, version
	return nil
}
