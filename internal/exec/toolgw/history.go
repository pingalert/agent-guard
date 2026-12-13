package toolgw

import (
	"context"
	"database/sql"
	"slices"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// Trajectory history: the first gate's policy input carries input.history, the last actions
// of the calling agent, read from this gateway's own decision log (policy_decisions) and never
// from the request. The shape is policy.HistoryEntry: {seq, tool, outcome, taint_labels, at,
// run_id}, oldest first.
//
//   - The history is the agent's, keyed by its proven identity: the authenticated agent
//     principal (auditLink's agent id, the identity bindIdentity checks the envelope against).
//     It spans every run of that agent. Each entry's run_id is the run the call's row names:
//     the run of a verified run token (runtoken_register.go: bound to the caller's
//     SVID, it beats the agent_run_id label) or, without one, the caller-asserted label
//     (types.Valid checks its shape only). It never selects the history, so leaving it out or
//     changing it does not reset it. Only rows of that agent are read: another agent's calls
//     are never in it.
//   - A user or service caller has no history (input.history absent). An agent the gateway has
//     no proven identity or no history source for has none either: tool-history denies its
//     egress (egress_without_history). A proven agent with no action in the window has an
//     empty history (input.history is []).
//   - The window is the last Options.HistoryLimit rows (policy.HistoryLimit: 32 by default, at
//     most 128) written within the last Options.HistoryWindow (policy.HistoryWindow: 24 hours
//     by default) before this call's policy gate; this call's own row is not in it. seq is the
//     position in the window.
//   - Every decision row is an action, whatever its stage or outcome: a denied or steered
//     attempt is in the history, and a live call whose executor failed has its allowed row and
//     its failed row. The window is therefore filled by the agent's own calls: an agent can age
//     an action out of it by making more calls. The limiter runs before any decision row is
//     written (gateway.go), so that costs the tenant's gateway quota, but a rule over the
//     window slows an exfiltration and does not guarantee to stop it.
//   - An entry's tool is a registered capability: a row decided before the registry lookup
//     (no_capability, or an identity mismatch) records the caller's raw capability string, and
//     its tool is policy.HistoryToolInvalid (decisionlog.Action.Registered). The stored input
//     is also refused when a tool looks like a credential (policy.Input.Storable).
//   - Each entry is bounded (policy.BoundHistoryEntry: a capability name of at most 128 bytes,
//     at most 16 taint labels), so a full window always fits the stored policy input
//     (decisionlog.MaxInputBytes); an input that still does not fit is denied input_too_large
//     (opa.go), never decided and stored without its input.
//   - taint_labels are the taint the gateway recorded on each row (recordedTaint): for an agent
//     call that names a run, from the run-taint stage on (runtaint_register.go), the run's
//     server-side taint joined with the envelope's; otherwise, and on rows decided before that
//     stage (identity, capability, arguments), the envelope's, as trustworthy as the caller.
//   - A history that cannot be read is a 503 with no decision row (like a policy version that
//     cannot be read): the policy is never asked without it.
//
// The request cannot supply any of it: the invoke body refuses unknown fields, the envelope has
// no history field, policy.InputFromEnvelope never sets Input.History, and a "history" label is
// input.labels.history.

// HistorySource reads the last limit actions of one agent at or after since in the tenant bound
// to ctx, oldest first.
type HistorySource interface {
	AgentHistory(ctx context.Context, agentID string, since time.Time, limit int) ([]policy.HistoryEntry, error)
}

// PostgresHistory reads policy_decisions in a read-only transaction bound to the tenant with
// tenancy.BindTx, like PostgresPolicyVersions (decisionlog.AgentHistory).
type PostgresHistory struct {
	DB *sql.DB
}

func (p PostgresHistory) AgentHistory(ctx context.Context, agentID string, since time.Time, limit int) ([]policy.HistoryEntry, error) {
	if p.DB == nil {
		return nil, ErrDependency
	}
	if _, ok := tenancy.FromContext(ctx); !ok {
		return nil, tenancy.ErrTenantContextRequired
	}
	tx, err := p.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, ErrDependency
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return nil, ErrDependency
	}
	actions, err := decisionlog.AgentHistory(ctx, tx, agentID, since, limit)
	if err != nil {
		return nil, ErrDependency
	}
	if err = tx.Commit(); err != nil {
		return nil, ErrDependency
	}
	entries := make([]policy.HistoryEntry, 0, len(actions))
	for _, a := range actions {
		tool := a.Tool
		if !a.Registered {
			tool = policy.HistoryToolInvalid // the caller's raw string, never a capability
		}
		entries = append(entries, policy.HistoryEntry{Seq: a.Seq, Tool: tool, Outcome: a.Outcome, TaintLabels: a.TaintLabels, At: a.At, RunID: a.RunID})
	}
	return entries, nil
}

// agentHistory is the calling agent's history for the first gate: nil (input.history absent)
// for a caller that is not an agent with a proven identity, or when there is no source; an
// empty, non-nil history when the agent has no action in the window; an error when the source
// fails. A source that answers more than the limit is cut to the newest limit entries; every
// entry is bounded (policy.BoundHistoryEntry) and numbered by its position in the window.
func (g *Gateway) agentHistory(ctx context.Context, trusted *policy.TrustedContext, envelope *platformv1.ActionEnvelopeV1) ([]policy.HistoryEntry, error) {
	agentID, _, _ := auditLink(trusted.PrincipalID, trusted.PrincipalType, envelope)
	if g.history == nil || agentID == "" {
		return nil, nil
	}
	limit := policy.HistoryLimit(g.historyLimit)
	since := time.Now().Add(-policy.HistoryWindow(g.historyWindow))
	entries, err := g.history.AgentHistory(ctx, agentID, since, limit)
	if err != nil {
		return nil, ErrDependency
	}
	if len(entries) > limit {
		entries = entries[len(entries)-limit:]
	}
	out := make([]policy.HistoryEntry, len(entries))
	for i, e := range entries {
		e.TaintLabels = slices.Clone(e.TaintLabels)
		out[i] = policy.BoundHistoryEntry(e)
		out[i].Seq = i + 1
	}
	return out, nil
}

// taintInvalid is the taint label recorded for an envelope whose taint does not parse, so a
// policy over the history sees that the call carried taint it could not read (fail closed, as
// taint.LabeledPII treats it).
const taintInvalid = "taint-invalid"

// recordedTaint is the taint set the decision rows of a call record: the envelope's taint
// labels, or [taint-invalid] when they do not parse or are more than a row holds. It is called on
// the envelope as the run-taint stage left it, so from that stage on the labels are the
// effective taint.
func recordedTaint(envelope *platformv1.ActionEnvelopeV1) []string {
	labels, err := taint.Labels(envelope)
	if err != nil || len(labels) > decisionlog.MaxTaintLabels {
		return []string{taintInvalid}
	}
	out := make([]string, 0, len(labels))
	for _, l := range labels {
		out = append(out, string(l))
	}
	return out
}
