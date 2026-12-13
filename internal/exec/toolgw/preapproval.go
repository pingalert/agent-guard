package toolgw

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/ratelimit"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// the capped pre-approval of the risk gate.
//
// A tenant's policy overlay may carry pre_approvals entries {agent_id, capability,
// max_per_day}: "this agent may call this capability without a hold up to N times a day while
// its score stays in the approve band". The first gate's policy never reads them; the risk gate
// does, from the verified version that decided this call's first gate (policy_version.go), so
// what is pre-approved is exactly what two people approved and the publisher signed.
//
// The risk gate releases a call it would hold (412 hitl_required) only when all of this holds:
//
//   - the risk map put a present score in the approve band (never step_up, never deny);
//   - the call is live (a dry run consumes nothing and is held as before);
//   - the authenticated caller is an agent, and the overlay has an entry for exactly that
//     agent id and exactly the call's capability;
//   - no approval token was presented (a presented token takes the approval path and consumes
//     nothing here);
//   - the counter, incremented for this call, is at or below max_per_day.
//
// The counter is one Valkey key per tenant, agent, capability and UTC day, incremented with
// INCR (the shared limiter's Counter): atomic, so N parallel calls against a cap of K see N
// distinct counts and exactly K are released. Everything else is the normal hold, never an
// allow: no counter configured, a counter that cannot be reached or answers anything but a
// count, a count above the cap. A lost reply can only count a call twice, which releases
// fewer calls, never more.
//
// A released call is counted when the risk gate lets it through, before the later gates: a
// call that is then refused (autonomy, peer call, bundle, kill, a replayed idempotency key, an
// audit write that fails) has used its place, as a spent approval token has.
//
// Only the risk band's hold is lifted. The call still passes every gate after the risk gate,
// and none of them learns of the pre-approval: the autonomy gate (agp.autonomy.l4) sees the
// approve band with no human approval and holds or refuses the call exactly as before, so with
// that gate on a pre-approval releases nothing.
// It is recorded as an ordinary allowed agp.tool.invoke audit row; its decision row has stage
// pre_approval, reason pre_approved, the risk score and risk_decision approve.

const (
	// preApprovalKeyPrefix namespaces the counters in the limiter's Valkey.
	preApprovalKeyPrefix = "toolgw/preapproval/v1/"
	// preApprovalKeyTTL is how long a day's counter is kept. The key names its UTC day, so the
	// expiry only removes it afterwards; it is longer than a day so that no key expires inside
	// its own day whenever its first increment arrives.
	preApprovalKeyTTL = 48 * time.Hour
	// preApprovalTimeout bounds one increment; past it the normal hold applies.
	preApprovalTimeout = 2 * time.Second
	preApprovalDay     = "20060102"
)

// preApprovalKey identifies one entry: the authenticated agent and the capability, compared
// exactly.
type preApprovalKey struct {
	agentID    string
	capability string
}

// parsePreApprovals reads pre_approvals from an overlay that already passed the template's
// schema. It still refuses, as a whole, anything the schema would have refused here: an agent
// that is not a UUID, an empty capability, a cap below one, or two entries for one agent and
// capability.
func parsePreApprovals(overlay []byte) (map[preApprovalKey]int, error) {
	var doc struct {
		PreApprovals []struct {
			AgentID    string `json:"agent_id"`
			Capability string `json:"capability"`
			MaxPerDay  int    `json:"max_per_day"`
		} `json:"pre_approvals"`
	}
	if err := json.NewDecoder(bytes.NewReader(overlay)).Decode(&doc); err != nil {
		return nil, err
	}
	out := make(map[preApprovalKey]int, len(doc.PreApprovals))
	for _, entry := range doc.PreApprovals {
		key := preApprovalKey{agentID: entry.AgentID, capability: entry.Capability}
		if _, duplicate := out[key]; duplicate || !decisionUUID.MatchString(entry.AgentID) || entry.Capability == "" || entry.MaxPerDay < 1 {
			return nil, errors.New("toolgw: invalid pre-approval")
		}
		out[key] = entry.MaxPerDay
	}
	return out, nil
}

// PreApprovals counts capped pre-approvals for the risk gate (RiskGateHook.PreApprovals).
type PreApprovals struct {
	counter ratelimit.Counter
	now     func() time.Time
	logger  *slog.Logger
}

// NewPreApprovals builds the counter over the limiter's Valkey client. now is the clock that
// names the UTC day (nil: time.Now).
func NewPreApprovals(counter ratelimit.Counter, now func() time.Time, logger *slog.Logger) (*PreApprovals, error) {
	if counter == nil {
		return nil, errNilHook
	}
	if now == nil {
		now = time.Now
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &PreApprovals{counter: counter, now: now, logger: logger}, nil
}

// release reports whether a capped pre-approval lets this approve-band call through without a
// hold, counting it when an entry applies. false is always the normal hold.
func (p *PreApprovals) release(ctx context.Context, call Call) bool {
	if p == nil || p.counter == nil || call.DryRun {
		return false
	}
	decided := tenantPolicyCallFrom(ctx)
	if decided == nil || decided.version == nil || decided.agentID == "" {
		return false
	}
	if state := approvalStateFrom(ctx); state != nil && state.present {
		return false
	}
	scope, ok := tenancy.FromContext(ctx)
	if !ok || scope.TenantID != call.TenantID {
		return false
	}
	limit, ok := decided.version.preApprovals[preApprovalKey{agentID: decided.agentID, capability: call.Capability}]
	if !ok || limit < 1 {
		return false
	}
	// Tenant and agent are UUIDs and the day is eight digits, so the capability, last, cannot
	// make two different entries share a key.
	key := preApprovalKeyPrefix + scope.TenantID + "/" + decided.agentID + "/" + p.now().UTC().Format(preApprovalDay) + "/" + call.Capability
	countCtx, cancel := context.WithTimeout(ctx, preApprovalTimeout)
	count, _, err := p.counter.IncrWindow(countCtx, key, preApprovalKeyTTL)
	cancel()
	span := trace.SpanFromContext(ctx)
	if err != nil || count < 1 {
		span.SetAttributes(attribute.String("toolgw.pre_approval", "unavailable"))
		p.logger.WarnContext(ctx, "toolgw.pre_approval_unavailable", "capability", call.Capability)
		return false
	}
	if count > int64(limit) {
		span.SetAttributes(attribute.String("toolgw.pre_approval", "exhausted"))
		return false
	}
	span.SetAttributes(attribute.String("toolgw.pre_approval", "released"))
	recordPreApproved(ctx)
	return true
}
