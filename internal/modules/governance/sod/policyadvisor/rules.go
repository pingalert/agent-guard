package policyadvisor

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/contracts/policytemplates"

	"github.com/lib/pq"
)

// The three rules. Each is one statement over one tenant's window [$2, $3), run in a
// tenant-bound transaction: forced RLS is the isolation boundary, and the tenant predicate
// ($1) repeats it so every index (all lead with tenant_id) is usable and no join rests on RLS
// alone. Common to all three:
//
//   - a dry run is never counted (NOT dry_run): it shows what would be decided, not what was
//     used or refused;
//   - a call is a row with outcome allowed or denied (a flagged or failed row is a second row
//     of a call, see docs/operator/policy-decisions.md);
//   - only a capability in the overlay schema's grammar is considered, so every proposal can be
//     written into an overlay or a grant (a longer or malformed name can never be registered);
//   - a finding a person has already dismissed or converted is left out before the limits, so
//     it takes no place and the list refills as a person works through it (pendingCTE);
//   - at most the per-agent limit of new proposals is raised for one agent, and at most the
//     per-rule limit of candidates is returned; total counts the candidates before both.
//
// The counts a proposal carries (calls, allowed, denied, held, approved) are those of its agent
// and capability over the window, whatever the rule.

// capabilityFilter is the overlay schema's capability grammar as a predicate over column %s.
const capabilityFilter = `%[1]s ~ '^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$' AND length(%[1]s) <= 128`

// HoldReason is the reason of the hold itself: the gateway refused the call until a person
// approves it. It is the one denial "always approved" tolerates.
const HoldReason = "hitl_required"

// ClusterStages are the gates whose denials mean "this caller is not allowed this": the tool
// registry, the first policy gate, the delegation checker and the risk gate.
var ClusterStages = []string{"capability", "policy", "delegation", "risk"}

// PolicyStage is the first policy gate. Its denials make a cluster only for one of the
// PolicyClusterReasons: an allowlist, because that gate also reports what is not the caller's
// doing (a version of the tenant's policy that cannot be enforced, an evaluator fault, a
// malformed request), and a reason added to it later must not propose a deny before somebody
// has decided what it means.
const PolicyStage = "policy"

// PolicyClusterReasons are the reasons of the first policy gate that mean "this caller is not
// allowed this" (the gateway records the policy's first reason with the prefix policy_):
//
//	policy_unmatched    no rule of the policy allows the caller the capability (also what an
//	                    explicit deny in the tenant's overlay answers)
//	policy_risk_high    the policy refuses the call at high risk
//	policy_risk_medium  the policy refuses the call at medium risk (the platform policy asks for
//	                    an approval instead, which is recorded as approval_required)
//	policy_deny         the policy denied and gave no reason
var PolicyClusterReasons = []string{"policy_unmatched", "policy_risk_high", "policy_risk_medium", "policy_deny"}

// StageClusterReasons are, for every one of the ClusterStages, the reasons that gate writes
// that mean "this caller is not allowed this": an allowlist at every gate, as at the
// first policy gate, so a reason a gate starts to write later raises nothing until somebody has
// decided what it means and listed it here. The strings are the gateway's
// (docs/operator/policy-decisions.md lists them by stage):
//
//	capability  the tool registry      no_capability (see NoCapabilityReason), environment_not_allowed
//	policy      the first policy gate  PolicyClusterReasons
//	delegation  the delegation checker delegation_missing, delegation_revoked, delegation_expired,
//	                                   delegation_not_yet_valid, delegation_capability,
//	                                   delegation_environment, delegation_chain_invalid,
//	                                   delegation_depth_exceeded, orphan_sponsor
//	risk        the risk gate          risk_exceeded (hitl_required and step_up_required are holds,
//	                                   risk_map_error a fault)
var StageClusterReasons = map[string][]string{
	"capability": {NoCapabilityReason, "environment_not_allowed"},
	PolicyStage:  PolicyClusterReasons,
	"delegation": {"delegation_missing", "delegation_revoked", "delegation_expired", "delegation_not_yet_valid", "delegation_capability",
		"delegation_environment", "delegation_chain_invalid", "delegation_depth_exceeded", "orphan_sponsor"},
	"risk": {"risk_exceeded"},
}

// clusterPairs is StageClusterReasons as "stage:reason" strings, the form the statement matches.
func clusterPairs() []string {
	var out []string
	for _, stage := range ClusterStages {
		for _, reason := range StageClusterReasons[stage] {
			out = append(out, stage+":"+reason)
		}
	}
	return out
}

// NoCapabilityReason is the tool registry's refusal of a capability and version it does not
// hold. It makes a cluster only for a capability the tenant's registry holds as a live tool
// (the call named a version that does not exist): a name nobody registered is whatever the
// caller typed, and proposing to deny it would let one caller fill the list with invented
// names.
const NoCapabilityReason = "no_capability"

// ExcludedDenialReasons never make a cluster, whatever the stage, because they do not mean
// "this caller is not allowed this":
//
//	a hold for a person                hitl_required, step_up_required, approval_required,
//	                                   maker_checker_required
//	a kill                             kill_switch
//	a capability token                 approval_invalid, approval_reused, approval_expired,
//	                                   approval_mismatch
//	a rate limit                       rate_limited
//	a dependency or evaluation fault   risk_map_error, risk_gate, policy_evaluator_error,
//	                                   policy_bundle_missing, policy_unknown_outcome,
//	                                   schema_unusable, executor_error, output_withheld,
//	                                   observe_gate
//	a malformed request                policy_invalid_input, policy_input_not_authorization_subset,
//	                                   policy_secret_in_input, policy_sanitized,
//	                                   policy_input_too_large
//	the tenant's published policy      policy_version_invalid, policy_template_unavailable,
//	version cannot be enforced         policy_version_rewound (a platform fault: every call of
//	                                   the tenant is refused, whoever the caller is)
//
// The statement also leaves out every reason that ends in _error, _unavailable or _timeout
// (excludedDenialSuffix), so a fault reason added later is not counted before it is listed.
var ExcludedDenialReasons = []string{
	"hitl_required", "step_up_required", "approval_required", "maker_checker_required",
	"kill_switch",
	"approval_invalid", "approval_reused", "approval_expired", "approval_mismatch",
	"rate_limited",
	"risk_map_error", "risk_gate", "policy_evaluator_error", "policy_bundle_missing", "policy_unknown_outcome",
	"schema_unusable", "executor_error", "output_withheld", "observe_gate",
	"policy_invalid_input", "policy_input_not_authorization_subset", "policy_secret_in_input", "policy_sanitized", "policy_input_too_large",
	"policy_version_invalid", "policy_template_unavailable", "policy_version_rewound",
}

const excludedDenialSuffix = `(_error|_unavailable|_timeout)$`

// fingerprintSQL is Fingerprint as an expression: the digest of rule, agent, capability, reason
// and action kind that policy_advisor_proposals.fingerprint holds. rule is a constant; the
// other four are expressions (an absent agent is null, an absent reason the empty string).
func fingerprintSQL(rule, agent, capability, reason, kind string) string {
	return `encode(sha256(convert_to('` + fingerprintDomain + `' || chr(10) || '` + rule + `' || chr(10) || coalesce((` + agent + `)::text, '') || chr(10) || ` +
		capability + ` || chr(10) || ` + reason + ` || chr(10) || ` + kind + ` || chr(10), 'UTF8')), 'hex')`
}

// pendingCTE is the part every rule ends with. From the rule's candidates (the CTE "found",
// with agent_id and capability) it leaves out every finding a person has already decided: a
// dismissed or converted proposal with the same fingerprint. What is left is open (refreshed by
// the run) or fresh (raised by it). total counts them, and nth numbers the fresh ones of one
// agent in the given order, so the statement can keep the first few.
func pendingCTE(rule, reason, kind, order string) string {
	return `pending AS (
    SELECT f.*, x.status IS NULL AS fresh, count(*) OVER () AS total,
        row_number() OVER (PARTITION BY f.agent_id, x.status IS NULL ORDER BY ` + order + `) AS nth
    FROM found f
    LEFT JOIN policy_advisor_proposals x ON x.tenant_id = $1::uuid
        AND x.fingerprint = ` + fingerprintSQL(rule, "f.agent_id", "f.capability", reason, kind) + `
    WHERE x.status IS NULL OR x.status = '` + StatusOpen + `'
)`
}

// alwaysApprovedSQL: an agent and capability with at least $4 calls an approval released
// (distinct approvals on allowed rows: an approval id also rides on a later denied or failed
// row of the same call), no denial other than the hold itself, and no approval request for
// that agent and capability that a person denied or let expire in the window. A person's
// denial is not a gateway decision, so it is read from hitl_approval_requests; the request is
// the agent's when the agent filed it or when its run is a run of the agent. busiest_day is the
// most approvals released on one UTC day. $5 is the per-rule limit, $6 the per-agent limit.
var alwaysApprovedSQL = `
WITH live AS (
    SELECT d.id, d.agent_id, d.capability, d.outcome, d.reason, d.approval_id, d.occurred_at
    FROM policy_decisions d
    WHERE d.tenant_id = $1::uuid AND d.occurred_at >= $2 AND d.occurred_at < $3
      AND NOT d.dry_run AND d.agent_id IS NOT NULL AND d.outcome IN ('allowed', 'denied')
      AND ` + fmt.Sprintf(capabilityFilter, "d.capability") + `
), pairs AS (
    SELECT agent_id, capability,
        count(*) AS calls,
        count(*) FILTER (WHERE outcome = 'allowed') AS allowed,
        count(*) FILTER (WHERE outcome = 'denied') AS denied,
        count(*) FILTER (WHERE outcome = 'denied' AND reason = '` + HoldReason + `') AS held,
        count(DISTINCT approval_id) FILTER (WHERE outcome = 'allowed') AS approved
    FROM live
    GROUP BY agent_id, capability
    HAVING count(DISTINCT approval_id) FILTER (WHERE outcome = 'allowed') >= $4
       AND count(*) FILTER (WHERE outcome = 'denied' AND reason <> '` + HoldReason + `') = 0
), found AS (
    SELECT s.agent_id, s.capability, s.calls, s.allowed, s.denied, s.held, s.approved
    FROM pairs s
    WHERE NOT EXISTS (
        SELECT 1 FROM hitl_approval_requests r
        WHERE r.tenant_id = $1::uuid AND r.capability = s.capability AND r.state IN ('denied', 'expired')
          AND r.decided_at >= $2 AND r.decided_at < $3
          AND (r.requester_principal_id = s.agent_id OR EXISTS (
                SELECT 1 FROM agent_runs ar JOIN agent_versions av ON av.id = ar.agent_version_id AND av.tenant_id = ar.tenant_id
                WHERE ar.id = r.agent_run_id AND ar.tenant_id = r.tenant_id AND av.agent_id = s.agent_id)))
), ` + pendingCTE(RuleAlwaysApproved, `''`, `'`+ActionCappedPreApproval+`'`, "f.capability") + `
SELECT p.agent_id::text, a.name, p.capability, p.calls, p.allowed, p.denied, p.held, p.approved,
    (SELECT max(day.n) FROM (SELECT count(DISTINCT l.approval_id) AS n FROM live l
        WHERE l.agent_id = p.agent_id AND l.capability = p.capability AND l.outcome = 'allowed' AND l.approval_id IS NOT NULL
        GROUP BY (l.occurred_at AT TIME ZONE 'UTC')::date) day) AS busiest_day,
    ARRAY(SELECT l.id::text FROM live l
        WHERE l.agent_id = p.agent_id AND l.capability = p.capability AND l.outcome = 'allowed' AND l.approval_id IS NOT NULL
        ORDER BY l.occurred_at DESC, l.id DESC LIMIT ` + fmt.Sprint(MaxSamples) + `) AS samples,
    p.total
FROM pending p
LEFT JOIN agents a ON a.id = p.agent_id AND a.tenant_id = $1::uuid
WHERE NOT p.fresh OR p.nth <= $6
ORDER BY p.agent_id, p.capability
LIMIT $5`

// clusteredDenialsSQL: at least $4 denials sharing caller, capability and reason, decided by
// one of the ClusterStages ($6) for a reason that is not excluded ($5, and the suffix rule)
// and that the stage's allowlist names ($8, StageClusterReasons as stage:reason), and with the reason
// no_capability only for a live tool of the tenant's registry. delegation_id is the oldest
// active grant that still gives the agent the capability (the grant the delegation checker
// would use), or null. A cluster of callers that are not agents (agent_id null: people and
// services) is raised only when no caller at all was allowed that capability in the window,
// because its proposal denies the capability for every caller. $7 is the per-rule limit, $9
// the per-agent limit.
var clusteredDenialsSQL = `
WITH live AS (
    SELECT d.id, d.agent_id, d.capability, d.outcome, d.stage, d.reason, d.approval_id, d.occurred_at
    FROM policy_decisions d
    WHERE d.tenant_id = $1::uuid AND d.occurred_at >= $2 AND d.occurred_at < $3
      AND NOT d.dry_run AND d.outcome IN ('allowed', 'denied')
      AND ` + fmt.Sprintf(capabilityFilter, "d.capability") + `
), clusters AS (
    SELECT agent_id, capability, reason, count(*) AS cluster,
        (array_agg(id::text ORDER BY occurred_at DESC, id DESC))[1:` + fmt.Sprint(MaxSamples) + `] AS samples
    FROM live
    WHERE outcome = 'denied' AND stage = ANY ($6::text[]) AND reason <> ALL ($5::text[]) AND reason !~ '` + excludedDenialSuffix + `'
      AND (stage || ':' || reason) = ANY ($8::text[])
    GROUP BY agent_id, capability, reason
    HAVING count(*) >= $4
), found AS (
    SELECT c.agent_id, c.capability, c.reason, c.cluster, c.samples,
        (SELECT g.id FROM delegations g
            WHERE g.tenant_id = $1::uuid AND g.grantee_principal_id = c.agent_id AND g.state = 'active'
              AND g.not_before <= $3 AND g.expires_at > $3 AND c.capability = ANY (g.capabilities)
            ORDER BY g.created_at, g.id LIMIT 1) AS delegation_id
    FROM clusters c
    WHERE (c.agent_id IS NOT NULL
           OR NOT EXISTS (SELECT 1 FROM live l WHERE l.capability = c.capability AND l.outcome = 'allowed'))
      AND (c.reason <> '` + NoCapabilityReason + `'
           OR EXISTS (SELECT 1 FROM tools r WHERE r.tenant_id = $1::uuid AND r.name = c.capability AND r.deleted_at IS NULL))
), ` + pendingCTE(RuleClusteredDenials, "f.reason",
	`CASE WHEN f.delegation_id IS NULL THEN '`+ActionOverlayDeny+`' ELSE '`+ActionDelegationRevoke+`' END`, "f.cluster DESC, f.capability, f.reason") + `
SELECT c.agent_id::text, a.name, c.capability, c.reason, c.cluster, c.samples, t.calls, t.allowed, t.denied, t.held, t.approved,
    c.delegation_id::text, c.total
FROM pending c
JOIN LATERAL (
    SELECT count(*) AS calls,
        count(*) FILTER (WHERE l.outcome = 'allowed') AS allowed,
        count(*) FILTER (WHERE l.outcome = 'denied') AS denied,
        count(*) FILTER (WHERE l.outcome = 'denied' AND l.reason = '` + HoldReason + `') AS held,
        count(DISTINCT l.approval_id) FILTER (WHERE l.outcome = 'allowed') AS approved
    FROM live l WHERE l.agent_id IS NOT DISTINCT FROM c.agent_id AND l.capability = c.capability) t ON true
LEFT JOIN agents a ON a.id = c.agent_id AND a.tenant_id = $1::uuid
WHERE NOT c.fresh OR c.nth <= $9
ORDER BY c.cluster DESC, c.capability, c.agent_id NULLS LAST, c.reason
LIMIT $7`

// unusedPermissionSQL: a capability of an active delegation to a registered agent, granted
// and valid since before the window, with no allowed live call of it by that agent in the
// window. With overlapping valid grants the delegation checker always uses the oldest, so a
// newer grant never appears as a decision's delegation_id: the capability counts as used when
// the agent had any allowed live call of it, whichever grant it rested on, and one proposal is
// raised per agent and capability, naming the oldest grant. $4 is the per-rule limit, $5 the
// per-agent limit.
var unusedPermissionSQL = `
WITH grants AS (
    SELECT DISTINCT ON (g.grantee_principal_id, c.capability) g.id, g.grantee_principal_id AS agent_id, c.capability
    FROM delegations g CROSS JOIN LATERAL unnest(g.capabilities) AS c(capability)
    WHERE g.tenant_id = $1::uuid AND g.state = 'active' AND g.expires_at > $3 AND g.not_before <= $2 AND g.created_at <= $2
      AND ` + fmt.Sprintf(capabilityFilter, "c.capability") + `
    ORDER BY g.grantee_principal_id, c.capability, g.created_at, g.id
), found AS (
    SELECT u.id AS delegation_id, u.agent_id, a.name, u.capability, t.calls, t.allowed, t.denied, t.held, t.approved, t.samples
    FROM grants u
    JOIN agents a ON a.id = u.agent_id AND a.tenant_id = $1::uuid AND a.deleted_at IS NULL
    JOIN LATERAL (
        SELECT count(*) AS calls,
            count(*) FILTER (WHERE d.outcome = 'allowed') AS allowed,
            count(*) FILTER (WHERE d.outcome = 'denied') AS denied,
            count(*) FILTER (WHERE d.outcome = 'denied' AND d.reason = '` + HoldReason + `') AS held,
            count(DISTINCT d.approval_id) FILTER (WHERE d.outcome = 'allowed') AS approved,
            coalesce((array_agg(d.id::text ORDER BY d.occurred_at DESC, d.id DESC))[1:` + fmt.Sprint(MaxSamples) + `], ARRAY[]::text[]) AS samples
        FROM policy_decisions d
        WHERE d.tenant_id = $1::uuid AND d.agent_id = u.agent_id AND d.capability = u.capability
          AND d.occurred_at >= $2 AND d.occurred_at < $3 AND NOT d.dry_run AND d.outcome IN ('allowed', 'denied')) t ON true
    WHERE t.allowed = 0
), ` + pendingCTE(RuleUnusedPermission, `''`, `'`+ActionDelegationNarrow+`'`, "f.capability") + `
SELECT p.delegation_id::text, p.agent_id::text, p.name, p.capability, p.calls, p.allowed, p.denied, p.held, p.approved, p.samples, p.total
FROM pending p
WHERE NOT p.fresh OR p.nth <= $5
ORDER BY p.agent_id, p.capability
LIMIT $4`

// candidate is what one rule found for one agent and capability in one run.
type candidate struct {
	Rule, Capability, AgentID, AgentName, Reason, ActionKind, DelegationID string
	MaxPerDay                                                              int
	// Cluster is the denials sharing the reason; BusiestDay the most approvals in one day.
	Cluster, BusiestDay int
	Counts              Counts
	Samples             []string
	Title, Summary      string
	DecisionsQuery      string
}

func (c candidate) fingerprint() string {
	return Fingerprint(c.Rule, c.AgentID, c.Capability, c.Reason, c.ActionKind)
}

// maxPerDay is the overlay schema's own maximum of pre_approvals[].max_per_day.
func maxPerDay() int {
	tpl, err := policytemplates.Get(OverlayTemplate)
	if err != nil {
		return fallbackMaxPerDay
	}
	var schema struct {
		Properties struct {
			PreApprovals struct {
				Items struct {
					Properties struct {
						MaxPerDay struct {
							Maximum *int `json:"maximum"`
						} `json:"max_per_day"`
					} `json:"properties"`
				} `json:"items"`
			} `json:"pre_approvals"`
		} `json:"properties"`
	}
	if json.Unmarshal(tpl.Schema, &schema) != nil {
		return fallbackMaxPerDay
	}
	limit := schema.Properties.PreApprovals.Items.Properties.MaxPerDay.Maximum
	if limit == nil || *limit < MinPerDay {
		return fallbackMaxPerDay
	}
	return *limit
}

// capPerDay is twice the busiest day's approvals, at least MinPerDay and at most limit.
func capPerDay(busiest, limit int) int {
	return min(max(2*min(busiest, limit), MinPerDay), limit)
}

// decisionsQuery is a query string for GET /v1/policy-decisions that lists a proposal's
// evidence: the capability, the agent when there is one, the outcome, one more filter and the
// window.
func decisionsQuery(capability, agentID, outcome, key, value string, from, to time.Time) string {
	parts := []string{"capability=" + url.QueryEscape(capability)}
	if agentID != "" {
		parts = append(parts, "agent_id="+url.QueryEscape(agentID))
	}
	parts = append(parts, "outcome="+url.QueryEscape(outcome))
	if key != "" {
		parts = append(parts, key+"="+url.QueryEscape(value))
	}
	parts = append(parts, "from="+url.QueryEscape(from.UTC().Format(time.RFC3339Nano)), "to="+url.QueryEscape(to.UTC().Format(time.RFC3339Nano)))
	return strings.Join(parts, "&")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

// who names the caller in a title: the agent's registry name, its id when the registry does
// not know it, or the callers that are not agents.
func who(c candidate) string {
	switch {
	case c.AgentID == "":
		return "callers that are not agents"
	case strings.TrimSpace(c.AgentName) == "":
		return "agent " + c.AgentID
	}
	name := []rune(strings.TrimSpace(c.AgentName))
	if len(name) > 80 {
		name = append(name[:79], '…')
	}
	return string(name)
}

// describe writes the title and the summary of a candidate in plain words: what was seen and
// what is proposed.
func describe(c candidate, windowDays int) (string, string) {
	caller, span := who(c), "the last "+plural(windowDays, "day", "days")
	if windowDays == 1 {
		span = "the last day"
	}
	switch c.Rule {
	case RuleAlwaysApproved:
		return fmt.Sprintf("%s is always approved for %s", c.Capability, caller),
			fmt.Sprintf("In %s, %s of %s by %s %s held for a person, and a person approved every one. No call was denied for another reason, "+
				"and no approval request was denied or left to expire. Proposed: a pre-approval capped at %s a day, so that these calls stop "+
				"waiting for a person (the busiest day had %d).",
				span, plural(c.Counts.Approved, "call", "calls"), c.Capability, caller, wasWere(c.Counts.Approved), plural(c.MaxPerDay, "call", "calls"), c.BusiestDay)
	case RuleClusteredDenials:
		verb := "was"
		if c.AgentID == "" {
			verb = "were"
		}
		seen := fmt.Sprintf("In %s, %s %s denied %s %s with the reason %s.", span, caller, verb, c.Capability, plural(c.Cluster, "time", "times"), c.Reason)
		if c.Counts.Allowed > 0 {
			seen += fmt.Sprintf(" %s of it %s allowed in the same time.", plural(c.Counts.Allowed, "call", "calls"), wasWere(c.Counts.Allowed))
		}
		switch {
		case c.ActionKind == ActionDelegationRevoke:
			seen += " An active delegation still grants the agent this capability. Proposed: revoke that grant on the delegations page."
		case c.AgentID == "":
			seen += " No caller was allowed this capability in that time. Proposed: deny it for every caller in the policy, so that the refusal is a decision and not an omission."
		default:
			seen += " Proposed: deny this agent the capability in the policy, so that the refusal is a decision and not an omission."
		}
		return fmt.Sprintf("%s keeps being denied for %s", c.Capability, caller), seen
	default:
		seen := fmt.Sprintf("An active delegation has granted %s the capability %s for more than %s, and no call of it was allowed in %s.",
			caller, c.Capability, plural(windowDays, "day", "days"), span)
		if c.Counts.Denied > 0 {
			seen += fmt.Sprintf(" %s of it %s denied.", plural(c.Counts.Denied, "call", "calls"), wasWere(c.Counts.Denied))
		}
		return fmt.Sprintf("%s is delegated to %s but not used", c.Capability, caller),
			seen + " Proposed: narrow the delegation on the delegations page so that it no longer grants this capability."
	}
}

func wasWere(n int) string {
	if n == 1 {
		return "was"
	}
	return "were"
}

// finish fills what every candidate derives from its facts.
func (c candidate) finish(windowDays int, from, to time.Time) candidate {
	if c.Samples == nil {
		c.Samples = []string{}
	}
	switch c.Rule {
	case RuleAlwaysApproved:
		c.DecisionsQuery = decisionsQuery(c.Capability, c.AgentID, "allowed", "stage", "approval", from, to)
	case RuleClusteredDenials:
		c.DecisionsQuery = decisionsQuery(c.Capability, c.AgentID, "denied", "reason", c.Reason, from, to)
	default:
		c.DecisionsQuery = decisionsQuery(c.Capability, c.AgentID, "allowed", "", "", from, to)
	}
	c.Title, c.Summary = describe(c, windowDays)
	return c
}

// limits are the bounds of one run: MaxPerRule and MaxNewPerAgent, lower in a test.
type limits struct{ perRule, perAgent int }

// evaluate runs the three rules for the tenant tx is bound to and returns what they found, and
// how many more candidates the limits left out (a count: which ones is not read).
func evaluate(ctx context.Context, tx *sql.Tx, tenantID string, cfg Config, perDayLimit int, lim limits, from, to time.Time) ([]candidate, int, error) {
	var (
		found []candidate
		left  int
	)
	collect := func(query string, args []any, scan func(rows *sql.Rows, total *int) (candidate, error)) error {
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		// total is the same on every row of one rule: its candidates before the limits.
		total, kept := 0, 0
		for rows.Next() {
			c, err := scan(rows, &total)
			if err != nil {
				return err
			}
			found, kept = append(found, c.finish(cfg.WindowDays, from, to)), kept+1
		}
		left += max(total-kept, 0)
		return rows.Err()
	}
	if err := collect(alwaysApprovedSQL, []any{tenantID, from, to, cfg.MinApprovals, lim.perRule, lim.perAgent}, func(rows *sql.Rows, total *int) (candidate, error) {
		c := candidate{Rule: RuleAlwaysApproved, ActionKind: ActionCappedPreApproval}
		var name sql.NullString
		err := rows.Scan(&c.AgentID, &name, &c.Capability, &c.Counts.Calls, &c.Counts.Allowed, &c.Counts.Denied, &c.Counts.Held, &c.Counts.Approved,
			&c.BusiestDay, pq.Array(&c.Samples), total)
		c.AgentName, c.MaxPerDay = name.String, capPerDay(c.BusiestDay, perDayLimit)
		return c, err
	}); err != nil {
		return nil, 0, err
	}
	if err := collect(clusteredDenialsSQL, []any{tenantID, from, to, cfg.MinDenials, pq.Array(ExcludedDenialReasons), pq.Array(ClusterStages), lim.perRule,
		pq.Array(clusterPairs()), lim.perAgent},
		func(rows *sql.Rows, total *int) (candidate, error) {
			c := candidate{Rule: RuleClusteredDenials, ActionKind: ActionOverlayDeny}
			var agent, name, grant sql.NullString
			err := rows.Scan(&agent, &name, &c.Capability, &c.Reason, &c.Cluster, pq.Array(&c.Samples), &c.Counts.Calls, &c.Counts.Allowed, &c.Counts.Denied,
				&c.Counts.Held, &c.Counts.Approved, &grant, total)
			c.AgentID, c.AgentName = agent.String, name.String
			if grant.Valid {
				c.ActionKind, c.DelegationID = ActionDelegationRevoke, grant.String
			}
			return c, err
		}); err != nil {
		return nil, 0, err
	}
	if err := collect(unusedPermissionSQL, []any{tenantID, from, to, lim.perRule, lim.perAgent}, func(rows *sql.Rows, total *int) (candidate, error) {
		c := candidate{Rule: RuleUnusedPermission, ActionKind: ActionDelegationNarrow}
		var name sql.NullString
		err := rows.Scan(&c.DelegationID, &c.AgentID, &name, &c.Capability, &c.Counts.Calls, &c.Counts.Allowed, &c.Counts.Denied, &c.Counts.Held,
			&c.Counts.Approved, pq.Array(&c.Samples), total)
		c.AgentName = name.String
		return c, err
	}); err != nil {
		return nil, 0, err
	}
	return found, left, nil
}
