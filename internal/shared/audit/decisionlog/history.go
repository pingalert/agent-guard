package decisionlog

import (
	"context"
	"database/sql"
	"slices"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
)

// MaxRunHistory bounds a history read (policy.MaxHistory).
const MaxRunHistory = 128

// Action is one decision row of an agent as a policy's history input: its position in the
// read (Seq, 1 is the oldest action returned), the capability the call named, the row's outcome
// and taint labels, its time and the run label the call carried ("" when none).
//
// Registered is false for a row decided before the gateway resolved the capability in the tool
// registry (unregisteredReasons): its Tool is whatever string the caller sent, not a capability,
// and a history must not carry it (the gateway maps it to policy.HistoryToolInvalid).
type Action struct {
	Seq         int
	Tool        string
	Outcome     string
	TaintLabels []string
	At          time.Time
	RunID       string
	Registered  bool
}

// unregisteredReasons are the reasons of the gateway's rows written before the capability was
// resolved in the tool registry: the identity binding (principal_mismatch, tenant_mismatch) and
// the registry lookup itself (no_capability). Their capability is the raw envelope string.
// Every later gate runs on a resolved capability. agentHistory reads it as $5.
var unregisteredReasons = []string{"no_capability", "principal_mismatch", "tenant_mismatch"}

// agentHistory reads the last $4 decision rows of one agent in the bound tenant at or after $3,
// newest first, across every run (the agent_run_id label is caller-asserted: it is returned, it
// never selects). It uses policy_decisions_agent (tenant_id, agent_id, occurred_at DESC, id
// DESC): the time bound and the limit are a range of that index. The last column is Registered:
// the row was not decided by a gate that runs before the registry lookup (unregisteredReasons).
const agentHistory = `SELECT d.capability, d.outcome, d.taint_labels, d.occurred_at, coalesce(d.agent_run_id::text, ''),
		d.reason <> ALL ($5::text[])
	FROM policy_decisions d
	WHERE d.tenant_id = $1::uuid AND d.agent_id = $2::uuid AND d.occurred_at >= $3
	ORDER BY d.occurred_at DESC, d.id DESC LIMIT $4`

// AgentHistory returns the last limit decisions (1..MaxRunHistory) of the agent agentID made at
// or after since, oldest first, each numbered by its position in the result. agentID is the
// authenticated agent principal (the gateway's proven identity), never an envelope claim. tx
// must be bound to the tenant of ctx (tenancy.BindTx): forced RLS is the isolation boundary and
// the statement names the bound tenant as well. No row is an empty history. It never commits or
// rolls back tx.
func AgentHistory(ctx context.Context, tx *sql.Tx, agentID string, since time.Time, limit int) ([]Action, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return nil, tenancy.ErrTenantContextRequired
	}
	if !uuidText.MatchString(agentID) || since.IsZero() || limit < 1 || limit > MaxRunHistory {
		return nil, ErrInvalid
	}
	if tx == nil {
		return nil, ErrUnavailable
	}
	rows, err := tx.QueryContext(ctx, agentHistory, scope.TenantID, agentID, since.UTC(), limit, pq.Array(unregisteredReasons))
	if err != nil {
		return nil, ErrUnavailable
	}
	defer func() { _ = rows.Close() }()
	actions := make([]Action, 0, limit)
	for rows.Next() {
		var (
			a      Action
			labels pq.StringArray
		)
		if err = rows.Scan(&a.Tool, &a.Outcome, &labels, &a.At, &a.RunID, &a.Registered); err != nil {
			return nil, ErrUnavailable
		}
		a.At = a.At.UTC()
		a.TaintLabels = append([]string{}, labels...)
		actions = append(actions, a)
	}
	if err = rows.Err(); err != nil || len(actions) > limit {
		return nil, ErrUnavailable
	}
	slices.Reverse(actions)
	for i := range actions {
		actions[i].Seq = i + 1
	}
	return actions, nil
}
