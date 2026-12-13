package sre

import (
	"context"
	"database/sql"
	"errors"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// ErrNotFound reports a run with no ledger rows in the caller's tenant: unknown, another
// tenant's (hidden by RLS) or malformed, indistinguishably.
var ErrNotFound = errors.New("sre: not found")

// Rollup is one run's org->agent->run cost under tenant RLS (GET /v1/sre/cost-rollups/{run_id}).
// The agent is the one the run's ledger rows name; a run whose rows name more than one agent
// cannot be attributed and fails closed (ErrUnavailable), never answering with the first row.
func (s Store) Rollup(ctx context.Context, db *sql.DB, tenantID, runID string) (CostRollup, error) {
	if !types.Valid(types.AgentRunID(runID)) {
		return CostRollup{}, ErrNotFound
	}
	type agentSum struct {
		agent  string
		micros int64
	}
	var sums []agentSum
	err := s.withTenant(ctx, db, tenantID, func(ctx context.Context, tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, "SELECT agent_id::text, coalesce(sum(micros),0) FROM agp_sre_cost_events WHERE run_id = $1 GROUP BY agent_id", runID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a agentSum
			if err := rows.Scan(&a.agent, &a.micros); err != nil {
				return err
			}
			sums = append(sums, a)
		}
		return rows.Err()
	})
	if err != nil {
		return CostRollup{}, ErrUnavailable
	}
	switch {
	case len(sums) == 0:
		return CostRollup{}, ErrNotFound
	case len(sums) > 1:
		return CostRollup{}, ErrUnavailable
	}
	out := CostRollup{OrgID: tenantID, AgentID: sums[0].agent, RunID: runID, Micros: sums[0].micros}
	if !out.valid() || !types.Valid(types.AgentID(out.AgentID)) {
		return CostRollup{}, ErrUnavailable
	}
	return out, nil
}
