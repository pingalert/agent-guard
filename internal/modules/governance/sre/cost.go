package sre

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// ErrInvalidCost reports a cost report or query this package cannot classify: a negative
// micros value, a malformed id, or a non-positive window. Fails closed like ErrInvalidStats.
var ErrInvalidCost = errors.New("sre: invalid cost report")

// ErrUnavailable hides every storage detail behind one sentinel (matching kill/a2a).
var ErrUnavailable = errors.New("sre: unavailable")

// ErrIdempotencyConflict reports a retried write whose idempotency key matches an earlier
// one but whose content does not: the earlier write is never silently kept
// nor silently overwritten. A true replay (same key, same content) is instead a no-op
// success; see RecordCost and RecordRecommendation.
var ErrIdempotencyConflict = errors.New("sre: idempotency conflict")

// MetricCostMicrosTotal is the Prometheus metric name this pack's cost hierarchy is
// exported under (spec "CostRollup ... exported as OTel metrics agp.sre.cost_micros"). It
// carries exactly one bounded attribute — a hashed org (tenant) id (MetricLabelOrgID) —
// never a raw tenant label and never per-agent/per-run labels (those are unbounded
// cardinality). NewMetrics (slo.go) registers the real collector; a caller of Store.RecordCost
// increments it, via the returned afterCommit closure, only after their own commit succeeds.
// deploy/grafana/p5-agent-sre.json and deploy/alerts/p5-agent-sre.yaml reference this exact
// string, and TestMetricNamesMatchDeployArtifacts (runaway_test.go) checks the deploy
// artifacts against what NewMetrics actually registers (a live prometheus.Registry.Gather,
// not a hand-maintained list), bidirectionally, so drift in either
// direction fails the build.
const MetricCostMicrosTotal = "agp_sre_cost_micros_total"

// CostRollup is one run's cost, tagged with its position in the org->agent->run hierarchy
// (spec "CostRollup{org_id,agent_id,run_id,micros}"). OrgID is the tenant: this platform has
// no separate org concept above tenant, so an org-level sum is exactly a tenant's total.
type CostRollup struct {
	OrgID   string
	AgentID string
	RunID   string
	Micros  int64
}

func (c CostRollup) valid() bool {
	return c.OrgID != "" && c.AgentID != "" && c.RunID != "" && c.Micros >= 0
}

// HashOrgID derives the bounded metric label for org_id: irreversible and constant width,
// so it never leaks the raw tenant id into a metric label (spec "org_id hashed and no raw
// tenant labels").
func HashOrgID(orgID string) string {
	sum := sha256.Sum256([]byte("ent-harness/sre/org-label/v1:" + orgID))
	return hex.EncodeToString(sum[:8])
}

// SumOrg sums every rollup's Micros for one org (tenant), exactly, with integer arithmetic
// only. A negative Micros anywhere, or a running total that would overflow int64, fails
// closed (ErrInvalidCost) rather than silently under/over-counting (a naive
// `total += c.Micros` wraps to a negative number with a nil error at extreme values): the
// hierarchy sum is either exact or an error, never approximate.
func SumOrg(rollups []CostRollup, orgID string) (int64, error) {
	return sumWhere(rollups, func(c CostRollup) bool { return c.OrgID == orgID })
}

// SumAgent sums every rollup's Micros for one agent within one org, exactly.
func SumAgent(rollups []CostRollup, orgID, agentID string) (int64, error) {
	return sumWhere(rollups, func(c CostRollup) bool { return c.OrgID == orgID && c.AgentID == agentID })
}

// SumRun sums every rollup's Micros for one run within one agent, exactly. A run's own
// rows may be split across several ledger entries (one per report), so this is a sum, not
// a single lookup.
func SumRun(rollups []CostRollup, orgID, agentID, runID string) (int64, error) {
	return sumWhere(rollups, func(c CostRollup) bool { return c.OrgID == orgID && c.AgentID == agentID && c.RunID == runID })
}

func sumWhere(rollups []CostRollup, match func(CostRollup) bool) (int64, error) {
	var total int64
	for _, c := range rollups {
		if !c.valid() {
			return 0, ErrInvalidCost
		}
		if match(c) {
			if c.Micros > math.MaxInt64-total {
				return 0, ErrInvalidCost
			}
			total += c.Micros
		}
	}
	return total, nil
}

// costDigest binds a cost report's exact content (never its idempotency key) so a retry
// can be told apart from a same-key, different-body conflict, mirroring
// internal/shared/kill's request_sha256 column on kill_records.
func costDigest(tenantID, agentID, runID string, micros int64, recordedAt time.Time) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("ent-harness/sre/cost/v1:%s:%s:%s:%d:%s",
		tenantID, agentID, runID, micros, recordedAt.UTC().Format(time.RFC3339Nano))))
	return hex.EncodeToString(sum[:])
}

// Store persists the cost ledger backing the hierarchy (migration
// 0008_agent_sre, table agp_sre_cost_events) under tenant RLS. Metrics is optional: a nil
// Metrics (the zero Store value) still records correctly, it simply exports nothing.
type Store struct {
	DB      *sql.DB
	Metrics *Metrics
}

// RecordCost appends one cost delta for a run, in the caller's already tenant-bound
// transaction, idempotent on (tenant, idempotencyKey) via a stored content digest
// (request_sha256): a true replay (same key, same tenant/agent/run/micros/recordedAt) is a
// no-op success and never double-counts a hierarchy sum or the cost metric; the same key
// reused for different content is ErrIdempotencyConflict, never silently dropped
// (the prior ON CONFLICT DO NOTHING silently discarded a mismatched retry, which
// under-counts the ledger and can make the runaway detector fail open). Malformed input
// fails closed (ErrInvalidCost) rather than silently recording a zero or negative value.
//
// The returned afterCommit is non-nil only when a new row was actually written; the caller
// must call it after their own tx.Commit() succeeds, never before and never on a rolled-back
// transaction (this function does not own the transaction, so it
// cannot itself know whether the caller will commit — incrementing the metric here, before
// that commit, would over-count on any later rollback). Calling afterCommit is safe even
// when s.Metrics is nil (Observe* methods are nil-receiver no-ops).
func (s Store) RecordCost(ctx context.Context, tx *sql.Tx, tenantID, agentID, runID string, micros int64, recordedAt time.Time, idempotencyKey string) (afterCommit func(), err error) {
	if tx == nil {
		return nil, tenancy.ErrTenantContextRequired
	}
	if !types.Valid(types.TenantID(tenantID)) || !types.Valid(types.AgentID(agentID)) || !types.Valid(types.AgentRunID(runID)) ||
		micros < 0 || recordedAt.IsZero() || idempotencyKey == "" || len(idempotencyKey) > 256 {
		return nil, ErrInvalidCost
	}
	digest := costDigest(tenantID, agentID, runID, micros, recordedAt)
	id, genErr := types.NewUUIDv7()
	if genErr != nil {
		return nil, ErrUnavailable
	}
	var insertedID string
	err = tx.QueryRowContext(ctx, `INSERT INTO agp_sre_cost_events (id, tenant_id, agent_id, run_id, micros, recorded_at, idempotency_key, request_sha256)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT (tenant_id, idempotency_key) DO NOTHING RETURNING id::text`,
		id, tenantID, agentID, runID, micros, recordedAt.UTC(), idempotencyKey, digest).Scan(&insertedID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		// The idempotency key already exists: compare content, never silently drop.
		var existing string
		if err = tx.QueryRowContext(ctx, "SELECT request_sha256 FROM agp_sre_cost_events WHERE tenant_id=$1 AND idempotency_key=$2",
			tenantID, idempotencyKey).Scan(&existing); err != nil {
			return nil, ErrUnavailable
		}
		if existing != digest {
			return nil, ErrIdempotencyConflict
		}
		return nil, nil // true replay: idempotent no-op, no duplicate row and no duplicate metric
	case err != nil:
		return nil, ErrUnavailable
	default:
		return func() { s.Metrics.ObserveCostMicros(tenantID, micros) }, nil
	}
}

// OrgTotal sums every ledger row for one org (tenant), exactly, under a freshly
// tenant-bound transaction: RLS scopes the SUM to tenantID regardless of any other
// connection state, so cross-tenant rows are never summed. A sum Postgres cannot represent
// as int64 (a NUMERIC overflow) fails the row scan and is reported as ErrUnavailable,
// fail-closed like the in-memory SumOrg/SumAgent/SumRun.
func (s Store) OrgTotal(ctx context.Context, db *sql.DB, tenantID string) (int64, error) {
	var total int64
	err := s.withTenant(ctx, db, tenantID, func(ctx context.Context, tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, "SELECT coalesce(sum(micros),0) FROM agp_sre_cost_events").Scan(&total)
	})
	if err != nil {
		return 0, err
	}
	return total, nil
}

// AgentTotal sums every ledger row for one agent within one org (tenant), under RLS.
func (s Store) AgentTotal(ctx context.Context, db *sql.DB, tenantID, agentID string) (int64, error) {
	if !types.Valid(types.AgentID(agentID)) {
		return 0, ErrInvalidCost
	}
	var total int64
	err := s.withTenant(ctx, db, tenantID, func(ctx context.Context, tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, "SELECT coalesce(sum(micros),0) FROM agp_sre_cost_events WHERE agent_id = $1", agentID).Scan(&total)
	})
	if err != nil {
		return 0, err
	}
	return total, nil
}

// RunTotal sums every ledger row for one run within one agent, under RLS: the Store-backed
// counterpart to SumRun. Prefer TotalByRunID for a caller (such as a follow-on GET
// /v1/sre/cost-rollups/{run_id} handler) that does not have agent_id on hand.
func (s Store) RunTotal(ctx context.Context, db *sql.DB, tenantID, agentID, runID string) (int64, error) {
	if !types.Valid(types.AgentID(agentID)) || !types.Valid(types.AgentRunID(runID)) {
		return 0, ErrInvalidCost
	}
	var total int64
	err := s.withTenant(ctx, db, tenantID, func(ctx context.Context, tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, "SELECT coalesce(sum(micros),0) FROM agp_sre_cost_events WHERE agent_id = $1 AND run_id = $2", agentID, runID).Scan(&total)
	})
	if err != nil {
		return 0, err
	}
	return total, nil
}

// TotalByRunID sums every ledger row for one run, under RLS, keyed by run_id alone
// (GET /v1/sre/cost-rollups/{run_id} in api/openapi/fragments/p5-sre.yaml
// supplies only run_id, never agent_id; RunTotal's signature could not be satisfied by that
// path). An agent run belongs to exactly one agent, so run_id alone is already unique per
// tenant and this is the query a follow-on handler for that path needs.
func (s Store) TotalByRunID(ctx context.Context, db *sql.DB, tenantID, runID string) (int64, error) {
	if !types.Valid(types.AgentRunID(runID)) {
		return 0, ErrInvalidCost
	}
	var total int64
	err := s.withTenant(ctx, db, tenantID, func(ctx context.Context, tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, "SELECT coalesce(sum(micros),0) FROM agp_sre_cost_events WHERE run_id = $1", runID).Scan(&total)
	})
	if err != nil {
		return 0, err
	}
	return total, nil
}

// WindowTotals sums the ledger for one run over two adjacent windows
// [priorStart,windowStart) and [windowStart,windowEnd), under RLS, for direct use as
// RunStats.PriorWindowCostMicros and RunStats.CostMicros.
func (s Store) WindowTotals(ctx context.Context, db *sql.DB, tenantID, agentID, runID string, priorStart, windowStart, windowEnd time.Time) (prior, current int64, err error) {
	if !types.Valid(types.AgentID(agentID)) || !types.Valid(types.AgentRunID(runID)) || !windowStart.After(priorStart) || !windowEnd.After(windowStart) {
		return 0, 0, ErrInvalidCost
	}
	err = s.withTenant(ctx, db, tenantID, func(ctx context.Context, tx *sql.Tx) error {
		const q = "SELECT coalesce(sum(micros),0) FROM agp_sre_cost_events WHERE agent_id=$1 AND run_id=$2 AND recorded_at >= $3 AND recorded_at < $4"
		if err := tx.QueryRowContext(ctx, q, agentID, runID, priorStart.UTC(), windowStart.UTC()).Scan(&prior); err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, q, agentID, runID, windowStart.UTC(), windowEnd.UTC()).Scan(&current)
	})
	if err != nil {
		return 0, 0, err
	}
	return prior, current, nil
}

// withTenant runs fn inside a fresh transaction bound to tenantID (tenancy.WithTenant +
// tenancy.BindTx), mirroring internal/shared/kill.PostgresRecords.WithSnapshot: every read
// in this package is RLS-scoped by an explicit bind, never by ambient connection state.
func (Store) withTenant(ctx context.Context, db *sql.DB, tenantID string, fn func(context.Context, *sql.Tx) error) (err error) {
	if db == nil || !types.Valid(types.TenantID(tenantID)) {
		return ErrUnavailable
	}
	ctx, err = tenancy.WithTenant(ctx, tenantID)
	if err != nil {
		return ErrUnavailable
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return ErrUnavailable
	}
	if err = fn(ctx, tx); err != nil {
		return ErrUnavailable
	}
	return tx.Commit()
}
