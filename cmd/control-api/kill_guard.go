package main

// control-api's kill checks. The model gateway, PeerCall creation, run start and the runtime
// decide every call through the shared kill guard (internal/shared/kill), each over a killPoint:
// the tenant's live kill_records read from Postgres under tenant RLS, so a kill is seen as soon as its
// engage commits and stops denying as soon as its re-enable commits. The run start reads them on its own
// start transaction (kill.TxChecker); every other point reads them on a connection of its own
// (kill.PostgresChecker), bounded by kill.DefaultReadTimeout. A point that cannot read them refuses
// (503). Each deny is logged as control-api.kill_denied with the point, the scope and the kill id's
// digest (kill_id_sha256), each failure as control-api.kill_unavailable with the point; no tenant, agent,
// run, principal or kill id is logged.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"

	"github.com/pingalert/agent-guard/internal/exec/runtime"
	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// The enforcement points control-api serves: the point attribute of its kill log lines.
const (
	killPointModelGateway = kill.PointModelGW
	killPointPeerCall     = kill.PointA2A
	killPointRunStart     = kill.PointRunStart
	killPointRuntime      = kill.PointRuntime
	killPointHITL         = kill.PointHITL
)

// agentLookupTimeout bounds the runtime's agent lookup (agentOfVersion) as kill.PostgresChecker's reads
// are bounded: a lookup that cannot get a pooled connection or an answer in time is
// runtime.ErrUnavailable.
const agentLookupTimeout = kill.DefaultReadTimeout

// killPoint is the kill.Checker of one point: next decides, killPoint logs the decision.
type killPoint struct {
	point    string
	next     kill.Checker
	logger   *slog.Logger
	coverage *kill.CoverageRecorder // nil reports nothing
}

func (k killPoint) Check(ctx context.Context, subject kill.Subject) (kill.Decision, error) {
	d, err := k.next.Check(ctx, subject)
	switch {
	case err != nil:
		k.logger.WarnContext(ctx, "control-api.kill_unavailable", "point", k.point)
	case d.Denied:
		k.logger.InfoContext(ctx, "control-api.kill_denied", "point", k.point, "scope", string(d.Scope), "kill_id_sha256", killIDDigest(d.KillID))
	}
	if err == nil { // only a decision counts, never a failed read
		k.coverage.Note(k.point, subject.TenantID)
	}
	return d, err
}

// killIDDigest is the hex SHA-256 of a kill id, as the kill API audits a read of one (kill_id_sha256).
func killIDDigest(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

// killGuard builds point's guard over the tenant's kill_records, read on a connection of its own
// (d.killChecker in tests).
func (d *deps) killGuard(point string) (*kill.Guard, error) {
	var next kill.Checker = kill.PostgresChecker{DB: d.db}
	if d.killChecker != nil {
		next = d.killChecker
	}
	return kill.NewGuard(killPoint{point: point, next: next, logger: slog.Default(), coverage: d.killCoverage()})
}

// killCoverage is the recorder the points report to; nil when kill is not composed.
func (d *deps) killCoverage() *kill.CoverageRecorder {
	if d.kill == nil {
		return nil
	}
	return d.kill.coverage
}

// killStartGuard is the run-start guard (agent.StartGuard): every run start, by any route or
// caller (an agent's own attached run included), is refused 403 when a live kill applies (the tenant,
// the purpose, the agent or its version) and 503 when the kills cannot be read, before the run row, its
// audit row or its event. It reads the kills on the start's own transaction (kill.TxChecker), which
// already holds its pooled connection, so a start never waits for a second one. A run is not a tool
// call, so tool kills do not apply.
func (d *deps) killStartGuard() agent.StartGuard {
	return func(ctx context.Context, tx *sql.Tx, in agent.StartGuardInput) error {
		next := d.killChecker
		if next == nil {
			next = kill.TxChecker{Tx: tx}
		}
		guard, err := kill.NewGuard(killPoint{point: killPointRunStart, next: next, logger: slog.Default(), coverage: d.killCoverage()})
		if err != nil {
			return agent.ErrUnavailable // no checker
		}
		err = guard.Check(ctx, kill.Subject{TenantID: string(in.TenantID), AgentID: string(in.AgentID),
			AgentVersionID: string(in.AgentVersionID), Purpose: in.Purpose, NotApplicable: []kill.Scope{kill.ScopeTool}})
		switch {
		case err == nil:
			return nil
		case errors.Is(err, kill.ErrKilled):
			return fmt.Errorf("%w: %w", agent.ErrForbidden, err)
		default:
			return agent.ErrUnavailable // the kills could not be read
		}
	}
}

// agentOfVersion is the runtime's agent lookup (runtime.AgentOf): the agent of a version of the tenant
// bound to ctx, read under tenant RLS on a connection of its own within agentLookupTimeout
// (d.killAgentOf in tests).
func (d *deps) agentOfVersion() runtime.AgentOf {
	if d.killAgentOf != nil {
		return d.killAgentOf
	}
	db := d.db
	return func(ctx context.Context, version types.AgentVersionID) (types.AgentID, error) {
		scope, ok := tenancy.FromContext(ctx)
		if db == nil || !ok {
			return "", runtime.ErrUnavailable
		}
		ctx, cancel := context.WithTimeout(ctx, agentLookupTimeout)
		defer cancel()
		tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return "", runtime.ErrUnavailable
		}
		defer func() { _ = tx.Rollback() }()
		if err = tenancy.BindTx(ctx, tx); err != nil {
			return "", runtime.ErrUnavailable
		}
		var agentID string
		err = tx.QueryRowContext(ctx, "SELECT agent_id::text FROM agent_versions WHERE id = $1::uuid AND tenant_id = $2::uuid",
			string(version), scope.TenantID).Scan(&agentID)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return "", runtime.ErrNotFound
		case err != nil:
			return "", runtime.ErrUnavailable
		}
		return types.AgentID(agentID), nil
	}
}
