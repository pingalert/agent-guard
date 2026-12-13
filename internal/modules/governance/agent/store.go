package agent

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
)

// Every query runs in a tenant-bound transaction; RLS on app.tenant_id is the
// isolation boundary, so no query takes a tenant predicate from the caller.

const agentSelect = `SELECT id, tenant_id, name, origin::text, attachment_mode::text, control_mode::text, observation_traces::text,
	sponsor_principal_id, qualify_eligible, version, created_at, updated_at, deleted_at, state, sponsor_grace_until,
	coalesce(suspension_cascade_id::text, '') FROM agents`

type scanner interface{ Scan(...any) error }

func scanAgent(row scanner) (Agent, error) {
	var agent Agent
	var deleted, grace sql.NullTime
	err := row.Scan(&agent.ID, &agent.TenantID, &agent.Name, &agent.Origin, &agent.AttachmentMode, &agent.ControlMode, &agent.ObservationTraces,
		&agent.SponsorPrincipalID, &agent.QualifyEligible, &agent.Version, &agent.CreatedAt, &agent.UpdatedAt, &deleted,
		&agent.State, &grace, &agent.suspensionCascadeID)
	if errors.Is(err, sql.ErrNoRows) {
		return Agent{}, ErrNotFound
	}
	if err != nil {
		return Agent{}, err
	}
	agent.CreatedAt = agent.CreatedAt.UTC()
	agent.UpdatedAt = agent.UpdatedAt.UTC()
	if deleted.Valid {
		at := deleted.Time.UTC()
		agent.DeletedAt = &at
	}
	if grace.Valid {
		until := grace.Time.UTC()
		agent.SponsorGraceUntil = &until
	}
	return agent, nil
}

func insertAgent(ctx context.Context, tx *sql.Tx, agent Agent, key string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces,
		sponsor_principal_id, qualify_eligible, version, created_at, updated_at, idempotency_key)
		VALUES ($1,$2,$3,$4::agp_agent_mode,$5::agp_agent_mode,$6::agp_control_mode,$7::agp_observation_traces,$8,$9,$10,$11,$12,$13)`,
		agent.ID, agent.TenantID, agent.Name, agent.Origin, agent.AttachmentMode, agent.ControlMode, agent.ObservationTraces,
		agent.SponsorPrincipalID, agent.QualifyEligible, agent.Version, agent.CreatedAt, agent.UpdatedAt, key)
	return err
}

func agentByKey(ctx context.Context, tx *sql.Tx, key string) (Agent, error) {
	return scanAgent(tx.QueryRowContext(ctx, agentSelect+` WHERE idempotency_key = $1`, key))
}

func agentByID(ctx context.Context, tx *sql.Tx, id types.AgentID) (Agent, error) {
	return scanAgent(tx.QueryRowContext(ctx, agentSelect+` WHERE id = $1`, id))
}

func listAgents(ctx context.Context, tx *sql.Tx, origin string) ([]Agent, error) {
	query, args := agentSelect+` WHERE deleted_at IS NULL ORDER BY created_at, id`, []any{}
	if origin != "" {
		query, args = agentSelect+` WHERE deleted_at IS NULL AND origin = $1::agp_agent_mode ORDER BY created_at, id`, []any{origin}
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []Agent{}
	for rows.Next() {
		agent, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, agent)
	}
	return items, rows.Err()
}

// discoveredSource is where a discovered agent came from: its shadow item's connector kind and, for a vendor
// registry item, the sighting's region and account.
type discoveredSource struct{ kind, region, account string }

// discoveredSources reads, in the list's tenant-bound transaction, the shadow item behind each of ids (at most one per
// agent, shadow_items_agent) and its vendor sighting (at most one per item). Row-level security on both tables is the
// tenant filter; the module reads them by SQL and imports nothing of the shadow module.
func discoveredSources(ctx context.Context, tx *sql.Tx, ids []string) (map[string]discoveredSource, error) {
	out := map[string]discoveredSource{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT s.agent_id::text, s.kind::text, coalesce(v.region, ''), coalesce(v.account, '') FROM shadow_items s
		LEFT JOIN shadow_vendor_sightings v ON v.tenant_id = s.tenant_id AND v.item_id = s.id WHERE s.agent_id = ANY($1::uuid[])`, pq.Array(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var src discoveredSource
		if err := rows.Scan(&id, &src.kind, &src.region, &src.account); err != nil {
			return nil, err
		}
		out[id] = src
	}
	return out, rows.Err()
}

func updateAgent(ctx context.Context, tx *sql.Tx, agent Agent, expected int) error {
	result, err := tx.ExecContext(ctx, `UPDATE agents SET name = $1, attachment_mode = $2::agp_agent_mode, control_mode = $3::agp_control_mode,
		observation_traces = $4::agp_observation_traces, sponsor_principal_id = $5, qualify_eligible = $6, version = version + 1, updated_at = $7
		WHERE id = $8 AND version = $9 AND deleted_at IS NULL`,
		agent.Name, agent.AttachmentMode, agent.ControlMode, agent.ObservationTraces, agent.SponsorPrincipalID, agent.QualifyEligible,
		agent.UpdatedAt, agent.ID, expected)
	return exactlyOne(result, err)
}

func softDeleteAgent(ctx context.Context, tx *sql.Tx, id types.AgentID, expected int, at time.Time) error {
	result, err := tx.ExecContext(ctx, `UPDATE agents SET deleted_at = $1, updated_at = $1, version = version + 1 WHERE id = $2 AND version = $3 AND deleted_at IS NULL`, at, id, expected)
	return exactlyOne(result, err)
}

func exactlyOne(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrConflict
	}
	return nil
}

const versionSelect = `SELECT id, agent_id, ordinal, artifact_digest, config_digest, model_digest, prompt_digest, tool_digest, policy_digest, created_at FROM agent_versions`

func scanVersion(row scanner) (AgentVersion, error) {
	var version AgentVersion
	var model, prompt, tool, policy sql.NullString
	err := row.Scan(&version.ID, &version.AgentID, &version.Ordinal, &version.ArtifactDigest, &version.ConfigDigest, &model, &prompt, &tool, &policy, &version.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return AgentVersion{}, ErrNotFound
	}
	if err != nil {
		return AgentVersion{}, err
	}
	version.ModelDigest, version.PromptDigest, version.ToolDigest, version.PolicyDigest = nullDigest(model), nullDigest(prompt), nullDigest(tool), nullDigest(policy)
	version.CreatedAt = version.CreatedAt.UTC()
	return version, nil
}

// nullDigest maps a nullable digest column to its optional field (NULL means not registered).
func nullDigest(v sql.NullString) *string {
	if !v.Valid {
		return nil
	}
	s := v.String
	return &s
}

func insertVersion(ctx context.Context, tx *sql.Tx, tenant types.TenantID, version AgentVersion, key string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO agent_versions (id, tenant_id, agent_id, ordinal, artifact_digest, config_digest, created_at, idempotency_key, model_digest, prompt_digest, tool_digest, policy_digest)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, version.ID, tenant, version.AgentID, version.Ordinal, version.ArtifactDigest, version.ConfigDigest, version.CreatedAt, key,
		version.ModelDigest, version.PromptDigest, version.ToolDigest, version.PolicyDigest)
	return err
}

func nextOrdinal(ctx context.Context, tx *sql.Tx, agentID types.AgentID) (int, error) {
	var ordinal int
	err := tx.QueryRowContext(ctx, `SELECT coalesce(max(ordinal), 0) + 1 FROM agent_versions WHERE agent_id = $1`, agentID).Scan(&ordinal)
	return ordinal, err
}

func versionByKey(ctx context.Context, tx *sql.Tx, key string) (AgentVersion, error) {
	return scanVersion(tx.QueryRowContext(ctx, versionSelect+` WHERE idempotency_key = $1`, key))
}

func versionByID(ctx context.Context, tx *sql.Tx, agentID types.AgentID, id types.AgentVersionID) (AgentVersion, error) {
	return scanVersion(tx.QueryRowContext(ctx, versionSelect+` WHERE agent_id = $1 AND id = $2`, agentID, id))
}

func listVersions(ctx context.Context, tx *sql.Tx, agentID types.AgentID) ([]AgentVersion, error) {
	rows, err := tx.QueryContext(ctx, versionSelect+` WHERE agent_id = $1 ORDER BY ordinal`, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []AgentVersion{}
	for rows.Next() {
		version, err := scanVersion(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, version)
	}
	return items, rows.Err()
}

// runSelect joins through the version so a run is only visible under its own agent.
const runSelect = `SELECT r.id, r.tenant_id, r.agent_version_id, r.purpose, r.environment::text, r.state::text, r.started_at, r.ended_at, r.attached,
	r.parent_run_id::text, r.root_run_id::text, r.peer_call_id::text
	FROM agent_runs r JOIN agent_versions v ON v.id = r.agent_version_id AND v.tenant_id = r.tenant_id`

func scanRun(row scanner) (AgentRun, error) {
	var run AgentRun
	var ended sql.NullTime
	var parent, root, peerCall sql.NullString
	err := row.Scan(&run.ID, &run.TenantID, &run.AgentVersionID, &run.Purpose, &run.Environment, &run.State, &run.StartedAt, &ended, &run.Attached,
		&parent, &root, &peerCall)
	if errors.Is(err, sql.ErrNoRows) {
		return AgentRun{}, ErrNotFound
	}
	if err != nil {
		return AgentRun{}, err
	}
	run.StartedAt = run.StartedAt.UTC()
	if ended.Valid {
		at := ended.Time.UTC()
		run.EndedAt = &at
	}
	run.ParentRunID, run.RootRunID, run.PeerCallID = nullRunID(parent), nullRunID(root), nullText(peerCall)
	return run, nil
}

func insertRun(ctx context.Context, tx *sql.Tx, run AgentRun, key string) error {
	// root_run_id is the insert trigger's (governance 0040), never this statement's.
	var parent, peerCall any
	if run.ParentRunID != nil {
		parent = string(*run.ParentRunID)
	}
	if run.PeerCallID != nil {
		peerCall = *run.PeerCallID
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO agent_runs (id, tenant_id, agent_version_id, purpose, environment, state, started_at, idempotency_key, attached,
		parent_run_id, peer_call_id)
		VALUES ($1,$2,$3,$4,$5::agp_environment,$6::agp_run_state,$7,$8,$9,$10::uuid,$11::uuid)`,
		run.ID, run.TenantID, run.AgentVersionID, run.Purpose, run.Environment, run.State, run.StartedAt, key, run.Attached, parent, peerCall)
	return err
}

func runByKey(ctx context.Context, tx *sql.Tx, key string) (AgentRun, error) {
	return scanRun(tx.QueryRowContext(ctx, runSelect+` WHERE r.idempotency_key = $1`, key))
}

func runByID(ctx context.Context, tx *sql.Tx, agentID types.AgentID, id types.AgentRunID) (AgentRun, error) {
	return scanRun(tx.QueryRowContext(ctx, runSelect+` WHERE v.agent_id = $1 AND r.id = $2`, agentID, id))
}
