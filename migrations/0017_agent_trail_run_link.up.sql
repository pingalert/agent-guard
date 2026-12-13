-- D15-D-a (run timeline), shared migration 17: the per-agent trail link over the tenant audit
-- chain (0007) can also name the agent run, the agent version and the action an audit row
-- belongs to. Audit payloads and resources may not carry UUIDs (0003 audit_crypto.payload_safe,
-- the AuditWriter), so these ids live here, next to the agent id, and never in the audit row.
-- The Tool Gateway and the model gateway write the link in the same transaction as the audit
-- row (archive.AppendAgentRunTrailTx); GET /v1/agent-runs/{run}/timeline reads a run's rows
-- through it.
--
-- Expand only: three nullable columns, so no existing link changes and a link without a run is
-- written exactly as before. Grants are table-level (0007) and cover the new columns; the 0007
-- triggers (same-tenant audit event with the same timestamp, no update, 30-day retention and
-- legal hold on delete) apply unchanged.
ALTER TABLE agent_trail_events
    ADD COLUMN agent_run_id uuid,
    ADD COLUMN agent_version_id uuid,
    ADD COLUMN action_id uuid;

CREATE INDEX agent_trail_events_run ON agent_trail_events (tenant_id, agent_run_id, occurred_at)
    WHERE agent_run_id IS NOT NULL;
