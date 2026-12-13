-- D15-D-a (run timeline), governance 0018: an attached agent run. A run started with
-- "attached": true is executed by the caller's own process (an attached agent), not by a
-- runtime adapter of the control API, so it stays running until the caller ends it
-- (POST /v1/agents/{id}/runs/{run}/end). The flag is written once at insert: the application
-- role has UPDATE on (state, ended_at) only (0001).
--
-- Expand only: one boolean column defaulting to false, so every existing run and every run
-- started without the field is unchanged. Two indexes serve the new reads: the newest-first
-- run list (GET /v1/agent-runs) and a run's approvals in its timeline
-- (GET /v1/agent-runs/{run}/timeline).
ALTER TABLE agent_runs ADD COLUMN attached boolean NOT NULL DEFAULT false;

CREATE INDEX agent_runs_started ON agent_runs (tenant_id, started_at DESC, id DESC);
CREATE INDEX hitl_approval_requests_run ON hitl_approval_requests (tenant_id, agent_run_id, created_at);
