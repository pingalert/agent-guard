-- Reverses 0040_agent_run_lineage (drops the lineage of agent runs, its trigger and index). Kept for
-- parity only: module migrations are repaired forward, and docs/runbooks/failed-migration.md allows a
-- down only on an empty local or CI database.
DROP TRIGGER IF EXISTS agent_runs_lineage_on_insert ON agent_runs;
DROP FUNCTION IF EXISTS agent_runs_lineage_on_insert();
DROP INDEX IF EXISTS agent_runs_root;
ALTER TABLE agent_runs DROP CONSTRAINT IF EXISTS agent_runs_lineage;
ALTER TABLE agent_runs DROP COLUMN IF EXISTS hop_token_id;
ALTER TABLE agent_runs DROP COLUMN IF EXISTS peer_call_id;
ALTER TABLE agent_runs DROP COLUMN IF EXISTS root_run_id;
ALTER TABLE agent_runs DROP COLUMN IF EXISTS parent_run_id;
