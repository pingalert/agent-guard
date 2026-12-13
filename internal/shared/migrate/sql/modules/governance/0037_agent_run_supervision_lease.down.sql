-- Reverses 0037_agent_run_supervision_lease (drops the supervision lease of agent runs, its trigger,
-- index and function; dropping the columns drops their grants). Kept for parity only: module
-- migrations are repaired forward, and docs/runbooks/failed-migration.md allows a down only on an
-- empty local or CI database.
DROP FUNCTION IF EXISTS public.agent_run_leases_expired(integer);
DROP TRIGGER IF EXISTS agent_runs_lease_on_insert ON agent_runs;
DROP FUNCTION IF EXISTS agent_runs_lease_on_insert();
DROP INDEX IF EXISTS agent_runs_lease_expiry;
ALTER TABLE agent_runs DROP CONSTRAINT IF EXISTS agent_runs_lease;
ALTER TABLE agent_runs DROP COLUMN IF EXISTS lease_expires_at;
ALTER TABLE agent_runs DROP COLUMN IF EXISTS lease_epoch;
ALTER TABLE agent_runs DROP COLUMN IF EXISTS supervisor_id;
