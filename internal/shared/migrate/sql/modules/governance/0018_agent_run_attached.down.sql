-- Reverses 0018_agent_run_attached: drops the attached flag and the two read indexes.
-- Destructive (which runs were attached is lost); the migrate runner never runs module downs
-- on rollout rollback (forward repair instead).
DROP INDEX IF EXISTS hitl_approval_requests_run;
DROP INDEX IF EXISTS agent_runs_started;
ALTER TABLE agent_runs DROP COLUMN IF EXISTS attached;
