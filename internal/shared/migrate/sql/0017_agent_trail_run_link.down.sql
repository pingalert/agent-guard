-- Reverses 0017_agent_trail_run_link: drops the run, version and action ids of the agent trail
-- links (the audit rows and the agent links themselves are kept). Destructive for the run
-- timeline only: a run's audit rows can no longer be found by run id.
DROP INDEX IF EXISTS agent_trail_events_run;

ALTER TABLE agent_trail_events
    DROP COLUMN IF EXISTS action_id,
    DROP COLUMN IF EXISTS agent_version_id,
    DROP COLUMN IF EXISTS agent_run_id;
