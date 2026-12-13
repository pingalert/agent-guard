-- Reverses 0031_agent_run_events (drops the run event record and its trigger functions). Kept for parity
-- only: module migrations are repaired forward, and docs/runbooks/failed-migration.md allows a down only on
-- an empty local or CI database.
DROP TABLE IF EXISTS agent_run_events;
DROP FUNCTION IF EXISTS agent_run_events_validate();
DROP FUNCTION IF EXISTS agent_run_events_reject_mutation();
