-- F-0424, governance 0030: an approval records at creation whether the agent run it names existed.
-- The run_ended check (decide and resume) read agent_runs at decision time and treated "no row"
-- as "not ended", so an approval filed for a run that existed could outlive the run's row. The
-- row now records run_bound at insert (the application role has UPDATE on the decision and
-- resume columns only, 0010); a bound approval whose run row is gone counts as ended.
--
-- Expand only: one column with a constant default. Backfill rule: none. A row filed before this
-- migration keeps false, which is today's behaviour (a run that is not found ends nothing).
ALTER TABLE hitl_approval_requests ADD COLUMN run_bound boolean NOT NULL DEFAULT false;
