-- Reverses 0030_hitl_run_bound: drops the run_bound flag.
ALTER TABLE hitl_approval_requests DROP COLUMN run_bound;
