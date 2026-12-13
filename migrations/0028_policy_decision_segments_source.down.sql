-- 0028_policy_decision_segments_source down: drop the check, then the column. Every segments_source recorded since up
-- is dropped with it and cannot be recovered (the decision rows themselves stay). Roll every gateway back to a build
-- that does not write the column first: a gateway that writes it fails every decision write (503) against a database
-- without it.
ALTER TABLE policy_decisions DROP CONSTRAINT IF EXISTS policy_decisions_segments_source;
ALTER TABLE policy_decisions DROP COLUMN IF EXISTS segments_source;
