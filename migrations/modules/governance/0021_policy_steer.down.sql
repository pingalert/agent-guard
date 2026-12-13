-- Reverses 0021_policy_steer: drops the alternative tool of steered decisions and restores the
-- outcome check of shared 0018. Destructive for the alternative tool of past steers only. The
-- decision log is append-only, so steered rows cannot be removed: the restored check is added
-- NOT VALID, and it binds new rows only (a binary without steer writes none).
ALTER TABLE policy_decisions DROP CONSTRAINT IF EXISTS policy_decisions_alternative_tool;
ALTER TABLE policy_decisions DROP COLUMN IF EXISTS alternative_tool;
ALTER TABLE policy_decisions DROP CONSTRAINT IF EXISTS policy_decisions_outcome;
ALTER TABLE policy_decisions ADD CONSTRAINT policy_decisions_outcome
    CHECK (outcome IN ('allowed', 'denied', 'failed', 'flagged')) NOT VALID;
