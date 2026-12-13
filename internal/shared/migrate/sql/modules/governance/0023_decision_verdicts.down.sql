-- Reverses 0023_decision_verdicts: drops the policy input and the verdict signature of every
-- decision row. Destructive (no decision can be replayed or verified afterwards); the migrate
-- runner never runs module downs on rollout rollback (forward repair instead).
ALTER TABLE policy_decisions
    DROP CONSTRAINT IF EXISTS policy_decisions_signature,
    DROP CONSTRAINT IF EXISTS policy_decisions_policy_outcome,
    DROP CONSTRAINT IF EXISTS policy_decisions_input,
    DROP COLUMN IF EXISTS key_id,
    DROP COLUMN IF EXISTS signature,
    DROP COLUMN IF EXISTS policy_outcome,
    DROP COLUMN IF EXISTS input_json;
