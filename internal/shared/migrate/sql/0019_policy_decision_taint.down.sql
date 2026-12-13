-- Reverses 0019_policy_decision_taint: drops the taint labels of past decisions. Destructive for
-- them only: the decision rows stay, and a policy's input.history then carries no taint (a
-- binary without S8 reads no history at all).
ALTER TABLE policy_decisions DROP CONSTRAINT IF EXISTS policy_decisions_taint_labels;
ALTER TABLE policy_decisions DROP COLUMN IF EXISTS taint_labels;
