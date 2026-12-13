-- 0027_policy_decision_classifier down: drop the checks, then the columns. Every classifier and score recorded since
-- up is dropped with them and cannot be recovered (the decision rows themselves stay). Roll every gateway back to a
-- build that does not write the columns first: a gateway that writes them fails every decision write (503) against a
-- database without them.
ALTER TABLE policy_decisions DROP CONSTRAINT IF EXISTS policy_decisions_classifier_score;
ALTER TABLE policy_decisions DROP CONSTRAINT IF EXISTS policy_decisions_classifier;
ALTER TABLE policy_decisions DROP COLUMN IF EXISTS classifier_score;
ALTER TABLE policy_decisions DROP COLUMN IF EXISTS classifier;
