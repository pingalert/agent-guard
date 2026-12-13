-- 0029_policy_decision_credential_mode down: drop the check, then the two columns. Every credential_mode and standing
-- recorded since up is dropped with them and cannot be recovered (the decision rows themselves stay). Roll every
-- gateway back to a build that does not write the columns first: a gateway that writes them fails every decision
-- write (503) against a database without them.
ALTER TABLE policy_decisions DROP CONSTRAINT IF EXISTS policy_decisions_credential_mode;
ALTER TABLE policy_decisions DROP COLUMN IF EXISTS standing;
ALTER TABLE policy_decisions DROP COLUMN IF EXISTS credential_mode;
