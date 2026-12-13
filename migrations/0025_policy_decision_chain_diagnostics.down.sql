-- 0025_policy_decision_chain_diagnostics down: drop the check, then the column. Every chain_diagnostics list
-- recorded since up is dropped with it and cannot be recovered (the decision rows themselves stay). Roll every
-- gateway back to a build that does not write the column first: a gateway that writes it fails every decision
-- write (503) against a database without it.
ALTER TABLE policy_decisions DROP CONSTRAINT IF EXISTS policy_decisions_chain_diagnostics;
ALTER TABLE policy_decisions DROP COLUMN IF EXISTS chain_diagnostics;
