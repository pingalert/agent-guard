-- S6, governance 0024: validates the three checks 0023 added NOT VALID, in a transaction of its
-- own, so the scan of the existing rows holds SHARE UPDATE EXCLUSIVE (inserts continue), not
-- 0023's ACCESS EXCLUSIVE.
ALTER TABLE policy_decisions VALIDATE CONSTRAINT policy_decisions_input;
ALTER TABLE policy_decisions VALIDATE CONSTRAINT policy_decisions_policy_outcome;
ALTER TABLE policy_decisions VALIDATE CONSTRAINT policy_decisions_signature;
