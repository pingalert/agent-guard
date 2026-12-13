-- S8 fix round 1, governance 0026: validates the check 0025 replaced NOT VALID, in a transaction
-- of its own, so the scan of the existing rows holds SHARE UPDATE EXCLUSIVE (inserts continue).
ALTER TABLE policy_decisions VALIDATE CONSTRAINT policy_decisions_input;
