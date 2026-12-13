-- S6 follow-up batch (F-0379), governance 0028: validates the check 0027 added NOT VALID, in a
-- transaction of its own (SHARE UPDATE EXCLUSIVE: inserts continue).
ALTER TABLE policy_decisions VALIDATE CONSTRAINT policy_decisions_alternative_extras;
