-- Reverses 0027_decision_steer_extras: drops the steer's recorded arguments and reason. A row
-- signed over them stops verifying (invalid_signature) after the down, as intended.
ALTER TABLE policy_decisions DROP CONSTRAINT policy_decisions_alternative_extras;
ALTER TABLE policy_decisions DROP COLUMN alternative_args, DROP COLUMN alternative_reason;
