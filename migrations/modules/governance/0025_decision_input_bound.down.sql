-- Reverses 0025_decision_input_bound: the stored policy input is bounded at 32768 bytes of jsonb
-- text again (governance 0023). NOT VALID, so a row stored under the larger bound does not fail
-- the down; new rows are checked at once.
ALTER TABLE policy_decisions
    DROP CONSTRAINT policy_decisions_input,
    ADD CONSTRAINT policy_decisions_input CHECK (input_json IS NULL
        OR (jsonb_typeof(input_json) = 'object' AND octet_length(input_json::text) <= 32768)) NOT VALID;
