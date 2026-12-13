-- S8 fix round 1 (R375 M4), governance 0025: the decision log's stored policy input
-- (policy_decisions.input_json, governance 0023) grows from 16 KiB to 128 KiB canonical
-- (decisionlog.MaxInputBytes), so a full trajectory history (policy.MaxHistory bounded entries,
-- policy.BoundHistoryEntry) always fits and a decision is never stored without its input. The
-- check bounds the jsonb text form, which adds at most one space per ':' and ',' of the
-- canonical form: twice the canonical bound, 262144 bytes, holds every input the gateway keeps.
--
-- Expand only: the check is relaxed, never tightened, so every existing row satisfies it. It is
-- replaced NOT VALID, so this transaction does not scan policy_decisions under its ACCESS
-- EXCLUSIVE lock; 0026 validates it under SHARE UPDATE EXCLUSIVE (inserts continue).
ALTER TABLE policy_decisions
    DROP CONSTRAINT policy_decisions_input,
    ADD CONSTRAINT policy_decisions_input CHECK (input_json IS NULL
        OR (jsonb_typeof(input_json) = 'object' AND octet_length(input_json::text) <= 262144)) NOT VALID;
