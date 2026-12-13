-- S6 (signed verdicts and replay of a past decision), governance 0023: the decision
-- log (policy_decisions, shared 0018) gains the policy input of a decision and its verdict
-- signature. The Tool Gateway writes them with the row (decisionlog.InsertSignedTx); the row stays
-- append-only, so nothing is ever added to a row after its insert.
--
--   input_json      the policy input the first gate evaluated, as one canonical JSON object of
--                   at most 16 KiB (internal/shared/policy Input). NULL when the call was decided
--                   before the policy ran, its input held what the gateway refuses to keep, or
--                   the row predates this migration: such a decision replays as
--                   input_unavailable.
--   policy_outcome  what the policy answered for that input (allow, deny, require_approval,
--                   steer): the recorded side of a replay. Set exactly when input_json is.
--   signature       standard base64 of the Ed25519 signature over the canonical verdict
--                   (decisionlog.Verdict), with the dedicated verdict key (never the attestation
--                   key). NULL for a row written without a key, and for every older row.
--   key_id          the verdict key that signed: "ed25519:" + 32 hex. Set exactly when
--                   signature is.
--
-- Expand only: four nullable columns and their checks on an existing table; every existing row
-- satisfies them (all four NULL). The checks are added NOT VALID, so this transaction does not
-- scan policy_decisions (one row per tool call) under its ACCESS EXCLUSIVE lock; every new row is
-- checked at once, and 0024 validates the existing rows under SHARE UPDATE EXCLUSIVE, which does
-- not block the gateway's inserts. The shared migration runs before this one, so the table exists.
ALTER TABLE policy_decisions
    ADD COLUMN input_json jsonb,
    ADD COLUMN policy_outcome text,
    ADD COLUMN signature text,
    ADD COLUMN key_id text,
    ADD CONSTRAINT policy_decisions_input CHECK (input_json IS NULL
        OR (jsonb_typeof(input_json) = 'object' AND octet_length(input_json::text) <= 32768)) NOT VALID,
    ADD CONSTRAINT policy_decisions_policy_outcome CHECK ((input_json IS NULL) = (policy_outcome IS NULL)
        AND (policy_outcome IS NULL OR policy_outcome IN ('allow', 'deny', 'require_approval', 'steer'))) NOT VALID,
    ADD CONSTRAINT policy_decisions_signature CHECK ((signature IS NULL) = (key_id IS NULL)
        AND (signature IS NULL OR signature ~ '^[A-Za-z0-9+/]{86}==$')
        AND (key_id IS NULL OR key_id ~ '^ed25519:[0-9a-f]{32}$')) NOT VALID;
