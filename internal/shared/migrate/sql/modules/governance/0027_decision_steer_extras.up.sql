-- S6 follow-up batch (F-0379), governance 0027: a steered decision row also records the
-- replacement arguments and the reason text the policy named, so the verdict signature can
-- cover them and a replay can compare them. alternative_args is the canonical JSON object of
-- the steer's args (decisionlog.CanonicalArgs: sorted keys, no white space) as text, never
-- jsonb, so the stored bytes are the bytes digested; alternative_reason is the policy's plain
-- reason text (policy.MaxSteerReasonRunes). Both are NULL when the policy named none, on every
-- non-steered row and on every row written before this migration (those rows keep verifying:
-- the signed alternative then holds the tool alone).
--
-- Expand only: two nullable columns and a check on them, added NOT VALID so this transaction
-- does not scan policy_decisions under its ACCESS EXCLUSIVE lock; 0028 validates it.
ALTER TABLE policy_decisions ADD COLUMN alternative_args text, ADD COLUMN alternative_reason text;
ALTER TABLE policy_decisions ADD CONSTRAINT policy_decisions_alternative_extras CHECK (
    (alternative_args IS NULL OR (alternative_tool IS NOT NULL AND octet_length(alternative_args) BETWEEN 2 AND 16384))
    AND (alternative_reason IS NULL OR (alternative_tool IS NOT NULL AND char_length(alternative_reason) BETWEEN 1 AND 256))
) NOT VALID;
