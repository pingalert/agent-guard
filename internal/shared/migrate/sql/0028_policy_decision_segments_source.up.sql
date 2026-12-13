-- 0028_policy_decision_segments_source (AR-078d, R1072): the decision log (policy_decisions, shared 0018) records how
-- the call's instruction text reached the Tool Gateway. segments_source is 'segments' (the invoke body declared
-- segments with text: the form the Python SDK adapters, the TypeScript middleware and eh-hook send), 'instruction'
-- (one instruction blob with text: the legacy S3 form) or 'none' (no instruction text: neither field, an empty list,
-- or blank text only; the policy input then has no segment, the case require_segments denies). The gateway reads it
-- from the body's shape, never from a caller's declaration, and writes it with every decision row of a call from the
-- moment the call's instruction source was assembled (decisionlog.InsertSignedTx); a row decided earlier (stages
-- identity, capability, arguments, the first kill check, run_token, run_taint) has it NULL (a kill row of the
-- re-check after the bundle guard carries it). It is not covered by the row's verdict signature.
--
-- A shared migration, not a governance one, because policy_decisions is a shared table and this change touches
-- nothing of a module.
--
-- Expand only: one nullable column with no default (no table rewrite, no UPDATE, so the append-only triggers are not
-- involved) and its check, added NOT VALID so this transaction does not scan policy_decisions under ALTER TABLE's
-- ACCESS EXCLUSIVE lock. Every pre-existing row has the column NULL, so none can violate it; it binds every new row at
-- once. No VALIDATE migration is taken.
ALTER TABLE policy_decisions ADD COLUMN segments_source text;
ALTER TABLE policy_decisions ADD CONSTRAINT policy_decisions_segments_source CHECK (
    segments_source IS NULL OR segments_source IN ('segments', 'instruction', 'none')
) NOT VALID;
