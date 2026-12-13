-- P3-M06-S03-T02 attestation wiring, governance 0017 (R192 item 1): the runtime digests an
-- agent version is registered to run with. The control API's run-start SubjectResolver reads
-- them to recompute the qualification subject fingerprint; policy alone falls back to the
-- tenant's current published policy-bundle digest when its column is NULL.
--
-- Expand only: four nullable text columns, no default, so no existing row changes (rows are
-- immutable, 0001 agent_versions_immutable trigger). Grants are table-level (0001) and cover
-- the new columns.
ALTER TABLE agent_versions ADD COLUMN model_digest text;
ALTER TABLE agent_versions ADD COLUMN prompt_digest text;
ALTER TABLE agent_versions ADD COLUMN tool_digest text;
ALTER TABLE agent_versions ADD COLUMN policy_digest text;

ALTER TABLE agent_versions ADD CONSTRAINT agent_versions_model_digest
    CHECK (model_digest IS NULL OR model_digest ~ '^sha256:[0-9a-f]{64}$');
ALTER TABLE agent_versions ADD CONSTRAINT agent_versions_prompt_digest
    CHECK (prompt_digest IS NULL OR prompt_digest ~ '^sha256:[0-9a-f]{64}$');
ALTER TABLE agent_versions ADD CONSTRAINT agent_versions_tool_digest
    CHECK (tool_digest IS NULL OR tool_digest ~ '^sha256:[0-9a-f]{64}$');
ALTER TABLE agent_versions ADD CONSTRAINT agent_versions_policy_digest
    CHECK (policy_digest IS NULL OR policy_digest ~ '^sha256:[0-9a-f]{64}$');
