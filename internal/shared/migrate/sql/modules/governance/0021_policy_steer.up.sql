-- S2 (steer verdict, R318), governance 0021: the decision log (policy_decisions, shared 0018)
-- records a steer. A policy may answer "steer" with an approved alternative tool; the Tool
-- Gateway then does not invoke the original tool, answers 422 with the alternative, and writes
-- the decision with outcome 'steered' (its agp.tool.invoke audit row has the same outcome, which
-- the table's trigger already requires) and the alternative tool it named.
--
-- Expand only: the outcome check gains one value and the table one nullable column. Every row
-- valid under 0018 stays valid (no row is steered, and none has an alternative). The constraint
-- name is the one 0018 gave it; DROP has no IF EXISTS, so a different name fails this migration
-- instead of leaving two checks. A governance migration alters the shared table because
-- shared migrations run first, and the gateway's decision rows already join the governance
-- registry (decisionlog's reads).
ALTER TABLE policy_decisions DROP CONSTRAINT policy_decisions_outcome;
ALTER TABLE policy_decisions ADD CONSTRAINT policy_decisions_outcome
    CHECK (outcome IN ('allowed', 'denied', 'failed', 'flagged', 'steered'));
ALTER TABLE policy_decisions ADD COLUMN alternative_tool text;
-- A steered row names its alternative, and only a steered row has one: a capability name of
-- the tool registry's grammar (0002 tools_name_format).
ALTER TABLE policy_decisions ADD CONSTRAINT policy_decisions_alternative_tool CHECK (
    (outcome = 'steered') = (alternative_tool IS NOT NULL)
    AND (alternative_tool IS NULL OR (char_length(alternative_tool) <= 128
         AND alternative_tool ~ '^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$'))
);
