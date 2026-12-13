-- S8 (trajectory history as a policy input, R347), shared migration 19: the decision log
-- (policy_decisions, 0018) records the taint labels of each decision, so the Tool Gateway can
-- give a policy the last actions of the calling agent's run, {seq, tool, outcome, taint_labels,
-- at}, from its own log and never from the request (internal/shared/policy/history.go,
-- decisionlog.RunHistory).
--
-- taint_labels is the taint set the gateway read from the call's envelope (labels["taint"],
-- internal/shared/taint) when it wrote the row: sorted, deduplicated taint labels, at most 32
-- (the envelope's own label bound), or the single label taint-invalid when the envelope's taint
-- did not parse. It is a fact of the decision like the capability: the gateway records it, the
-- policy input reads it back.
--
-- A shared migration, not a governance one, because policy_decisions is a shared table and this
-- change touches nothing of a module (governance 0021 altered it from the module only to join
-- the registry's vocabulary).
--
-- Expand only: one column with a constant default (no table rewrite on PostgreSQL 11 and later,
-- and no UPDATE, so the append-only triggers are not involved) and its check. Every existing
-- row has no taint, which is what it recorded.
ALTER TABLE policy_decisions ADD COLUMN taint_labels text[] NOT NULL DEFAULT '{}';
-- At most 32 labels, none NULL or empty, each a taint label (taint.ParseLabel's grammar). The
-- labels are checked through their comma-joined text, which a label cannot contain.
ALTER TABLE policy_decisions ADD CONSTRAINT policy_decisions_taint_labels CHECK (
    cardinality(taint_labels) <= 32
    AND array_position(taint_labels, NULL) IS NULL
    AND array_position(taint_labels, '') IS NULL
    AND array_to_string(taint_labels, ',') ~ '^([a-z][a-z0-9-]{0,31}(,[a-z][a-z0-9-]{0,31})*)?$'
);
