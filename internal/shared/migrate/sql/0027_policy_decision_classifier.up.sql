-- 0027_policy_decision_classifier (AR-022b, R1017): the decision log (policy_decisions, shared 0018) records which
-- guardrail scored the call's untrusted text and the highest score it gave. classifier is '<id>@<version>'
-- (internal/shared/guardrail Identity; the model gateway's chat classifier is 'modelgw:<model>@injection-classify.v1');
-- classifier_score is its highest injection or jailbreak score over the call's untrusted segments, 0 to 100. The Tool
-- Gateway writes both with every decision row of a call from the moment its untrusted text was inspected
-- (decisionlog.InsertSignedTx); a row decided earlier, or a call with no guardrail or no untrusted text, has both
-- NULL, and a guardrail that answered with no usable score leaves classifier_score NULL. Neither is covered by the
-- row's verdict signature.
--
-- A shared migration, not a governance one, because policy_decisions is a shared table and this change touches
-- nothing of a module.
--
-- Expand only: two nullable columns with no default (no table rewrite, no UPDATE, so the append-only triggers are not
-- involved) and their checks, added NOT VALID so this transaction does not scan policy_decisions under ALTER TABLE's
-- ACCESS EXCLUSIVE lock. Every pre-existing row has both columns NULL, so none can violate them; they bind every new
-- row at once. No VALIDATE migration is taken.
ALTER TABLE policy_decisions ADD COLUMN classifier text;
ALTER TABLE policy_decisions ADD COLUMN classifier_score smallint;
ALTER TABLE policy_decisions ADD CONSTRAINT policy_decisions_classifier CHECK (
    classifier IS NULL OR classifier ~ '^[a-z][a-z0-9._:-]{0,95}@[a-z0-9][a-z0-9._-]{0,63}$'
) NOT VALID;
ALTER TABLE policy_decisions ADD CONSTRAINT policy_decisions_classifier_score CHECK (
    classifier_score IS NULL OR (classifier IS NOT NULL AND classifier_score BETWEEN 0 AND 100)
) NOT VALID;
