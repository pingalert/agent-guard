-- Reverses 0018_policy_decisions: drops the decision log (the audit rows it points at, their
-- hash chain and the agent trail links are kept). Destructive for the decision log only: the
-- stage, every reason, the risk score and band, and the delegation, approval and kill of past
-- gateway decisions are lost, and the run timeline shows no risk score on tool events.
DROP TABLE IF EXISTS policy_decisions;
DROP FUNCTION IF EXISTS audit_archive.validate_policy_decision();
