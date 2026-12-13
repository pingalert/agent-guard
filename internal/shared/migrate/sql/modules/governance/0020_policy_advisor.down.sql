-- Reverses 0020_policy_advisor: drops the advisor's proposals, its run record and the guard.
-- Destructive (every tenant's proposals, with who dismissed or converted them, are lost); the
-- migrate runner never runs module downs on rollout rollback (forward repair instead).
DROP TABLE IF EXISTS policy_advisor_runs;
DROP TABLE IF EXISTS policy_advisor_proposals;
DROP FUNCTION IF EXISTS agp_policy_advisor_proposal_guard();
