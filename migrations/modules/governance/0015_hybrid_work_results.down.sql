-- Reverses 0015_hybrid_work_results: drops the work results and run outcomes. Destructive for
-- recorded results (placed runs already finished keep their dataeval state and scores); the
-- migrate runner never runs module downs on rollout rollback (forward repair instead).
DROP TABLE IF EXISTS hybrid_run_outcomes;
DROP TABLE IF EXISTS hybrid_work_results;
DROP FUNCTION IF EXISTS hybrid_results_guard();
