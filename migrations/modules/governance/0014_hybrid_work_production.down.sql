-- Reverses 0014_hybrid_work_production: drops the production ledger and the work items'
-- descriptor and expires_at. Destructive for queued placed work (its descriptors are lost);
-- the migrate runner never runs module downs on rollout rollback (forward repair instead).
ALTER TABLE hybrid_work_items DROP CONSTRAINT IF EXISTS hybrid_work_items_descriptor;
ALTER TABLE hybrid_work_items DROP COLUMN IF EXISTS descriptor;
ALTER TABLE hybrid_work_items DROP COLUMN IF EXISTS expires_at;
DROP TABLE IF EXISTS hybrid_work_production;
DROP FUNCTION IF EXISTS hybrid_work_production_guard();
