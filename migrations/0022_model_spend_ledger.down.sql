-- Reverses shared migration 22 (AR-072b). It deletes every tenant's recorded model spend: run it only on an empty
-- local or CI database (docs/runbooks/failed-migration.md); everywhere else repair forward.
DROP TABLE IF EXISTS model_spend_ledger;
DROP TABLE IF EXISTS model_spend_balances;
DROP FUNCTION IF EXISTS public.model_spend_apply();
DROP FUNCTION IF EXISTS public.model_spend_ledger_reject_mutation();
