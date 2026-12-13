-- Reverses 0052_delegation_live_cap (drops the per-pair live-grant cap's trigger and function).
-- Kept for parity only: module migrations are repaired forward, and docs/runbooks/failed-migration.md allows
-- a down only on an empty local or CI database.
DROP TRIGGER IF EXISTS delegations_admit ON delegations;
DROP FUNCTION IF EXISTS agp_delegation_admit();
