-- Reverses 0033_principal_deprovision_cascades. Kept for parity only: module migrations are repaired forward,
-- and docs/runbooks/failed-migration.md allows a down only on an empty local or CI database.
DROP INDEX IF EXISTS hitl_approval_requests_requester;
DROP TABLE IF EXISTS principal_deprovision_cascades;
DROP FUNCTION IF EXISTS principal_deprovision_cascades_guard();
