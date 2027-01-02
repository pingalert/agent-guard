-- Reverses 0055_hitl_approval_approvers. Kept for parity only: module migrations are repaired forward, and
-- docs/runbooks/failed-migration.md allows a down only on an empty local or CI database.
DROP TABLE IF EXISTS hitl_approval_approvers;
DROP FUNCTION IF EXISTS agp_hitl_approval_approver_guard();
