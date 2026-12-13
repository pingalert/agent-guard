-- Reverses 0032_sod_change_approver. Kept for parity only: module migrations are repaired forward, and
-- docs/runbooks/failed-migration.md allows a down only on an empty local or CI database.
DROP TRIGGER IF EXISTS sod_change_requests_checker_role_guard ON sod_change_requests;
DROP FUNCTION IF EXISTS agp_sod_change_request_checker_role();
ALTER TABLE sod_change_requests DROP CONSTRAINT sod_change_requests_checker_role;
ALTER TABLE sod_change_requests ADD CONSTRAINT sod_change_requests_checker_role
    CHECK (checker_role IS NULL OR checker_role IN ('auditor', 'adjudicator', 'security-lead'));
