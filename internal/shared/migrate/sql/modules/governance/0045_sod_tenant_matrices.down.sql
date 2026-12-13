-- Reverses 0045_sod_tenant_matrices. Kept for parity only: module migrations are repaired forward, and
-- docs/runbooks/failed-migration.md allows a down only on an empty local or CI database.
DROP TRIGGER IF EXISTS sod_change_request_approvals_guard ON sod_change_request_approvals;
DROP TABLE IF EXISTS sod_change_request_approvals;
DROP FUNCTION IF EXISTS agp_sod_change_request_approval_guard();
DROP TRIGGER IF EXISTS sod_tenant_matrices_guard ON sod_tenant_matrices;
DROP TABLE IF EXISTS sod_tenant_matrices;
DROP FUNCTION IF EXISTS agp_sod_tenant_matrix_guard();
ALTER TABLE sod_change_requests DROP CONSTRAINT sod_change_requests_kind;
ALTER TABLE sod_change_requests ADD CONSTRAINT sod_change_requests_kind CHECK (kind IN ('policy_change', 'benchmark_change',
    'qualification_issue', 'qualification_override', 'break_glass', 'entitlement_prod', 'kill_recovery', 'audit_admin',
    'tool_classification', 'trusted_issuer', 'tool_attributes'));
