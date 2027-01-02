-- Reverses 0054_role_mapping_changes. Kept for parity only: module migrations are repaired forward, and
-- docs/runbooks/failed-migration.md allows a down only on an empty local or CI database (the kind CHECK below
-- refuses to come back while a role_mapping change request exists).
DROP TRIGGER IF EXISTS role_mappings_change_guard ON role_mappings;
DROP FUNCTION IF EXISTS agp_role_mapping_change_guard();
ALTER TABLE sod_change_requests DROP CONSTRAINT sod_change_requests_kind;
ALTER TABLE sod_change_requests ADD CONSTRAINT sod_change_requests_kind CHECK (kind IN ('policy_change', 'benchmark_change',
    'qualification_issue', 'qualification_override', 'break_glass', 'entitlement_prod', 'kill_recovery', 'audit_admin',
    'tool_classification', 'trusted_issuer', 'tool_attributes', 'sod_matrix'));
