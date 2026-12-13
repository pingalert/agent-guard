-- Reverses 0043_tool_version_attributes. Kept for parity only: module migrations are repaired forward, and
-- docs/runbooks/failed-migration.md allows a down only on an empty local or CI database.
DROP TRIGGER IF EXISTS tool_version_attributes_guard ON tool_version_attributes;
DROP TABLE IF EXISTS tool_version_attributes;
DROP FUNCTION IF EXISTS agp_tool_version_attributes_guard();
ALTER TABLE sod_change_requests DROP CONSTRAINT sod_change_requests_kind;
ALTER TABLE sod_change_requests ADD CONSTRAINT sod_change_requests_kind CHECK (kind IN ('policy_change', 'benchmark_change',
    'qualification_issue', 'qualification_override', 'break_glass', 'entitlement_prod', 'kill_recovery', 'audit_admin',
    'tool_classification', 'trusted_issuer'));
