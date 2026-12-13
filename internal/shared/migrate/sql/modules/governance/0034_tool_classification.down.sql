-- Reverses 0034_tool_classification. Kept for parity only: module migrations are repaired forward, and
-- docs/runbooks/failed-migration.md allows a down only on an empty local or CI database.
GRANT UPDATE (description) ON tools TO tenancy_app;
DROP TRIGGER IF EXISTS tool_versions_classification_guard ON tool_versions;
DROP TABLE IF EXISTS tool_version_classifications;
DROP FUNCTION IF EXISTS agp_tool_version_classification_approval_guard();
DROP FUNCTION IF EXISTS agp_tool_version_classification_guard();
ALTER TABLE sod_change_requests DROP CONSTRAINT sod_change_requests_kind;
ALTER TABLE sod_change_requests ADD CONSTRAINT sod_change_requests_kind CHECK (kind IN ('policy_change', 'benchmark_change',
    'qualification_issue', 'qualification_override', 'break_glass', 'entitlement_prod', 'kill_recovery', 'audit_admin'));
ALTER TABLE tool_versions DROP CONSTRAINT tool_versions_classification;
ALTER TABLE tool_versions DROP CONSTRAINT tool_versions_description_bounds;
ALTER TABLE tool_versions DROP COLUMN classified_by;
ALTER TABLE tool_versions DROP COLUMN classification;
ALTER TABLE tool_versions DROP COLUMN description;
