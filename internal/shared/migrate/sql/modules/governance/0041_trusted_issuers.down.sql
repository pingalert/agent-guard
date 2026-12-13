-- Reverses 0041_trusted_issuers. Kept for parity only: module migrations are repaired forward, and
-- docs/runbooks/failed-migration.md allows a down only on an empty local or CI database.
DROP FUNCTION IF EXISTS agp_trusted_issuer_pair_taken(text, text, text);
DROP FUNCTION IF EXISTS agp_trusted_issuer_directory();
DROP TABLE IF EXISTS trusted_issuers;
DROP FUNCTION IF EXISTS agp_trusted_issuer_guard();
ALTER TABLE sod_change_requests DROP CONSTRAINT sod_change_requests_kind;
ALTER TABLE sod_change_requests ADD CONSTRAINT sod_change_requests_kind CHECK (kind IN ('policy_change', 'benchmark_change',
    'qualification_issue', 'qualification_override', 'break_glass', 'entitlement_prod', 'kill_recovery', 'audit_admin',
    'tool_classification'));
