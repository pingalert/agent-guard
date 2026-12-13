-- 0014_sandbox_audit_writer (P2-M01-S02-T03 NT3; R135 C3 and I12, refining R134).
-- The sandbox controller writes one P0 audit row per grade service call and nothing else. Its
-- login user is a member of this NOLOGIN role only, never tenancy_app:
--   * USAGE on schema public;
--   * SELECT and INSERT on audit_events only. SELECT is needed because audit.AuditWriter.AppendTx
--     reads the tenant's chain head (SELECT event_hash ... ORDER BY sequence DESC); row-level
--     security still limits both to the bound app.tenant_id. The insert trigger
--     (audit_crypto.validate_audit_insert) is SECURITY DEFINER, so no function grant is needed.
-- No other table, sequence, schema or function is granted (TestSandboxAuditRoleLeastPrivilege).
-- Roles are cluster-global: create it only if absent, then pin its attributes either way.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'sandbox_audit_app') THEN
        CREATE ROLE sandbox_audit_app NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;
END;
$$;
ALTER ROLE sandbox_audit_app NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
GRANT USAGE ON SCHEMA public TO sandbox_audit_app;
GRANT SELECT, INSERT ON audit_events TO sandbox_audit_app;
