-- 0024_audit_archive_role down: drop the archive role's insert policies (they depend on the role), revoke its
-- grants and drop the role. No data is touched.
DROP POLICY IF EXISTS outbox_events_archive_app_insert ON outbox_events;
DROP POLICY IF EXISTS audit_events_archive_app_insert ON audit_events;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'audit_archive_app') THEN
        REVOKE INSERT ON outbox_events FROM audit_archive_app;
        REVOKE SELECT (id, legal_hold) ON tenants FROM audit_archive_app;
        REVOKE DELETE ON agent_trail_events FROM audit_archive_app;
        REVOKE SELECT (tenant_id, occurred_at) ON agent_trail_events FROM audit_archive_app;
        REVOKE SELECT, INSERT ON audit_archive_segments FROM audit_archive_app;
        REVOKE SELECT, INSERT ON audit_events FROM audit_archive_app;
        REVOKE EXECUTE ON FUNCTION kill.tenant_ids() FROM audit_archive_app;
        REVOKE USAGE ON SCHEMA kill FROM audit_archive_app;
        REVOKE USAGE ON SCHEMA public FROM audit_archive_app;
    END IF;
END;
$$;
DROP ROLE IF EXISTS audit_archive_app;
