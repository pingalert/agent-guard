-- 0014_sandbox_audit_writer down: revoke the sandbox audit grants and drop the role.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'sandbox_audit_app') THEN
        REVOKE SELECT, INSERT ON audit_events FROM sandbox_audit_app;
        REVOKE USAGE ON SCHEMA public FROM sandbox_audit_app;
    END IF;
END;
$$;
DROP ROLE IF EXISTS sandbox_audit_app;
