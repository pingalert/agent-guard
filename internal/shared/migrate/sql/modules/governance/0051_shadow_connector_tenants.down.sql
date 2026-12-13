-- Reverses 0051_shadow_connector_tenants (drops the scheduled job's tenant list and its role).
-- Kept for parity only: module migrations are repaired forward, and docs/runbooks/failed-migration.md allows
-- a down only on an empty local or CI database.
DROP FUNCTION IF EXISTS public.shadow_connector_tenants();
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'shadow_sync_app') THEN
        REVOKE USAGE ON SCHEMA public FROM shadow_sync_app;
    END IF;
END;
$$;
DROP ROLE IF EXISTS shadow_sync_app;
