-- AH-0194 (G-H05, R1360 O-1), governance 0051: the tenant list of the scheduled shadow-discovery job (cmd/shadow-sync,
-- CronJob platform-shadow-sync). The job runs every sync under tenancy (tenancy_app, FORCE RLS), so it cannot list
-- tenants itself; shadow_connector_tenants() returns the ids, and nothing else, of the active tenants that have at
-- least one enabled, live (not deleted) shadow connector (governance 0050), in id order. A suspended, offboarding or
-- offboarded tenant starts no new discovery (tenants.state, shared 0006; as governance 0041's active-only directory).
--
-- SECURITY DEFINER with a pinned search_path, as kill.tenant_ids() (shared 0008). With row_security off it fails,
-- instead of listing nothing, when the migration owner does not bypass row-level security (a WARNING here), as shared
-- 0023's audit_siem_exports_claimable.
--
-- Who may call it: only role shadow_sync_app, a NOLOGIN role with no other right (no table, no other function). The
-- job's login is a member of tenancy_app (the sync's own grants, under RLS) and of shadow_sync_app; control-api's
-- login is a member of tenancy_app alone and cannot call it (docs/operator/shadow-inventory.md). EXECUTE is revoked
-- from PUBLIC. Roles are cluster-global: create it only if absent, then pin its attributes either way.
--
-- Expand only: one role, one function. No table or row changes.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'shadow_sync_app') THEN
        CREATE ROLE shadow_sync_app NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;
END;
$$;
ALTER ROLE shadow_sync_app NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;

CREATE FUNCTION public.shadow_connector_tenants() RETURNS SETOF uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog SET row_security = off AS $$
    SELECT DISTINCT c.tenant_id FROM public.shadow_connectors c
      JOIN public.tenants t ON t.id = c.tenant_id AND t.state = 'active'
     WHERE c.enabled AND c.deleted_at IS NULL ORDER BY 1
$$;

DO $$
BEGIN
    IF NOT (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user) THEN
        RAISE WARNING 'shadow_connector_tenants fails (row_security off): the migration role does not bypass row-level security';
    END IF;
END
$$;

REVOKE ALL ON FUNCTION public.shadow_connector_tenants() FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO shadow_sync_app;
GRANT EXECUTE ON FUNCTION public.shadow_connector_tenants() TO shadow_sync_app;
