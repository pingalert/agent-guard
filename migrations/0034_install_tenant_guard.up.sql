-- Shared 0034: tenancy.holds_other_tenant(exclude), the install-tenant boot check of a self-hosted install
-- (cmd/control-api ensureInstallTenant). It answers one question for the application role, which row security
-- otherwise keeps from seeing other tenants: does the database hold a tenant, a kill record or an audit event of
-- any tenant other than exclude? A tenant that signed in by its token's tenant_id claim has audit events (every
-- sign-in writes one) but may have no tenants row, so tenants alone does not answer it.
--
-- Boolean only: no id, count or row leaves the function. A null exclude answers true (refuse, never create).
-- SECURITY DEFINER with a pinned search_path and qualified names. Its owner must bypass row security, as the owner
-- of kill.tenant_ids() (shared 0008) does; an owner that does not would see no rows and answer false, so the
-- function refuses with insufficient_privilege (42501) instead. Each table is read through its tenant_id index in
-- two ranges around exclude, so the answer costs two index probes per table whatever the table size.
--
-- Expand only: a new schema and one function. Backfill: none. Locks: none on existing tables.
CREATE SCHEMA tenancy;
REVOKE ALL ON SCHEMA tenancy FROM PUBLIC;
GRANT USAGE ON SCHEMA tenancy TO tenancy_app;
CREATE FUNCTION tenancy.holds_other_tenant(exclude uuid) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname = current_user AND (r.rolsuper OR r.rolbypassrls)) THEN
        RAISE EXCEPTION 'tenancy.holds_other_tenant: its owner does not bypass row security' USING ERRCODE = '42501';
    END IF;
    RETURN exclude IS NULL
        OR EXISTS (SELECT 1 FROM public.tenants t WHERE t.id < exclude)
        OR EXISTS (SELECT 1 FROM public.tenants t WHERE t.id > exclude)
        OR EXISTS (SELECT 1 FROM public.kill_records k WHERE k.tenant_id < exclude)
        OR EXISTS (SELECT 1 FROM public.kill_records k WHERE k.tenant_id > exclude)
        OR EXISTS (SELECT 1 FROM public.audit_events a WHERE a.tenant_id < exclude)
        OR EXISTS (SELECT 1 FROM public.audit_events a WHERE a.tenant_id > exclude);
END
$$;
REVOKE ALL ON FUNCTION tenancy.holds_other_tenant(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tenancy.holds_other_tenant(uuid) TO tenancy_app;
