-- 0013_outbox_backlog_count (CX-M03-S02-T02, R79(b)(2), R80(f)).
-- The status page needs the install-wide outbox backlog without a BYPASSRLS login role.
-- platform_outbox_backlog_count() returns ONE integer: no row, tenant or payload leaves it.
-- outbox_events has FORCE row-level security, so the count is install-wide only when the
-- function owner (the migration owner) is a superuser or has BYPASSRLS (same assumption as
-- the 0007_audit_archive SECURITY DEFINER triggers); the control API probes the owner at boot
-- and publishes no gauge otherwise.
CREATE FUNCTION public.platform_outbox_backlog_count() RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT count(*) FROM public.outbox_events WHERE published_at IS NULL AND NOT poisoned
$$;
REVOKE ALL ON FUNCTION public.platform_outbox_backlog_count() FROM PUBLIC;

-- Roles are cluster-global: create the NOLOGIN metrics role only if it does not exist.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'platform_metrics') THEN
        CREATE ROLE platform_metrics NOLOGIN;
    END IF;
END;
$$;
GRANT EXECUTE ON FUNCTION public.platform_outbox_backlog_count() TO platform_metrics;
GRANT platform_metrics TO tenancy_app;
