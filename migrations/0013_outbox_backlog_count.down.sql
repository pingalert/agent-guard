-- 0013_outbox_backlog_count down: drop the count function and the metrics role.
DROP FUNCTION IF EXISTS public.platform_outbox_backlog_count();
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'platform_metrics') THEN
        REVOKE platform_metrics FROM tenancy_app;
    END IF;
END;
$$;
DROP ROLE IF EXISTS platform_metrics;
