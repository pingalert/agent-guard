-- Reverses 0042_agent_run_taint_lost. Kept for parity only: module migrations are repaired forward, and
-- docs/runbooks/failed-migration.md allows a down only on an empty local or CI database. PostgreSQL cannot
-- drop an enum value, so agp_run_state keeps 'taint_lost'; the restored CHECK refuses any row in it.
CREATE OR REPLACE FUNCTION public.agent_run_leases_expired(max_rows integer) RETURNS TABLE (tenant_id uuid, agent_run_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT r.tenant_id, r.id FROM public.agent_runs r
    WHERE r.state = 'running' AND NOT r.attached AND r.lease_expires_at < now()
    ORDER BY r.lease_expires_at, r.id
    LIMIT least(greatest(max_rows, 0), 1000)
$$;
REVOKE ALL ON FUNCTION public.agent_run_leases_expired(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.agent_run_leases_expired(integer) TO tenancy_app;
DROP INDEX IF EXISTS agent_runs_lease_expiry;
CREATE INDEX agent_runs_lease_expiry ON agent_runs (lease_expires_at) WHERE state = 'running' AND NOT attached;
ALTER TABLE agent_runs DROP CONSTRAINT IF EXISTS agent_runs_ended;
ALTER TABLE agent_runs ADD CONSTRAINT agent_runs_ended CHECK ((state = 'running') = (ended_at IS NULL) AND (ended_at IS NULL OR ended_at >= started_at));
