-- AR-067d (AH-0116), governance 0037: durable supervision of agent runs by lease and reclaim (D7,
-- R633). A run the control API supervises carries a lease on its row: supervisor_id (one control-api
-- runtime Manager, by a UUIDv7 unique to its process), lease_epoch (a fencing number every claim
-- increments) and lease_expires_at (on the database's clock). The supervisor renews the lease every
-- end-watch tick, comparing its epoch; any replica's sweeper claims a run whose lease expired (a new
-- epoch, so the old supervisor's next renewal fails) and ends it. internal/exec/runtime/lease.go and
-- reclaim.go hold the rules.
--
-- Adoption deadline: a new running run that is not attached starts unclaimed with lease_expires_at
-- two minutes after its insert, so a run whose hand-off was lost (its process exited while it was
-- queued) is reclaimed as well. The insert trigger sets the three columns on every insert, whatever
-- the inserter names, so no inserter can plant a supervisor or an epoch.
--
-- Attached runs (0018) are executed by the caller's own process: they never carry a lease and are
-- never claimed or reclaimed (agent_runs_lease). Rows that exist before this migration keep NULL
-- leases and are never reclaimed.
--
-- The sweeper's list is install-wide, so it comes from a narrow SECURITY DEFINER function that
-- returns tenant and run ids only (like kill.tenant_ids, shared 0008). It lists rows only when the
-- migration owner bypasses row-level security (superuser or BYPASSRLS, as shared 0007, 0008, 0013
-- and 0021 assume); any other owner gets a WARNING here. Every claim, renewal and end runs as
-- tenancy_app in a tenant-bound transaction under RLS.
--
-- Expand only: three columns (NULL, a constant default, NULL), one CHECK, one insert trigger, one
-- partial index, one function. tenancy_app gains UPDATE on the three lease columns only.
ALTER TABLE agent_runs ADD COLUMN supervisor_id uuid;
ALTER TABLE agent_runs ADD COLUMN lease_epoch bigint NOT NULL DEFAULT 0;
ALTER TABLE agent_runs ADD COLUMN lease_expires_at timestamptz;
ALTER TABLE agent_runs ADD CONSTRAINT agent_runs_lease CHECK (lease_epoch >= 0
    AND (supervisor_id IS NULL OR lease_expires_at IS NOT NULL)
    AND (NOT attached OR (supervisor_id IS NULL AND lease_expires_at IS NULL AND lease_epoch = 0)));

CREATE FUNCTION agent_runs_lease_on_insert() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    NEW.supervisor_id := NULL;
    NEW.lease_epoch := 0;
    IF NEW.attached OR NEW.state <> 'running' THEN
        NEW.lease_expires_at := NULL;
    ELSE
        NEW.lease_expires_at := now() + interval '2 minutes';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER agent_runs_lease_on_insert BEFORE INSERT ON agent_runs
    FOR EACH ROW EXECUTE FUNCTION agent_runs_lease_on_insert();

CREATE INDEX agent_runs_lease_expiry ON agent_runs (lease_expires_at) WHERE state = 'running' AND NOT attached;

CREATE FUNCTION public.agent_run_leases_expired(max_rows integer) RETURNS TABLE (tenant_id uuid, agent_run_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT r.tenant_id, r.id FROM public.agent_runs r
    WHERE r.state = 'running' AND NOT r.attached AND r.lease_expires_at < now()
    ORDER BY r.lease_expires_at, r.id
    LIMIT least(greatest(max_rows, 0), 1000)
$$;

DO $$
BEGIN
    IF NOT (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user) THEN
        RAISE WARNING 'agent_run_leases_expired lists no run: the migration role does not bypass row-level security';
    END IF;
END
$$;

REVOKE ALL ON FUNCTION agent_runs_lease_on_insert() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.agent_run_leases_expired(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.agent_run_leases_expired(integer) TO tenancy_app;
GRANT UPDATE (supervisor_id, lease_epoch, lease_expires_at) ON agent_runs TO tenancy_app;
