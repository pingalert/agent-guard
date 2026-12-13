-- AR-072d (AH-0139), governance 0042: a run whose run taint was lost is shown as run state taint_lost and
-- resumed only by a person. The runtime that supervises a run marks it taint_lost when the run's taint key
-- is missing or another tenant's at a renewal (internal/exec/runtime/taintwatch.go);
-- POST /v1/agents/{id}/runs/{run}/taint-resume moves it back to running with a declared taint
-- (internal/modules/governance/agent/taintresume.go), or a person ends it cancelled or failed.
-- taint_lost is not terminal: the run has no ended_at, keeps its supervision lease (0037) and is
-- reclaimed like a running run when its supervisor is gone.
--
-- ALTER TYPE ... ADD VALUE runs inside the migration's transaction (PostgreSQL 12 and later), but the new
-- value cannot be used before that transaction commits. Nothing below names it: the CHECK names the three
-- terminal states, and the index and the expired list read ended_at, which the CHECK ties to them.
--
-- Expand only: one enum value, one CHECK replaced (one scan of agent_runs under ACCESS EXCLUSIVE, as 0037
-- and 0040 took), one partial index rebuilt, one function body replaced with the same signature. No grant
-- changes: tenancy_app already updates state and ended_at (0001).
ALTER TYPE agp_run_state ADD VALUE IF NOT EXISTS 'taint_lost';

ALTER TABLE agent_runs DROP CONSTRAINT agent_runs_ended;
ALTER TABLE agent_runs ADD CONSTRAINT agent_runs_ended CHECK ((state NOT IN ('succeeded', 'failed', 'cancelled')) = (ended_at IS NULL)
    AND (ended_at IS NULL OR ended_at >= started_at));

DROP INDEX agent_runs_lease_expiry;
CREATE INDEX agent_runs_lease_expiry ON agent_runs (lease_expires_at) WHERE ended_at IS NULL AND NOT attached;

CREATE OR REPLACE FUNCTION public.agent_run_leases_expired(max_rows integer) RETURNS TABLE (tenant_id uuid, agent_run_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT r.tenant_id, r.id FROM public.agent_runs r
    WHERE r.ended_at IS NULL AND NOT r.attached AND r.lease_expires_at < now()
    ORDER BY r.lease_expires_at, r.id
    LIMIT least(greatest(max_rows, 0), 1000)
$$;

REVOKE ALL ON FUNCTION public.agent_run_leases_expired(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.agent_run_leases_expired(integer) TO tenancy_app;
