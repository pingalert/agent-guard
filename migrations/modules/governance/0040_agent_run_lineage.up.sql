-- AR-029a (AH-0121), governance 0040: run lineage. A run started as the child of another run of its
-- tenant (POST /v1/agents/{id}/runs with parent_run_id) records its parent, the root of its tree and,
-- when the parent belongs to another agent, the PeerCall (governance 0007) that let the parent's agent
-- call this one. GET /v1/agent-runs/{root}/tree reads a whole tree by root_run_id through one index.
-- internal/modules/governance/agent/lineage.go holds the rules the API checks before the insert.
--
-- The insert trigger owns root_run_id and hop_token_id, whatever the inserter names: root_run_id is
-- the parent's root, or the parent itself when it is a root; hop_token_id stays NULL until per-task
-- hop tokens exist (AR-037 replaces this function). The trigger also refuses a parent or a PeerCall
-- that is not a row of the inserted run's own tenant, read as the invoker (so under its RLS). A root
-- run has NULL lineage, and so has every row from before this migration.
--
-- The columns are written once, at insert: tenancy_app may update only state, ended_at (0001) and
-- the lease columns (0037), so no grant is added and none is needed. There is no foreign key: the API
-- reads the parent FOR KEY SHARE (the lock a foreign key's check would take) before the run-start
-- guards, which orders a child's start and its parent's end (both end paths lock the run FOR UPDATE)
-- and answers a refusal as 412, and this trigger refuses another tenant's parent. That lock does not
-- block the lease renewal, a plain update of non-key columns. 0037's insert trigger owns the lease
-- columns; this one never touches them.
--
-- Expand only: four nullable columns, one CHECK, one insert trigger and one partial index.
-- The CHECK's scan (ACCESS EXCLUSIVE) and the index build (SHARE) each take one pass over agent_runs,
-- one row per run, as 0037 did. The migrate runner runs a file in one transaction, so CONCURRENTLY is
-- unavailable. Accepted for this table's size.
ALTER TABLE agent_runs ADD COLUMN parent_run_id uuid;
ALTER TABLE agent_runs ADD COLUMN root_run_id uuid;
ALTER TABLE agent_runs ADD COLUMN peer_call_id uuid;
ALTER TABLE agent_runs ADD COLUMN hop_token_id uuid;
ALTER TABLE agent_runs ADD CONSTRAINT agent_runs_lineage CHECK ((parent_run_id IS NULL) = (root_run_id IS NULL)
    AND (peer_call_id IS NULL OR parent_run_id IS NOT NULL)
    AND (hop_token_id IS NULL OR peer_call_id IS NOT NULL));

CREATE FUNCTION agent_runs_lineage_on_insert() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
DECLARE
    parent_root uuid;
BEGIN
    NEW.hop_token_id := NULL;
    IF NEW.parent_run_id IS NULL THEN
        NEW.root_run_id := NULL;
        RETURN NEW;
    END IF;
    SELECT coalesce(p.root_run_id, p.id) INTO parent_root FROM public.agent_runs p
        WHERE p.id = NEW.parent_run_id AND p.tenant_id = NEW.tenant_id;
    IF parent_root IS NULL THEN
        RAISE EXCEPTION 'invalid agent run parent' USING ERRCODE = '23514';
    END IF;
    NEW.root_run_id := parent_root;
    IF NEW.peer_call_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM public.a2a_peer_calls c
            WHERE c.id = NEW.peer_call_id AND c.tenant_id = NEW.tenant_id) THEN
        RAISE EXCEPTION 'invalid agent run peer call' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER agent_runs_lineage_on_insert BEFORE INSERT ON agent_runs
    FOR EACH ROW EXECUTE FUNCTION agent_runs_lineage_on_insert();

CREATE INDEX agent_runs_root ON agent_runs (tenant_id, root_run_id, started_at, id) WHERE root_run_id IS NOT NULL;

REVOKE ALL ON FUNCTION agent_runs_lineage_on_insert() FROM PUBLIC;
