-- AR-067c (AH-0087), governance 0031: the durable record of the runtime events of agent runs. The
-- runtime Manager (internal/exec/runtime) appends one row per event its adapter emits while it
-- supervises a run, in the run's tenant, before it persists the run's terminal state. The run
-- timeline (GET /v1/agent-runs/{run}/timeline) and Manager.Events after a restart or on another
-- replica read it back. The adapters' in-memory EventLog stays only their delivery buffer.
--
-- Tenancy: FORCE RLS on app.tenant_id like agent_runs (0001). The insert trigger also refuses a
-- row whose tenant is not the bound tenant or whose run is not a run of that tenant visible to
-- the inserting role under RLS. No foreign key to agent_runs: its key-share lock would queue an
-- event insert behind the run's End transaction, which holds the row lock while the adapter
-- stops the run.
--
-- Retention (controller ruling O1, provisional pending the user's confirmation): kept at least as
-- long as the run's audit rows (365 days, the audit_events class of
-- docs/compliance/audit-retention.md). Append-only: the application role has SELECT and INSERT;
-- UPDATE, DELETE and TRUNCATE are refused by trigger for every role. No sweep exists and none is
-- added here: a sweep, a different retention ruling or tenant data deletion (P6-M03-S02-T01)
-- arrives with its own forward migration (a sweep honours tenants.legal_hold). Tenant offboarding
-- deletes nothing.
--
-- Bounds: seq 1 to 10000, the runtime's replay cap (MaxRunEventSeq = MaxReplayEvents), so a replay
-- is always the whole record. data is an object of string values (strict jsonpath: arrays are
-- refused) of at most 32768 bytes as text, above the worst case of the runtime's data rule.
--
-- Expand only: a new table, two trigger functions and their triggers. Nothing existing changes.
CREATE TABLE agent_run_events (
    tenant_id uuid NOT NULL,
    agent_run_id uuid NOT NULL,
    seq integer NOT NULL,
    event_type text NOT NULL,
    data jsonb,
    data_withheld boolean NOT NULL DEFAULT false,
    occurred_at timestamptz NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT agent_run_events_pkey PRIMARY KEY (tenant_id, agent_run_id, seq),
    CONSTRAINT agent_run_events_seq CHECK (seq BETWEEN 1 AND 10000),
    CONSTRAINT agent_run_events_type CHECK (event_type IN ('run.started', 'run.output', 'run.awaiting_input', 'run.resumed',
        'run.succeeded', 'run.failed', 'run.cancelled')),
    CONSTRAINT agent_run_events_data CHECK (data IS NULL OR (jsonb_typeof(data) = 'object' AND octet_length(data::text) <= 32768
        AND NOT jsonb_path_exists(data, 'strict $.* ? (@.type() != "string")'))),
    CONSTRAINT agent_run_events_withheld CHECK (NOT data_withheld OR data IS NULL)
);

ALTER TABLE agent_run_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_run_events FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_run_events_tenant_isolation ON agent_run_events
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

-- The row's tenant is the bound tenant and its run is a run of that tenant (read as the invoker,
-- so under the invoker's RLS on agent_runs).
CREATE FUNCTION agent_run_events_validate() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM nullif(current_setting('app.tenant_id', true), '')::uuid
       OR NOT EXISTS (SELECT 1 FROM public.agent_runs r WHERE r.id = NEW.agent_run_id AND r.tenant_id = NEW.tenant_id) THEN
        RAISE EXCEPTION 'invalid agent run event' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER agent_run_events_validate BEFORE INSERT ON agent_run_events
    FOR EACH ROW EXECUTE FUNCTION agent_run_events_validate();

-- Append-only, like the audit rows (0003) and the cost ledger (0008).
CREATE FUNCTION agent_run_events_reject_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'agent run events are immutable' USING ERRCODE = '42501';
END;
$$;
CREATE TRIGGER agent_run_events_no_update_delete BEFORE UPDATE OR DELETE ON agent_run_events
    FOR EACH ROW EXECUTE FUNCTION agent_run_events_reject_mutation();
CREATE TRIGGER agent_run_events_no_truncate BEFORE TRUNCATE ON agent_run_events
    FOR EACH STATEMENT EXECUTE FUNCTION agent_run_events_reject_mutation();

REVOKE ALL ON agent_run_events FROM PUBLIC;
REVOKE ALL ON FUNCTION agent_run_events_validate() FROM PUBLIC;
REVOKE ALL ON FUNCTION agent_run_events_reject_mutation() FROM PUBLIC;
GRANT SELECT, INSERT ON agent_run_events TO tenancy_app;
