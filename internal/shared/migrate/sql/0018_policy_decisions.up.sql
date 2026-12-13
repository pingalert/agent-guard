-- D16-A (policy decision log), shared migration 18: one row per Tool Gateway decision, written
-- by the gateway in the same transaction as the decision's agp.tool.invoke audit row
-- (toolgw.PostgresRecorder.Record, decisionlog.InsertTx). The audit row keeps what it always
-- held (capability, the first reason, the first gate's policy label, digests) and its bytes and
-- hash chain are unchanged; audit payloads may not carry UUIDs (0003 audit_crypto.payload_safe),
-- so the facts a query needs live here as real columns: the deciding stage, every reason of the
-- deciding gate, the risk score and band, the agent, version, run and action ids, the
-- delegation that satisfied the delegation check, the approval that released a resumed call and
-- the kill that matched. agp.tool.execute rows (the completion of a live call) get no row here.
--
-- Trust of the ids is the trail link's (0017): agent_id is the authenticated agent principal;
-- agent_run_id and agent_version_id are caller-asserted envelope labels kept only when they are
-- UUIDv7; action_id is the envelope's. delegation_id, approval_id and kill_id come from the
-- gates (the grant row read under RLS, the verified approval token, the signed kill snapshot).
-- They reference rows of other modules' tables (delegations, hitl_approval_requests,
-- kill_records) and carry no foreign key: shared migrations run before the module migrations.
--
-- Retention: these rows are kept as long as the audit rows they point at (365 days, the
-- audit_events class of docs/compliance/audit-retention.md), not the 30 days of the agent trail
-- link. No retention sweep exists yet and none is added here: the table is append-only
-- (SELECT and INSERT only; UPDATE, DELETE and TRUNCATE are refused), and a sweep would arrive
-- with its own forward migration, deleting a decision row no earlier than its audit row.
--
-- Expand only: a new table, its indexes, one trigger function. Nothing existing changes.
CREATE TABLE policy_decisions (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    audit_event_id uuid NOT NULL REFERENCES audit_events (id),
    occurred_at timestamptz NOT NULL,
    outcome text NOT NULL,
    stage text NOT NULL,
    reason text NOT NULL,
    reasons text[] NOT NULL,
    capability text NOT NULL,
    tool_version integer,
    environment text NOT NULL,
    dry_run boolean NOT NULL,
    principal_type text NOT NULL,
    agent_id uuid,
    agent_version_id uuid,
    agent_run_id uuid,
    action_id uuid,
    risk_score smallint,
    risk_decision text,
    policy_bundle text NOT NULL,
    delegation_id uuid,
    approval_id uuid,
    kill_id uuid,
    request_id text NOT NULL,
    trace_id text,
    -- One decision row per audit row; also the index of the run timeline's join (below).
    CONSTRAINT policy_decisions_audit_event UNIQUE (audit_event_id),
    CONSTRAINT policy_decisions_outcome CHECK (outcome IN ('allowed', 'denied', 'failed', 'flagged')),
    CONSTRAINT policy_decisions_stage CHECK (stage ~ '^[a-z][a-z0-9_]{0,31}$'),
    CONSTRAINT policy_decisions_reason CHECK (reason ~ '^[a-z][a-z0-9_]{0,127}$'),
    CONSTRAINT policy_decisions_reasons CHECK (cardinality(reasons) BETWEEN 1 AND 32 AND array_position(reasons, NULL) IS NULL),
    CONSTRAINT policy_decisions_capability CHECK (length(capability) BETWEEN 1 AND 256),
    CONSTRAINT policy_decisions_tool_version CHECK (tool_version >= 1),
    CONSTRAINT policy_decisions_environment CHECK (length(environment) BETWEEN 1 AND 64),
    CONSTRAINT policy_decisions_principal_type CHECK (principal_type IN ('agent', 'user', 'service')),
    -- Only an agent caller has an agent, a version or a run (the trail link's rule).
    CONSTRAINT policy_decisions_agent CHECK (agent_id IS NOT NULL OR (agent_version_id IS NULL AND agent_run_id IS NULL)),
    CONSTRAINT policy_decisions_agent_principal CHECK (agent_id IS NULL OR principal_type = 'agent'),
    CONSTRAINT policy_decisions_risk_score CHECK (risk_score BETWEEN 0 AND 100),
    CONSTRAINT policy_decisions_risk_decision CHECK (risk_decision IN ('allow', 'step_up', 'approve', 'deny')),
    CONSTRAINT policy_decisions_risk CHECK (risk_score IS NULL OR risk_decision IS NOT NULL),
    CONSTRAINT policy_decisions_policy_bundle CHECK (length(policy_bundle) <= 256),
    CONSTRAINT policy_decisions_request_id CHECK (length(request_id) BETWEEN 1 AND 256),
    CONSTRAINT policy_decisions_trace_id CHECK (length(trace_id) BETWEEN 1 AND 256)
);

-- Indexes. Every one leads with tenant_id (the RLS predicate) and ends with the keyset of the
-- list, (occurred_at DESC, id DESC), so GET /v1/policy-decisions reads a page in index order
-- under any single filter, and a time range is a range scan. None is on a JSON key.
--
--   policy_decisions_time        the unfiltered list; every grouping of
--                                GET /v1/policy-decisions/summary (the summary aggregates the
--                                rows of one tenant in one time range, whatever it groups by:
--                                capability, reason, outcome, agent_id, stage, policy_bundle)
--   policy_decisions_capability  ?capability=    and a summary narrowed to one capability
--   policy_decisions_reason      ?reason=        and a summary narrowed to one reason
--   policy_decisions_outcome     ?outcome=       (the denials of a period; the rare failed
--                                and flagged rows without scanning the period)
--   policy_decisions_stage       ?stage=
--   policy_decisions_bundle      ?policy_bundle= (what one policy version decided)
--   policy_decisions_agent       ?agent_id=      and the per-agent reads of the advisor
--   policy_decisions_run         ?run_id=
--   policy_decisions_audit_event (the UNIQUE constraint above) the join of the run timeline
--                                from an audit row to its decision, and the foreign key
--
-- Combined filters use the most selective of these and filter the rest. The two id indexes are
-- partial: a user's or a service's call has no agent and no run.
CREATE INDEX policy_decisions_time ON policy_decisions (tenant_id, occurred_at DESC, id DESC);
CREATE INDEX policy_decisions_capability ON policy_decisions (tenant_id, capability, occurred_at DESC, id DESC);
CREATE INDEX policy_decisions_reason ON policy_decisions (tenant_id, reason, occurred_at DESC, id DESC);
CREATE INDEX policy_decisions_outcome ON policy_decisions (tenant_id, outcome, occurred_at DESC, id DESC);
CREATE INDEX policy_decisions_stage ON policy_decisions (tenant_id, stage, occurred_at DESC, id DESC);
CREATE INDEX policy_decisions_bundle ON policy_decisions (tenant_id, policy_bundle, occurred_at DESC, id DESC);
CREATE INDEX policy_decisions_agent ON policy_decisions (tenant_id, agent_id, occurred_at DESC, id DESC)
    WHERE agent_id IS NOT NULL;
CREATE INDEX policy_decisions_run ON policy_decisions (tenant_id, agent_run_id, occurred_at DESC, id DESC)
    WHERE agent_run_id IS NOT NULL;

ALTER TABLE policy_decisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_decisions FORCE ROW LEVEL SECURITY;
CREATE POLICY policy_decisions_tenant ON policy_decisions
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

-- A decision row must describe a gateway decision of the same tenant: its audit event is an
-- agp.tool.invoke row of that tenant with the same timestamp and the same outcome. So a row
-- can never claim another outcome than the hash-chained audit row records.
CREATE FUNCTION audit_archive.validate_policy_decision() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM nullif(current_setting('app.tenant_id', true), '')::uuid
       OR NOT EXISTS (SELECT 1 FROM public.audit_events e WHERE e.id = NEW.audit_event_id
                      AND e.tenant_id = NEW.tenant_id AND e.occurred_at = NEW.occurred_at
                      AND e.action = 'agp.tool.invoke' AND e.outcome = NEW.outcome) THEN
        RAISE EXCEPTION 'invalid policy decision' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION audit_archive.validate_policy_decision() FROM PUBLIC;
CREATE TRIGGER policy_decisions_validate BEFORE INSERT ON policy_decisions
    FOR EACH ROW EXECUTE FUNCTION audit_archive.validate_policy_decision();

-- Append-only, like the audit rows (0003 reject_audit_mutation).
CREATE TRIGGER policy_decisions_no_update_delete BEFORE UPDATE OR DELETE ON policy_decisions
    FOR EACH ROW EXECUTE FUNCTION reject_audit_mutation();
CREATE TRIGGER policy_decisions_no_truncate BEFORE TRUNCATE ON policy_decisions
    FOR EACH STATEMENT EXECUTE FUNCTION reject_audit_mutation();
REVOKE ALL ON policy_decisions FROM PUBLIC;
GRANT SELECT, INSERT ON policy_decisions TO tenancy_app;
