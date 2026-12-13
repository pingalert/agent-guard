-- P5-M03-S01-T04 (NT7) hybrid work results: governance 0015 pre-assigned by R135 I12 (after
-- NT4's 0014_hybrid_work_production). Expand-only.
--
-- hybrid_work_results holds the one accepted result of each leased work item, reported by the
-- data plane the item was leased to over the data-plane mTLS listener. The first accepted
-- result is final: a replay with the same request_hash returns the stored response, another
-- body is a conflict. scores is the item's payload-free score set (record ids, grader names,
-- decimal scores, booleans and rubric-keyed dimensions with number, boolean or enum values
-- only, R135 I11), kept so a dataeval write that failed after this commit can be re-applied by
-- the replay or the retention sweep (applied_at NULL until then, R80(c)).
--
-- hybrid_run_outcomes holds the single terminal decision of each placed evaluation run
-- (succeeded when every item completed, failed on the first failed item or a lapsed lease).
-- The primary key makes the decision, its audit row and its event happen exactly once;
-- applied_at records that dataeval's run has been finished accordingly.
CREATE TABLE hybrid_work_results (
    tenant_id uuid NOT NULL,
    item_id uuid NOT NULL,
    dataplane_id text NOT NULL,
    evaluation_run_id uuid NOT NULL,
    outcome text NOT NULL,
    failure_reason text,
    request_hash text NOT NULL,
    response jsonb NOT NULL,
    scores jsonb NOT NULL,
    applied_at timestamptz,
    received_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, item_id),
    CONSTRAINT hybrid_work_results_dataplane FOREIGN KEY (tenant_id, dataplane_id) REFERENCES hybrid_dataplanes (tenant_id, dataplane_id),
    CONSTRAINT hybrid_work_results_outcome CHECK (outcome IN ('completed', 'failed')),
    CONSTRAINT hybrid_work_results_reason CHECK ((outcome = 'failed') = (failure_reason IS NOT NULL) AND (failure_reason IS NULL OR failure_reason IN
        ('sandbox_unavailable', 'grader_error', 'case_unavailable', 'lease_expired_local', 'invalid_item'))),
    CONSTRAINT hybrid_work_results_hash CHECK (request_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT hybrid_work_results_response CHECK (jsonb_typeof(response) = 'object' AND pg_column_size(response) <= 4096),
    CONSTRAINT hybrid_work_results_scores CHECK (jsonb_typeof(scores) = 'array' AND pg_column_size(scores) <= 1048576),
    CONSTRAINT hybrid_work_results_applied CHECK (applied_at IS NULL OR applied_at >= received_at)
);

CREATE INDEX hybrid_work_results_run ON hybrid_work_results (tenant_id, evaluation_run_id);
CREATE INDEX hybrid_work_results_unapplied ON hybrid_work_results (tenant_id, dataplane_id) WHERE applied_at IS NULL;

CREATE TABLE hybrid_run_outcomes (
    tenant_id uuid NOT NULL,
    evaluation_run_id uuid NOT NULL,
    dataplane_id text NOT NULL,
    state text NOT NULL,
    reason text NOT NULL,
    decided_at timestamptz NOT NULL,
    applied_at timestamptz,
    PRIMARY KEY (tenant_id, evaluation_run_id),
    CONSTRAINT hybrid_run_outcomes_dataplane FOREIGN KEY (tenant_id, dataplane_id) REFERENCES hybrid_dataplanes (tenant_id, dataplane_id),
    CONSTRAINT hybrid_run_outcomes_state CHECK (state IN ('succeeded', 'failed')),
    CONSTRAINT hybrid_run_outcomes_reason CHECK ((state = 'succeeded' AND reason = 'all_completed')
        OR (state = 'failed' AND reason IN ('item_failed', 'lease_expired'))),
    CONSTRAINT hybrid_run_outcomes_applied CHECK (applied_at IS NULL OR applied_at >= decided_at)
);

CREATE INDEX hybrid_run_outcomes_unapplied ON hybrid_run_outcomes (tenant_id, dataplane_id) WHERE applied_at IS NULL;

-- Both tables are append-only apart from setting applied_at once (NULL -> a time).
CREATE FUNCTION hybrid_results_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'hybrid results are never deleted' USING ERRCODE = '42501';
    END IF;
    IF OLD.applied_at IS NOT NULL OR NEW.applied_at IS NULL THEN
        RAISE EXCEPTION 'hybrid results change only applied_at, once' USING ERRCODE = '55000';
    END IF;
    IF (to_jsonb(NEW) - 'applied_at') <> (to_jsonb(OLD) - 'applied_at') THEN
        RAISE EXCEPTION 'hybrid results change only applied_at' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER hybrid_work_results_guard
    BEFORE UPDATE OR DELETE ON hybrid_work_results
    FOR EACH ROW EXECUTE FUNCTION hybrid_results_guard();
CREATE TRIGGER hybrid_run_outcomes_guard
    BEFORE UPDATE OR DELETE ON hybrid_run_outcomes
    FOR EACH ROW EXECUTE FUNCTION hybrid_results_guard();

ALTER TABLE hybrid_work_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE hybrid_work_results FORCE ROW LEVEL SECURITY;
ALTER TABLE hybrid_run_outcomes ENABLE ROW LEVEL SECURITY;
ALTER TABLE hybrid_run_outcomes FORCE ROW LEVEL SECURITY;
CREATE POLICY hybrid_work_results_tenant_isolation ON hybrid_work_results
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY hybrid_run_outcomes_tenant_isolation ON hybrid_run_outcomes
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

REVOKE ALL ON hybrid_work_results, hybrid_run_outcomes FROM PUBLIC;
REVOKE ALL ON FUNCTION hybrid_results_guard() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION hybrid_results_guard() TO tenancy_app;
GRANT SELECT, INSERT ON hybrid_work_results, hybrid_run_outcomes TO tenancy_app;
GRANT UPDATE (applied_at) ON hybrid_work_results, hybrid_run_outcomes TO tenancy_app;
REVOKE TRUNCATE ON hybrid_work_results, hybrid_run_outcomes FROM tenancy_app;
