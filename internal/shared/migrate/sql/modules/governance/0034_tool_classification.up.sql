-- AR-013a (AH-0099), governance 0034: a tool version that lowers base_risk or reversibility against the
-- previous version's effective class, or a first version below high and irreversible, is held until a
-- tool_classification change request is approved by a change-approver (R633 D2). Until then the Tool
-- Gateway reads it as high and irreversible.
--
-- tool_versions gains the per-version description (immutable with the version, as every column is under
-- 0002's tool_versions_immutable) and the classification record:
--   legacy    recorded before this migration: keeps its stored class (no backfill, no rewrite)
--   declared  does not lower the previous class: the maker's class stands
--   held      lowers it: pending until tool_version_classifications holds its approval
-- classified_by is the principal that declared the class (NULL exactly for legacy rows). The floor of a
-- new version is the previous version's stored class, or high and irreversible when there is none or the
-- previous one is held without an approval.
--
-- tool_version_classifications holds one approval per held version, written only with an approved
-- tool_classification change request naming exactly that version and its declared class and decided by
-- the recorded approver; rows are never changed or removed. sod_change_requests_kind admits
-- tool_classification. tools.description is no longer updatable by the application role (D2: PATCH
-- /v1/tools/{name} stops changing it).
--
-- Backfill rule: none. Existing versions take legacy from the column's default, which is then dropped: every
-- later insert names its classification (the tool service, the only writer, names declared or held), and an
-- older control-api image, whose insert names none, fails closed (23502) instead of creating unheld versions.
ALTER TABLE tool_versions ADD COLUMN description text;
ALTER TABLE tool_versions ADD COLUMN classification text NOT NULL DEFAULT 'legacy';
ALTER TABLE tool_versions ADD COLUMN classified_by uuid;
ALTER TABLE tool_versions ALTER COLUMN classification DROP DEFAULT;
ALTER TABLE tool_versions ADD CONSTRAINT tool_versions_description_bounds CHECK (description IS NULL OR char_length(description) <= 1024);
ALTER TABLE tool_versions ADD CONSTRAINT tool_versions_classification CHECK (classification IN ('legacy', 'declared', 'held')
    AND (classification = 'legacy') = (classified_by IS NULL)
    AND (classification = 'legacy' OR description IS NOT NULL));

ALTER TABLE sod_change_requests DROP CONSTRAINT sod_change_requests_kind;
ALTER TABLE sod_change_requests ADD CONSTRAINT sod_change_requests_kind CHECK (kind IN ('policy_change', 'benchmark_change',
    'qualification_issue', 'qualification_override', 'break_glass', 'entitlement_prod', 'kill_recovery', 'audit_admin', 'tool_classification'));

CREATE TABLE tool_version_classifications (
    tenant_id uuid NOT NULL,
    tool_id uuid NOT NULL,
    ordinal integer NOT NULL,
    base_risk agp_tool_base_risk NOT NULL,
    reversibility agp_tool_reversibility NOT NULL,
    change_request_id uuid NOT NULL,
    approved_by uuid NOT NULL,
    approved_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, tool_id, ordinal),
    CONSTRAINT tool_version_classifications_version FOREIGN KEY (tenant_id, tool_id, ordinal) REFERENCES tool_versions (tenant_id, tool_id, ordinal),
    CONSTRAINT tool_version_classifications_change FOREIGN KEY (change_request_id, tenant_id) REFERENCES sod_change_requests (id, tenant_id),
    CONSTRAINT tool_version_classifications_change_once UNIQUE (tenant_id, change_request_id)
);

-- A new non-legacy version is held exactly when it lowers the floor.
CREATE FUNCTION agp_tool_version_classification_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
DECLARE
    prev record;
    floor_risk agp_tool_base_risk := 'high';
    floor_reversibility agp_tool_reversibility := 'irreversible';
BEGIN
    IF NEW.classification = 'legacy' THEN
        RETURN NEW;
    END IF;
    SELECT v.base_risk, v.reversibility, (v.classification = 'held' AND c.ordinal IS NULL) AS pending INTO prev
      FROM tool_versions v
      LEFT JOIN tool_version_classifications c ON c.tenant_id = v.tenant_id AND c.tool_id = v.tool_id AND c.ordinal = v.ordinal
     WHERE v.tenant_id = NEW.tenant_id AND v.tool_id = NEW.tool_id AND v.ordinal < NEW.ordinal
     ORDER BY v.ordinal DESC LIMIT 1;
    IF FOUND AND NOT prev.pending THEN
        floor_risk := prev.base_risk;
        floor_reversibility := prev.reversibility;
    END IF;
    IF (NEW.base_risk < floor_risk OR NEW.reversibility < floor_reversibility) <> (NEW.classification = 'held') THEN
        RAISE EXCEPTION 'a tool version is held exactly when it lowers the previous class' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

-- An approval is recorded once, only by the execute step of an approved tool_classification change request
-- that names exactly this held version and its declared class, by that request's checker, who is not the
-- version's author; it is never changed.
CREATE FUNCTION agp_tool_version_classification_approval_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
DECLARE
    cr record;
    ver record;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'tool classification approvals are append-only' USING ERRCODE = '40001';
    END IF;
    SELECT kind, state, execution_state, checker_principal_id, payload INTO cr FROM sod_change_requests
     WHERE id = NEW.change_request_id AND tenant_id = NEW.tenant_id;
    SELECT t.name, v.base_risk, v.reversibility, v.classification, v.classified_by INTO ver FROM tool_versions v
      JOIN tools t ON t.id = v.tool_id AND t.tenant_id = v.tenant_id
     WHERE v.tenant_id = NEW.tenant_id AND v.tool_id = NEW.tool_id AND v.ordinal = NEW.ordinal;
    IF cr.kind IS DISTINCT FROM 'tool_classification'
       OR cr.state IS DISTINCT FROM 'approved'
       OR cr.execution_state IS DISTINCT FROM 'waiting'
       OR cr.checker_principal_id IS DISTINCT FROM NEW.approved_by
       OR ver.classified_by IS NOT DISTINCT FROM NEW.approved_by
       OR ver.classification IS DISTINCT FROM 'held'
       OR cr.payload->>'tool_name' IS DISTINCT FROM ver.name
       OR cr.payload->>'tool_version' IS DISTINCT FROM NEW.ordinal::text
       OR cr.payload->>'base_risk' IS DISTINCT FROM ver.base_risk::text
       OR cr.payload->>'reversibility' IS DISTINCT FROM ver.reversibility::text
       OR NEW.base_risk IS DISTINCT FROM ver.base_risk
       OR NEW.reversibility IS DISTINCT FROM ver.reversibility THEN
        RAISE EXCEPTION 'a tool classification is recorded only with its approved tool_classification change request' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER tool_versions_classification_guard
    BEFORE INSERT ON tool_versions
    FOR EACH ROW EXECUTE FUNCTION agp_tool_version_classification_guard();

CREATE TRIGGER tool_version_classifications_guard
    BEFORE INSERT OR UPDATE OR DELETE ON tool_version_classifications
    FOR EACH ROW EXECUTE FUNCTION agp_tool_version_classification_approval_guard();

ALTER TABLE tool_version_classifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE tool_version_classifications FORCE ROW LEVEL SECURITY;

CREATE POLICY tool_version_classifications_tenant_isolation ON tool_version_classifications
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

REVOKE ALL ON tool_version_classifications FROM PUBLIC;
REVOKE ALL ON FUNCTION agp_tool_version_classification_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION agp_tool_version_classification_approval_guard() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agp_tool_version_classification_guard() TO tenancy_app;
GRANT EXECUTE ON FUNCTION agp_tool_version_classification_approval_guard() TO tenancy_app;
GRANT SELECT, INSERT ON tool_version_classifications TO tenancy_app;
REVOKE UPDATE (description) ON tools FROM tenancy_app;
