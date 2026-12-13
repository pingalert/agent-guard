-- AR-020a (AH-0160), governance 0043: tool-version output and egress attributes, set only by an approved
-- tool_attributes change request (internal/modules/governance/sod/tool_attributes.go).
--
--   tool_version_attributes   one row per tool version: the classification of its output (a taint level), whether
--                             it reads private data, ingests untrusted content or reaches an external destination,
--                             and an optional JSON schema of its output object. Written and replaced only by the
--                             execute step of an approved, still waiting tool_attributes change request that names
--                             exactly this version and these values, decided by a checker who is not the version's
--                             author; each replacement advances the revision by one, and the request names the
--                             revision it was filed against (base_revision). Never deleted.
--
-- A version without a row reads as the worst case (secret output that reads private data, ingests untrusted
-- content and reaches an external destination): the tool registry's read and, from AR-020b, the Tool Gateway's.
-- sod_change_requests_kind admits tool_attributes. Backfill rule: none (a new table; existing versions stay unset).
-- Locks: the kind CHECK is replaced under ACCESS EXCLUSIVE on sod_change_requests with one validating scan (as 0034
-- and 0041); the foreign keys briefly take SHARE ROW EXCLUSIVE on tool_versions and sod_change_requests.

ALTER TABLE sod_change_requests DROP CONSTRAINT sod_change_requests_kind;
ALTER TABLE sod_change_requests ADD CONSTRAINT sod_change_requests_kind CHECK (kind IN ('policy_change', 'benchmark_change',
    'qualification_issue', 'qualification_override', 'break_glass', 'entitlement_prod', 'kill_recovery', 'audit_admin',
    'tool_classification', 'trusted_issuer', 'tool_attributes'));

CREATE TABLE tool_version_attributes (
    tenant_id uuid NOT NULL,
    tool_id uuid NOT NULL,
    ordinal integer NOT NULL,
    output_classification text NOT NULL,
    reads_private_data boolean NOT NULL,
    ingests_untrusted_content boolean NOT NULL,
    external_egress boolean NOT NULL,
    output_schema jsonb,
    revision integer NOT NULL,
    change_request_id uuid NOT NULL,
    approved_by uuid NOT NULL,
    approved_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, tool_id, ordinal),
    CONSTRAINT tool_version_attributes_version FOREIGN KEY (tenant_id, tool_id, ordinal) REFERENCES tool_versions (tenant_id, tool_id, ordinal),
    CONSTRAINT tool_version_attributes_change FOREIGN KEY (change_request_id, tenant_id) REFERENCES sod_change_requests (id, tenant_id),
    CONSTRAINT tool_version_attributes_change_once UNIQUE (tenant_id, change_request_id),
    CONSTRAINT tool_version_attributes_classification CHECK (output_classification IN ('public', 'internal', 'confidential', 'secret')),
    CONSTRAINT tool_version_attributes_output_schema CHECK (output_schema IS NULL
        OR (jsonb_typeof(output_schema) = 'object' AND octet_length(output_schema::text) <= 16384)),
    CONSTRAINT tool_version_attributes_revision CHECK (revision >= 1)
);

-- Writes need the approved, not yet executed tool_attributes change request named by change_request_id, whose
-- payload names this version and exactly these values and whose base_revision is the revision being replaced;
-- its checker is the recorded approver and is not the version's author; the tool is live. A row starts at
-- revision 1 and each replacement advances it by one with a new change request. Rows are never deleted.
CREATE FUNCTION agp_tool_version_attributes_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
DECLARE
    cr record;
    ver record;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'tool version attributes are never removed' USING ERRCODE = '42501';
    END IF;
    SELECT kind, state, execution_state, checker_principal_id, payload INTO cr FROM sod_change_requests
     WHERE id = NEW.change_request_id AND tenant_id = NEW.tenant_id;
    SELECT t.name, t.deleted_at, v.classified_by INTO ver FROM tool_versions v
      JOIN tools t ON t.id = v.tool_id AND t.tenant_id = v.tenant_id
     WHERE v.tenant_id = NEW.tenant_id AND v.tool_id = NEW.tool_id AND v.ordinal = NEW.ordinal;
    IF cr.kind IS DISTINCT FROM 'tool_attributes'
       OR cr.state IS DISTINCT FROM 'approved'
       OR cr.execution_state IS DISTINCT FROM 'waiting'
       OR cr.checker_principal_id IS DISTINCT FROM NEW.approved_by
       OR ver.classified_by IS NOT DISTINCT FROM NEW.approved_by
       OR ver.deleted_at IS NOT NULL
       OR cr.payload->>'tool_name' IS DISTINCT FROM ver.name
       OR cr.payload->>'tool_version' IS DISTINCT FROM NEW.ordinal::text
       OR cr.payload->>'output_classification' IS DISTINCT FROM NEW.output_classification
       OR cr.payload->>'reads_private_data' IS DISTINCT FROM NEW.reads_private_data::text
       OR cr.payload->>'ingests_untrusted_content' IS DISTINCT FROM NEW.ingests_untrusted_content::text
       OR cr.payload->>'external_egress' IS DISTINCT FROM NEW.external_egress::text
       OR nullif(cr.payload->'output_schema', 'null'::jsonb) IS DISTINCT FROM NEW.output_schema
       OR cr.payload->>'base_revision' IS DISTINCT FROM (NEW.revision - 1)::text THEN
        RAISE EXCEPTION 'tool version attributes change only through an approved tool_attributes change request' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'INSERT' AND NEW.revision <> 1 THEN
        RAISE EXCEPTION 'tool version attributes start at revision one' USING ERRCODE = '40001';
    END IF;
    IF TG_OP = 'UPDATE' AND (NEW.revision <> OLD.revision + 1 OR NEW.change_request_id = OLD.change_request_id
       OR (NEW.tenant_id, NEW.tool_id, NEW.ordinal) IS DISTINCT FROM (OLD.tenant_id, OLD.tool_id, OLD.ordinal)) THEN
        RAISE EXCEPTION 'tool version attributes advance by one revision with a new change request' USING ERRCODE = '40001';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER tool_version_attributes_guard
    BEFORE INSERT OR UPDATE OR DELETE ON tool_version_attributes
    FOR EACH ROW EXECUTE FUNCTION agp_tool_version_attributes_guard();

ALTER TABLE tool_version_attributes ENABLE ROW LEVEL SECURITY;
ALTER TABLE tool_version_attributes FORCE ROW LEVEL SECURITY;

CREATE POLICY tool_version_attributes_tenant_isolation ON tool_version_attributes
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

REVOKE ALL ON tool_version_attributes FROM PUBLIC;
REVOKE ALL ON FUNCTION agp_tool_version_attributes_guard() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agp_tool_version_attributes_guard() TO tenancy_app;
GRANT SELECT, INSERT ON tool_version_attributes TO tenancy_app;
GRANT UPDATE (output_classification, reads_private_data, ingests_untrusted_content, external_egress, output_schema, revision,
    change_request_id, approved_by, approved_at) ON tool_version_attributes TO tenancy_app;
