-- governance 0054: the role_mapping change-request kind, and the database binding of a
-- role mapping revision written by a change request to that change (the change guard).
--
--   sod_change_requests_kind  admits role_mapping.
--   role_mappings             (shared 0031) a row with source change_request is written only in the approve
--                             transaction of an approved, still waiting role_mapping change request of the same
--                             tenant whose payload holds exactly this document and names the revision it replaces
--                             (base_revision = revision - 1), by the checker who approved it (created_by). Seed and
--                             setup rows are not looked at; a change_request row without a change is refused by
--                             role_mappings_change.
--
-- Backfill rule: none (no role_mapping change request exists before this migration, and no change_request row can
-- exist without one). Locks: the kind CHECK is replaced under ACCESS EXCLUSIVE on sod_change_requests with one
-- validating scan (as 0034, 0041, 0043 and 0045); CREATE TRIGGER takes SHARE ROW EXCLUSIVE on role_mappings.

ALTER TABLE sod_change_requests DROP CONSTRAINT sod_change_requests_kind;
ALTER TABLE sod_change_requests ADD CONSTRAINT sod_change_requests_kind CHECK (kind IN ('policy_change', 'benchmark_change',
    'qualification_issue', 'qualification_override', 'break_glass', 'entitlement_prod', 'kill_recovery', 'audit_admin',
    'tool_classification', 'trusted_issuer', 'tool_attributes', 'sod_matrix', 'role_mapping'));

-- Runs as the inserting role (tenancy_app under forced RLS), so the change request it reads is one of the inserting
-- transaction's tenant; it sees that transaction's own approval (state, checker) before its commit.
CREATE FUNCTION agp_role_mapping_change_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
DECLARE
    cr record;
BEGIN
    IF NEW.source IS DISTINCT FROM 'change_request' OR NEW.change_id IS NULL THEN
        RETURN NEW;
    END IF;
    SELECT kind, state, execution_state, checker_principal_id, payload INTO cr FROM sod_change_requests
     WHERE id = NEW.change_id AND tenant_id = NEW.tenant_id;
    IF cr.kind IS DISTINCT FROM 'role_mapping'
       OR cr.state IS DISTINCT FROM 'approved'
       OR cr.execution_state IS DISTINCT FROM 'waiting'
       OR cr.checker_principal_id IS DISTINCT FROM NEW.created_by
       OR cr.payload->'document' IS DISTINCT FROM NEW.document
       OR cr.payload->>'base_revision' IS DISTINCT FROM (NEW.revision - 1)::text THEN
        RAISE EXCEPTION 'a role mapping changes only through an approved role_mapping change request' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER role_mappings_change_guard BEFORE INSERT ON role_mappings
    FOR EACH ROW EXECUTE FUNCTION agp_role_mapping_change_guard();

REVOKE ALL ON FUNCTION agp_role_mapping_change_guard() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agp_role_mapping_change_guard() TO tenancy_app;
