-- AR-040c (AH-0173), governance 0045: per-tenant maker-checker matrices above the platform floor, and the
-- recorded approvals of change requests that need more than one checker (internal/modules/governance/sod/
-- tenant_matrix.go).
--
--   sod_tenant_matrices           the tenant's maker-checker matrix, one append-only row per version. A row is
--                                 written only by the execute step of an approved, still waiting sod_matrix change
--                                 request whose payload holds exactly this document and names the version it
--                                 replaces (base_version = version - 1), approved by the checker it names. The
--                                 latest version is the tenant's matrix; a tenant without a row is at the platform
--                                 floor. Never updated or deleted.
--   sod_change_request_approvals  one checker's approval of a pending change request whose kind the tenant's matrix
--                                 requires more than one checker for, recorded while the request stays pending:
--                                 append-only, never by the request's maker, only before the request expires, at
--                                 most one per checker.
--
-- sod_change_requests_kind admits sod_matrix. Backfill rule: none (two new tables; every tenant starts at the floor).
-- Locks: the kind CHECK is replaced under ACCESS EXCLUSIVE on sod_change_requests with one validating scan (as 0034,
-- 0041 and 0043); the foreign keys briefly take SHARE ROW EXCLUSIVE on sod_change_requests.

ALTER TABLE sod_change_requests DROP CONSTRAINT sod_change_requests_kind;
ALTER TABLE sod_change_requests ADD CONSTRAINT sod_change_requests_kind CHECK (kind IN ('policy_change', 'benchmark_change',
    'qualification_issue', 'qualification_override', 'break_glass', 'entitlement_prod', 'kill_recovery', 'audit_admin',
    'tool_classification', 'trusted_issuer', 'tool_attributes', 'sod_matrix'));

CREATE TABLE sod_tenant_matrices (
    tenant_id uuid NOT NULL,
    version integer NOT NULL,
    document jsonb NOT NULL,
    change_request_id uuid NOT NULL,
    approved_by uuid NOT NULL,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, version),
    CONSTRAINT sod_tenant_matrices_change FOREIGN KEY (change_request_id, tenant_id) REFERENCES sod_change_requests (id, tenant_id),
    CONSTRAINT sod_tenant_matrices_change_once UNIQUE (tenant_id, change_request_id),
    CONSTRAINT sod_tenant_matrices_version CHECK (version >= 1),
    CONSTRAINT sod_tenant_matrices_document CHECK (jsonb_typeof(document) = 'object' AND octet_length(document::text) <= 8192)
);

-- A version needs the approved, not yet executed sod_matrix change request named by change_request_id, whose
-- payload holds exactly this document and whose base_version is the version it replaces; its checker is the
-- recorded approver. Versions start at one and advance by one. Rows are never changed or removed.
CREATE FUNCTION agp_sod_tenant_matrix_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
DECLARE
    cr record;
    latest integer;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'tenant matrices are never changed or removed' USING ERRCODE = '42501';
    END IF;
    SELECT kind, state, execution_state, checker_principal_id, payload INTO cr FROM sod_change_requests
     WHERE id = NEW.change_request_id AND tenant_id = NEW.tenant_id;
    IF cr.kind IS DISTINCT FROM 'sod_matrix'
       OR cr.state IS DISTINCT FROM 'approved'
       OR cr.execution_state IS DISTINCT FROM 'waiting'
       OR cr.checker_principal_id IS DISTINCT FROM NEW.approved_by
       OR cr.payload->'matrix' IS DISTINCT FROM NEW.document
       OR cr.payload->>'base_version' IS DISTINCT FROM (NEW.version - 1)::text THEN
        RAISE EXCEPTION 'a tenant matrix changes only through an approved sod_matrix change request' USING ERRCODE = '42501';
    END IF;
    SELECT max(version) INTO latest FROM sod_tenant_matrices WHERE tenant_id = NEW.tenant_id;
    IF NEW.version <> coalesce(latest, 0) + 1 THEN
        RAISE EXCEPTION 'a tenant matrix advances by one version' USING ERRCODE = '40001';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER sod_tenant_matrices_guard
    BEFORE INSERT OR UPDATE OR DELETE ON sod_tenant_matrices
    FOR EACH ROW EXECUTE FUNCTION agp_sod_tenant_matrix_guard();

CREATE TABLE sod_change_request_approvals (
    tenant_id uuid NOT NULL,
    change_request_id uuid NOT NULL,
    checker_principal_id uuid NOT NULL,
    checker_role text NOT NULL,
    sod_matrix_digest text NOT NULL,
    decided_at timestamptz NOT NULL,
    idempotency_key text NOT NULL,
    request_sha256 text NOT NULL,
    PRIMARY KEY (tenant_id, change_request_id, checker_principal_id),
    CONSTRAINT sod_change_request_approvals_change FOREIGN KEY (change_request_id, tenant_id) REFERENCES sod_change_requests (id, tenant_id),
    CONSTRAINT sod_change_request_approvals_idempotency UNIQUE (tenant_id, idempotency_key),
    CONSTRAINT sod_change_request_approvals_role CHECK (checker_role IN ('change-approver', 'security-lead')),
    CONSTRAINT sod_change_request_approvals_digest CHECK (sod_matrix_digest ~ '^[0-9a-f]{64}$' AND request_sha256 ~ '^[0-9a-f]{64}$')
);

-- An approval is recorded only for a pending, unexpired change request of the same tenant, never by its maker,
-- and is never changed or removed.
CREATE FUNCTION agp_sod_change_request_approval_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
DECLARE
    cr record;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'change request approvals are never changed or removed' USING ERRCODE = '42501';
    END IF;
    SELECT state, maker_principal_id, expires_at INTO cr FROM sod_change_requests
     WHERE id = NEW.change_request_id AND tenant_id = NEW.tenant_id;
    IF cr.state IS DISTINCT FROM 'pending'
       OR NEW.decided_at >= cr.expires_at
       OR cr.maker_principal_id IS NOT DISTINCT FROM NEW.checker_principal_id THEN
        RAISE EXCEPTION 'an approval needs a pending change request and a checker who is not its maker' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER sod_change_request_approvals_guard
    BEFORE INSERT OR UPDATE OR DELETE ON sod_change_request_approvals
    FOR EACH ROW EXECUTE FUNCTION agp_sod_change_request_approval_guard();

ALTER TABLE sod_tenant_matrices ENABLE ROW LEVEL SECURITY;
ALTER TABLE sod_tenant_matrices FORCE ROW LEVEL SECURITY;
ALTER TABLE sod_change_request_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE sod_change_request_approvals FORCE ROW LEVEL SECURITY;

CREATE POLICY sod_tenant_matrices_tenant_isolation ON sod_tenant_matrices
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY sod_change_request_approvals_tenant_isolation ON sod_change_request_approvals
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

REVOKE ALL ON sod_tenant_matrices FROM PUBLIC;
REVOKE ALL ON sod_change_request_approvals FROM PUBLIC;
REVOKE ALL ON FUNCTION agp_sod_tenant_matrix_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION agp_sod_change_request_approval_guard() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agp_sod_tenant_matrix_guard() TO tenancy_app;
GRANT EXECUTE ON FUNCTION agp_sod_change_request_approval_guard() TO tenancy_app;
GRANT SELECT, INSERT ON sod_tenant_matrices TO tenancy_app;
GRANT SELECT, INSERT ON sod_change_request_approvals TO tenancy_app;
