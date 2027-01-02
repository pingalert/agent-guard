-- governance 0055: who gave an approval of a held call, under the ids the person has in the directory.
--
--   hitl_approval_approvers  one row per approval step of an approver of an ApprovalRequest (step co_approval or
--                            approval; one person may do both): the id they acted under and the entries of principals
--                            (kind user) their sign-in matched at that moment, the surest first. matched_by says how
--                            the first was found: by the external id (the provider's subject), by the user name, or
--                            not at all (no entry). More than 16 entries are a name that tells nobody apart: the
--                            control API then records none.
--
-- A sign-in acts under an id of its own, while an agent's sponsor is usually stored under the directory id of the
-- same person. The two-approver count compares the sponsor with both, in the control API and in the Tool Gateway,
-- which has no session to ask and reads this table.
--
-- agp_hitl_approval_approver_guard  written by the approval's own transaction, after the approval, with no UPDATE or
-- DELETE by any role: the request is one of the row's tenant, the approver is a co-approver of it or the decider of the
-- approved request, and every entry is a user of that tenant's directory. The application role has SELECT and INSERT
-- only. Tenant-scoped with forced RLS on app.tenant_id; rows are retained like the approvals they belong to, about
-- 200 bytes each with the index: one per co-approval and one per approval, nothing per call or per read.
--
-- Expand only: one new table. Backfill rule: none. An approval given before this migration has no row, which means
-- "not recorded": it does not count while the agent's sponsor is a person of the directory (fail closed), and counts
-- as before when no sponsor is. Locks: the foreign key briefly takes SHARE ROW EXCLUSIVE on hitl_approval_requests;
-- lock_timeout bounds the wait for it.
SET LOCAL lock_timeout = '10s';
CREATE TABLE hitl_approval_approvers (
    tenant_id uuid NOT NULL,
    approval_id uuid NOT NULL,
    approver_principal_id uuid NOT NULL,
    step text NOT NULL,
    directory_ids uuid[] NOT NULL,
    matched_by text NOT NULL,
    recorded_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, approval_id, approver_principal_id, step),
    CONSTRAINT hitl_approval_approvers_approval FOREIGN KEY (approval_id) REFERENCES hitl_approval_requests (id),
    CONSTRAINT hitl_approval_approvers_step CHECK (step IN ('co_approval', 'approval')),
    CONSTRAINT hitl_approval_approvers_entries CHECK (cardinality(directory_ids) <= 16
        AND array_position(directory_ids, NULL) IS NULL),
    CONSTRAINT hitl_approval_approvers_matched CHECK (matched_by IN ('external_id', 'user_name', 'none')
        AND (matched_by = 'none') = (cardinality(directory_ids) = 0))
);

-- Runs as the inserting role. The tenant is named in every read, so that a role that passes row security is held to
-- it too; "no such request" and "another tenant's request" are one answer. pg_temp comes last in the search path:
-- unnamed it would come first, and a temporary table could stand in for the directory.
CREATE FUNCTION agp_hitl_approval_approver_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    req record;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'approver records are append-only' USING ERRCODE = '40001';
    END IF;
    SELECT state, decider_principal_id INTO req FROM hitl_approval_requests
     WHERE id = NEW.approval_id AND tenant_id = NEW.tenant_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'approval request not found' USING ERRCODE = '23503';
    END IF;
    IF NEW.step = 'co_approval' AND NOT EXISTS (SELECT 1 FROM hitl_approval_co_approvals c
         WHERE c.tenant_id = NEW.tenant_id AND c.approval_id = NEW.approval_id AND c.approver_principal_id = NEW.approver_principal_id)
       OR NEW.step = 'approval' AND (req.state IS DISTINCT FROM 'approved'
         OR req.decider_principal_id IS DISTINCT FROM NEW.approver_principal_id) THEN
        RAISE EXCEPTION 'an approver record needs the approval it belongs to' USING ERRCODE = '23514';
    END IF;
    IF EXISTS (SELECT 1 FROM unnest(NEW.directory_ids) AS e(id) WHERE NOT EXISTS (SELECT 1 FROM principals p
         WHERE p.id = e.id AND p.tenant_id = NEW.tenant_id AND p.kind = 'user')) THEN
        RAISE EXCEPTION 'a directory entry is a user of the tenant' USING ERRCODE = '23503';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER hitl_approval_approvers_guard BEFORE INSERT OR UPDATE OR DELETE ON hitl_approval_approvers
    FOR EACH ROW EXECUTE FUNCTION agp_hitl_approval_approver_guard();

ALTER TABLE hitl_approval_approvers ENABLE ROW LEVEL SECURITY;
ALTER TABLE hitl_approval_approvers FORCE ROW LEVEL SECURITY;
CREATE POLICY hitl_approval_approvers_tenant_isolation ON hitl_approval_approvers
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

REVOKE ALL ON hitl_approval_approvers FROM PUBLIC;
REVOKE ALL ON FUNCTION agp_hitl_approval_approver_guard() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agp_hitl_approval_approver_guard() TO tenancy_app;
GRANT SELECT, INSERT ON hitl_approval_approvers TO tenancy_app;
