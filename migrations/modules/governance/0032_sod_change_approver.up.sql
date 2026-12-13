-- AR-040a (AH-0093), governance 0032: change-approver is the checker of every maker-checker kind and an
-- auditor never checks (R633 D1); security-lead stays the beyond-cap break-glass checker.
--
-- sod_change_requests_checker_role (0016) allowed auditor, adjudicator and security-lead. It now also
-- allows change-approver and keeps auditor and adjudicator for rows decided before this migration: a
-- decision is terminal and its row and evidence object are immutable (0016's guard), so history is never
-- rewritten. The trigger refuses every new decision by another role: an insert that carries a checker
-- role, and an update that sets one.
--
-- Backfill rule: none. A pending request has no checker yet; from here on only a change-approver (or a
-- security lead beyond the break-glass cap) can decide it, else it expires at its window. An approved
-- request still waiting for execution executes as recorded: its checker role does not change.
ALTER TABLE sod_change_requests DROP CONSTRAINT sod_change_requests_checker_role;
ALTER TABLE sod_change_requests ADD CONSTRAINT sod_change_requests_checker_role
    CHECK (checker_role IS NULL OR checker_role IN ('change-approver', 'security-lead', 'auditor', 'adjudicator'));

CREATE FUNCTION agp_sod_change_request_checker_role() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF NEW.checker_role IS NULL OR NEW.checker_role IN ('change-approver', 'security-lead') THEN
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF NEW.checker_role IS NOT DISTINCT FROM OLD.checker_role THEN
            RETURN NEW; -- decided before governance 0032: kept as history
        END IF;
    END IF;
    RAISE EXCEPTION 'checker role % may not decide a change request', NEW.checker_role USING ERRCODE = '23514';
END;
$$;

CREATE TRIGGER sod_change_requests_checker_role_guard
    BEFORE INSERT OR UPDATE ON sod_change_requests
    FOR EACH ROW EXECUTE FUNCTION agp_sod_change_request_checker_role();

REVOKE ALL ON FUNCTION agp_sod_change_request_checker_role() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agp_sod_change_request_checker_role() TO tenancy_app;
