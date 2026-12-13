-- AH-0202 (R1420, O-2), governance 0052: at most 64 live grants per (grantor, grantee) pair. The gateway's delegation
-- read (R3) evaluates at most 64 grants of a pair, those live at the checker's instant first
-- (delegation.MaxLiveGrantsPerPair). So a pair must never hold more than 64 grants that can be live at one instant,
-- or a usable grant could fall outside that window, on the platform and on a data plane built from these rows.
--
-- The insert trigger counts, under a per-pair advisory lock, the pair's active grants whose window meets the new
-- grant's window after the transaction's start: an active grant counts when it expires after both the new grant's
-- not_before and now(), and starts before the new grant expires. Expired and revoked grants never count; grants not
-- yet valid count when their window meets the new one. At 64 the insert is refused with SQLSTATE 54000, which the
-- delegation service answers 429 RESOURCE_EXHAUSTED.
--
-- Expand only: a new trigger function and its trigger. Nothing existing changes; no backfill (a pair already above
-- the cap keeps its rows; only a new insert is refused).
CREATE FUNCTION agp_delegation_admit() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text || ':' || NEW.grantor_principal_id::text || ':' || NEW.grantee_principal_id::text, 52));
    IF (SELECT count(*) FROM public.delegations d
        WHERE d.tenant_id = NEW.tenant_id AND d.grantor_principal_id = NEW.grantor_principal_id
            AND d.grantee_principal_id = NEW.grantee_principal_id AND d.state = 'active'
            AND d.expires_at > greatest(NEW.not_before, now()) AND d.not_before < NEW.expires_at) >= 64 THEN
        RAISE EXCEPTION 'delegation limit reached' USING ERRCODE = '54000';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER delegations_admit BEFORE INSERT ON delegations
    FOR EACH ROW EXECUTE FUNCTION agp_delegation_admit();

REVOKE ALL ON FUNCTION agp_delegation_admit() FROM PUBLIC;
