-- Reverses 0056_deprovision_cascade_logins. Kept for parity only: module migrations are repaired forward, and
-- docs/runbooks/failed-migration.md allows a down only on an empty local or CI database.
CREATE OR REPLACE FUNCTION principal_deprovision_cascades_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'pending' THEN
            RAISE EXCEPTION 'a deprovision cascade starts pending' USING ERRCODE = '23514';
        END IF;
        IF NOT EXISTS (SELECT 1 FROM public.principals p WHERE p.id = NEW.scim_principal_id AND p.tenant_id = NEW.tenant_id
                AND p.kind = 'user' AND NOT p.active AND p.deactivated_at = NEW.deactivated_at) THEN
            RAISE EXCEPTION 'a deprovision cascade names a deprovisioned user' USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    IF TG_OP <> 'UPDATE' THEN
        RAISE EXCEPTION 'deprovision cascades are retained' USING ERRCODE = '42501';
    END IF;
    IF OLD.state <> 'pending'
       OR (NEW.id, NEW.tenant_id, NEW.scim_principal_id, NEW.deactivated_at, NEW.login_principal_id, NEW.sessions_revoked, NEW.created_at)
          IS DISTINCT FROM (OLD.id, OLD.tenant_id, OLD.scim_principal_id, OLD.deactivated_at, OLD.login_principal_id, OLD.sessions_revoked, OLD.created_at) THEN
        RAISE EXCEPTION 'deprovision cascade transition not allowed' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;
ALTER TABLE principal_deprovision_cascades
    DROP CONSTRAINT principal_deprovision_cascades_transition,
    DROP CONSTRAINT principal_deprovision_cascades_logins,
    DROP CONSTRAINT principal_deprovision_cascades_part,
    DROP CONSTRAINT principal_deprovision_cascades_steps,
    DROP COLUMN login_principal_ids,
    DROP COLUMN unclear_login_ids,
    DROP COLUMN part,
    DROP COLUMN steps_done,
    ADD CONSTRAINT principal_deprovision_cascades_transition UNIQUE (tenant_id, scim_principal_id, deactivated_at);
