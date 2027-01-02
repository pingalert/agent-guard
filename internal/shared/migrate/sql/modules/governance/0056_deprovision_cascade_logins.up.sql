-- governance 0056: one deactivation covers every login of the person that is proven, and says which ones were not.
--
--   login_principal_ids  the logins the cascade settles, the surest first; login_principal_id stays the first of them.
--   unclear_login_ids    logins that signed in as this directory entry but that nothing proves to be the person's: the
--                        cascade does not touch them, and the evidence names them. Both are NULL in a row that an
--                        older control API wrote: its one login is login_principal_id, and nobody looked for others.
--   part                 1 for the row of the deactivation itself; 2 and up for logins that were proven later, while the
--                        person stayed inactive. Each part is settled, signed and kept like the first.
--   steps_done           the steps a worker finished for every login of a row with more than one. A worker that knows one
--                        login per row never writes it.
--
-- The guard also refuses to complete a row with more than one login, or with an unclear one, unless the evidence lists
-- exactly those. So an older worker, which would settle the first login only and name no unclear one, leaves the row
-- pending for a newer one.
--
-- Expand only: four columns, no change to a stored row and no backfill. The unique key gains part, whose default is 1,
-- so an older control API still records one row for each deactivation. Locks: ACCESS EXCLUSIVE on a table with one row
-- for each deactivation, for the time of its checks and one index; lock_timeout bounds the wait for it.
SET LOCAL lock_timeout = '10s';
ALTER TABLE principal_deprovision_cascades
    ADD COLUMN login_principal_ids uuid[],
    ADD COLUMN unclear_login_ids uuid[],
    ADD COLUMN part smallint NOT NULL DEFAULT 1,
    ADD COLUMN steps_done text[] NOT NULL DEFAULT '{}',
    ADD CONSTRAINT principal_deprovision_cascades_logins CHECK ((login_principal_ids IS NULL) = (unclear_login_ids IS NULL)
        AND (login_principal_ids IS NULL OR (login_principal_id IS NOT DISTINCT FROM login_principal_ids[1]
            AND cardinality(login_principal_ids) <= 100 AND array_position(login_principal_ids, NULL) IS NULL
            AND cardinality(unclear_login_ids) <= 100 AND array_position(unclear_login_ids, NULL) IS NULL
            AND NOT login_principal_ids && unclear_login_ids))),
    ADD CONSTRAINT principal_deprovision_cascades_part CHECK (part BETWEEN 1 AND 1000
        AND (part = 1 OR login_principal_id IS NOT NULL)),
    ADD CONSTRAINT principal_deprovision_cascades_steps CHECK (cardinality(steps_done) <= 16
        AND array_position(steps_done, NULL) IS NULL),
    DROP CONSTRAINT principal_deprovision_cascades_transition,
    ADD CONSTRAINT principal_deprovision_cascades_transition UNIQUE (tenant_id, scim_principal_id, deactivated_at, part);

-- As in 0033, with the logins and the part among the columns that never change, and the completion rule above. pg_temp
-- comes last in the search path: unnamed it would come first.
CREATE OR REPLACE FUNCTION principal_deprovision_cascades_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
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
       OR (NEW.id, NEW.tenant_id, NEW.scim_principal_id, NEW.deactivated_at, NEW.login_principal_id, NEW.sessions_revoked, NEW.created_at,
           NEW.login_principal_ids, NEW.unclear_login_ids, NEW.part)
          IS DISTINCT FROM (OLD.id, OLD.tenant_id, OLD.scim_principal_id, OLD.deactivated_at, OLD.login_principal_id, OLD.sessions_revoked,
           OLD.created_at, OLD.login_principal_ids, OLD.unclear_login_ids, OLD.part) THEN
        RAISE EXCEPTION 'deprovision cascade transition not allowed' USING ERRCODE = '42501';
    END IF;
    IF NEW.state = 'completed' AND (cardinality(NEW.login_principal_ids) > 1 OR cardinality(NEW.unclear_login_ids) > 0)
       AND (NEW.evidence -> 'login_principal_ids', NEW.evidence -> 'unclear_login_principal_ids')
           IS DISTINCT FROM (to_jsonb(NEW.login_principal_ids), to_jsonb(NEW.unclear_login_ids)) THEN
        RAISE EXCEPTION 'the evidence does not list the logins of the cascade' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

GRANT UPDATE (steps_done) ON principal_deprovision_cascades TO tenancy_app;
