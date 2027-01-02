-- Console P0-5, shared 0033: a tenant's first-run setup state (GET /v1/setup and its writes,
-- internal/shared/identity/setup). One row per tenant, created by the tenant's first setup write; a tenant without a
-- row is open with every step pending. steps holds the five steps (identity, scim, role_mapping, licence, optional),
-- each {"status": "pending"|"done"|"skipped", "at": <time>|null, "by": <principal uuid>|null}. finished_at and
-- finished_by are set once, by POST /v1/setup/finish; a finished row never changes again and no row is removed.
--
-- role_mappings_setup_guard refuses a role_mappings revision with source 'setup' once the tenant's
-- setup is finished, or once the tenant has a change_request revision (maker-checker is in use), whoever writes it:
-- the bootstrap-only save is closed for good in the database too. It reads the tenant's setup row FOR SHARE, so it
-- waits for a finish in flight and then sees it. Invoker rights: under tenancy_app the rows are read under the RLS
-- binding that role_mappings' own policy forces to be the new row's tenant.
--
-- Tenancy: FORCE RLS on app.tenant_id. Expand only: a new table and its guard, and a trigger on role_mappings (shared
-- 0031). Backfill: none. A tenant without a row is open, so an upgraded tenant reads open until a bootstrap admin
-- finishes setup or maker-checker changes its mapping. Locks: a new table; CREATE TRIGGER on role_mappings takes a
-- SHARE ROW EXCLUSIVE lock for the statement.
CREATE TABLE setup_state (
    tenant_id uuid NOT NULL,
    steps jsonb NOT NULL,
    finished_at timestamptz,
    finished_by uuid,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id),
    CONSTRAINT setup_state_finished CHECK ((finished_at IS NULL) = (finished_by IS NULL)),
    CONSTRAINT setup_state_steps CHECK (jsonb_typeof(steps) = 'object' AND octet_length(steps::text) <= 4096)
);
ALTER TABLE setup_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE setup_state FORCE ROW LEVEL SECURITY;
CREATE POLICY setup_state_tenant_isolation ON setup_state USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

-- A row is created open and changes only while open; a finished row is frozen; no row is ever removed.
CREATE FUNCTION setup_state_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.finished_at IS NOT NULL THEN
            RAISE EXCEPTION 'setup state starts open' USING ERRCODE = '42501';
        END IF;
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF OLD.finished_at IS NULL AND NEW.tenant_id = OLD.tenant_id THEN
            RETURN NEW;
        END IF;
    END IF;
    RAISE EXCEPTION 'a finished setup never changes and setup state is never removed' USING ERRCODE = '42501';
END;
$$;
CREATE TRIGGER setup_state_guard BEFORE INSERT OR UPDATE OR DELETE ON setup_state
    FOR EACH ROW EXECUTE FUNCTION setup_state_guard();
CREATE TRIGGER setup_state_no_truncate BEFORE TRUNCATE ON setup_state
    FOR EACH STATEMENT EXECUTE FUNCTION setup_state_guard();

-- No setup revision once the tenant's setup is finished.
CREATE FUNCTION role_mappings_setup_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
DECLARE
    finished timestamptz;
BEGIN
    IF NEW.source <> 'setup' THEN
        RETURN NEW;
    END IF;
    SELECT s.finished_at INTO finished FROM public.setup_state s WHERE s.tenant_id = NEW.tenant_id FOR SHARE;
    IF finished IS NOT NULL THEN
        RAISE EXCEPTION 'setup is finished: no setup role mapping' USING ERRCODE = '42501';
    END IF;
    IF EXISTS (SELECT 1 FROM public.role_mappings r WHERE r.tenant_id = NEW.tenant_id AND r.source = 'change_request') THEN
        RAISE EXCEPTION 'maker-checker changed the mapping: no setup role mapping' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER role_mappings_setup_guard BEFORE INSERT ON role_mappings
    FOR EACH ROW EXECUTE FUNCTION role_mappings_setup_guard();

REVOKE ALL ON setup_state FROM PUBLIC;
REVOKE ALL ON FUNCTION setup_state_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION role_mappings_setup_guard() FROM PUBLIC;
GRANT SELECT, INSERT ON setup_state TO tenancy_app;
GRANT UPDATE (steps, finished_at, finished_by, updated_at) ON setup_state TO tenancy_app;
