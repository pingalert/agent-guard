-- Console P0-3 (plan decisions P0-4, P0-5, P0-8): a tenant's IdP group -> RBAC role mapping, one append-only
-- row per revision; the latest revision applies (internal/shared/rbac/rolemap). A tenant without a row resolves only
-- the bootstrap admin group (CONTROL_API_BOOTSTRAP_ADMIN_GROUP).
--
--   source seed            revision 1 only: the CONTROL_API_ROLE_MAP_FILE document, written at boot for a tenant
--                          without a row; no change, no actor.
--   source setup           the first-run setup save of a bootstrap admin: an actor, no change.
--   source change_request  the execute step of an approved role_mapping change request: an actor and the change,
--                          once per change.
--
-- Rows are never updated or deleted, and a revision never skips past the latest + 1. Backfill: none (the boot
-- seeds tenants from the file). Locks: a new table only.
CREATE TABLE role_mappings (
    tenant_id uuid NOT NULL,
    revision bigint NOT NULL,
    document jsonb NOT NULL,
    digest text NOT NULL,
    source text NOT NULL,
    change_id uuid,
    created_by uuid,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, revision),
    CONSTRAINT role_mappings_revision CHECK (revision >= 1),
    CONSTRAINT role_mappings_source CHECK (source IN ('seed', 'setup', 'change_request')),
    CONSTRAINT role_mappings_seed_first CHECK (source <> 'seed' OR revision = 1),
    CONSTRAINT role_mappings_change CHECK ((change_id IS NOT NULL) = (source = 'change_request')),
    CONSTRAINT role_mappings_actor CHECK ((created_by IS NULL) = (source = 'seed')),
    CONSTRAINT role_mappings_digest CHECK (digest ~ '^[0-9a-f]{64}$'),
    CONSTRAINT role_mappings_document CHECK (jsonb_typeof(document) = 'object' AND octet_length(document::text) <= 131072),
    CONSTRAINT role_mappings_change_once UNIQUE (tenant_id, change_id)
);

-- A revision never skips past the tenant's latest + 1 (the first is 1); one at or below the latest collides with the
-- primary key (rows 1..latest exist and are never removed), so a writer that lost a race falls through to ON
-- CONFLICT DO NOTHING (or 23505) instead of 40001: this trigger sees a newer snapshot than the INSERT's WHERE.
-- Rows are never changed or removed, by any role.
CREATE FUNCTION role_mappings_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
DECLARE
    latest bigint;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'role mappings are never changed or removed' USING ERRCODE = '42501';
    END IF;
    SELECT max(revision) INTO latest FROM role_mappings WHERE tenant_id = NEW.tenant_id;
    IF NEW.revision > coalesce(latest, 0) + 1 THEN
        RAISE EXCEPTION 'a role mapping advances by one revision' USING ERRCODE = '40001';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER role_mappings_guard BEFORE INSERT OR UPDATE OR DELETE ON role_mappings
    FOR EACH ROW EXECUTE FUNCTION role_mappings_guard();
CREATE TRIGGER role_mappings_no_truncate BEFORE TRUNCATE ON role_mappings
    FOR EACH STATEMENT EXECUTE FUNCTION role_mappings_guard();

ALTER TABLE role_mappings ENABLE ROW LEVEL SECURITY;
ALTER TABLE role_mappings FORCE ROW LEVEL SECURITY;
CREATE POLICY role_mappings_tenant_isolation ON role_mappings USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

REVOKE ALL ON role_mappings FROM PUBLIC;
REVOKE ALL ON FUNCTION role_mappings_guard() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION role_mappings_guard() TO tenancy_app;
GRANT SELECT, INSERT ON role_mappings TO tenancy_app;
