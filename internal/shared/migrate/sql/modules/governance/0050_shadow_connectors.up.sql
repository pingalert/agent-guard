-- AH-0197 (G-H05, R1351), governance 0050: the tenant-scoped shadow-discovery connector registry. A tenant
-- administrator records an observe-only inventory connector: its kind (http_inventory, the one kind whose transport
-- guards every dial), a name, whether it is enabled, its non-secret settings (the feed endpoint) and the
-- SecretProvider name of its credential, always under tenants/<tenant_id>/shadow-connectors/, never the credential.
-- control-api resolves a tenant's enabled rows for the on-demand sync (POST /v1/shadow/connectors/{id}/sync).
--
-- Tenancy: FORCE RLS on app.tenant_id. Cap: at most 50 live (not deleted) rows per tenant, counted by the insert
-- trigger under a per-tenant advisory lock (SQLSTATE 54000 above it). Retention: rows are never deleted; while live
-- only name, enabled and the updated pair change, a deletion sets deleted_at once (with enabled false), and a
-- deleted row changes no more; DELETE and TRUNCATE are refused for every role. tenancy_app has SELECT, INSERT and
-- UPDATE (name, enabled, updated_by, updated_at, deleted_at).
--
-- Expand only: a new table, two trigger functions and their triggers. Nothing existing changes; no backfill.
CREATE TABLE shadow_connectors (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    kind agp_shadow_kind NOT NULL,
    name text NOT NULL,
    enabled boolean NOT NULL,
    config jsonb NOT NULL,
    auth_ref text NOT NULL,
    created_by uuid NOT NULL,
    created_at timestamptz NOT NULL,
    updated_by uuid NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    CONSTRAINT shadow_connectors_pkey PRIMARY KEY (id),
    CONSTRAINT shadow_connectors_kind CHECK (kind = 'http_inventory'),
    CONSTRAINT shadow_connectors_name CHECK (char_length(name) BETWEEN 1 AND 128 AND name !~ '[[:cntrl:]]'),
    CONSTRAINT shadow_connectors_config CHECK (jsonb_typeof(config) = 'object' AND config ? 'endpoint' AND config - 'endpoint' = '{}'::jsonb
        AND jsonb_typeof(config->'endpoint') = 'string' AND (config->>'endpoint') ~ '^https://[^?#@[:space:]]+$'
        AND octet_length(config->>'endpoint') <= 2048),
    CONSTRAINT shadow_connectors_auth_ref CHECK (
        auth_ref ~ '^tenants/[0-9a-f-]{36}/shadow-connectors/[a-z0-9][a-z0-9._-]{0,62}$'
        AND split_part(auth_ref, '/', 2) = tenant_id::text
        AND strpos(auth_ref, '..') = 0),
    CONSTRAINT shadow_connectors_deleted CHECK (deleted_at IS NULL OR NOT enabled),
    CONSTRAINT shadow_connectors_times CHECK (updated_at >= created_at)
);

ALTER TABLE shadow_connectors ENABLE ROW LEVEL SECURITY;
ALTER TABLE shadow_connectors FORCE ROW LEVEL SECURITY;
CREATE POLICY shadow_connectors_tenant_isolation ON shadow_connectors
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

CREATE INDEX shadow_connectors_live ON shadow_connectors (tenant_id, id) WHERE deleted_at IS NULL;

-- A row is born live, created and updated by the same principal at the same time; the tenant's live rows are counted
-- one admission at a time (seed 50 keeps the lock apart from the audit chain's and event subscriptions' locks).
CREATE FUNCTION shadow_connectors_admit() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF NEW.deleted_at IS NOT NULL OR NEW.updated_by <> NEW.created_by OR NEW.updated_at <> NEW.created_at THEN
        RAISE EXCEPTION 'invalid shadow connector' USING ERRCODE = '23514';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text, 50));
    IF (SELECT count(*) FROM public.shadow_connectors c
        WHERE c.tenant_id = NEW.tenant_id AND c.deleted_at IS NULL) >= 50 THEN
        RAISE EXCEPTION 'shadow connector limit reached' USING ERRCODE = '54000';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER shadow_connectors_admit BEFORE INSERT ON shadow_connectors
    FOR EACH ROW EXECUTE FUNCTION shadow_connectors_admit();

-- Retained; kind, settings, credential reference and creation immutable; a deleted row frozen.
CREATE FUNCTION shadow_connectors_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
        RAISE EXCEPTION 'shadow connectors are retained' USING ERRCODE = '42501';
    END IF;
    IF OLD.deleted_at IS NOT NULL THEN
        RAISE EXCEPTION 'a deleted shadow connector does not change' USING ERRCODE = '42501';
    END IF;
    IF (NEW.id, NEW.tenant_id, NEW.kind, NEW.config, NEW.auth_ref, NEW.created_by, NEW.created_at)
       IS DISTINCT FROM (OLD.id, OLD.tenant_id, OLD.kind, OLD.config, OLD.auth_ref, OLD.created_by, OLD.created_at) THEN
        RAISE EXCEPTION 'shadow connector change not allowed' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER shadow_connectors_guard BEFORE UPDATE OR DELETE ON shadow_connectors
    FOR EACH ROW EXECUTE FUNCTION shadow_connectors_guard();
CREATE TRIGGER shadow_connectors_no_truncate BEFORE TRUNCATE ON shadow_connectors
    FOR EACH STATEMENT EXECUTE FUNCTION shadow_connectors_guard();

REVOKE ALL ON shadow_connectors FROM PUBLIC;
REVOKE ALL ON FUNCTION shadow_connectors_admit() FROM PUBLIC;
REVOKE ALL ON FUNCTION shadow_connectors_guard() FROM PUBLIC;
GRANT SELECT, INSERT ON shadow_connectors TO tenancy_app;
GRANT UPDATE (name, enabled, updated_by, updated_at, deleted_at) ON shadow_connectors TO tenancy_app;
