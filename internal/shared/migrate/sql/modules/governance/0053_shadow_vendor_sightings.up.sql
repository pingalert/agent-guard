-- AH-0203 (F-0556, M-06, G-H05 part 1, R1430), governance 0053: vendor agent registries in shadow discovery. Two
-- connector kinds, aws_agent_registry and google_agent_registry (the latter stored now, built by a later release),
-- each with its exact settings in shadow_connectors.config (D1: aws {endpoint, region}, google {endpoint, project,
-- location}, the endpoint derived from the rest); and shadow_vendor_sightings, one row per vendor item: the vendor,
-- its resource id, region (or location) and account (or project), first seen and last seen, which every later pull
-- advances. shadow_items stays append-only: the sighting carries what changes.
--
-- ALTER TYPE ... ADD VALUE runs inside the migration's transaction (PostgreSQL 12 and later, as 0042), but a new value
-- cannot be used before that transaction commits. Nothing below names one as an enum value: every comparison casts
-- kind to text.
--
-- Tenancy: FORCE RLS on app.tenant_id. The admit trigger ties a sighting to its own tenant's shadow item with the
-- same connector, resource id and vendor kind, born with first_seen_at = last_seen_at (SQLSTATE 23514 otherwise).
-- Retention: rows are never deleted; only last_seen_at changes, and never backwards; DELETE and TRUNCATE are refused
-- for every role (42501). tenancy_app has SELECT, INSERT and UPDATE (last_seen_at) only.
--
-- Expand only: two enum values, the two connector CHECKs replaced (one scan of shadow_connectors), a new table, two
-- trigger functions and their triggers. No backfill.
ALTER TYPE agp_shadow_kind ADD VALUE IF NOT EXISTS 'aws_agent_registry';
ALTER TYPE agp_shadow_kind ADD VALUE IF NOT EXISTS 'google_agent_registry';

ALTER TABLE shadow_connectors DROP CONSTRAINT shadow_connectors_kind;
ALTER TABLE shadow_connectors ADD CONSTRAINT shadow_connectors_kind
    CHECK (kind::text IN ('http_inventory', 'aws_agent_registry', 'google_agent_registry'));

ALTER TABLE shadow_connectors DROP CONSTRAINT shadow_connectors_config;
ALTER TABLE shadow_connectors ADD CONSTRAINT shadow_connectors_config CHECK (jsonb_typeof(config) = 'object' AND CASE kind::text
    WHEN 'http_inventory' THEN config ? 'endpoint' AND config - 'endpoint' = '{}'::jsonb
        AND jsonb_typeof(config->'endpoint') = 'string' AND (config->>'endpoint') ~ '^https://[^?#@[:space:]]+$'
        AND octet_length(config->>'endpoint') <= 2048
    WHEN 'aws_agent_registry' THEN config ? 'endpoint' AND config ? 'region' AND config - 'endpoint' - 'region' = '{}'::jsonb
        AND jsonb_typeof(config->'endpoint') = 'string' AND jsonb_typeof(config->'region') = 'string'
        AND (config->>'region') ~ '^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$'
        AND (config->>'endpoint') = ('https://agent-registry-control.' || (config->>'region') || '.api.aws')
    WHEN 'google_agent_registry' THEN config ? 'endpoint' AND config ? 'project' AND config ? 'location'
        AND config - 'endpoint' - 'project' - 'location' = '{}'::jsonb
        AND jsonb_typeof(config->'endpoint') = 'string' AND jsonb_typeof(config->'project') = 'string'
        AND jsonb_typeof(config->'location') = 'string'
        AND (config->>'project') ~ '^[a-z][a-z0-9-]{4,28}[a-z0-9]$' AND (config->>'location') ~ '^[a-z][a-z0-9-]{0,62}$'
        AND (config->>'endpoint') = 'https://agentregistry.googleapis.com'
    ELSE false END);

CREATE TABLE shadow_vendor_sightings (
    tenant_id uuid NOT NULL,
    item_id uuid NOT NULL,
    connector_id uuid NOT NULL,
    vendor text NOT NULL,
    vendor_resource_id text NOT NULL,
    region text NOT NULL,
    account text NOT NULL,
    first_seen_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    CONSTRAINT shadow_vendor_sightings_pkey PRIMARY KEY (tenant_id, item_id),
    CONSTRAINT shadow_vendor_sightings_item_fk FOREIGN KEY (item_id, tenant_id) REFERENCES shadow_items (id, tenant_id),
    CONSTRAINT shadow_vendor_sightings_vendor CHECK (vendor IN ('aws', 'google')),
    CONSTRAINT shadow_vendor_sightings_resource CHECK (char_length(vendor_resource_id) BETWEEN 1 AND 256),
    CONSTRAINT shadow_vendor_sightings_region CHECK (region ~ '^[a-z][a-z0-9-]{0,62}$'),
    CONSTRAINT shadow_vendor_sightings_account CHECK (account ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    CONSTRAINT shadow_vendor_sightings_times CHECK (last_seen_at >= first_seen_at)
);
CREATE INDEX shadow_vendor_sightings_seen ON shadow_vendor_sightings (tenant_id, last_seen_at);

ALTER TABLE shadow_vendor_sightings ENABLE ROW LEVEL SECURITY;
ALTER TABLE shadow_vendor_sightings FORCE ROW LEVEL SECURITY;
CREATE POLICY shadow_vendor_sightings_tenant_isolation ON shadow_vendor_sightings
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

-- A sighting belongs to its own tenant's item of the same connector, resource id and vendor kind, and is born with
-- one sighting time. SECURITY INVOKER: the inserting role sees only its own tenant's items.
CREATE FUNCTION shadow_vendor_sightings_admit() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF NEW.first_seen_at IS DISTINCT FROM NEW.last_seen_at OR NOT EXISTS (
        SELECT 1 FROM public.shadow_items s
        WHERE s.id = NEW.item_id AND s.tenant_id = NEW.tenant_id
          AND s.connector_id = NEW.connector_id AND s.external_id = NEW.vendor_resource_id
          AND s.kind::text = CASE NEW.vendor WHEN 'aws' THEN 'aws_agent_registry' WHEN 'google' THEN 'google_agent_registry' END
    ) THEN
        RAISE EXCEPTION 'invalid vendor sighting' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER shadow_vendor_sightings_admit BEFORE INSERT ON shadow_vendor_sightings
    FOR EACH ROW EXECUTE FUNCTION shadow_vendor_sightings_admit();

-- Retained; only last_seen_at changes, and never backwards.
CREATE FUNCTION shadow_vendor_sightings_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
        RAISE EXCEPTION 'vendor sightings are retained' USING ERRCODE = '42501';
    END IF;
    IF (NEW.tenant_id, NEW.item_id, NEW.connector_id, NEW.vendor, NEW.vendor_resource_id, NEW.region, NEW.account, NEW.first_seen_at)
       IS DISTINCT FROM (OLD.tenant_id, OLD.item_id, OLD.connector_id, OLD.vendor, OLD.vendor_resource_id, OLD.region, OLD.account,
       OLD.first_seen_at) OR NEW.last_seen_at < OLD.last_seen_at THEN
        RAISE EXCEPTION 'vendor sighting change not allowed' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER shadow_vendor_sightings_guard BEFORE UPDATE OR DELETE ON shadow_vendor_sightings
    FOR EACH ROW EXECUTE FUNCTION shadow_vendor_sightings_guard();
CREATE TRIGGER shadow_vendor_sightings_no_truncate BEFORE TRUNCATE ON shadow_vendor_sightings
    FOR EACH STATEMENT EXECUTE FUNCTION shadow_vendor_sightings_guard();

REVOKE ALL ON shadow_vendor_sightings FROM PUBLIC;
REVOKE ALL ON FUNCTION shadow_vendor_sightings_admit() FROM PUBLIC;
REVOKE ALL ON FUNCTION shadow_vendor_sightings_guard() FROM PUBLIC;
GRANT SELECT, INSERT ON shadow_vendor_sightings TO tenancy_app;
GRANT UPDATE (last_seen_at) ON shadow_vendor_sightings TO tenancy_app;
