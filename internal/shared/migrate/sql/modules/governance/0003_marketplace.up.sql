-- P6-M02-S01-T01 agp.marketplace catalog. The PLAN names this migration 0011_marketplace;
-- under ruling R15 it takes the next free governance number (0003).
CREATE TYPE agp_listing_state AS ENUM ('pending', 'approved');
CREATE TYPE agp_listing_kind AS ENUM ('agent', 'composite');
CREATE TYPE agp_clone_state AS ENUM ('pending', 'completed');

CREATE TABLE marketplace_listings (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    kind agp_listing_kind NOT NULL,
    agent_id uuid NOT NULL,
    agent_version_id uuid NOT NULL,
    artifact_digest text NOT NULL,
    config_digest text NOT NULL,
    origin agp_agent_mode NOT NULL,
    attachment_mode agp_agent_mode NOT NULL,
    control_mode agp_control_mode NOT NULL,
    observation_traces agp_observation_traces NOT NULL,
    sbom_digest text,
    signature text,
    signing_key_id text,
    state agp_listing_state NOT NULL DEFAULT 'pending',
    created_at timestamptz NOT NULL,
    approved_at timestamptz,
    idempotency_key text NOT NULL,
    CONSTRAINT marketplace_listings_id_tenant UNIQUE (id, tenant_id),
    CONSTRAINT marketplace_listings_idempotency UNIQUE (tenant_id, idempotency_key),
    CONSTRAINT marketplace_listings_agent_fk FOREIGN KEY (agent_id, tenant_id) REFERENCES agents (id, tenant_id),
    CONSTRAINT marketplace_listings_version_fk FOREIGN KEY (agent_version_id, tenant_id) REFERENCES agent_versions (id, tenant_id),
    CONSTRAINT marketplace_listings_artifact_digest CHECK (artifact_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT marketplace_listings_config_digest CHECK (config_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT marketplace_listings_sbom_digest CHECK (sbom_digest IS NULL OR sbom_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT marketplace_listings_signature CHECK (signature IS NULL OR (char_length(signature) BETWEEN 4 AND 1024 AND signature ~ '^[A-Za-z0-9+/]+={0,2}$')),
    CONSTRAINT marketplace_listings_signing_key_id CHECK (signing_key_id IS NULL OR signing_key_id ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
    -- Unmediated (discovered) agents never enter the catalog.
    CONSTRAINT marketplace_listings_not_discovered CHECK (attachment_mode <> 'discovered'),
    -- Approved means signed, SBOM-bound and timestamped; pending carries none of it.
    CONSTRAINT marketplace_listings_approved_signed CHECK (
        (state = 'approved' AND sbom_digest IS NOT NULL AND signature IS NOT NULL AND signing_key_id IS NOT NULL AND approved_at IS NOT NULL)
        OR (state = 'pending' AND signature IS NULL AND signing_key_id IS NULL AND approved_at IS NULL))
);

CREATE INDEX marketplace_listings_catalog ON marketplace_listings (tenant_id, approved_at, id) WHERE state = 'approved';

CREATE TABLE marketplace_listing_components (
    tenant_id uuid NOT NULL,
    listing_id uuid NOT NULL,
    position integer NOT NULL,
    component_listing_id uuid NOT NULL,
    artifact_digest text NOT NULL,
    PRIMARY KEY (tenant_id, listing_id, position),
    CONSTRAINT marketplace_components_listing_fk FOREIGN KEY (listing_id, tenant_id) REFERENCES marketplace_listings (id, tenant_id),
    CONSTRAINT marketplace_components_component_fk FOREIGN KEY (component_listing_id, tenant_id) REFERENCES marketplace_listings (id, tenant_id),
    CONSTRAINT marketplace_components_unique UNIQUE (tenant_id, listing_id, component_listing_id),
    CONSTRAINT marketplace_components_position CHECK (position BETWEEN 1 AND 16),
    CONSTRAINT marketplace_components_not_self CHECK (listing_id <> component_listing_id),
    CONSTRAINT marketplace_components_digest CHECK (artifact_digest ~ '^sha256:[0-9a-f]{64}$')
);

CREATE TABLE marketplace_clones (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    listing_id uuid NOT NULL,
    name text NOT NULL,
    sponsor_principal_id uuid NOT NULL,
    artifact_digest text NOT NULL,
    config_digest text NOT NULL,
    agent_id uuid,
    agent_version_id uuid,
    state agp_clone_state NOT NULL DEFAULT 'pending',
    created_at timestamptz NOT NULL,
    completed_at timestamptz,
    request_sha256 text NOT NULL,
    idempotency_key text NOT NULL,
    CONSTRAINT marketplace_clones_idempotency UNIQUE (tenant_id, idempotency_key),
    CONSTRAINT marketplace_clones_listing_fk FOREIGN KEY (listing_id, tenant_id) REFERENCES marketplace_listings (id, tenant_id),
    CONSTRAINT marketplace_clones_agent_fk FOREIGN KEY (agent_id, tenant_id) REFERENCES agents (id, tenant_id),
    CONSTRAINT marketplace_clones_version_fk FOREIGN KEY (agent_version_id, tenant_id) REFERENCES agent_versions (id, tenant_id),
    CONSTRAINT marketplace_clones_name CHECK (char_length(btrim(name)) BETWEEN 1 AND 256),
    CONSTRAINT marketplace_clones_artifact_digest CHECK (artifact_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT marketplace_clones_config_digest CHECK (config_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT marketplace_clones_request_sha256 CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT marketplace_clones_completed CHECK (
        (state = 'completed') = (agent_id IS NOT NULL AND agent_version_id IS NOT NULL AND completed_at IS NOT NULL)
        AND (state = 'completed' OR (agent_id IS NULL AND agent_version_id IS NULL AND completed_at IS NULL)))
);

-- The version pin is immutable: a listing's digests must equal its AgentVersion's at
-- insert; an approved listing never changes again; a component must be an approved
-- listing with the same pin; a completed clone's version must carry the reserved pin
-- (a clone can never follow a live alias).
CREATE FUNCTION marketplace_listing_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'pending' OR NOT EXISTS (
            SELECT 1 FROM agent_versions v
            WHERE v.id = NEW.agent_version_id AND v.tenant_id = NEW.tenant_id AND v.agent_id = NEW.agent_id
              AND v.artifact_digest = NEW.artifact_digest AND v.config_digest = NEW.config_digest) THEN
            RAISE EXCEPTION 'marketplace listing pin does not match its agent version' USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    IF TG_OP = 'DELETE' OR OLD.state <> 'pending' OR NEW.state <> 'approved'
       OR (NEW.id, NEW.tenant_id, NEW.kind, NEW.agent_id, NEW.agent_version_id, NEW.artifact_digest, NEW.config_digest, NEW.origin,
           NEW.attachment_mode, NEW.control_mode, NEW.observation_traces, NEW.sbom_digest, NEW.created_at, NEW.idempotency_key)
          IS DISTINCT FROM
          (OLD.id, OLD.tenant_id, OLD.kind, OLD.agent_id, OLD.agent_version_id, OLD.artifact_digest, OLD.config_digest, OLD.origin,
           OLD.attachment_mode, OLD.control_mode, OLD.observation_traces, OLD.sbom_digest, OLD.created_at, OLD.idempotency_key) THEN
        RAISE EXCEPTION 'marketplace listing is immutable except pending -> approved' USING ERRCODE = '40001';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION marketplace_component_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP <> 'INSERT' OR NOT EXISTS (
        SELECT 1 FROM marketplace_listings l
        WHERE l.id = NEW.component_listing_id AND l.tenant_id = NEW.tenant_id AND l.state = 'approved'
          AND l.artifact_digest = NEW.artifact_digest) THEN
        RAISE EXCEPTION 'marketplace component must be an approved listing with the same pin' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION marketplace_clone_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'pending' OR NOT EXISTS (
            SELECT 1 FROM marketplace_listings l
            WHERE l.id = NEW.listing_id AND l.tenant_id = NEW.tenant_id AND l.state = 'approved'
              AND l.artifact_digest = NEW.artifact_digest AND l.config_digest = NEW.config_digest) THEN
            RAISE EXCEPTION 'marketplace clone must copy the pin of an approved listing' USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    IF TG_OP = 'DELETE' OR OLD.state <> 'pending' OR NEW.state <> 'completed'
       OR (NEW.id, NEW.tenant_id, NEW.listing_id, NEW.name, NEW.sponsor_principal_id, NEW.artifact_digest, NEW.config_digest,
           NEW.created_at, NEW.request_sha256, NEW.idempotency_key)
          IS DISTINCT FROM
          (OLD.id, OLD.tenant_id, OLD.listing_id, OLD.name, OLD.sponsor_principal_id, OLD.artifact_digest, OLD.config_digest,
           OLD.created_at, OLD.request_sha256, OLD.idempotency_key) THEN
        RAISE EXCEPTION 'marketplace clone is immutable except pending -> completed' USING ERRCODE = '40001';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM agent_versions v
        WHERE v.id = NEW.agent_version_id AND v.tenant_id = NEW.tenant_id AND v.agent_id = NEW.agent_id
          AND v.artifact_digest = NEW.artifact_digest AND v.config_digest = NEW.config_digest) THEN
        RAISE EXCEPTION 'marketplace clone version does not carry the listing pin' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER marketplace_listings_guard
    BEFORE INSERT OR UPDATE OR DELETE ON marketplace_listings
    FOR EACH ROW EXECUTE FUNCTION marketplace_listing_guard();
CREATE TRIGGER marketplace_components_guard
    BEFORE INSERT OR UPDATE OR DELETE ON marketplace_listing_components
    FOR EACH ROW EXECUTE FUNCTION marketplace_component_guard();
CREATE TRIGGER marketplace_clones_guard
    BEFORE INSERT OR UPDATE OR DELETE ON marketplace_clones
    FOR EACH ROW EXECUTE FUNCTION marketplace_clone_guard();

ALTER TABLE marketplace_listings ENABLE ROW LEVEL SECURITY;
ALTER TABLE marketplace_listings FORCE ROW LEVEL SECURITY;
ALTER TABLE marketplace_listing_components ENABLE ROW LEVEL SECURITY;
ALTER TABLE marketplace_listing_components FORCE ROW LEVEL SECURITY;
ALTER TABLE marketplace_clones ENABLE ROW LEVEL SECURITY;
ALTER TABLE marketplace_clones FORCE ROW LEVEL SECURITY;

CREATE POLICY marketplace_listings_tenant_isolation ON marketplace_listings
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY marketplace_components_tenant_isolation ON marketplace_listing_components
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY marketplace_clones_tenant_isolation ON marketplace_clones
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

REVOKE ALL ON marketplace_listings, marketplace_listing_components, marketplace_clones FROM PUBLIC;
REVOKE ALL ON FUNCTION marketplace_listing_guard(), marketplace_component_guard(), marketplace_clone_guard() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION marketplace_listing_guard(), marketplace_component_guard(), marketplace_clone_guard() TO tenancy_app;
GRANT SELECT, INSERT ON marketplace_listings, marketplace_listing_components, marketplace_clones TO tenancy_app;
GRANT UPDATE (state, signature, signing_key_id, approved_at) ON marketplace_listings TO tenancy_app;
GRANT UPDATE (agent_id, agent_version_id, state, completed_at) ON marketplace_clones TO tenancy_app;
