-- P6-M02-S02-T01 shadow inventory (agp.shadow): observe-only connector observations.
-- The PLAN names this 0012_shadow_inventory; R15 renumbers it to the next free governance
-- version. Every item links to an agent registry row (P3-M01-S01-T01) that the connector
-- created with origin=discovered. Items are immutable observations: discovered, 0 percent
-- coverage and never QUALIFY-eligible (P3-M02-S04-T01 coverage table: discovered=0).
CREATE TYPE agp_shadow_kind AS ENUM ('cloud_agent', 'unusual_sa', 'mcp_list', 'http_inventory');
CREATE TYPE agp_shadow_quarantine_reason AS ENUM (
    'invalid_feed', 'kind_mismatch', 'too_many_items', 'missing_field', 'invalid_field',
    'credential_like_content', 'duplicate_item');

CREATE TABLE shadow_items (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    connector_id uuid NOT NULL,
    kind agp_shadow_kind NOT NULL,
    external_id text NOT NULL,
    source_feed text NOT NULL,
    origin agp_agent_mode NOT NULL,
    attachment_mode agp_agent_mode NOT NULL,
    coverage_percent smallint NOT NULL,
    qualify_eligible boolean NOT NULL,
    observed_at timestamptz NOT NULL,
    idempotency_key text NOT NULL,
    CONSTRAINT shadow_items_agent_fk FOREIGN KEY (agent_id, tenant_id) REFERENCES agents (id, tenant_id),
    CONSTRAINT shadow_items_id_tenant UNIQUE (id, tenant_id),
    CONSTRAINT shadow_items_external UNIQUE (tenant_id, connector_id, external_id),
    CONSTRAINT shadow_items_agent UNIQUE (tenant_id, agent_id),
    CONSTRAINT shadow_items_idempotency UNIQUE (tenant_id, idempotency_key),
    -- Observe-only: a shadow item is discovered, has 0 percent coverage and can never QUALIFY.
    CONSTRAINT shadow_items_observe_only CHECK (
        origin = 'discovered' AND attachment_mode = 'discovered' AND coverage_percent = 0 AND NOT qualify_eligible),
    CONSTRAINT shadow_items_external_bounds CHECK (char_length(external_id) BETWEEN 1 AND 256),
    CONSTRAINT shadow_items_source_feed CHECK (source_feed ~ '^[a-z0-9][a-z0-9._-]{0,63}$')
);

CREATE INDEX shadow_items_tenant_observed ON shadow_items (tenant_id, observed_at, id);

-- Poison items (and rejected feeds) are quarantined per tenant with a sanitized reason code
-- and the sha256 of the raw item; the raw item itself is never stored.
CREATE TABLE shadow_quarantine (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    connector_id uuid NOT NULL,
    source_feed text NOT NULL,
    reason agp_shadow_quarantine_reason NOT NULL,
    item_sha256 text NOT NULL,
    quarantined_at timestamptz NOT NULL,
    idempotency_key text NOT NULL,
    CONSTRAINT shadow_quarantine_item UNIQUE (tenant_id, connector_id, item_sha256),
    CONSTRAINT shadow_quarantine_idempotency UNIQUE (tenant_id, idempotency_key),
    CONSTRAINT shadow_quarantine_sha CHECK (item_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT shadow_quarantine_source_feed CHECK (source_feed ~ '^[a-z0-9][a-z0-9._-]{0,63}$')
);

-- A shadow item may only reference a live agent that is itself discovered and not
-- QUALIFY-eligible, so the registry row and the observation cannot disagree at insert.
CREATE FUNCTION agp_shadow_item_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM agents a
        WHERE a.id = NEW.agent_id AND a.tenant_id = NEW.tenant_id AND a.deleted_at IS NULL
          AND a.origin = 'discovered' AND a.attachment_mode = 'discovered' AND NOT a.qualify_eligible
    ) THEN
        RAISE EXCEPTION 'shadow item must reference a discovered, non-qualify-eligible agent' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER shadow_items_guard
    BEFORE INSERT ON shadow_items
    FOR EACH ROW EXECUTE FUNCTION agp_shadow_item_guard();

-- The agent registry row behind a shadow item stays discovered: once an agent is referenced
-- by shadow_items, no update (registry PATCH, application role or owner role) may change its
-- origin or tenant, move attachment_mode away from 'discovered', or make it QUALIFY-eligible.
-- Scoped to shadow-referenced agents so P3 semantics for agents P3 registers are unchanged.
-- SECURITY INVOKER: the updater can only reach agents rows of its own tenant, and the same
-- tenant's shadow_items are visible to it.
CREATE FUNCTION agp_shadow_agent_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM shadow_items s WHERE s.agent_id = OLD.id AND s.tenant_id = OLD.tenant_id)
       AND (NEW.origin IS DISTINCT FROM OLD.origin
            OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
            OR NEW.attachment_mode IS DISTINCT FROM 'discovered'
            OR NEW.qualify_eligible) THEN
        RAISE EXCEPTION 'a discovered shadow agent stays discovered and never QUALIFY-eligible' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER agents_shadow_guard
    BEFORE UPDATE ON agents
    FOR EACH ROW EXECUTE FUNCTION agp_shadow_agent_guard();

ALTER TABLE shadow_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE shadow_items FORCE ROW LEVEL SECURITY;
ALTER TABLE shadow_quarantine ENABLE ROW LEVEL SECURITY;
ALTER TABLE shadow_quarantine FORCE ROW LEVEL SECURITY;

CREATE POLICY shadow_items_tenant_isolation ON shadow_items
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY shadow_quarantine_tenant_isolation ON shadow_quarantine
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

-- Observations are append-only for the application role: no UPDATE or DELETE grant, so no
-- write path can flip qualify_eligible, coverage_percent or origin after insert.
REVOKE ALL ON shadow_items, shadow_quarantine FROM PUBLIC;
REVOKE ALL ON FUNCTION agp_shadow_item_guard(), agp_shadow_agent_guard() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agp_shadow_item_guard(), agp_shadow_agent_guard() TO tenancy_app;
GRANT SELECT, INSERT ON shadow_items, shadow_quarantine TO tenancy_app;
