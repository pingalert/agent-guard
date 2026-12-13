-- P3-M02-S01-T01 agp.tools capability registry. Public tool identity is the dotted
-- capability name (github.pr.merge style); the uuid ids are row keys used only as the
-- ActionEnvelopeV1/CloudEvent resource id (P0 requires UUIDv7 there), never a public ID type.
CREATE TYPE agp_tool_base_risk AS ENUM ('low', 'medium', 'high');
CREATE TYPE agp_tool_reversibility AS ENUM ('reversible', 'compensable', 'irreversible');

-- MCP server inventory stub: recorded metadata only; the platform never connects to it here.
CREATE TABLE mcp_servers (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    endpoint_ref text NOT NULL,
    declared_tools text[] NOT NULL,
    created_at timestamptz NOT NULL,
    idempotency_key text NOT NULL,
    CONSTRAINT mcp_servers_id_tenant UNIQUE (id, tenant_id),
    CONSTRAINT mcp_servers_name UNIQUE (tenant_id, name),
    CONSTRAINT mcp_servers_idempotency UNIQUE (tenant_id, idempotency_key),
    CONSTRAINT mcp_servers_name_format CHECK (char_length(name) <= 128 AND name ~ '^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$'),
    -- An opaque scheme:name reference, never a URL or a path (no SSRF or traversal surface).
    CONSTRAINT mcp_servers_endpoint_ref CHECK (endpoint_ref ~ '^[a-z][a-z0-9-]{0,31}:[a-z0-9][a-z0-9._-]{0,127}$' AND position('..' IN endpoint_ref) = 0),
    CONSTRAINT mcp_servers_declared_tools CHECK (cardinality(declared_tools) <= 256 AND array_position(declared_tools, NULL) IS NULL)
);

CREATE TABLE tools (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    description text NOT NULL,
    mcp_server_ref text,
    version integer NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    idempotency_key text NOT NULL,
    CONSTRAINT tools_id_tenant UNIQUE (id, tenant_id),
    -- A capability name is never reused within a tenant, even after soft delete.
    CONSTRAINT tools_name UNIQUE (tenant_id, name),
    CONSTRAINT tools_idempotency UNIQUE (tenant_id, idempotency_key),
    CONSTRAINT tools_mcp_server_fk FOREIGN KEY (tenant_id, mcp_server_ref) REFERENCES mcp_servers (tenant_id, name),
    CONSTRAINT tools_name_format CHECK (char_length(name) <= 128 AND name ~ '^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$'),
    CONSTRAINT tools_description_bounds CHECK (char_length(description) <= 1024),
    CONSTRAINT tools_version_positive CHECK (version >= 1)
);

CREATE INDEX tools_tenant_live ON tools (tenant_id, name) WHERE deleted_at IS NULL;

CREATE TABLE tool_versions (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    tool_id uuid NOT NULL,
    ordinal integer NOT NULL,
    json_schema jsonb NOT NULL,
    base_risk agp_tool_base_risk NOT NULL,
    reversibility agp_tool_reversibility NOT NULL,
    environments text[] NOT NULL,
    created_at timestamptz NOT NULL,
    idempotency_key text NOT NULL,
    CONSTRAINT tool_versions_tool_fk FOREIGN KEY (tool_id, tenant_id) REFERENCES tools (id, tenant_id),
    CONSTRAINT tool_versions_ordinal UNIQUE (tenant_id, tool_id, ordinal),
    CONSTRAINT tool_versions_idempotency UNIQUE (tenant_id, idempotency_key),
    CONSTRAINT tool_versions_ordinal_positive CHECK (ordinal >= 1),
    CONSTRAINT tool_versions_schema_object CHECK (jsonb_typeof(json_schema) = 'object' AND json_schema->>'type' = 'object'),
    -- Canonical behavioral environments only; legacy prod and airgap are not tool environments.
    CONSTRAINT tool_versions_environments CHECK (
        cardinality(environments) >= 1
        AND environments <@ ARRAY['local', 'ci', 'staging', 'prod-saas', 'dedicated', 'hybrid-control', 'hybrid-dp']::text[])
);

CREATE FUNCTION agp_tool_reject_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'tool version is immutable' USING ERRCODE = '40001';
END;
$$;

CREATE TRIGGER tool_versions_immutable
    BEFORE UPDATE OR DELETE ON tool_versions
    FOR EACH ROW EXECUTE FUNCTION agp_tool_reject_mutation();

ALTER TABLE mcp_servers ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_servers FORCE ROW LEVEL SECURITY;
ALTER TABLE tools ENABLE ROW LEVEL SECURITY;
ALTER TABLE tools FORCE ROW LEVEL SECURITY;
ALTER TABLE tool_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE tool_versions FORCE ROW LEVEL SECURITY;

CREATE POLICY mcp_servers_tenant_isolation ON mcp_servers
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY tools_tenant_isolation ON tools
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY tool_versions_tenant_isolation ON tool_versions
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

REVOKE ALL ON mcp_servers, tools, tool_versions FROM PUBLIC;
REVOKE ALL ON FUNCTION agp_tool_reject_mutation() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agp_tool_reject_mutation() TO tenancy_app;
GRANT SELECT, INSERT ON mcp_servers, tools, tool_versions TO tenancy_app;
GRANT UPDATE (description, mcp_server_ref, version, updated_at, deleted_at) ON tools TO tenancy_app;
