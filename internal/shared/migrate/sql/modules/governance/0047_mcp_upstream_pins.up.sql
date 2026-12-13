-- AR-014b (AH-0180), governance 0047: upstream MCP servers as executors, with definition pinning and quarantine.
--
--   tool_version_mcp_definitions  one row per tool version an upstream MCP server serves: the server (an mcp_servers
--                                 name of the tenant, the tool's mcp_server_ref when the version was created), the
--                                 tool's name on that server, the pinned definition (the canonical JSON of name,
--                                 title, description, inputSchema, outputSchema and annotations, internal/shared/mcpdef)
--                                 and its digest. Written by the tool registry in the version's own transaction,
--                                 never changed or removed. The version's json_schema is the definition's inputSchema
--                                 and its description the definition's description when it has one.
--   mcp_tool_quarantines          one row per pinned version whose upstream definition the Tool Gateway found changed:
--                                 the digest it observed (NULL: the upstream no longer lists the tool, or lists it
--                                 twice or unreadably), the request that found it and when. Written by tool-gw, never
--                                 changed or removed. A quarantined version is refused 409 tool_definition_changed; a
--                                 new version pinning the definition again is the re-approval.
--
-- Backfill rule: none (new tables; no existing version is an upstream version). Locks: new tables only; their foreign
-- keys briefly take SHARE ROW EXCLUSIVE on tool_versions and mcp_servers.

CREATE TABLE tool_version_mcp_definitions (
    tenant_id uuid NOT NULL,
    tool_id uuid NOT NULL,
    ordinal integer NOT NULL,
    server_name text NOT NULL,
    upstream_name text NOT NULL,
    definition jsonb NOT NULL,
    definition_sha256 text NOT NULL,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, tool_id, ordinal),
    CONSTRAINT tool_version_mcp_definitions_version FOREIGN KEY (tenant_id, tool_id, ordinal) REFERENCES tool_versions (tenant_id, tool_id, ordinal),
    CONSTRAINT tool_version_mcp_definitions_server FOREIGN KEY (tenant_id, server_name) REFERENCES mcp_servers (tenant_id, name),
    CONSTRAINT tool_version_mcp_definitions_name CHECK (upstream_name ~ '^[A-Za-z0-9_.-]{1,128}$' AND definition->>'name' = upstream_name),
    CONSTRAINT tool_version_mcp_definitions_definition CHECK (jsonb_typeof(definition) = 'object'
        AND jsonb_typeof(definition->'inputSchema') = 'object' AND octet_length(definition::text) <= 262144),
    CONSTRAINT tool_version_mcp_definitions_digest CHECK (definition_sha256 ~ '^sha256:[0-9a-f]{64}$')
);

-- A definition is pinned to a version of a tool bound to that server, whose argument schema is the definition's
-- inputSchema and whose description is the definition's when the definition has one.
CREATE FUNCTION agp_tool_version_mcp_definition_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
DECLARE
    ver record;
BEGIN
    SELECT t.mcp_server_ref, t.deleted_at, v.json_schema, v.description INTO ver FROM tool_versions v
      JOIN tools t ON t.id = v.tool_id AND t.tenant_id = v.tenant_id
     WHERE v.tenant_id = NEW.tenant_id AND v.tool_id = NEW.tool_id AND v.ordinal = NEW.ordinal;
    IF ver.mcp_server_ref IS DISTINCT FROM NEW.server_name
       OR ver.deleted_at IS NOT NULL
       OR ver.json_schema IS DISTINCT FROM NEW.definition->'inputSchema'
       OR (NEW.definition ? 'description' AND ver.description IS DISTINCT FROM NEW.definition->>'description') THEN
        RAISE EXCEPTION 'an mcp definition is pinned only to a version of a tool bound to its server, with its schema and description' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER tool_version_mcp_definitions_guard
    BEFORE INSERT ON tool_version_mcp_definitions
    FOR EACH ROW EXECUTE FUNCTION agp_tool_version_mcp_definition_guard();
CREATE TRIGGER tool_version_mcp_definitions_immutable
    BEFORE UPDATE OR DELETE ON tool_version_mcp_definitions
    FOR EACH ROW EXECUTE FUNCTION agp_tool_reject_mutation();

CREATE TABLE mcp_tool_quarantines (
    tenant_id uuid NOT NULL,
    tool_id uuid NOT NULL,
    ordinal integer NOT NULL,
    observed_sha256 text,
    request_id uuid NOT NULL,
    quarantined_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, tool_id, ordinal),
    CONSTRAINT mcp_tool_quarantines_definition FOREIGN KEY (tenant_id, tool_id, ordinal) REFERENCES tool_version_mcp_definitions (tenant_id, tool_id, ordinal),
    CONSTRAINT mcp_tool_quarantines_observed CHECK (observed_sha256 IS NULL OR observed_sha256 ~ '^sha256:[0-9a-f]{64}$')
);

CREATE TRIGGER mcp_tool_quarantines_immutable
    BEFORE UPDATE OR DELETE ON mcp_tool_quarantines
    FOR EACH ROW EXECUTE FUNCTION agp_tool_reject_mutation();

ALTER TABLE tool_version_mcp_definitions ENABLE ROW LEVEL SECURITY;
ALTER TABLE tool_version_mcp_definitions FORCE ROW LEVEL SECURITY;
ALTER TABLE mcp_tool_quarantines ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_tool_quarantines FORCE ROW LEVEL SECURITY;

CREATE POLICY tool_version_mcp_definitions_tenant_isolation ON tool_version_mcp_definitions
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY mcp_tool_quarantines_tenant_isolation ON mcp_tool_quarantines
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

REVOKE ALL ON tool_version_mcp_definitions, mcp_tool_quarantines FROM PUBLIC;
REVOKE ALL ON FUNCTION agp_tool_version_mcp_definition_guard() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agp_tool_version_mcp_definition_guard() TO tenancy_app;
GRANT SELECT, INSERT ON tool_version_mcp_definitions, mcp_tool_quarantines TO tenancy_app;
