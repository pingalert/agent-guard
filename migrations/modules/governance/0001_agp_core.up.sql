CREATE TYPE agp_agent_mode AS ENUM ('hosted', 'attached', 'protocol', 'external', 'discovered');
CREATE TYPE agp_control_mode AS ENUM ('observe', 'enforce');
CREATE TYPE agp_observation_traces AS ENUM ('off', 'optional', 'required');
CREATE TYPE agp_run_state AS ENUM ('running', 'succeeded', 'failed', 'cancelled');
CREATE TYPE agp_environment AS ENUM ('local', 'ci', 'staging', 'prod-saas', 'dedicated', 'hybrid-control', 'hybrid-dp', 'airgap');

CREATE TABLE agents (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    origin agp_agent_mode NOT NULL,
    attachment_mode agp_agent_mode NOT NULL,
    control_mode agp_control_mode NOT NULL,
    observation_traces agp_observation_traces NOT NULL,
    sponsor_principal_id uuid NOT NULL,
    qualify_eligible boolean NOT NULL,
    version integer NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    idempotency_key text NOT NULL,
    CONSTRAINT agents_id_tenant UNIQUE (id, tenant_id),
    CONSTRAINT agents_idempotency UNIQUE (tenant_id, idempotency_key),
    CONSTRAINT agents_name_bounds CHECK (char_length(btrim(name)) BETWEEN 1 AND 256),
    CONSTRAINT agents_version_positive CHECK (version >= 1),
    -- Discovered agents are never mediated, so they can never be QUALIFY-eligible.
    CONSTRAINT agents_discovered_not_qualify_eligible CHECK (NOT (attachment_mode = 'discovered' AND qualify_eligible))
);

CREATE INDEX agents_tenant_origin ON agents (tenant_id, origin, created_at, id) WHERE deleted_at IS NULL;

CREATE TABLE agent_versions (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    ordinal integer NOT NULL,
    artifact_digest text NOT NULL,
    config_digest text NOT NULL,
    created_at timestamptz NOT NULL,
    idempotency_key text NOT NULL,
    CONSTRAINT agent_versions_agent_fk FOREIGN KEY (agent_id, tenant_id) REFERENCES agents (id, tenant_id),
    CONSTRAINT agent_versions_id_tenant UNIQUE (id, tenant_id),
    CONSTRAINT agent_versions_ordinal UNIQUE (tenant_id, agent_id, ordinal),
    CONSTRAINT agent_versions_idempotency UNIQUE (tenant_id, idempotency_key),
    CONSTRAINT agent_versions_ordinal_positive CHECK (ordinal >= 1),
    CONSTRAINT agent_versions_artifact_digest CHECK (artifact_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT agent_versions_config_digest CHECK (config_digest ~ '^sha256:[0-9a-f]{64}$')
);

CREATE TABLE agent_runs (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    agent_version_id uuid NOT NULL,
    purpose text NOT NULL,
    environment agp_environment NOT NULL,
    state agp_run_state NOT NULL DEFAULT 'running',
    started_at timestamptz NOT NULL,
    ended_at timestamptz,
    idempotency_key text NOT NULL,
    CONSTRAINT agent_runs_version_fk FOREIGN KEY (agent_version_id, tenant_id) REFERENCES agent_versions (id, tenant_id),
    CONSTRAINT agent_runs_idempotency UNIQUE (tenant_id, idempotency_key),
    CONSTRAINT agent_runs_purpose CHECK (purpose ~ '^[a-z][a-z0-9_.-]{0,63}$'),
    CONSTRAINT agent_runs_ended CHECK ((state = 'running') = (ended_at IS NULL) AND (ended_at IS NULL OR ended_at >= started_at))
);

CREATE INDEX agent_runs_version ON agent_runs (tenant_id, agent_version_id, started_at);

CREATE FUNCTION agp_reject_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'agent version is immutable' USING ERRCODE = '40001';
END;
$$;

CREATE TRIGGER agent_versions_immutable
    BEFORE UPDATE OR DELETE ON agent_versions
    FOR EACH ROW EXECUTE FUNCTION agp_reject_mutation();

ALTER TABLE agents ENABLE ROW LEVEL SECURITY;
ALTER TABLE agents FORCE ROW LEVEL SECURITY;
ALTER TABLE agent_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_versions FORCE ROW LEVEL SECURITY;
ALTER TABLE agent_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_runs FORCE ROW LEVEL SECURITY;

CREATE POLICY agents_tenant_isolation ON agents
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY agent_versions_tenant_isolation ON agent_versions
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY agent_runs_tenant_isolation ON agent_runs
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

REVOKE ALL ON agents, agent_versions, agent_runs FROM PUBLIC;
REVOKE ALL ON FUNCTION agp_reject_mutation() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agp_reject_mutation() TO tenancy_app;
GRANT SELECT, INSERT ON agents, agent_versions, agent_runs TO tenancy_app;
GRANT UPDATE (name, attachment_mode, control_mode, observation_traces, sponsor_principal_id, qualify_eligible, version, updated_at, deleted_at) ON agents TO tenancy_app;
GRANT UPDATE (state, ended_at) ON agent_runs TO tenancy_app;
