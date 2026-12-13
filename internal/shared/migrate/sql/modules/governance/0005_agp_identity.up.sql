-- P4-M01-S01-T01 agp.identity Delegation resource (PLAN literal 0003_agp_identity,
-- renumbered to governance 0005 per R15/R28). A delegation hands a bounded subset of the
-- grantor's authority to a grantee: dotted capability names, a subset of the canonical
-- environments, a [not_before, expires_at) window and the sponsor that must match the
-- grantee agent's registry sponsor. chain_depth is the hop count from the human grantor
-- (Alice->agent = 1); the hard cap is 3. The Tool Gateway reads this table read-only under
-- tenant RLS on every invoke when agp.identity is on.
CREATE TABLE delegations (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    grantor_principal_id uuid NOT NULL,
    grantee_principal_id uuid NOT NULL,
    parent_id uuid,
    capabilities text[] NOT NULL,
    environments text[] NOT NULL,
    not_before timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    chain_depth integer NOT NULL,
    sponsor_principal_id uuid NOT NULL,
    state text NOT NULL DEFAULT 'active',
    created_at timestamptz NOT NULL,
    revoked_at timestamptz,
    idempotency_key text NOT NULL,
    CONSTRAINT delegations_id_tenant UNIQUE (id, tenant_id),
    CONSTRAINT delegations_idempotency UNIQUE (tenant_id, idempotency_key),
    CONSTRAINT delegations_parent_fk FOREIGN KEY (parent_id, tenant_id) REFERENCES delegations (id, tenant_id),
    CONSTRAINT delegations_not_self CHECK (grantor_principal_id <> grantee_principal_id),
    CONSTRAINT delegations_depth CHECK (chain_depth BETWEEN 1 AND 3),
    CONSTRAINT delegations_root CHECK ((parent_id IS NULL) = (chain_depth = 1)),
    CONSTRAINT delegations_window CHECK (expires_at > not_before),
    CONSTRAINT delegations_capabilities CHECK (cardinality(capabilities) BETWEEN 1 AND 64 AND array_position(capabilities, NULL) IS NULL),
    CONSTRAINT delegations_environments CHECK (cardinality(environments) BETWEEN 1 AND 7 AND array_position(environments, NULL) IS NULL
        AND environments <@ ARRAY['local', 'ci', 'staging', 'prod-saas', 'dedicated', 'hybrid-control', 'hybrid-dp']::text[]),
    CONSTRAINT delegations_state CHECK (state IN ('active', 'revoked') AND (state = 'revoked') = (revoked_at IS NOT NULL))
);

CREATE INDEX delegations_pair ON delegations (tenant_id, grantor_principal_id, grantee_principal_id, created_at, id);

-- Grants are immutable; the only transition is active -> revoked (terminal).
CREATE FUNCTION agp_delegation_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'delegations are retained' USING ERRCODE = '40001';
    END IF;
    IF OLD.state <> 'active' OR NEW.state <> 'revoked' OR NEW.revoked_at IS NULL THEN
        RAISE EXCEPTION 'delegation state transition not allowed' USING ERRCODE = '40001';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER delegations_guard
    BEFORE UPDATE OR DELETE ON delegations
    FOR EACH ROW EXECUTE FUNCTION agp_delegation_guard();

ALTER TABLE delegations ENABLE ROW LEVEL SECURITY;
ALTER TABLE delegations FORCE ROW LEVEL SECURITY;

CREATE POLICY delegations_tenant_isolation ON delegations
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

REVOKE ALL ON delegations FROM PUBLIC;
REVOKE ALL ON FUNCTION agp_delegation_guard() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agp_delegation_guard() TO tenancy_app;
GRANT SELECT, INSERT ON delegations TO tenancy_app;
GRANT UPDATE (state, revoked_at) ON delegations TO tenancy_app;
