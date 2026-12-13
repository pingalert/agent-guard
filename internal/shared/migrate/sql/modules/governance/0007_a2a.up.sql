-- P6-M01-S02-T01 agp.a2a PeerCall resource (PLAN literal 0010_a2a, renumbered to the next
-- free governance version 0007 per R15/R28). A PeerCall authorizes one agent (caller) to
-- call another agent (callee) for one dotted tool capability in one canonical environment
-- at a trust tier (untrusted < internal < prod-write). chain_depth is the callee's hop depth
-- counted like a P4 Delegation (Alice->A = 1 is a delegation, A->B = 2 is a peer call); the
-- hard cap is 3, so a peer call sits at 2 or 3. root_principal_id is the human at the root
-- of the caller's authority, who alone may create the hop. source_kind/source_id name the
-- grant the caller's authority rests on (a delegations row or an upstream a2a_peer_calls
-- row); expires_at never exceeds that grant's expiry, and the Tool Gateway re-verifies the
-- source chain on every call, so revoking the source denies every derived hop. It reads this
-- table read-only under tenant RLS on every agent-to-agent invoke when agp.a2a is on.
CREATE TABLE a2a_peer_calls (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    caller_agent_id uuid NOT NULL,
    callee_agent_id uuid NOT NULL,
    root_principal_id uuid NOT NULL,
    capability text NOT NULL,
    environment text NOT NULL,
    trust_tier text NOT NULL,
    chain_depth integer NOT NULL,
    state text NOT NULL DEFAULT 'active',
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    idempotency_key text NOT NULL,
    source_kind text NOT NULL,
    source_id uuid NOT NULL,
    CONSTRAINT a2a_peer_calls_source CHECK (source_kind IN ('delegation', 'peer_call')),
    CONSTRAINT a2a_peer_calls_id_tenant UNIQUE (id, tenant_id),
    CONSTRAINT a2a_peer_calls_idempotency UNIQUE (tenant_id, idempotency_key),
    CONSTRAINT a2a_peer_calls_not_self CHECK (caller_agent_id <> callee_agent_id),
    CONSTRAINT a2a_peer_calls_depth CHECK (chain_depth BETWEEN 2 AND 3),
    CONSTRAINT a2a_peer_calls_tier CHECK (trust_tier IN ('untrusted', 'internal', 'prod-write')),
    CONSTRAINT a2a_peer_calls_capability CHECK (capability ~ '^[a-z][a-z0-9_-]{0,62}(\.[a-z][a-z0-9_-]{0,62}){1,7}$'),
    CONSTRAINT a2a_peer_calls_environment CHECK (environment IN ('local', 'ci', 'staging', 'prod-saas', 'dedicated', 'hybrid-control', 'hybrid-dp', 'airgap')),
    CONSTRAINT a2a_peer_calls_window CHECK (expires_at > created_at AND expires_at <= created_at + interval '24 hours'),
    CONSTRAINT a2a_peer_calls_state CHECK (state IN ('active', 'revoked') AND (state = 'revoked') = (revoked_at IS NOT NULL))
);

CREATE INDEX a2a_peer_calls_callee ON a2a_peer_calls (tenant_id, callee_agent_id, capability, environment, created_at, id);

-- PeerCalls are immutable; the only transition is active -> revoked (terminal).
CREATE FUNCTION agp_a2a_peer_call_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'a2a peer calls are retained' USING ERRCODE = '40001';
    END IF;
    IF OLD.state <> 'active' OR NEW.state <> 'revoked' OR NEW.revoked_at IS NULL THEN
        RAISE EXCEPTION 'a2a peer call state transition not allowed' USING ERRCODE = '40001';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER a2a_peer_calls_guard
    BEFORE UPDATE OR DELETE ON a2a_peer_calls
    FOR EACH ROW EXECUTE FUNCTION agp_a2a_peer_call_guard();

ALTER TABLE a2a_peer_calls ENABLE ROW LEVEL SECURITY;
ALTER TABLE a2a_peer_calls FORCE ROW LEVEL SECURITY;

CREATE POLICY a2a_peer_calls_tenant_isolation ON a2a_peer_calls
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

REVOKE ALL ON a2a_peer_calls FROM PUBLIC;
REVOKE ALL ON FUNCTION agp_a2a_peer_call_guard() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agp_a2a_peer_call_guard() TO tenancy_app;
GRANT SELECT, INSERT ON a2a_peer_calls TO tenancy_app;
GRANT UPDATE (state, revoked_at) ON a2a_peer_calls TO tenancy_app;
