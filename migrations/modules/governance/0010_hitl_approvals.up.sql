-- P4-M02-S02-T01 HITL tool approval (PLAN literal 0004_hitl_approvals, renumbered to
-- governance 0010 per R15/R28: main ends at 0009_taint_ifc). One row is one
-- ApprovalRequest for exactly one refused Tool Gateway invoke (risk band "approve",
-- 412 hitl_required). It is NOT a maker-checker ChangeRequest (P4-M06-S01-T01 owns SoD
-- objects in their own table): kind is pinned to 'tool_invoke' and no control-plane
-- change can be stored here.
--
-- The refused invocation (envelope, tool_version, arguments) lives in the P0 ObjectStore
-- under the tenant prefix; args_ref is its key and args_sha256 binds it. risk_score and
-- risk_breakdown are requester-reported display values, never an authorization input (the
-- gateway recomputes risk on resume). state moves pending -> approved | denied | expired
-- exactly once (terminal). A decider is never the requester (separation of duties).
-- token_state records the one-shot CapabilityTokenV1 lifecycle (none -> issued ->
-- consumed | revoked); only its jti is stored, never the token or its MAC. resume_state
-- records whether the approved call was resumed at the Tool Gateway. Tenant-scoped with
-- forced RLS on app.tenant_id; rows are retained (no DELETE), also with the packs off.
CREATE TABLE hitl_approval_requests (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    kind text NOT NULL DEFAULT 'tool_invoke',
    agent_run_id uuid NOT NULL,
    capability text NOT NULL,
    tool_version integer NOT NULL,
    resource_type text NOT NULL,
    resource_id uuid NOT NULL,
    environment text NOT NULL,
    args_ref text NOT NULL,
    args_sha256 text NOT NULL,
    risk_score integer NOT NULL,
    risk_breakdown jsonb NOT NULL DEFAULT '[]'::jsonb,
    state text NOT NULL DEFAULT 'pending',
    requester_principal_id uuid NOT NULL,
    decider_principal_id uuid,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    decided_at timestamptz,
    token_state text NOT NULL DEFAULT 'none',
    token_jti uuid,
    resume_state text NOT NULL DEFAULT 'waiting',
    resumed_at timestamptz,
    idempotency_key text NOT NULL,
    request_sha256 text NOT NULL,
    CONSTRAINT hitl_approval_requests_idempotency UNIQUE (tenant_id, idempotency_key),
    CONSTRAINT hitl_approval_requests_kind CHECK (kind = 'tool_invoke'),
    CONSTRAINT hitl_approval_requests_capability CHECK (capability ~ '^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$' AND length(capability) <= 128),
    CONSTRAINT hitl_approval_requests_tool_version CHECK (tool_version >= 1),
    CONSTRAINT hitl_approval_requests_resource_type CHECK (resource_type ~ '^[a-z][a-z0-9_.-]{0,63}$'),
    CONSTRAINT hitl_approval_requests_environment CHECK (environment IN ('local', 'ci', 'staging', 'prod-saas', 'dedicated', 'hybrid-control', 'hybrid-dp')),
    CONSTRAINT hitl_approval_requests_args CHECK (args_sha256 ~ '^[0-9a-f]{64}$' AND args_ref LIKE 'tenants/' || tenant_id::text || '/hitl/approvals/%'),
    CONSTRAINT hitl_approval_requests_risk CHECK (risk_score BETWEEN 0 AND 100 AND jsonb_typeof(risk_breakdown) = 'array'),
    CONSTRAINT hitl_approval_requests_state CHECK (state IN ('pending', 'approved', 'denied', 'expired') AND (state = 'pending') = (decided_at IS NULL)),
    CONSTRAINT hitl_approval_requests_decider CHECK ((state IN ('approved', 'denied')) = (decider_principal_id IS NOT NULL)),
    CONSTRAINT hitl_approval_requests_separation_of_duties CHECK (decider_principal_id IS NULL OR decider_principal_id <> requester_principal_id),
    CONSTRAINT hitl_approval_requests_window CHECK (expires_at > created_at),
    CONSTRAINT hitl_approval_requests_token CHECK (token_state IN ('none', 'issued', 'consumed', 'revoked')
        AND (token_state = 'none') = (token_jti IS NULL) AND (token_state = 'none' OR state = 'approved')),
    CONSTRAINT hitl_approval_requests_resume CHECK (resume_state IN ('waiting', 'resumed', 'failed')
        AND (resume_state = 'waiting') = (resumed_at IS NULL) AND (resume_state = 'waiting' OR state = 'approved'))
);

CREATE INDEX hitl_approval_requests_inbox ON hitl_approval_requests (tenant_id, state, created_at, id);

-- Decisions are terminal and every other column is immutable.
CREATE FUNCTION agp_hitl_approval_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'approval requests are retained' USING ERRCODE = '40001';
    END IF;
    IF (NEW.id, NEW.tenant_id, NEW.kind, NEW.agent_run_id, NEW.capability, NEW.tool_version, NEW.resource_type, NEW.resource_id,
        NEW.environment, NEW.args_ref, NEW.args_sha256, NEW.risk_score, NEW.risk_breakdown, NEW.requester_principal_id,
        NEW.created_at, NEW.expires_at, NEW.idempotency_key, NEW.request_sha256)
       IS DISTINCT FROM
       (OLD.id, OLD.tenant_id, OLD.kind, OLD.agent_run_id, OLD.capability, OLD.tool_version, OLD.resource_type, OLD.resource_id,
        OLD.environment, OLD.args_ref, OLD.args_sha256, OLD.risk_score, OLD.risk_breakdown, OLD.requester_principal_id,
        OLD.created_at, OLD.expires_at, OLD.idempotency_key, OLD.request_sha256) THEN
        RAISE EXCEPTION 'approval request fields are immutable' USING ERRCODE = '40001';
    END IF;
    IF OLD.state <> 'pending' AND (NEW.state, NEW.decider_principal_id, NEW.decided_at) IS DISTINCT FROM (OLD.state, OLD.decider_principal_id, OLD.decided_at) THEN
        RAISE EXCEPTION 'approval decision is terminal' USING ERRCODE = '40001';
    END IF;
    IF NEW.token_state <> OLD.token_state AND NOT (
        (OLD.token_state = 'none' AND NEW.token_state = 'issued') OR
        (OLD.token_state = 'issued' AND NEW.token_state IN ('consumed', 'revoked'))) THEN
        RAISE EXCEPTION 'capability token transition not allowed' USING ERRCODE = '40001';
    END IF;
    IF OLD.token_state <> 'none' AND NEW.token_jti IS DISTINCT FROM OLD.token_jti THEN
        RAISE EXCEPTION 'capability token id is immutable' USING ERRCODE = '40001';
    END IF;
    IF OLD.resume_state <> 'waiting' AND (NEW.resume_state, NEW.resumed_at) IS DISTINCT FROM (OLD.resume_state, OLD.resumed_at) THEN
        RAISE EXCEPTION 'resume outcome is terminal' USING ERRCODE = '40001';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER hitl_approval_requests_guard
    BEFORE UPDATE OR DELETE ON hitl_approval_requests
    FOR EACH ROW EXECUTE FUNCTION agp_hitl_approval_guard();

ALTER TABLE hitl_approval_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE hitl_approval_requests FORCE ROW LEVEL SECURITY;

CREATE POLICY hitl_approval_requests_tenant_isolation ON hitl_approval_requests
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

REVOKE ALL ON hitl_approval_requests FROM PUBLIC;
REVOKE ALL ON FUNCTION agp_hitl_approval_guard() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agp_hitl_approval_guard() TO tenancy_app;
GRANT SELECT, INSERT ON hitl_approval_requests TO tenancy_app;
GRANT UPDATE (state, decider_principal_id, decided_at, token_state, token_jti, resume_state, resumed_at) ON hitl_approval_requests TO tenancy_app;
