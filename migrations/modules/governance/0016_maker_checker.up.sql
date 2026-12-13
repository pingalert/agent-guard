-- P4-M06-S01-T01 maker-checker separation of duties, governance 0016 (R135 I12; replaces the
-- stale 0005_maker_checker of the base SPEC/PLAN). Merges after N3 0013, NT4 0014 and NT7
-- 0015 (R56: committed unregistered, registered in the task's merge round).
--
-- Three tenant-scoped tables, each with forced RLS on app.tenant_id:
--
--   sod_change_requests       one maker-checker ChangeRequest (NOT a HITL ApprovalRequest:
--                             no tool invoke, no capability token). The maker and checker are
--                             always different principals; an auditor or security-lead is
--                             never a maker; a decision is terminal; every identifying column
--                             is immutable; rows are retained (no DELETE).
--   tool_high_consequence     the operator-declared high_consequence flag of one tool version
--                             (R132 source (i)), written ONLY with an approved policy_change
--                             ChangeRequest whose payload names exactly that value.
--   hitl_approval_co_approvals the HITL second approvers of one ApprovalRequest (R135 I5):
--                             append-only, never the requester, recorded only while the
--                             request is pending and bound to the call digest.
--
-- hitl_approval_requests gains the call-digest index the Tool Gateway lookup uses.

CREATE TABLE sod_change_requests (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    kind text NOT NULL,
    subject text NOT NULL,
    payload jsonb NOT NULL,
    payload_digest text NOT NULL,
    maker_principal_id uuid NOT NULL,
    maker_role text NOT NULL,
    checker_principal_id uuid,
    checker_role text,
    state text NOT NULL DEFAULT 'pending',
    execution_state text NOT NULL DEFAULT 'waiting',
    grant_expires_at timestamptz,
    chain_reset boolean NOT NULL DEFAULT false,
    consumed_at timestamptz,
    evidence_ref text,
    evidence_sha256 text,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    decided_at timestamptz,
    executed_at timestamptz,
    idempotency_key text NOT NULL,
    request_sha256 text NOT NULL,
    CONSTRAINT sod_change_requests_id_tenant UNIQUE (id, tenant_id),
    CONSTRAINT sod_change_requests_idempotency UNIQUE (tenant_id, idempotency_key),
    CONSTRAINT sod_change_requests_kind CHECK (kind IN ('policy_change', 'benchmark_change', 'qualification_issue',
        'qualification_override', 'break_glass', 'entitlement_prod', 'kill_recovery', 'audit_admin')),
    CONSTRAINT sod_change_requests_subject CHECK (char_length(subject) BETWEEN 1 AND 160 AND subject ~ '^[a-z0-9][a-z0-9_.:@/-]*$'),
    CONSTRAINT sod_change_requests_payload CHECK (jsonb_typeof(payload) = 'object' AND octet_length(payload::text) <= 16384),
    CONSTRAINT sod_change_requests_digest CHECK (payload_digest ~ '^[0-9a-f]{64}$' AND request_sha256 ~ '^[0-9a-f]{64}$'),
    -- Separation of duties: the checker is never the maker.
    CONSTRAINT sod_change_requests_maker_checker CHECK (checker_principal_id IS NULL OR checker_principal_id <> maker_principal_id),
    CONSTRAINT sod_change_requests_maker_role CHECK (maker_role IN ('admin', 'operator', 'agent-owner')),
    CONSTRAINT sod_change_requests_checker_role CHECK (checker_role IS NULL OR checker_role IN ('auditor', 'adjudicator', 'security-lead')),
    CONSTRAINT sod_change_requests_state CHECK (state IN ('pending', 'approved', 'rejected', 'expired')
        AND (state = 'pending') = (decided_at IS NULL)),
    CONSTRAINT sod_change_requests_decider CHECK ((state IN ('approved', 'rejected')) = (checker_principal_id IS NOT NULL)
        AND (checker_principal_id IS NULL) = (checker_role IS NULL)),
    CONSTRAINT sod_change_requests_window CHECK (expires_at > created_at),
    CONSTRAINT sod_change_requests_execution CHECK (execution_state IN ('waiting', 'executed', 'failed', 'recorded')
        AND (execution_state = 'waiting') = (executed_at IS NULL) AND (execution_state = 'waiting' OR state = 'approved')),
    CONSTRAINT sod_change_requests_grant CHECK ((kind = 'break_glass') = (grant_expires_at IS NOT NULL)
        AND (grant_expires_at IS NULL OR grant_expires_at > created_at)),
    -- Only a security-lead checker can start a new break-glass chain.
    CONSTRAINT sod_change_requests_chain_reset CHECK (NOT chain_reset OR (state = 'approved' AND checker_role = 'security-lead')),
    CONSTRAINT sod_change_requests_security_lead CHECK (checker_role IS DISTINCT FROM 'security-lead'
        OR kind IN ('break_glass', 'qualification_override')),
    CONSTRAINT sod_change_requests_consumed CHECK (consumed_at IS NULL
        OR (kind = 'qualification_override' AND state = 'approved' AND checker_role = 'security-lead')),
    CONSTRAINT sod_change_requests_evidence CHECK ((evidence_ref IS NULL) = (evidence_sha256 IS NULL)
        AND (evidence_ref IS NULL OR (evidence_ref = 'tenants/' || tenant_id::text || '/sod/' || tenant_id::text || '/' || id::text || '.json'
            AND evidence_sha256 ~ '^[0-9a-f]{64}$'))
        AND (state = 'pending' OR state = 'expired' OR evidence_ref IS NOT NULL))
);

CREATE INDEX sod_change_requests_inbox ON sod_change_requests (tenant_id, state, created_at, id);
CREATE INDEX sod_change_requests_chain ON sod_change_requests (tenant_id, kind, subject, decided_at) WHERE state = 'approved';
CREATE INDEX sod_change_requests_digest ON sod_change_requests (tenant_id, kind, payload_digest) WHERE state = 'approved';

-- Decisions are terminal; identifying columns are immutable; execution and consumption
-- each move once.
CREATE FUNCTION agp_sod_change_request_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'change requests are retained' USING ERRCODE = '40001';
    END IF;
    IF (NEW.id, NEW.tenant_id, NEW.kind, NEW.subject, NEW.payload, NEW.payload_digest, NEW.maker_principal_id, NEW.maker_role,
        NEW.grant_expires_at, NEW.created_at, NEW.expires_at, NEW.idempotency_key, NEW.request_sha256)
       IS DISTINCT FROM
       (OLD.id, OLD.tenant_id, OLD.kind, OLD.subject, OLD.payload, OLD.payload_digest, OLD.maker_principal_id, OLD.maker_role,
        OLD.grant_expires_at, OLD.created_at, OLD.expires_at, OLD.idempotency_key, OLD.request_sha256) THEN
        RAISE EXCEPTION 'change request fields are immutable' USING ERRCODE = '40001';
    END IF;
    IF OLD.state <> 'pending' AND (NEW.state, NEW.checker_principal_id, NEW.checker_role, NEW.decided_at, NEW.chain_reset,
        NEW.evidence_ref, NEW.evidence_sha256) IS DISTINCT FROM (OLD.state, OLD.checker_principal_id, OLD.checker_role,
        OLD.decided_at, OLD.chain_reset, OLD.evidence_ref, OLD.evidence_sha256) THEN
        RAISE EXCEPTION 'change request decision is terminal' USING ERRCODE = '40001';
    END IF;
    IF OLD.execution_state <> 'waiting' AND (NEW.execution_state, NEW.executed_at) IS DISTINCT FROM (OLD.execution_state, OLD.executed_at) THEN
        RAISE EXCEPTION 'change request execution is terminal' USING ERRCODE = '40001';
    END IF;
    IF OLD.consumed_at IS NOT NULL AND NEW.consumed_at IS DISTINCT FROM OLD.consumed_at THEN
        RAISE EXCEPTION 'change request approval already consumed' USING ERRCODE = '40001';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER sod_change_requests_guard
    BEFORE UPDATE OR DELETE ON sod_change_requests
    FOR EACH ROW EXECUTE FUNCTION agp_sod_change_request_guard();

CREATE TABLE tool_high_consequence (
    tenant_id uuid NOT NULL,
    tool_name text NOT NULL,
    tool_version integer NOT NULL,
    high_consequence boolean NOT NULL,
    revision integer NOT NULL,
    change_request_id uuid NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, tool_name, tool_version),
    CONSTRAINT tool_high_consequence_change FOREIGN KEY (change_request_id, tenant_id) REFERENCES sod_change_requests (id, tenant_id),
    CONSTRAINT tool_high_consequence_tool_name CHECK (char_length(tool_name) <= 128 AND tool_name ~ '^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$'),
    CONSTRAINT tool_high_consequence_tool_version CHECK (tool_version >= 1),
    CONSTRAINT tool_high_consequence_revision CHECK (revision >= 1)
);

-- The flag changes only with an approved policy_change ChangeRequest whose payload names
-- exactly this tool version and value; each change advances the revision by one and names
-- a different ChangeRequest. Nothing is deleted.
CREATE FUNCTION agp_tool_high_consequence_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    cr record;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'high_consequence values are retained' USING ERRCODE = '40001';
    END IF;
    SELECT kind, state, payload INTO cr FROM sod_change_requests WHERE id = NEW.change_request_id AND tenant_id = NEW.tenant_id;
    IF NOT FOUND OR cr.kind <> 'policy_change' OR cr.state <> 'approved'
       OR cr.payload->>'target' IS DISTINCT FROM 'tool_high_consequence'
       OR cr.payload->>'tool_name' IS DISTINCT FROM NEW.tool_name
       OR cr.payload->>'tool_version' IS DISTINCT FROM NEW.tool_version::text
       OR cr.payload->>'high_consequence' IS DISTINCT FROM NEW.high_consequence::text THEN
        RAISE EXCEPTION 'high_consequence changes only through an approved policy_change change request' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'INSERT' AND NEW.revision <> 1 THEN
        RAISE EXCEPTION 'high_consequence revision must start at one' USING ERRCODE = '40001';
    END IF;
    IF TG_OP = 'UPDATE' AND (NEW.revision <> OLD.revision + 1 OR NEW.change_request_id = OLD.change_request_id
        OR (NEW.tenant_id, NEW.tool_name, NEW.tool_version) IS DISTINCT FROM (OLD.tenant_id, OLD.tool_name, OLD.tool_version)) THEN
        RAISE EXCEPTION 'high_consequence revision must advance by one with a new change request' USING ERRCODE = '40001';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER tool_high_consequence_guard
    BEFORE INSERT OR UPDATE OR DELETE ON tool_high_consequence
    FOR EACH ROW EXECUTE FUNCTION agp_tool_high_consequence_guard();

CREATE TABLE hitl_approval_co_approvals (
    tenant_id uuid NOT NULL,
    approval_id uuid NOT NULL,
    approver_principal_id uuid NOT NULL,
    call_digest text NOT NULL,
    decided_at timestamptz NOT NULL,
    idempotency_key text NOT NULL,
    PRIMARY KEY (tenant_id, approval_id, approver_principal_id),
    CONSTRAINT hitl_approval_co_approvals_idempotency UNIQUE (tenant_id, idempotency_key),
    CONSTRAINT hitl_approval_co_approvals_approval FOREIGN KEY (approval_id) REFERENCES hitl_approval_requests (id),
    CONSTRAINT hitl_approval_co_approvals_digest CHECK (call_digest ~ '^[0-9a-f]{64}$')
);

CREATE INDEX hitl_approval_co_approvals_digest ON hitl_approval_co_approvals (tenant_id, call_digest);
CREATE INDEX hitl_approval_requests_call ON hitl_approval_requests (tenant_id, agent_run_id, capability, tool_version, args_sha256);

-- A co-approval is recorded only for a pending, unexpired request of the same tenant, never
-- by its requester, and is never changed or removed.
CREATE FUNCTION agp_hitl_co_approval_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    req record;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'co-approvals are append-only' USING ERRCODE = '40001';
    END IF;
    SELECT tenant_id, state, requester_principal_id, expires_at INTO req FROM hitl_approval_requests WHERE id = NEW.approval_id;
    IF NOT FOUND OR req.tenant_id <> NEW.tenant_id THEN
        RAISE EXCEPTION 'approval request not found' USING ERRCODE = '23503';
    END IF;
    IF req.requester_principal_id = NEW.approver_principal_id THEN
        RAISE EXCEPTION 'the requester never approves its own call' USING ERRCODE = '23514';
    END IF;
    IF req.state <> 'pending' OR NEW.decided_at >= req.expires_at THEN
        RAISE EXCEPTION 'co-approval needs a pending approval request' USING ERRCODE = '40001';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER hitl_approval_co_approvals_guard
    BEFORE INSERT OR UPDATE OR DELETE ON hitl_approval_co_approvals
    FOR EACH ROW EXECUTE FUNCTION agp_hitl_co_approval_guard();

ALTER TABLE sod_change_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE sod_change_requests FORCE ROW LEVEL SECURITY;
ALTER TABLE tool_high_consequence ENABLE ROW LEVEL SECURITY;
ALTER TABLE tool_high_consequence FORCE ROW LEVEL SECURITY;
ALTER TABLE hitl_approval_co_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE hitl_approval_co_approvals FORCE ROW LEVEL SECURITY;

CREATE POLICY sod_change_requests_tenant_isolation ON sod_change_requests
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY tool_high_consequence_tenant_isolation ON tool_high_consequence
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY hitl_approval_co_approvals_tenant_isolation ON hitl_approval_co_approvals
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

REVOKE ALL ON sod_change_requests, tool_high_consequence, hitl_approval_co_approvals FROM PUBLIC;
REVOKE ALL ON FUNCTION agp_sod_change_request_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION agp_tool_high_consequence_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION agp_hitl_co_approval_guard() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agp_sod_change_request_guard() TO tenancy_app;
GRANT EXECUTE ON FUNCTION agp_tool_high_consequence_guard() TO tenancy_app;
GRANT EXECUTE ON FUNCTION agp_hitl_co_approval_guard() TO tenancy_app;
GRANT SELECT, INSERT ON sod_change_requests, tool_high_consequence, hitl_approval_co_approvals TO tenancy_app;
GRANT UPDATE (state, checker_principal_id, checker_role, decided_at, chain_reset, evidence_ref, evidence_sha256,
    execution_state, executed_at, consumed_at) ON sod_change_requests TO tenancy_app;
GRANT UPDATE (high_consequence, revision, change_request_id, updated_at) ON tool_high_consequence TO tenancy_app;
