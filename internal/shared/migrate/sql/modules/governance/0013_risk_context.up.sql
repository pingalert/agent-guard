-- P4-M02-S01-T02 (N3) trusted risk-context source, governance 0013 (R80(f)); merges after
-- governance 0012_hybrid_dataplanes (P5-M03-S01-T02, R56/R64 contiguity).
--
-- Two current-state tables hold the inputs the Tool Gateway risk gate cannot take from the
-- caller: the operator-declared trust of one registered agent (R80(b)) and the blast radius
-- of one registered tool version. Both are written ONLY when a two-person proposal is
-- approved, in the same transaction as the audit row and the agp.risk.context.changed
-- outbox event. approved_by never equals proposed_by (maker-checker).
--
-- risk_context_proposals is the change log: append-only except for the single state move
-- out of 'pending' (to approved, rejected or expired). Nothing is ever deleted.
-- Tenant-scoped with forced RLS on app.tenant_id.

CREATE TABLE agent_trust_scores (
    tenant_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    trust_score integer NOT NULL,
    revision integer NOT NULL,
    updated_at timestamptz NOT NULL,
    proposed_by uuid NOT NULL,
    approved_by uuid NOT NULL,
    PRIMARY KEY (tenant_id, agent_id),
    CONSTRAINT agent_trust_scores_agent_fk FOREIGN KEY (agent_id, tenant_id) REFERENCES agents (id, tenant_id),
    CONSTRAINT agent_trust_scores_range CHECK (trust_score BETWEEN 0 AND 100),
    CONSTRAINT agent_trust_scores_revision CHECK (revision >= 1),
    CONSTRAINT agent_trust_scores_two_person CHECK (approved_by <> proposed_by)
);

CREATE TABLE tool_blast_radius (
    tenant_id uuid NOT NULL,
    tool_name text NOT NULL,
    tool_version integer NOT NULL,
    blast_radius integer NOT NULL,
    revision integer NOT NULL,
    updated_at timestamptz NOT NULL,
    proposed_by uuid NOT NULL,
    approved_by uuid NOT NULL,
    PRIMARY KEY (tenant_id, tool_name, tool_version),
    CONSTRAINT tool_blast_radius_tool_name CHECK (char_length(tool_name) <= 128 AND tool_name ~ '^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$'),
    CONSTRAINT tool_blast_radius_tool_version CHECK (tool_version >= 1),
    CONSTRAINT tool_blast_radius_range CHECK (blast_radius BETWEEN 1 AND 5),
    CONSTRAINT tool_blast_radius_revision CHECK (revision >= 1),
    CONSTRAINT tool_blast_radius_two_person CHECK (approved_by <> proposed_by)
);

CREATE TABLE risk_context_proposals (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    kind text NOT NULL,
    -- trust: the agent_id; blast: "<tool_name>@<tool_version>".
    subject text NOT NULL,
    value integer NOT NULL,
    base_revision integer NOT NULL,
    state text NOT NULL DEFAULT 'pending',
    proposed_by uuid NOT NULL,
    decided_by uuid,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    decided_at timestamptz,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT risk_context_proposals_id UNIQUE (id),
    CONSTRAINT risk_context_proposals_kind CHECK (kind IN ('trust', 'blast')),
    CONSTRAINT risk_context_proposals_subject CHECK (
        (kind = 'trust' AND subject ~ '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$')
        OR (kind = 'blast' AND char_length(subject) <= 140 AND subject ~ '^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+@[1-9][0-9]{0,8}$')),
    CONSTRAINT risk_context_proposals_value CHECK (
        (kind = 'trust' AND value BETWEEN 0 AND 100) OR (kind = 'blast' AND value BETWEEN 1 AND 5)),
    CONSTRAINT risk_context_proposals_base_revision CHECK (base_revision >= 0),
    CONSTRAINT risk_context_proposals_state CHECK (state IN ('pending', 'approved', 'rejected', 'expired')
        AND (state = 'pending') = (decided_at IS NULL)),
    -- expired has no decider; approved and rejected always do.
    CONSTRAINT risk_context_proposals_decider CHECK ((state IN ('approved', 'rejected')) = (decided_by IS NOT NULL)),
    CONSTRAINT risk_context_proposals_two_person CHECK (state <> 'approved' OR decided_by <> proposed_by),
    CONSTRAINT risk_context_proposals_window CHECK (expires_at > created_at)
);

CREATE INDEX risk_context_proposals_pending ON risk_context_proposals (tenant_id, state, created_at, id);

-- Proposals are append-only except for the one state move out of pending.
CREATE FUNCTION agp_risk_context_proposal_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'risk context proposals are retained' USING ERRCODE = '40001';
    END IF;
    IF (NEW.tenant_id, NEW.id, NEW.kind, NEW.subject, NEW.value, NEW.base_revision, NEW.proposed_by, NEW.created_at, NEW.expires_at)
       IS DISTINCT FROM
       (OLD.tenant_id, OLD.id, OLD.kind, OLD.subject, OLD.value, OLD.base_revision, OLD.proposed_by, OLD.created_at, OLD.expires_at) THEN
        RAISE EXCEPTION 'risk context proposal fields are immutable' USING ERRCODE = '40001';
    END IF;
    IF OLD.state <> 'pending' THEN
        RAISE EXCEPTION 'risk context proposal decision is terminal' USING ERRCODE = '40001';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER risk_context_proposals_guard
    BEFORE UPDATE OR DELETE ON risk_context_proposals
    FOR EACH ROW EXECUTE FUNCTION agp_risk_context_proposal_guard();

-- Current values are never deleted; a change is a new approved revision.
CREATE FUNCTION agp_risk_context_value_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'risk context values are retained' USING ERRCODE = '40001';
    END IF;
    IF NEW.revision <> OLD.revision + 1 THEN
        RAISE EXCEPTION 'risk context revision must advance by one' USING ERRCODE = '40001';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER agent_trust_scores_guard
    BEFORE UPDATE OR DELETE ON agent_trust_scores
    FOR EACH ROW EXECUTE FUNCTION agp_risk_context_value_guard();

CREATE TRIGGER tool_blast_radius_guard
    BEFORE UPDATE OR DELETE ON tool_blast_radius
    FOR EACH ROW EXECUTE FUNCTION agp_risk_context_value_guard();

ALTER TABLE agent_trust_scores ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_trust_scores FORCE ROW LEVEL SECURITY;
ALTER TABLE tool_blast_radius ENABLE ROW LEVEL SECURITY;
ALTER TABLE tool_blast_radius FORCE ROW LEVEL SECURITY;
ALTER TABLE risk_context_proposals ENABLE ROW LEVEL SECURITY;
ALTER TABLE risk_context_proposals FORCE ROW LEVEL SECURITY;

CREATE POLICY agent_trust_scores_tenant_isolation ON agent_trust_scores
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY tool_blast_radius_tenant_isolation ON tool_blast_radius
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY risk_context_proposals_tenant_isolation ON risk_context_proposals
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

REVOKE ALL ON agent_trust_scores, tool_blast_radius, risk_context_proposals FROM PUBLIC;
REVOKE ALL ON FUNCTION agp_risk_context_proposal_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION agp_risk_context_value_guard() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agp_risk_context_proposal_guard() TO tenancy_app;
GRANT EXECUTE ON FUNCTION agp_risk_context_value_guard() TO tenancy_app;
GRANT SELECT, INSERT ON agent_trust_scores, tool_blast_radius, risk_context_proposals TO tenancy_app;
GRANT UPDATE (trust_score, revision, updated_at, proposed_by, approved_by) ON agent_trust_scores TO tenancy_app;
GRANT UPDATE (blast_radius, revision, updated_at, proposed_by, approved_by) ON tool_blast_radius TO tenancy_app;
GRANT UPDATE (state, decided_by, decided_at) ON risk_context_proposals TO tenancy_app;
