-- D16-C (Policy Advisor, ruling R276), governance 0020: what the advisor proposes and when it
-- last ran. Expand only: two new tables, nothing existing changes.
--
-- The advisor reads the gateway's decision log (policy_decisions, shared 0018), the delegations
-- (0005) and the approval requests (0010) of one tenant over a window and writes proposals. It
-- never changes policy or a delegation: a person dismisses a proposal, adds it to the tenant's
-- policy draft (the two overlay kinds), or applies it on the delegations page (the two
-- delegation kinds). Both tables are tenant-scoped with forced RLS on app.tenant_id.
--
--   policy_advisor_proposals  one row per proposal: the rule that raised it, the agent and
--                             capability it is about, the shared denial reason (clustered
--                             denials only), the proposed action with its typed parameters,
--                             and the evidence (window, five counts, at most five sample
--                             decision ids, the query that lists the decisions). fingerprint is
--                             a digest of rule, agent, capability, reason and action kind,
--                             unique per tenant: a run refreshes the evidence of the open
--                             proposal with that fingerprint and never raises a dismissed or
--                             converted one again. status moves open -> dismissed | converted
--                             exactly once; a decided row never changes; rows are retained.
--   policy_advisor_runs       one row per tenant: when the advisor last ran and what that run
--                             counted.
--
-- No foreign key to delegations, policy_drafts or agents: a proposal is a record of what was
-- seen and proposed, and it outlives a revoked grant, a deleted draft and a deleted agent.

CREATE TABLE policy_advisor_proposals (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    fingerprint text NOT NULL,
    status text NOT NULL,
    rule text NOT NULL,
    title text NOT NULL,
    summary text NOT NULL,
    capability text NOT NULL,
    agent_id uuid,
    reason text,
    action_kind text NOT NULL,
    delegation_id uuid,
    max_per_day integer,
    evidence_from timestamptz NOT NULL,
    evidence_to timestamptz NOT NULL,
    calls integer NOT NULL,
    allowed integer NOT NULL,
    denied integer NOT NULL,
    held integer NOT NULL,
    approved integer NOT NULL,
    sample_decision_ids uuid[] NOT NULL,
    decisions_query text NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    dismissed_by uuid,
    dismissed_at timestamptz,
    dismiss_reason text,
    converted_by uuid,
    converted_at timestamptz,
    draft_id uuid,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT policy_advisor_proposals_fingerprint UNIQUE (tenant_id, fingerprint),
    CONSTRAINT policy_advisor_proposals_fingerprint_format CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    -- A decision is recorded as a whole or not at all.
    CONSTRAINT policy_advisor_proposals_status CHECK (status IN ('open', 'dismissed', 'converted')
        AND (status = 'dismissed') = (dismissed_by IS NOT NULL)
        AND (status = 'dismissed') = (dismissed_at IS NOT NULL)
        AND (status = 'dismissed') = (dismiss_reason IS NOT NULL)
        AND (status = 'converted') = (converted_by IS NOT NULL)
        AND (status = 'converted') = (converted_at IS NOT NULL)
        AND (status = 'converted') = (draft_id IS NOT NULL)),
    CONSTRAINT policy_advisor_proposals_rule CHECK ((rule = 'always_approved' AND action_kind = 'capped_pre_approval')
        OR (rule = 'clustered_denials' AND action_kind IN ('overlay_deny', 'delegation_revoke'))
        OR (rule = 'unused_permission' AND action_kind = 'delegation_narrow')),
    -- Each action kind has exactly its parameters (every term is a test for NULL or follows one,
    -- so the check is never unknown).
    CONSTRAINT policy_advisor_proposals_action CHECK (
        (action_kind = 'capped_pre_approval' AND agent_id IS NOT NULL AND max_per_day IS NOT NULL AND max_per_day >= 1
            AND delegation_id IS NULL)
        OR (action_kind = 'overlay_deny' AND max_per_day IS NULL AND delegation_id IS NULL)
        OR (action_kind IN ('delegation_revoke', 'delegation_narrow') AND agent_id IS NOT NULL AND delegation_id IS NOT NULL
            AND max_per_day IS NULL)),
    -- Only an overlay change is added to a policy draft; a person applies a delegation change.
    CONSTRAINT policy_advisor_proposals_convertible CHECK (status <> 'converted' OR action_kind IN ('capped_pre_approval', 'overlay_deny')),
    CONSTRAINT policy_advisor_proposals_reason CHECK ((rule = 'clustered_denials') = (reason IS NOT NULL)
        AND (reason IS NULL OR reason ~ '^[a-z][a-z0-9_]{0,127}$')),
    -- The overlay schema's capability grammar: every proposal can be written into an overlay.
    CONSTRAINT policy_advisor_proposals_capability CHECK (capability ~ '^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$' AND length(capability) <= 128),
    CONSTRAINT policy_advisor_proposals_text CHECK (char_length(title) BETWEEN 1 AND 400 AND char_length(summary) BETWEEN 1 AND 2000
        AND char_length(decisions_query) BETWEEN 1 AND 1024),
    CONSTRAINT policy_advisor_proposals_evidence CHECK (evidence_to > evidence_from AND calls >= 0 AND allowed >= 0 AND denied >= 0
        AND held >= 0 AND approved >= 0 AND cardinality(sample_decision_ids) <= 5 AND array_position(sample_decision_ids, NULL) IS NULL),
    CONSTRAINT policy_advisor_proposals_dismiss_reason CHECK (dismiss_reason IS NULL OR char_length(dismiss_reason) BETWEEN 1 AND 500),
    CONSTRAINT policy_advisor_proposals_times CHECK (updated_at >= created_at)
);

-- The list: one status, newest first, by keyset.
CREATE INDEX policy_advisor_proposals_list ON policy_advisor_proposals (tenant_id, status, created_at DESC, id DESC);

CREATE TABLE policy_advisor_runs (
    tenant_id uuid PRIMARY KEY,
    last_run_at timestamptz NOT NULL,
    window_days integer NOT NULL,
    created integer NOT NULL,
    unchanged integer NOT NULL,
    open_proposals integer NOT NULL,
    CONSTRAINT policy_advisor_runs_counts CHECK (window_days >= 1 AND created >= 0 AND unchanged >= 0 AND open_proposals >= 0)
);

-- What a proposal is about never changes; a run refreshes only an open proposal; a dismissed or
-- converted proposal is final; proposals are retained (a dismissed one is what stops the same
-- proposal from being raised again).
CREATE FUNCTION agp_policy_advisor_proposal_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'advisor proposals are retained' USING ERRCODE = '40001';
    END IF;
    IF (NEW.id, NEW.tenant_id, NEW.fingerprint, NEW.rule, NEW.capability, NEW.agent_id, NEW.reason, NEW.action_kind, NEW.created_at)
       IS DISTINCT FROM
       (OLD.id, OLD.tenant_id, OLD.fingerprint, OLD.rule, OLD.capability, OLD.agent_id, OLD.reason, OLD.action_kind, OLD.created_at) THEN
        RAISE EXCEPTION 'advisor proposal identity is immutable' USING ERRCODE = '40001';
    END IF;
    IF OLD.status <> 'open' THEN
        RAISE EXCEPTION 'a dismissed or converted advisor proposal is final' USING ERRCODE = '40001';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER policy_advisor_proposals_guard
    BEFORE UPDATE OR DELETE ON policy_advisor_proposals
    FOR EACH ROW EXECUTE FUNCTION agp_policy_advisor_proposal_guard();

ALTER TABLE policy_advisor_proposals ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_advisor_proposals FORCE ROW LEVEL SECURITY;
ALTER TABLE policy_advisor_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_advisor_runs FORCE ROW LEVEL SECURITY;

CREATE POLICY policy_advisor_proposals_tenant_isolation ON policy_advisor_proposals
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY policy_advisor_runs_tenant_isolation ON policy_advisor_runs
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

REVOKE ALL ON policy_advisor_proposals, policy_advisor_runs FROM PUBLIC;
REVOKE ALL ON FUNCTION agp_policy_advisor_proposal_guard() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agp_policy_advisor_proposal_guard() TO tenancy_app;
GRANT SELECT, INSERT ON policy_advisor_proposals TO tenancy_app;
GRANT UPDATE (status, title, summary, delegation_id, max_per_day, evidence_from, evidence_to, calls, allowed, denied, held, approved,
    sample_decision_ids, decisions_query, updated_at, dismissed_by, dismissed_at, dismiss_reason, converted_by, converted_at, draft_id)
    ON policy_advisor_proposals TO tenancy_app;
GRANT SELECT, INSERT ON policy_advisor_runs TO tenancy_app;
GRANT UPDATE (last_run_at, window_days, created, unchanged, open_proposals) ON policy_advisor_runs TO tenancy_app;
