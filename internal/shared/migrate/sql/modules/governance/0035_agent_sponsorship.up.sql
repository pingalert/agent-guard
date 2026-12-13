-- AR-001b (AH-0106), governance 0035: sponsorless agents. A SCIM deprovision cascade (governance 0033, AR-001a)
-- suspends every live agent whose sponsor is the departed user (state suspended_pending_sponsor) until
-- sponsor_grace_until: the suspension time plus the tenant's grace period (agent_sponsor_policies; 168 hours
-- without a row). A suspended agent starts no run and has no SPIRE registration entry; an admin may re-sponsor
-- it, which makes it active again. The tenant's deprovision sweep claims each suspended agent whose grace has
-- ended (sponsor_kill_cascade_id := suspension_cascade_id), engages an agent-scope kill through the kill
-- service and records sponsor_killed_at. Each engage first stamps sponsor_kill_attempted_at, which orders the
-- pending kills so that failing ones cannot starve the others. suspended_at and suspension_cascade_id record the
-- latest suspension and stay after a re-sponsor; a claimed kill is engaged even when the agent is re-sponsored
-- after the claim.
--
-- Tenancy: agents keeps FORCE RLS; agent_sponsor_policies gets FORCE RLS on app.tenant_id. Expand only: the
-- new agents columns default to an active agent that was never suspended.
ALTER TABLE agents ADD COLUMN state text NOT NULL DEFAULT 'active';
ALTER TABLE agents ADD COLUMN suspended_at timestamptz;
ALTER TABLE agents ADD COLUMN sponsor_grace_until timestamptz;
ALTER TABLE agents ADD COLUMN suspension_cascade_id uuid;
ALTER TABLE agents ADD COLUMN sponsor_kill_cascade_id uuid;
ALTER TABLE agents ADD COLUMN sponsor_killed_at timestamptz;
ALTER TABLE agents ADD COLUMN sponsor_kill_attempted_at timestamptz;
ALTER TABLE agents ADD CONSTRAINT agents_state CHECK (state IN ('active', 'suspended_pending_sponsor'));
ALTER TABLE agents ADD CONSTRAINT agents_suspension CHECK (
    ((state = 'suspended_pending_sponsor') = (sponsor_grace_until IS NOT NULL))
    AND ((suspended_at IS NULL) = (suspension_cascade_id IS NULL))
    AND (sponsor_grace_until IS NULL OR (suspended_at IS NOT NULL AND sponsor_grace_until > suspended_at)));
ALTER TABLE agents ADD CONSTRAINT agents_sponsor_kill CHECK (sponsor_killed_at IS NULL OR sponsor_kill_cascade_id IS NOT NULL);
CREATE INDEX agents_sponsor ON agents (tenant_id, sponsor_principal_id, id);
CREATE INDEX agents_suspended ON agents (tenant_id, sponsor_grace_until, id) WHERE state = 'suspended_pending_sponsor';
CREATE INDEX agents_suspension_cascade ON agents (tenant_id, suspension_cascade_id, id) WHERE suspension_cascade_id IS NOT NULL;
CREATE INDEX agents_sponsor_kill_pending ON agents (tenant_id, id)
    WHERE sponsor_kill_cascade_id IS NOT NULL AND sponsor_killed_at IS NULL;

-- A suspension is recorded only when an active agent is suspended; a suspended agent keeps its grace; a claimed
-- kill is engaged before another is claimed, is claimed for the latest suspension only, and is recorded once.
CREATE FUNCTION agents_sponsorship_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF NEW.suspension_cascade_id IS DISTINCT FROM OLD.suspension_cascade_id
       AND NOT (OLD.state = 'active' AND NEW.state = 'suspended_pending_sponsor') THEN
        RAISE EXCEPTION 'a suspension is recorded only when an active agent is suspended' USING ERRCODE = '23514';
    END IF;
    IF OLD.state = 'suspended_pending_sponsor' AND NEW.state = 'suspended_pending_sponsor'
       AND NEW.sponsor_grace_until IS DISTINCT FROM OLD.sponsor_grace_until THEN
        RAISE EXCEPTION 'a suspended agent keeps its grace period' USING ERRCODE = '23514';
    END IF;
    IF OLD.sponsor_kill_cascade_id IS NOT NULL AND OLD.sponsor_killed_at IS NULL
       AND NEW.sponsor_kill_cascade_id IS DISTINCT FROM OLD.sponsor_kill_cascade_id THEN
        RAISE EXCEPTION 'a claimed sponsor kill is engaged before another is claimed' USING ERRCODE = '23514';
    END IF;
    IF NEW.sponsor_kill_cascade_id IS DISTINCT FROM OLD.sponsor_kill_cascade_id
       AND NEW.sponsor_kill_cascade_id IS DISTINCT FROM NEW.suspension_cascade_id THEN
        RAISE EXCEPTION 'a sponsor kill is claimed for the latest suspension only' USING ERRCODE = '23514';
    END IF;
    IF OLD.sponsor_killed_at IS NOT NULL AND NEW.sponsor_kill_cascade_id IS NOT DISTINCT FROM OLD.sponsor_kill_cascade_id
       AND NEW.sponsor_killed_at IS DISTINCT FROM OLD.sponsor_killed_at THEN
        RAISE EXCEPTION 'an engaged sponsor kill is recorded once' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER agents_sponsorship_guard BEFORE UPDATE ON agents
    FOR EACH ROW EXECUTE FUNCTION agents_sponsorship_guard();

-- One grace period per tenant (whole hours, 1..720); no row means the 168-hour default.
CREATE TABLE agent_sponsor_policies (
    tenant_id uuid NOT NULL,
    grace_period_hours integer NOT NULL,
    version integer NOT NULL,
    updated_at timestamptz NOT NULL,
    CONSTRAINT agent_sponsor_policies_pkey PRIMARY KEY (tenant_id),
    CONSTRAINT agent_sponsor_policies_grace CHECK (grace_period_hours BETWEEN 1 AND 720),
    CONSTRAINT agent_sponsor_policies_version CHECK (version >= 1)
);
ALTER TABLE agent_sponsor_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_sponsor_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_sponsor_policies_tenant_isolation ON agent_sponsor_policies
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

REVOKE ALL ON agent_sponsor_policies FROM PUBLIC;
REVOKE ALL ON FUNCTION agents_sponsorship_guard() FROM PUBLIC;
GRANT SELECT, INSERT ON agent_sponsor_policies TO tenancy_app;
GRANT UPDATE (grace_period_hours, version, updated_at) ON agent_sponsor_policies TO tenancy_app;
GRANT UPDATE (state, suspended_at, sponsor_grace_until, suspension_cascade_id, sponsor_kill_cascade_id, sponsor_killed_at, sponsor_kill_attempted_at) ON agents TO tenancy_app;
