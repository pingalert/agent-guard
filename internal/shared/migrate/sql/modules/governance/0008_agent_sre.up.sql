-- P5-M04-S01-T01 agp.sre cost hierarchy ledger (PLAN literal 0009_agent_sre, renumbered to
-- the next free governance version 0008 per R15/R28: governance ends at 0007_a2a on main).
-- agp_sre_cost_events is an append-only ledger of cost deltas incurred by one agent run in
-- one window; it is the sole durable state this task adds. The org->agent->run cost
-- hierarchy (SPEC "CostRollup{org_id,agent_id,run_id,micros}") is never a set of redundant
-- pre-aggregated totals: org_id is the tenant (this platform has no separate org concept),
-- so org/agent/run totals are exact SUM(micros) aggregations of this ledger under RLS
-- (internal/modules/governance/sre.Store), never stored twice and never subject to drift.
-- The runaway detector's windowed cost comparison (in-window vs prior window) is computed
-- from SUM(micros) WHERE recorded_at falls in each window. idempotency_key lets a retried
-- cost report land exactly once: request_sha256 is the retry's content digest (mirroring
-- kill_records.request_sha256 in internal/shared/kill), so Store.RecordCost can tell a true
-- replay (same key, same content: a no-op) apart from the same key reused for different
-- content (a conflict, never silently dropped — QA round 1 finding I3). The kill
-- recommendation itself is never persisted here: it is an advisory value
-- (internal/modules/governance/sre.KillRecommendation) recorded only as a redacted audit
-- row plus a PlatformCloudEventV1 (sre.kill-recommended) through the P0 audit/outbox tables
-- already shipped by shared migrations 0003/0004 — no new table for it.
CREATE TABLE agp_sre_cost_events (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    run_id uuid NOT NULL,
    micros bigint NOT NULL CHECK (micros >= 0),
    recorded_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    idempotency_key text NOT NULL,
    request_sha256 text NOT NULL CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT agp_sre_cost_events_idempotency UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX agp_sre_cost_events_agent ON agp_sre_cost_events (tenant_id, agent_id, run_id, recorded_at);
CREATE INDEX agp_sre_cost_events_org ON agp_sre_cost_events (tenant_id, recorded_at);

ALTER TABLE agp_sre_cost_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE agp_sre_cost_events FORCE ROW LEVEL SECURITY;

CREATE POLICY agp_sre_cost_events_tenant_isolation ON agp_sre_cost_events
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

-- The ledger is append-only: no UPDATE/DELETE grant is issued to the application role, and
-- these guard triggers reject any attempt regardless (defense in depth, matching the
-- audit_events immutability pattern from shared migration 0003).
CREATE FUNCTION agp_sre_cost_events_reject_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'agent sre cost events are immutable' USING ERRCODE = '42501';
END;
$$;
CREATE TRIGGER agp_sre_cost_events_no_update_delete BEFORE UPDATE OR DELETE ON agp_sre_cost_events
    FOR EACH ROW EXECUTE FUNCTION agp_sre_cost_events_reject_mutation();
CREATE TRIGGER agp_sre_cost_events_no_truncate BEFORE TRUNCATE ON agp_sre_cost_events
    FOR EACH STATEMENT EXECUTE FUNCTION agp_sre_cost_events_reject_mutation();

REVOKE ALL ON agp_sre_cost_events FROM PUBLIC;
REVOKE ALL ON FUNCTION agp_sre_cost_events_reject_mutation() FROM PUBLIC;
GRANT SELECT, INSERT ON agp_sre_cost_events TO tenancy_app;
