-- CX-M01-S03-T01 outbox poison-message quarantine ledger (shared migration 9 per
-- controller ruling R15: shared migrations on main end at 0008_kill_records, so this
-- migration takes the next free shared number, not the SPEC-literal 0007).
--
-- outbox_events (0004_outbox) already marks a poison row with `poisoned=true` and an
-- `outbox.quarantine` audit event, so the relay keeps draining healthy rows and never
-- retries a poison row unbounded. This table adds a durable, tenant-scoped, append-only
-- ledger dedicated to poison forensics: one row per quarantined outbox record, holding
-- only a redacted copy of its payload. internal/shared/events/quarantine.go writes it;
-- outbox.go and publisher.go are unchanged by this migration.
--
-- Every row is tenant-scoped: tenant_id NOT NULL below, plus RLS enforced with the
-- same FORCE ROW LEVEL SECURITY policy shape as outbox_events and kill_records.
CREATE TABLE outbox_quarantine (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    outbox_id uuid NOT NULL,
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 512),
    payload_redacted jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    -- One quarantine row per poisoned outbox record: a caller that re-observes the
    -- same poison message on a later poll can never grow this ledger unbounded.
    UNIQUE (tenant_id, outbox_id)
);
CREATE INDEX outbox_quarantine_tenant ON outbox_quarantine (tenant_id, created_at);
ALTER TABLE outbox_quarantine ENABLE ROW LEVEL SECURITY;
ALTER TABLE outbox_quarantine FORCE ROW LEVEL SECURITY;
CREATE POLICY outbox_quarantine_tenant ON outbox_quarantine
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
-- Append-only: no UPDATE/DELETE grant. A row is forensic evidence of a poison decision
-- and is never mutated by the application role.
REVOKE ALL ON outbox_quarantine FROM PUBLIC;
GRANT SELECT, INSERT ON outbox_quarantine TO tenancy_app;
