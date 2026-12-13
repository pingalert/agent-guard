-- P6-M03-S01-T01 (R178(b), R180(b)): per-sink delivery ledger for the optional
-- exec.events.kafka pack. One row per committed outbox event and sink records whether that
-- event was delivered to the sink. It is a cursor, never a second source of truth: it holds
-- no payload, and outbox_events (0004_outbox) stays canonical and is never written, locked
-- or altered by the pack. The HTTPS publisher's published_at cursor is independent of it.
--
-- There is deliberately NO foreign key to outbox_events: the ledger must never constrain the
-- canonical table. An outbox row removed before its delivery comes due is recorded here as
-- 'skipped' with reason 'outbox_row_missing' (internal/exec/kafka/relay.go).
--
-- Committed unregistered (R56): no manifest entry and no embedded copy until the merge round.
CREATE TABLE outbox_sink_deliveries (
    tenant_id uuid NOT NULL,
    sink text NOT NULL CHECK (sink IN ('kafka')),
    outbox_id uuid NOT NULL,
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'delivered', 'skipped')),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    available_at timestamptz NOT NULL DEFAULT now(),
    settled_at timestamptz,
    -- Closed vocabulary: a broker error text, address, credential or payload is never stored.
    reason text NOT NULL DEFAULT '' CHECK (reason IN ('', 'broker_unavailable', 'outbox_row_missing', 'invalid_event', 'record_too_large')),
    PRIMARY KEY (tenant_id, sink, outbox_id),
    CHECK ((state = 'pending') = (settled_at IS NULL))
);
CREATE INDEX outbox_sink_deliveries_ready ON outbox_sink_deliveries (tenant_id, sink, available_at) WHERE state = 'pending';
ALTER TABLE outbox_sink_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE outbox_sink_deliveries FORCE ROW LEVEL SECURITY;
CREATE POLICY outbox_sink_deliveries_tenant ON outbox_sink_deliveries
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
-- No DELETE: a delivery decision is never removed by the application role.
REVOKE ALL ON outbox_sink_deliveries FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE (state, attempts, available_at, settled_at, reason) ON outbox_sink_deliveries TO tenancy_app;
