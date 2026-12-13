-- AR-075b (AH-0170), governance 0044: the delivery log of tenant event subscriptions
-- (docs/context/04_architecture_review_2026-11.md, AR-075; R633 D14). outbox-publisher's second loop fans
-- each committed outbox event of its tenant out once (event_delivery_fanout) into one pending delivery per
-- active subscription of that type created before the event (event_deliveries), then signs and sends the
-- due ones. A delivery ends delivered or dead (the dead letter); a replay adds a new pending row that names
-- the original. outbox_events stays canonical and is never written here; neither table holds a payload, an
-- endpoint, a secret or a receiver's error text.
--
-- Tenancy: FORCE RLS on app.tenant_id for both tables, and a delivery's subscription is in its own tenant
-- (the admit trigger; no foreign key, so event_subscriptions keeps its own TRUNCATE refusal). Retention:
-- rows are never deleted; a settled delivery is final.
-- tenancy_app: SELECT, INSERT on both; UPDATE of a delivery's outcome columns only.
--
-- Expand only: two new tables, two trigger functions and their triggers. Nothing existing changes.

CREATE TABLE event_delivery_fanout (
    tenant_id uuid NOT NULL,
    outbox_id uuid NOT NULL,
    fanned_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT event_delivery_fanout_pkey PRIMARY KEY (tenant_id, outbox_id)
);

ALTER TABLE event_delivery_fanout ENABLE ROW LEVEL SECURITY;
ALTER TABLE event_delivery_fanout FORCE ROW LEVEL SECURITY;
CREATE POLICY event_delivery_fanout_tenant_isolation ON event_delivery_fanout USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid) WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

CREATE TABLE event_deliveries (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    subscription_id uuid NOT NULL,
    outbox_id uuid NOT NULL,
    event_type text NOT NULL,
    replay_of uuid,
    state text NOT NULL DEFAULT 'pending',
    attempts integer NOT NULL DEFAULT 0,
    last_status integer NOT NULL DEFAULT 0,
    reason text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    available_at timestamptz NOT NULL DEFAULT now(),
    settled_at timestamptz,
    CONSTRAINT event_deliveries_pkey PRIMARY KEY (id),
    CONSTRAINT event_deliveries_state CHECK (state IN ('pending', 'delivered', 'dead')
        AND (state = 'pending') = (settled_at IS NULL)),
    CONSTRAINT event_deliveries_attempts CHECK (attempts BETWEEN 0 AND 100),
    CONSTRAINT event_deliveries_last_status CHECK (last_status BETWEEN 0 AND 599),
    -- Closed vocabulary: a receiver's text, an address, a secret or a payload is never stored.
    CONSTRAINT event_deliveries_reason CHECK (reason IN ('', 'receiver_unavailable', 'receiver_rejected',
        'redirect_refused', 'address_refused', 'endpoint_refused', 'secret_unavailable', 'subscription_deleted',
        'outbox_row_missing', 'invalid_event'))
);

-- One first delivery per subscription and event; one pending replay per original at a time.
CREATE UNIQUE INDEX event_deliveries_first ON event_deliveries (tenant_id, subscription_id, outbox_id)
    WHERE replay_of IS NULL;
CREATE UNIQUE INDEX event_deliveries_one_pending_replay ON event_deliveries (tenant_id, replay_of)
    WHERE replay_of IS NOT NULL AND state = 'pending';
CREATE INDEX event_deliveries_due ON event_deliveries (tenant_id, available_at, id) WHERE state = 'pending';
CREATE INDEX event_deliveries_by_subscription ON event_deliveries (tenant_id, subscription_id, id);

ALTER TABLE event_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE event_deliveries FORCE ROW LEVEL SECURITY;
CREATE POLICY event_deliveries_tenant_isolation ON event_deliveries USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid) WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

-- A delivery is born pending and untried, for a subscription of its own tenant. The trigger runs as the
-- inserting role, so under RLS the application role sees only its bound tenant's subscriptions.
CREATE FUNCTION event_deliveries_admit() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF NEW.state <> 'pending' OR NEW.attempts <> 0 OR NEW.last_status <> 0 OR NEW.reason <> '' THEN
        RAISE EXCEPTION 'invalid event delivery' USING ERRCODE = '23514';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM public.event_subscriptions s
        WHERE s.id = NEW.subscription_id AND s.tenant_id = NEW.tenant_id) THEN
        RAISE EXCEPTION 'event delivery subscription not in tenant' USING ERRCODE = '23503';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER event_deliveries_admit BEFORE INSERT ON event_deliveries
    FOR EACH ROW EXECUTE FUNCTION event_deliveries_admit();

-- Retained; a settled delivery is final, and only the outcome columns of a pending one change.
CREATE FUNCTION event_deliveries_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
        RAISE EXCEPTION 'event deliveries are retained' USING ERRCODE = '42501';
    END IF;
    IF OLD.state <> 'pending' THEN
        RAISE EXCEPTION 'event delivery is settled' USING ERRCODE = '42501';
    END IF;
    IF (NEW.id, NEW.tenant_id, NEW.subscription_id, NEW.outbox_id, NEW.event_type, NEW.replay_of, NEW.created_at)
       IS DISTINCT FROM (OLD.id, OLD.tenant_id, OLD.subscription_id, OLD.outbox_id, OLD.event_type, OLD.replay_of, OLD.created_at) THEN
        RAISE EXCEPTION 'event delivery change not allowed' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER event_deliveries_guard BEFORE UPDATE OR DELETE ON event_deliveries
    FOR EACH ROW EXECUTE FUNCTION event_deliveries_guard();
CREATE TRIGGER event_deliveries_no_truncate BEFORE TRUNCATE ON event_deliveries
    FOR EACH STATEMENT EXECUTE FUNCTION event_deliveries_guard();

REVOKE ALL ON event_delivery_fanout FROM PUBLIC;
REVOKE ALL ON event_deliveries FROM PUBLIC;
REVOKE ALL ON FUNCTION event_deliveries_admit() FROM PUBLIC;
REVOKE ALL ON FUNCTION event_deliveries_guard() FROM PUBLIC;
GRANT SELECT, INSERT ON event_delivery_fanout TO tenancy_app;
GRANT SELECT, INSERT ON event_deliveries TO tenancy_app;
GRANT UPDATE (state, attempts, last_status, reason, available_at, settled_at) ON event_deliveries TO tenancy_app;
