-- AR-075a (AH-0117), governance 0038: tenant event subscriptions (docs/context/04_architecture_review_2026-11.md,
-- AR-075; R633 D14). A tenant administrator names outbox event types, an https endpoint the operator's egress
-- allow-list admits and the SecretProvider name of the signing secret, always under
-- tenants/<tenant_id>/event-subscriptions/. Delivery (AR-075b, outbox-publisher) reads the active rows of the
-- event's tenant; nothing here sends anything.
--
-- Tenancy: FORCE RLS on app.tenant_id. Cap: at most 20 active rows per tenant, counted by the insert trigger
-- under a per-tenant advisory lock (SQLSTATE 54000 above it). Retention: rows are never deleted; the only
-- change is active -> deleted (deleted_at set), every other column is immutable; DELETE and TRUNCATE are
-- refused for every role. tenancy_app has SELECT, INSERT and UPDATE (state, deleted_at).
--
-- Expand only: a new table, two trigger functions and their triggers. Nothing existing changes.
CREATE TABLE event_subscriptions (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    event_types text[] NOT NULL,
    endpoint text NOT NULL,
    secret_ref text NOT NULL,
    format text NOT NULL,
    state text NOT NULL,
    created_by uuid NOT NULL,
    created_at timestamptz NOT NULL,
    deleted_at timestamptz,
    CONSTRAINT event_subscriptions_pkey PRIMARY KEY (id),
    CONSTRAINT event_subscriptions_types CHECK (cardinality(event_types) BETWEEN 1 AND 32
        AND array_position(event_types, NULL) IS NULL),
    CONSTRAINT event_subscriptions_endpoint CHECK (endpoint ~ '^https://[^?#@[:space:]]+$'
        AND octet_length(endpoint) <= 2048),
    CONSTRAINT event_subscriptions_secret_ref CHECK (
        secret_ref ~ '^tenants/[0-9a-f-]{36}/event-subscriptions/[a-z0-9][a-z0-9._-]{0,62}$'
        AND split_part(secret_ref, '/', 2) = tenant_id::text
        AND strpos(secret_ref, '..') = 0),
    CONSTRAINT event_subscriptions_format CHECK (format IN ('cloudevents', 'ocsf')),
    CONSTRAINT event_subscriptions_state CHECK (state IN ('active', 'deleted')
        AND (state = 'deleted') = (deleted_at IS NOT NULL))
);

ALTER TABLE event_subscriptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE event_subscriptions FORCE ROW LEVEL SECURITY;
CREATE POLICY event_subscriptions_tenant_isolation ON event_subscriptions
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

CREATE INDEX event_subscriptions_active ON event_subscriptions (tenant_id, state, created_at, id);

-- A row is born active; the tenant's active rows are counted one admission at a time (seed 38 keeps the
-- lock apart from the audit chain's per-tenant lock).
CREATE FUNCTION event_subscriptions_admit() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF NEW.state <> 'active' OR NEW.deleted_at IS NOT NULL THEN
        RAISE EXCEPTION 'invalid event subscription' USING ERRCODE = '23514';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text, 38));
    IF (SELECT count(*) FROM public.event_subscriptions s
        WHERE s.tenant_id = NEW.tenant_id AND s.state = 'active') >= 20 THEN
        RAISE EXCEPTION 'event subscription limit reached' USING ERRCODE = '54000';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER event_subscriptions_admit BEFORE INSERT ON event_subscriptions
    FOR EACH ROW EXECUTE FUNCTION event_subscriptions_admit();

-- Retained and immutable but for active -> deleted.
CREATE FUNCTION event_subscriptions_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
        RAISE EXCEPTION 'event subscriptions are retained' USING ERRCODE = '42501';
    END IF;
    IF NOT (OLD.state = 'active' AND NEW.state = 'deleted') THEN
        RAISE EXCEPTION 'event subscription change not allowed' USING ERRCODE = '42501';
    END IF;
    IF (NEW.id, NEW.tenant_id, NEW.event_types, NEW.endpoint, NEW.secret_ref, NEW.format, NEW.created_by, NEW.created_at)
       IS DISTINCT FROM (OLD.id, OLD.tenant_id, OLD.event_types, OLD.endpoint, OLD.secret_ref, OLD.format, OLD.created_by, OLD.created_at) THEN
        RAISE EXCEPTION 'event subscription change not allowed' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER event_subscriptions_guard BEFORE UPDATE OR DELETE ON event_subscriptions
    FOR EACH ROW EXECUTE FUNCTION event_subscriptions_guard();
CREATE TRIGGER event_subscriptions_no_truncate BEFORE TRUNCATE ON event_subscriptions
    FOR EACH STATEMENT EXECUTE FUNCTION event_subscriptions_guard();

REVOKE ALL ON event_subscriptions FROM PUBLIC;
REVOKE ALL ON FUNCTION event_subscriptions_admit() FROM PUBLIC;
REVOKE ALL ON FUNCTION event_subscriptions_guard() FROM PUBLIC;
GRANT SELECT, INSERT ON event_subscriptions TO tenancy_app;
GRANT UPDATE (state, deleted_at) ON event_subscriptions TO tenancy_app;
