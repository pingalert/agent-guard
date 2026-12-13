-- AR-063b (AH-0179), shared 0030: the cursor checkpoint of each continuous OCSF audit stream
-- (docs/context/04_architecture_review_2026-11.md, AR-063). A tenant event subscription with format ocsf
-- (governance 0038) streams the tenant's audit chain from the head at its creation on: control-api's create
-- inserts this row in the subscription's transaction, and outbox-publisher's stream loop
-- (internal/modules/governance/eventsub/stream.go) reads the audit rows after cursor_sequence, sends them as
-- one signed batch of OCSF records and moves the cursor past the batch only when the receiver accepts it.
-- A batch that fails for good, or keeps failing past the attempt ceiling, halts the stream at its cursor
-- (state halted, the dead letter) until the tenant resumes it; the cursor never skips a row.
--
-- Tenancy: FORCE RLS on app.tenant_id. No foreign key: event_subscriptions is a governance table that does not
-- exist when the shared module applies, and audit_events rows are never referenced by id. Retention: rows are
-- never deleted; tenant_id, subscription_id, start_sequence and created_at never change; the cursor never moves
-- below start_sequence. The row holds positions, counts, an HTTP status and a reason from a closed vocabulary:
-- no payload, endpoint, secret or receiver text.
-- tenancy_app: SELECT, INSERT; UPDATE of the progress and outcome columns only.
--
-- Expand only: a new table and two trigger functions with their triggers. Nothing existing changes.
CREATE TABLE audit_stream_cursors (
    tenant_id uuid NOT NULL,
    subscription_id uuid NOT NULL,
    start_sequence bigint NOT NULL,
    cursor_sequence bigint NOT NULL,
    state text NOT NULL DEFAULT 'active',
    attempts integer NOT NULL DEFAULT 0,
    last_status integer NOT NULL DEFAULT 0,
    reason text NOT NULL DEFAULT '',
    batches_delivered bigint NOT NULL DEFAULT 0,
    events_delivered bigint NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    available_at timestamptz NOT NULL DEFAULT now(),
    halted_at timestamptz,
    CONSTRAINT audit_stream_cursors_pkey PRIMARY KEY (tenant_id, subscription_id),
    CONSTRAINT audit_stream_cursors_position CHECK (start_sequence >= 0 AND cursor_sequence >= start_sequence),
    CONSTRAINT audit_stream_cursors_state CHECK (state IN ('active', 'halted') AND (state = 'halted') = (halted_at IS NOT NULL)),
    CONSTRAINT audit_stream_cursors_attempts CHECK (attempts BETWEEN 0 AND 100),
    CONSTRAINT audit_stream_cursors_last_status CHECK (last_status BETWEEN 0 AND 599),
    CONSTRAINT audit_stream_cursors_counts CHECK (batches_delivered >= 0 AND events_delivered >= 0),
    -- Closed vocabulary (eventsub's delivery reasons that a stream can meet): never a receiver's text.
    CONSTRAINT audit_stream_cursors_reason CHECK (reason IN ('', 'receiver_unavailable', 'receiver_rejected',
        'redirect_refused', 'address_refused', 'endpoint_refused', 'secret_unavailable', 'invalid_event'))
);

ALTER TABLE audit_stream_cursors ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_stream_cursors FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_stream_cursors_tenant_isolation ON audit_stream_cursors
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

CREATE INDEX audit_stream_cursors_due ON audit_stream_cursors (tenant_id, available_at) WHERE state = 'active';

-- A cursor is born active, untried and at its start, whatever the inserter names.
CREATE FUNCTION audit_stream_cursors_admit() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    NEW.cursor_sequence := NEW.start_sequence;
    NEW.state := 'active';
    NEW.attempts := 0;
    NEW.last_status := 0;
    NEW.reason := '';
    NEW.batches_delivered := 0;
    NEW.events_delivered := 0;
    NEW.created_at := now();
    NEW.updated_at := now();
    NEW.available_at := now();
    NEW.halted_at := NULL;
    RETURN NEW;
END;
$$;
CREATE TRIGGER audit_stream_cursors_admit BEFORE INSERT ON audit_stream_cursors
    FOR EACH ROW EXECUTE FUNCTION audit_stream_cursors_admit();

-- Retained; the identity columns never change, and the delivered counts only grow.
CREATE FUNCTION audit_stream_cursors_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
        RAISE EXCEPTION 'audit stream cursors are retained' USING ERRCODE = '42501';
    END IF;
    IF (NEW.tenant_id, NEW.subscription_id, NEW.start_sequence, NEW.created_at)
       IS DISTINCT FROM (OLD.tenant_id, OLD.subscription_id, OLD.start_sequence, OLD.created_at) THEN
        RAISE EXCEPTION 'audit stream cursor change not allowed' USING ERRCODE = '42501';
    END IF;
    IF NEW.batches_delivered < OLD.batches_delivered OR NEW.events_delivered < OLD.events_delivered THEN
        RAISE EXCEPTION 'audit stream counts go forward only' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER audit_stream_cursors_guard BEFORE UPDATE OR DELETE ON audit_stream_cursors
    FOR EACH ROW EXECUTE FUNCTION audit_stream_cursors_guard();
CREATE TRIGGER audit_stream_cursors_no_truncate BEFORE TRUNCATE ON audit_stream_cursors
    FOR EACH STATEMENT EXECUTE FUNCTION audit_stream_cursors_guard();

REVOKE ALL ON audit_stream_cursors FROM PUBLIC;
REVOKE ALL ON FUNCTION audit_stream_cursors_admit() FROM PUBLIC;
REVOKE ALL ON FUNCTION audit_stream_cursors_guard() FROM PUBLIC;
GRANT SELECT, INSERT ON audit_stream_cursors TO tenancy_app;
GRANT UPDATE (cursor_sequence, state, attempts, last_status, reason, batches_delivered, events_delivered, updated_at,
    available_at, halted_at) ON audit_stream_cursors TO tenancy_app;
