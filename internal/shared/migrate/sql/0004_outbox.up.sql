CREATE TABLE outbox_events (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    event_type text NOT NULL,
    aggregate_type text NOT NULL,
    aggregate_id text NOT NULL,
    payload jsonb NOT NULL,
    idempotency_key text NOT NULL,
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    available_at timestamptz NOT NULL DEFAULT now(),
    published_at timestamptz,
    last_error text NOT NULL DEFAULT '',
    poisoned boolean NOT NULL DEFAULT false,
    UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX outbox_ready ON outbox_events (tenant_id, available_at) WHERE published_at IS NULL AND NOT poisoned;
ALTER TABLE outbox_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE outbox_events FORCE ROW LEVEL SECURITY;
CREATE POLICY outbox_scope ON outbox_events USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

-- Reject app-role inserts that do not share the same transaction with an audit append.
CREATE FUNCTION outbox_require_audit() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, audit_crypto AS $$
BEGIN
    IF NEW.payload->>'id' IS DISTINCT FROM NEW.id::text
       OR NEW.payload->>'tenantid' IS DISTINCT FROM NEW.tenant_id::text
       OR NEW.payload->>'idempotencykey' IS DISTINCT FROM NEW.idempotency_key
       OR NEW.payload->>'type' IS DISTINCT FROM NEW.event_type
       OR NEW.payload->>'subject' IS DISTINCT FROM NEW.aggregate_id
       OR NEW.payload->>'specversion' IS DISTINCT FROM '1.0'
       OR NEW.payload->>'datacontenttype' IS DISTINCT FROM 'application/json'
       OR NEW.payload->>'source' IS NULL OR NEW.payload->>'time' IS NULL
       OR NEW.payload->>'dataschema' IS NULL OR NEW.payload->>'traceparent' IS NULL
       OR (NEW.payload->>'source') ~ '[?#%]' OR (NEW.payload->>'dataschema') ~ '[?#%]'
       OR NEW.payload->>'source' ~* '(password|secret|token|authorization|credential|bearer|api[_-]?key|sk_live_|ghp_|AKIA|^https://[^/]*@)'
       OR NEW.payload->>'dataschema' ~* '(password|secret|token|authorization|credential|bearer|api[_-]?key|sk_live_|ghp_|AKIA|^https://[^/]*@)'
       OR NEW.payload->>'subject' ~* '(password|secret|token|authorization|credential|bearer|api[_-]?key|sk_live_|ghp_|AKIA)'
       OR jsonb_typeof(NEW.payload->'data') IS DISTINCT FROM 'object'
        OR NOT audit_crypto.payload_safe((NEW.payload->'data')::json)
        OR (NEW.payload->'data')::text ~* 'https?://[^/"[:space:]]*[@%]'
        OR (NEW.payload->'data')::text ~* 'https?://[^"[:space:]]*[?#]'
       OR length(NEW.idempotency_key) > 256 OR NEW.idempotency_key !~ '^[a-zA-Z0-9._:/-]+$'
       OR NEW.idempotency_key ~* '(password|secret|token|authorization|credential|bearer|sk_live_|ghp_|AKIA)' THEN
        RAISE EXCEPTION 'invalid outbox event' USING ERRCODE = '23514';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM public.audit_events WHERE tenant_id = NEW.tenant_id
        AND xmin::text::bigint = (pg_current_xact_id()::text::bigint % 4294967296)) THEN
        RAISE EXCEPTION 'outbox requires audit in same transaction' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION outbox_require_audit() FROM PUBLIC;
CREATE TRIGGER outbox_audit_guard BEFORE INSERT ON outbox_events FOR EACH ROW EXECUTE FUNCTION outbox_require_audit();
REVOKE ALL ON outbox_events FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE (attempts, available_at, published_at, last_error, poisoned) ON outbox_events TO tenancy_app;

CREATE TABLE consumer_events (
    tenant_id uuid NOT NULL,
    idempotency_key text NOT NULL,
    event_id uuid NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
ALTER TABLE consumer_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE consumer_events FORCE ROW LEVEL SECURITY;
CREATE POLICY consumer_scope ON consumer_events USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
REVOKE ALL ON consumer_events FROM PUBLIC;
GRANT SELECT, INSERT ON consumer_events TO tenancy_app;
