-- pgcrypto and all callable integrity helpers are private to the migration owner.
CREATE SCHEMA audit_crypto;
REVOKE ALL ON SCHEMA audit_crypto FROM PUBLIC;
CREATE EXTENSION pgcrypto WITH SCHEMA audit_crypto;

CREATE FUNCTION audit_crypto.audit_frame(value text) RETURNS text LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog AS $$
    SELECT octet_length(convert_to(value, 'UTF8'))::text || ':' || value
$$;

CREATE FUNCTION audit_crypto.audit_hash(
    event_id uuid, tenant uuid, happened timestamptz, actor text, action text,
    resource text, outcome text, request_id text, trace_id text, policy_bundle text,
    payload text, predecessor text
) RETURNS text LANGUAGE sql STABLE SET search_path = pg_catalog, audit_crypto AS $$
    SELECT encode(audit_crypto.digest(convert_to(
        audit_crypto.audit_frame('ent-harness/audit/v1') ||
        audit_crypto.audit_frame(event_id::text) || audit_crypto.audit_frame(tenant::text) ||
        audit_crypto.audit_frame(to_char(happened AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) ||
        audit_crypto.audit_frame(actor) || audit_crypto.audit_frame(action) ||
        audit_crypto.audit_frame(resource) || audit_crypto.audit_frame(outcome) ||
        audit_crypto.audit_frame(request_id) || audit_crypto.audit_frame(trace_id) ||
        audit_crypto.audit_frame(policy_bundle) || audit_crypto.audit_frame(payload) ||
        audit_crypto.audit_frame(predecessor), 'UTF8'), 'sha256'), 'hex')
$$;

CREATE FUNCTION audit_crypto.payload_safe(node json, depth integer DEFAULT 0)
RETURNS boolean LANGUAGE plpgsql STABLE SET search_path = pg_catalog, audit_crypto AS $$
DECLARE
    entry record;
    element json;
    content text;
BEGIN
    IF depth > 32 THEN RETURN false; END IF;
    CASE json_typeof(node)
    WHEN 'object' THEN
        FOR entry IN SELECT field.key, field.value AS val FROM json_each(node) AS field LOOP
            IF entry.key ~* '(bearer[[:space:]]|gh[pousr]_|github_pat_|sk[_-](live[_-])?|AKIA[0-9A-Z]{16}|-----BEGIN)' THEN
                RETURN false;
            END IF;
            IF entry.key ~* '(authorization|cookie|secret|token|password|passwd|credential|api[_-]?key|private[_-]?key|tenant[_-]?id)'
               AND (json_typeof(entry.val) <> 'string' OR coalesce(entry.val #>> '{}', '') <> '[REDACTED]') THEN RETURN false; END IF;
            IF NOT audit_crypto.payload_safe(entry.val, depth + 1) THEN RETURN false; END IF;
        END LOOP;
    WHEN 'array' THEN
        FOR element IN SELECT item FROM json_array_elements(node) AS item LOOP
            IF NOT audit_crypto.payload_safe(element, depth + 1) THEN RETURN false; END IF;
        END LOOP;
    WHEN 'string' THEN
        content := node #>> '{}';
        IF content ~* '(bearer[[:space:]]+[^[:space:],;]+|(token|password|passwd|secret|api[_-]?key|authorization)[[:space:]]*[:=][[:space:]]*[^[:space:],;]+|(ghp_|gho_|github_pat_|sk[_-](live[_-])?|AKIA)[a-z0-9_-]{12,}|eyJ[a-z0-9_-]+[.]eyJ[a-z0-9_-]+[.][a-z0-9_-]+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|-----BEGIN)' THEN
            RETURN false;
        END IF;
    END CASE;
    RETURN true;
END;
$$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA audit_crypto FROM PUBLIC;

CREATE TABLE audit_events (
    sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    id uuid NOT NULL UNIQUE,
    tenant_id uuid NOT NULL,
    occurred_at timestamptz NOT NULL,
    actor text NOT NULL,
    action text NOT NULL,
    resource text NOT NULL,
    outcome text NOT NULL,
    request_id text NOT NULL,
    trace_id text NOT NULL,
    policy_bundle text NOT NULL,
    payload_redacted json NOT NULL,
    previous_hash text NOT NULL CHECK (previous_hash ~ '^[0-9a-f]{64}$'),
    event_hash text NOT NULL CHECK (event_hash ~ '^[0-9a-f]{64}$'),
    UNIQUE (tenant_id, previous_hash),
    UNIQUE (tenant_id, event_hash)
);
CREATE INDEX audit_events_tenant_page ON audit_events (tenant_id, sequence DESC);
ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_events_tenant_isolation ON audit_events
    FOR SELECT USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY audit_events_tenant_insert ON audit_events
    FOR INSERT WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

CREATE FUNCTION audit_crypto.validate_audit_insert() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, audit_crypto AS $$
DECLARE
    head text;
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM nullif(current_setting('app.tenant_id', true), '')::uuid
       OR json_typeof(NEW.payload_redacted) <> 'object'
       OR NOT audit_crypto.payload_safe(NEW.payload_redacted)
       OR NEW.actor !~ '^[a-zA-Z0-9._:/ -]+$' OR length(NEW.actor) > 256
       OR NEW.action !~ '^[a-zA-Z0-9._:/ -]+$' OR length(NEW.action) > 256
       OR NEW.resource !~ '^[a-zA-Z0-9._:/ -]+$' OR length(NEW.resource) > 256
       OR NEW.outcome !~ '^[a-zA-Z0-9._:/ -]+$' OR length(NEW.outcome) > 256
       OR NEW.actor ~* '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
       OR length(NEW.request_id) > 256 OR length(NEW.trace_id) > 256
       OR length(NEW.policy_bundle) > 256
       OR (NEW.actor || ' ' || NEW.action || ' ' || NEW.resource || ' ' || NEW.outcome || ' ' ||
           NEW.request_id || ' ' || NEW.trace_id || ' ' || NEW.policy_bundle) ~*
           '(bearer[[:space:]]+[^[:space:],;]+|(token|password|passwd|secret|api[_-]?key|authorization)[[:space:]]*[:=][[:space:]]*[^[:space:],;]+|(ghp_|gho_|github_pat_|sk[_-](live[_-])?|AKIA)[a-z0-9_-]{12,}|eyJ[a-z0-9_-]+[.]eyJ[a-z0-9_-]+[.][a-z0-9_-]+|-----BEGIN)' THEN
        RAISE EXCEPTION 'invalid audit event' USING ERRCODE = '23514';
    END IF;
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'invalid audit isolation' USING ERRCODE = '23514';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text, 0));
    SELECT event_hash INTO head FROM public.audit_events
        WHERE tenant_id = NEW.tenant_id ORDER BY sequence DESC LIMIT 1;
    IF NEW.previous_hash <> coalesce(head, repeat('0', 64))
       OR NEW.event_hash <> audit_crypto.audit_hash(
           NEW.id, NEW.tenant_id, NEW.occurred_at, NEW.actor, NEW.action, NEW.resource,
           NEW.outcome, NEW.request_id, NEW.trace_id, NEW.policy_bundle,
           NEW.payload_redacted::text, NEW.previous_hash) THEN
        RAISE EXCEPTION 'invalid audit chain' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION audit_crypto.validate_audit_insert() FROM PUBLIC;
CREATE TRIGGER audit_events_verify_insert BEFORE INSERT ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_crypto.validate_audit_insert();

CREATE FUNCTION reject_audit_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit events are immutable' USING ERRCODE = '42501';
END;
$$;
CREATE TRIGGER audit_events_no_update_delete BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION reject_audit_mutation();
CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION reject_audit_mutation();
REVOKE ALL ON audit_events FROM PUBLIC;
GRANT SELECT, INSERT ON audit_events TO tenancy_app;
