-- F6 (P0-M03-S01-T01 follow-up): the audit secret detector treated any "sk_"/"sk-" followed
-- by 12+ identifier characters as a credential, so identifiers such as task_sk_identifier_value
-- or risk_threshold_exceeded were refused (and payload_safe refused ANY key containing "sk_",
-- including task_id). The sk rule now needs a standalone token: "sk_"/"sk-" at the start or
-- after a character that cannot join an identifier, then separator-joined alphanumeric
-- segments of which one is a key-shaped run of 12+ characters. Real-shaped keys (sk_live_...,
-- sk_test_..., sk-proj-..., sk-ant-...) are still refused. Same rule as
-- internal/shared/audit/redact.go. Both functions are otherwise unchanged from 0003; the
-- outbox trigger (0004) calls payload_safe and picks the change up.

CREATE OR REPLACE FUNCTION audit_crypto.payload_safe(node json, depth integer DEFAULT 0)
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
            IF entry.key ~* '(bearer[[:space:]]|gh[pousr]_|github_pat_|(^|[^a-z0-9_-])sk[_-]([a-z0-9]+[_-])*[a-z0-9]{12,}([_-][a-z0-9]+)*|AKIA[0-9A-Z]{16}|-----BEGIN)' THEN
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
        IF content ~* '(bearer[[:space:]]+[^[:space:],;]+|(token|password|passwd|secret|api[_-]?key|authorization)[[:space:]]*[:=][[:space:]]*[^[:space:],;]+|(ghp_|gho_|github_pat_|AKIA)[a-z0-9_-]{12,}|(^|[^a-z0-9_-])sk[_-]([a-z0-9]+[_-])*[a-z0-9]{12,}([_-][a-z0-9]+)*|eyJ[a-z0-9_-]+[.]eyJ[a-z0-9_-]+[.][a-z0-9_-]+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|-----BEGIN)' THEN
            RETURN false;
        END IF;
    END CASE;
    RETURN true;
END;
$$;

CREATE OR REPLACE FUNCTION audit_crypto.validate_audit_insert() RETURNS trigger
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
           '(bearer[[:space:]]+[^[:space:],;]+|(token|password|passwd|secret|api[_-]?key|authorization)[[:space:]]*[:=][[:space:]]*[^[:space:],;]+|(ghp_|gho_|github_pat_|AKIA)[a-z0-9_-]{12,}|(^|[^a-z0-9_-])sk[_-]([a-z0-9]+[_-])*[a-z0-9]{12,}([_-][a-z0-9]+)*|eyJ[a-z0-9_-]+[.]eyJ[a-z0-9_-]+[.][a-z0-9_-]+|-----BEGIN)' THEN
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
REVOKE ALL ON FUNCTION audit_crypto.payload_safe(json, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION audit_crypto.validate_audit_insert() FROM PUBLIC;
