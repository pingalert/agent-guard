-- CX-M05-S03-T01 audit archive, bounded agent trail and SIEM export ledger.
-- Shared migration 7 per ruling R15 (the SPEC's literal "0006_audit_archive" name was
-- taken by 0006_tenant_lifecycle). Additive only: the P0 audit_events table, its hash
-- chain and its immutability triggers (migration 0003) are consumed, never altered.

-- Archive segment index: one immutable row per WORM segment object written under
-- tenants/{tenant}/audit-archive/{yyyy}/{mm}/. The verifier compares each object against
-- this row and walks the hash chain across segments.
CREATE TABLE audit_archive_segments (
    tenant_id uuid NOT NULL,
    segment_index bigint NOT NULL CHECK (segment_index >= 0),
    object_key text NOT NULL CHECK (length(object_key) <= 512 AND object_key ~ '^tenants/[0-9a-f-]{36}/audit-archive/[0-9]{4}/[0-9]{2}/[0-9a-z.-]+[.]json$'),
    first_sequence bigint NOT NULL CHECK (first_sequence >= 1),
    last_sequence bigint NOT NULL,
    first_occurred_at timestamptz NOT NULL,
    last_occurred_at timestamptz NOT NULL,
    event_count integer NOT NULL CHECK (event_count > 0),
    previous_hash text NOT NULL CHECK (previous_hash ~ '^[0-9a-f]{64}$'),
    last_event_hash text NOT NULL CHECK (last_event_hash ~ '^[0-9a-f]{64}$'),
    segment_sha256 text NOT NULL CHECK (segment_sha256 ~ '^[0-9a-f]{64}$'),
    retention_class text NOT NULL CHECK (retention_class = 'audit_events'),
    retain_until timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, segment_index),
    UNIQUE (tenant_id, object_key),
    UNIQUE (tenant_id, first_sequence),
    CHECK (last_sequence >= first_sequence),
    CHECK (last_occurred_at >= first_occurred_at),
    CHECK (object_key LIKE 'tenants/' || tenant_id::text || '/audit-archive/%'),
    CHECK (retain_until >= created_at + interval '365 days')
);
ALTER TABLE audit_archive_segments ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_archive_segments FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_archive_segments_tenant ON audit_archive_segments
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
-- Segment rows are WORM like the events they index (reject_audit_mutation is from 0003).
CREATE TRIGGER audit_archive_segments_immutable BEFORE UPDATE OR DELETE ON audit_archive_segments
    FOR EACH ROW EXECUTE FUNCTION reject_audit_mutation();
CREATE TRIGGER audit_archive_segments_no_truncate BEFORE TRUNCATE ON audit_archive_segments
    FOR EACH STATEMENT EXECUTE FUNCTION reject_audit_mutation();
REVOKE ALL ON audit_archive_segments FROM PUBLIC;
GRANT SELECT, INSERT ON audit_archive_segments TO tenancy_app;

-- Per-agent trail index over the tenant audit chain (audit resources may not carry UUIDs,
-- so the agent link lives here). Retention class agent_trail: 30 days.
CREATE TABLE agent_trail_events (
    tenant_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    audit_event_id uuid NOT NULL REFERENCES audit_events (id),
    occurred_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, agent_id, audit_event_id)
);
CREATE INDEX agent_trail_events_window ON agent_trail_events (tenant_id, agent_id, occurred_at);
ALTER TABLE agent_trail_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_trail_events FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_trail_events_tenant ON agent_trail_events
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

CREATE SCHEMA audit_archive;
REVOKE ALL ON SCHEMA audit_archive FROM PUBLIC;

-- A trail link must point at an audit event of the same tenant with the same timestamp.
CREATE FUNCTION audit_archive.validate_trail_link() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM nullif(current_setting('app.tenant_id', true), '')::uuid
       OR NOT EXISTS (SELECT 1 FROM public.audit_events e WHERE e.id = NEW.audit_event_id
                      AND e.tenant_id = NEW.tenant_id AND e.occurred_at = NEW.occurred_at) THEN
        RAISE EXCEPTION 'invalid agent trail link' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER agent_trail_events_validate BEFORE INSERT ON agent_trail_events
    FOR EACH ROW EXECUTE FUNCTION audit_archive.validate_trail_link();

-- Retention: a trail link may only be deleted once it is older than 30 days and while the
-- tenant (CX-M04-S03-T01 lifecycle column tenants.legal_hold) is not on legal hold.
CREATE FUNCTION audit_archive.guard_trail_delete() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    IF OLD.occurred_at > now() - interval '30 days' THEN
        RAISE EXCEPTION 'agent trail retention not elapsed' USING ERRCODE = '23514';
    END IF;
    IF EXISTS (SELECT 1 FROM public.tenants t WHERE t.id = OLD.tenant_id AND t.legal_hold) THEN
        RAISE EXCEPTION 'legal hold blocks agent trail deletion' USING ERRCODE = '23514';
    END IF;
    RETURN OLD;
END;
$$;
CREATE TRIGGER agent_trail_events_retention BEFORE DELETE ON agent_trail_events
    FOR EACH ROW EXECUTE FUNCTION audit_archive.guard_trail_delete();
CREATE TRIGGER agent_trail_events_no_update BEFORE UPDATE ON agent_trail_events
    FOR EACH ROW EXECUTE FUNCTION reject_audit_mutation();
CREATE TRIGGER agent_trail_events_no_truncate BEFORE TRUNCATE ON agent_trail_events
    FOR EACH STATEMENT EXECUTE FUNCTION reject_audit_mutation();
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA audit_archive FROM PUBLIC;
REVOKE ALL ON agent_trail_events FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON agent_trail_events TO tenancy_app;

-- SIEM export idempotency ledger: (tenant, idempotency_key) is delivered at most once.
CREATE TABLE audit_trail_exports (
    tenant_id uuid NOT NULL,
    idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 256
        AND idempotency_key ~ '^[a-zA-Z0-9._:/-]+$'),
    export_id text NOT NULL CHECK (export_id ~ '^trx-[0-9a-f]{32}$'),
    destination_kind text NOT NULL CHECK (destination_kind IN ('https', 'splunk_hec')),
    body_sha256 text NOT NULL CHECK (body_sha256 ~ '^[0-9a-f]{64}$'),
    state text NOT NULL CHECK (state IN ('pending', 'delivered', 'rejected', 'failed')),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    response_status integer NOT NULL DEFAULT 0 CHECK (response_status BETWEEN 0 AND 599),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, idempotency_key),
    UNIQUE (tenant_id, export_id)
);
ALTER TABLE audit_trail_exports ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_trail_exports FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_trail_exports_tenant ON audit_trail_exports
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

-- Delivered is terminal; the body digest and destination never change after insert.
CREATE FUNCTION audit_archive.guard_export_update() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF OLD.state = 'delivered' OR NEW.body_sha256 IS DISTINCT FROM OLD.body_sha256
       OR NEW.destination_kind IS DISTINCT FROM OLD.destination_kind
       OR NEW.export_id IS DISTINCT FROM OLD.export_id
       OR NEW.attempts < OLD.attempts THEN
        RAISE EXCEPTION 'invalid export ledger transition' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER audit_trail_exports_transition BEFORE UPDATE ON audit_trail_exports
    FOR EACH ROW EXECUTE FUNCTION audit_archive.guard_export_update();
CREATE TRIGGER audit_trail_exports_no_delete BEFORE DELETE ON audit_trail_exports
    FOR EACH ROW EXECUTE FUNCTION reject_audit_mutation();
REVOKE ALL ON FUNCTION audit_archive.guard_export_update() FROM PUBLIC;
REVOKE ALL ON audit_trail_exports FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE (state, attempts, response_status, updated_at) ON audit_trail_exports TO tenancy_app;
