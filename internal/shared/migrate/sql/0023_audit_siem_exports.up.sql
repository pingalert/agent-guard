-- AR-063a (AH-0133), shared 0023: SIEM export operations (docs/context/04_architecture_review_2026-11.md, AR-063).
-- A tenant administrator starts an export of the tenant's audit chain in a window to a Splunk HEC endpoint
-- (POST /v1/audit/exports); a control-api worker (internal/shared/audit/archive/exports_worker.go) claims the
-- row under a fenced lease (worker_id, lease_epoch, lease_expires_at on the database's clock), delivers the
-- events after cursor_sequence up to head_sequence in batches through SIEMExporter, and advances the cursor per
-- batch under its epoch; any replica resumes an operation whose lease lapsed.
--
-- Tenancy: FORCE RLS on app.tenant_id. Cap: at most 3 queued or running rows per tenant whose deadline is ahead,
-- counted by the insert trigger under a per-tenant advisory lock (seed 63; SQLSTATE 54000 above it), which
-- Start also takes before its replay read. The insert trigger also sets the state, counters, lease, created_at
-- and deadline_at (now() + 4 hours, the hard bound), whatever the inserter names; the guard trigger lowers
-- deadline_at once, at the first claim, to the earlier of that bound and now() + 1 hour. Secrets are
-- SecretProvider names under tenants/<tenant_id>/siem-export/, never values. Retention: rows are never
-- deleted; a finished row is immutable; while it runs only the progress and lease columns change, forward only.
-- The worker's install-wide list comes from a narrow SECURITY DEFINER function that returns tenant and export
-- ids only (as governance 0037's agent_run_leases_expired), each tenant's oldest first; with row_security off it
-- fails, instead of listing nothing, when the migration owner does not bypass row-level security (a WARNING here).
--
-- Expand only: a new table, two trigger functions and their triggers, one index, one function.
CREATE TABLE audit_siem_exports (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    idempotency_key text NOT NULL,
    request_sha256 text NOT NULL,
    requested_by uuid NOT NULL,
    kind text NOT NULL,
    endpoint text NOT NULL,
    hec_index text NOT NULL,
    hec_token_ref text NOT NULL,
    signing_secret_ref text NOT NULL,
    window_from timestamptz NOT NULL,
    window_to timestamptz NOT NULL,
    head_sequence bigint NOT NULL,
    state text NOT NULL,
    cursor_sequence bigint NOT NULL DEFAULT 0,
    events_exported bigint NOT NULL DEFAULT 0,
    batches_delivered integer NOT NULL DEFAULT 0,
    truncated boolean NOT NULL DEFAULT false,
    failure_reason text,
    worker_id uuid,
    lease_epoch bigint NOT NULL DEFAULT 0,
    lease_expires_at timestamptz,
    created_at timestamptz NOT NULL,
    started_at timestamptz,
    finished_at timestamptz,
    deadline_at timestamptz NOT NULL,
    CONSTRAINT audit_siem_exports_pkey PRIMARY KEY (id),
    CONSTRAINT audit_siem_exports_key UNIQUE (tenant_id, idempotency_key),
    CONSTRAINT audit_siem_exports_key_shape CHECK (length(idempotency_key) BETWEEN 1 AND 200
        AND idempotency_key ~ '^[a-zA-Z0-9._:/-]+$'),
    CONSTRAINT audit_siem_exports_request CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT audit_siem_exports_kind CHECK (kind = 'splunk_hec'),
    CONSTRAINT audit_siem_exports_endpoint CHECK (endpoint ~ '^https://[^/?#@[:space:]]+/services/collector/event$'
        AND octet_length(endpoint) <= 2048),
    CONSTRAINT audit_siem_exports_index CHECK (hec_index ~ '^[a-z0-9_-]{1,80}$'),
    CONSTRAINT audit_siem_exports_refs CHECK (
        hec_token_ref ~ '^tenants/[0-9a-f-]{36}/siem-export/[a-z0-9][a-z0-9._-]{0,62}$'
        AND signing_secret_ref ~ '^tenants/[0-9a-f-]{36}/siem-export/[a-z0-9][a-z0-9._-]{0,62}$'
        AND split_part(hec_token_ref, '/', 2) = tenant_id::text
        AND split_part(signing_secret_ref, '/', 2) = tenant_id::text
        AND strpos(hec_token_ref, '..') = 0 AND strpos(signing_secret_ref, '..') = 0),
    CONSTRAINT audit_siem_exports_window CHECK (window_from < window_to AND window_to - window_from <= interval '30 days'),
    CONSTRAINT audit_siem_exports_progress CHECK (head_sequence >= 0 AND cursor_sequence BETWEEN 0 AND head_sequence
        AND events_exported >= 0 AND batches_delivered >= 0 AND lease_epoch >= 0),
    CONSTRAINT audit_siem_exports_state CHECK (state IN ('queued', 'running', 'succeeded', 'failed')
        AND (state IN ('succeeded', 'failed')) = (finished_at IS NOT NULL)
        AND (state = 'failed') = (failure_reason IS NOT NULL)
        AND (state = 'queued' OR started_at IS NOT NULL)),
    CONSTRAINT audit_siem_exports_reason CHECK (failure_reason IN ('endpoint_not_allowed', 'secret_unavailable',
        'delivery_rejected', 'deadline_exceeded', 'tenant_not_active')),
    CONSTRAINT audit_siem_exports_lease CHECK ((worker_id IS NULL) = (lease_expires_at IS NULL)
        AND (state = 'running' OR worker_id IS NULL))
);

ALTER TABLE audit_siem_exports ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_siem_exports FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_siem_exports_tenant_isolation ON audit_siem_exports
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

CREATE INDEX audit_siem_exports_claimable ON audit_siem_exports (created_at, id) WHERE state IN ('queued', 'running');
CREATE INDEX audit_siem_exports_recent ON audit_siem_exports (tenant_id, created_at DESC, id DESC);

-- A row is born queued, with its counters, lease and clock columns set here; the tenant's active, unexpired rows
-- are counted one admission at a time (seed 63 keeps the lock apart from the audit chain's per-tenant lock). An
-- expired row the worker has not finalised yet no longer holds the cap.
CREATE FUNCTION audit_siem_exports_admit() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    NEW.state := 'queued';
    NEW.cursor_sequence := 0;
    NEW.events_exported := 0;
    NEW.batches_delivered := 0;
    NEW.truncated := false;
    NEW.failure_reason := NULL;
    NEW.worker_id := NULL;
    NEW.lease_epoch := 0;
    NEW.lease_expires_at := NULL;
    NEW.started_at := NULL;
    NEW.finished_at := NULL;
    NEW.created_at := now();
    NEW.deadline_at := now() + interval '4 hours';
    PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text, 63));
    IF (SELECT count(*) FROM public.audit_siem_exports x
        WHERE x.tenant_id = NEW.tenant_id AND x.state IN ('queued', 'running') AND x.deadline_at > now()) >= 3 THEN
        RAISE EXCEPTION 'siem export limit reached' USING ERRCODE = '54000';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER audit_siem_exports_admit BEFORE INSERT ON audit_siem_exports
    FOR EACH ROW EXECUTE FUNCTION audit_siem_exports_admit();

-- Retained; a finished row is immutable; a running row changes only forward; deadline_at changes once, here.
CREATE FUNCTION audit_siem_exports_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
        RAISE EXCEPTION 'siem exports are retained' USING ERRCODE = '42501';
    END IF;
    IF OLD.state IN ('succeeded', 'failed') THEN
        RAISE EXCEPTION 'siem export finished' USING ERRCODE = '42501';
    END IF;
    IF NOT (NEW.state = 'running' OR (OLD.state = 'running' AND NEW.state IN ('succeeded', 'failed'))) THEN
        RAISE EXCEPTION 'siem export change not allowed' USING ERRCODE = '42501';
    END IF;
    IF (NEW.id, NEW.tenant_id, NEW.idempotency_key, NEW.request_sha256, NEW.requested_by, NEW.kind, NEW.endpoint, NEW.hec_index,
        NEW.hec_token_ref, NEW.signing_secret_ref, NEW.window_from, NEW.window_to, NEW.head_sequence, NEW.created_at)
       IS DISTINCT FROM (OLD.id, OLD.tenant_id, OLD.idempotency_key, OLD.request_sha256, OLD.requested_by, OLD.kind, OLD.endpoint,
        OLD.hec_index, OLD.hec_token_ref, OLD.signing_secret_ref, OLD.window_from, OLD.window_to, OLD.head_sequence, OLD.created_at) THEN
        RAISE EXCEPTION 'siem export change not allowed' USING ERRCODE = '42501';
    END IF;
    -- The first claim (queued -> running, the only change a queued row allows) starts the one-hour run, within
    -- the hard bound set at insert; no statement moves the deadline otherwise.
    IF OLD.state = 'queued' THEN
        NEW.deadline_at := least(OLD.deadline_at, now() + interval '1 hour');
    ELSIF NEW.deadline_at IS DISTINCT FROM OLD.deadline_at THEN
        RAISE EXCEPTION 'siem export change not allowed' USING ERRCODE = '42501';
    END IF;
    IF NEW.cursor_sequence < OLD.cursor_sequence OR NEW.events_exported < OLD.events_exported
       OR NEW.batches_delivered < OLD.batches_delivered OR NEW.lease_epoch < OLD.lease_epoch THEN
        RAISE EXCEPTION 'siem export progress goes forward only' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER audit_siem_exports_guard BEFORE UPDATE OR DELETE ON audit_siem_exports
    FOR EACH ROW EXECUTE FUNCTION audit_siem_exports_guard();
CREATE TRIGGER audit_siem_exports_no_truncate BEFORE TRUNCATE ON audit_siem_exports
    FOR EACH STATEMENT EXECUTE FUNCTION audit_siem_exports_guard();

CREATE FUNCTION public.audit_siem_exports_claimable(max_rows integer) RETURNS TABLE (tenant_id uuid, export_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog SET row_security = off AS $$
    -- Fair: every tenant's oldest claimable operation before any tenant's second; among equals, the one
    -- served longest ago (a yielded lease) or created first.
    SELECT x.tenant_id, x.id FROM public.audit_siem_exports x
    WHERE x.state IN ('queued', 'running') AND (x.lease_expires_at IS NULL OR x.lease_expires_at < now())
    ORDER BY row_number() OVER (PARTITION BY x.tenant_id ORDER BY x.created_at, x.id), coalesce(x.lease_expires_at, x.created_at), x.id
    LIMIT least(greatest(max_rows, 0), 100)
$$;

DO $$
BEGIN
    IF NOT (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user) THEN
        RAISE WARNING 'audit_siem_exports_claimable fails (row_security off): the migration role does not bypass row-level security';
    END IF;
END
$$;

REVOKE ALL ON audit_siem_exports FROM PUBLIC;
REVOKE ALL ON FUNCTION audit_siem_exports_admit() FROM PUBLIC;
REVOKE ALL ON FUNCTION audit_siem_exports_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.audit_siem_exports_claimable(integer) FROM PUBLIC;
GRANT SELECT, INSERT ON audit_siem_exports TO tenancy_app;
GRANT UPDATE (state, cursor_sequence, events_exported, batches_delivered, truncated, failure_reason, worker_id, lease_epoch,
    lease_expires_at, started_at, finished_at) ON audit_siem_exports TO tenancy_app;
GRANT EXECUTE ON FUNCTION public.audit_siem_exports_claimable(integer) TO tenancy_app;
