-- P5-M03-S01-T02 (N1) control-side hybrid data-plane handlers: governance 0012 by controller
-- ruling R80(f) (governance 0011 is policy_bundle; P4-M02-S01-T02's 0013 merges after this, R56).
--
-- hybrid_dataplanes is the tenant data-plane registry. A data plane is registered by a human
-- admin (POST /v1/hybrid/dataplanes) and later retired; its heartbeats update liveness and the
-- bundle and kill-snapshot digests it runs. retention_ensured_at records that the data plane's
-- own Temporal retention schedule was ensured (NULL: retried on its next heartbeat, R81(2)).
--
-- hybrid_work_items is the per-data-plane work queue, ordered by the UUIDv7 id. Items are never
-- deleted on pull (at-least-once; the data plane deduplicates by id); only the per-data-plane
-- retention prune deletes them. payload_ref, when present, is an object key under the tenant
-- prefix: payload bytes never cross planes in an item.
--
-- hybrid_requests holds the request hash of each Idempotency-Key and no response body (N1-1):
-- work-pull always re-reads the queue, and only a same-key, different-body request is refused.
--
-- Every table is tenant-scoped with forced RLS on app.tenant_id.
CREATE TABLE hybrid_dataplanes (
    tenant_id uuid NOT NULL,
    dataplane_id text NOT NULL,
    display_name text NOT NULL,
    state text NOT NULL,
    last_heartbeat_at timestamptz,
    bundle_digest text,
    kill_snapshot_digest text,
    retention_ensured_at timestamptz,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, dataplane_id),
    CONSTRAINT hybrid_dataplanes_id CHECK (dataplane_id ~ '^[A-Za-z0-9._-]{1,128}$' AND dataplane_id NOT IN ('.', '..')),
    CONSTRAINT hybrid_dataplanes_display_name CHECK (length(display_name) BETWEEN 1 AND 128 AND display_name !~ '[[:cntrl:]]'),
    CONSTRAINT hybrid_dataplanes_state CHECK (state IN ('active', 'retired')),
    CONSTRAINT hybrid_dataplanes_bundle_digest CHECK (bundle_digest IS NULL OR bundle_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT hybrid_dataplanes_kill_digest CHECK (kill_snapshot_digest IS NULL OR kill_snapshot_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT hybrid_dataplanes_heartbeat CHECK ((last_heartbeat_at IS NULL) = (bundle_digest IS NULL)
        AND (last_heartbeat_at IS NULL) = (kill_snapshot_digest IS NULL))
);

CREATE TABLE hybrid_work_items (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    dataplane_id text NOT NULL,
    capability text NOT NULL,
    environment text NOT NULL,
    issued_at timestamptz NOT NULL,
    payload_ref text,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT hybrid_work_items_dataplane FOREIGN KEY (tenant_id, dataplane_id) REFERENCES hybrid_dataplanes (tenant_id, dataplane_id),
    CONSTRAINT hybrid_work_items_capability CHECK (length(capability) <= 256 AND capability ~ '^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$'),
    CONSTRAINT hybrid_work_items_environment CHECK (environment IN ('local', 'ci', 'staging', 'prod-saas', 'dedicated', 'hybrid-control', 'hybrid-dp', 'airgap')),
    CONSTRAINT hybrid_work_items_payload_ref CHECK (payload_ref IS NULL OR (length(payload_ref) <= 1024
        AND left(payload_ref, 45) = 'tenants/' || tenant_id::text || '/' AND length(payload_ref) > 45))
);

CREATE INDEX hybrid_work_items_queue ON hybrid_work_items (tenant_id, dataplane_id, id);
CREATE INDEX hybrid_work_items_age ON hybrid_work_items (tenant_id, dataplane_id, issued_at);

CREATE TABLE hybrid_requests (
    tenant_id uuid NOT NULL,
    route text NOT NULL,
    idempotency_key text NOT NULL,
    request_hash text NOT NULL,
    created_at timestamptz NOT NULL,
    CONSTRAINT hybrid_requests_key UNIQUE (tenant_id, route, idempotency_key),
    CONSTRAINT hybrid_requests_route CHECK (route IN ('register', 'work-pull', 'heartbeat')),
    CONSTRAINT hybrid_requests_idempotency_key CHECK (length(idempotency_key) BETWEEN 1 AND 512),
    CONSTRAINT hybrid_requests_hash CHECK (request_hash ~ '^[0-9a-f]{64}$')
);

CREATE INDEX hybrid_requests_age ON hybrid_requests (tenant_id, route, created_at);

ALTER TABLE hybrid_dataplanes ENABLE ROW LEVEL SECURITY;
ALTER TABLE hybrid_dataplanes FORCE ROW LEVEL SECURITY;
ALTER TABLE hybrid_work_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE hybrid_work_items FORCE ROW LEVEL SECURITY;
ALTER TABLE hybrid_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE hybrid_requests FORCE ROW LEVEL SECURITY;

CREATE POLICY hybrid_dataplanes_tenant_isolation ON hybrid_dataplanes
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY hybrid_work_items_tenant_isolation ON hybrid_work_items
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY hybrid_requests_tenant_isolation ON hybrid_requests
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

REVOKE ALL ON hybrid_dataplanes, hybrid_work_items, hybrid_requests FROM PUBLIC;
GRANT SELECT, INSERT ON hybrid_dataplanes, hybrid_work_items, hybrid_requests TO tenancy_app;
GRANT UPDATE (state, last_heartbeat_at, bundle_digest, kill_snapshot_digest, retention_ensured_at) ON hybrid_dataplanes TO tenancy_app;
-- DELETE is used only by the per-data-plane retention prune (SPEC §6).
GRANT DELETE ON hybrid_work_items, hybrid_requests TO tenancy_app;
REVOKE TRUNCATE ON hybrid_dataplanes, hybrid_work_items, hybrid_requests FROM tenancy_app;
