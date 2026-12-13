-- P3-M03-S01-T01 kill switch: durable kill records (controller ruling R34, shared
-- migration 8 per R15). Postgres is the source of truth for engaged kills; the signed
-- Valkey snapshot kill:{tenant_id} and its file fallback are rebuilt from these rows.
CREATE TABLE kill_records (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    scope text NOT NULL CHECK (scope IN ('agent_version', 'agent', 'tool', 'purpose', 'tenant')),
    scope_id text NOT NULL CHECK (length(scope_id) BETWEEN 1 AND 128),
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 512),
    expires_at timestamptz,
    actor_principal_id uuid NOT NULL,
    created_at timestamptz NOT NULL,
    idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 256
        AND idempotency_key ~ '^[a-zA-Z0-9._:/-]+$'),
    request_sha256 text NOT NULL CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
    UNIQUE (tenant_id, idempotency_key),
    CHECK (expires_at IS NULL OR expires_at > created_at),
    CHECK (scope <> 'tenant' OR scope_id = tenant_id::text)
);
CREATE INDEX kill_records_tenant ON kill_records (tenant_id, created_at);
ALTER TABLE kill_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE kill_records FORCE ROW LEVEL SECURITY;
CREATE POLICY kill_records_tenant ON kill_records
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
-- Append-only in v0: re-enable/ack (P3-M06-S01-T01) brings its own migration.
REVOKE ALL ON kill_records FROM PUBLIC;
GRANT SELECT, INSERT ON kill_records TO tenancy_app;

-- Snapshot versions come from one monotonic sequence, so a restarted or second publisher
-- can never reuse or lower a tenant's snapshot version.
CREATE SEQUENCE kill_snapshot_version_seq AS bigint START WITH 1 NO CYCLE;
REVOKE ALL ON SEQUENCE kill_snapshot_version_seq FROM PUBLIC;
GRANT USAGE ON SEQUENCE kill_snapshot_version_seq TO tenancy_app;

-- The heartbeat republishes every tenant's snapshot. tenants and kill_records are
-- tenant-RLS, so the id list comes from this narrow SECURITY DEFINER function: tenant ids
-- only, no other column.
CREATE SCHEMA kill;
REVOKE ALL ON SCHEMA kill FROM PUBLIC;
GRANT USAGE ON SCHEMA kill TO tenancy_app;
CREATE FUNCTION kill.tenant_ids() RETURNS SETOF uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT id FROM public.tenants UNION SELECT tenant_id FROM public.kill_records ORDER BY 1
$$;
REVOKE ALL ON FUNCTION kill.tenant_ids() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION kill.tenant_ids() TO tenancy_app;
