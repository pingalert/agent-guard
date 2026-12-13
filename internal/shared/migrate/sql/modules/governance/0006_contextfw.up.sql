-- P5-M01-S01-T01 agp.context context firewall (governance 0006, next free number per R15).
-- context_source_acls is the per-source retrieval policy: exact-match principal, purpose
-- and region allowlists and a classification maximum. Labeled PII (confidential or
-- secret) may only flow to a destination region in allow_regions. context_retrievals is
-- the immutable record of every authorized or denied RetrievalRequest; the query text
-- lives in the ObjectStore under the tenant prefix (query_ref) and never in Postgres.
-- Both tables are tenant-scoped with forced RLS on app.tenant_id. The migration runs
-- with agp.context off; retained rows are never deleted.
CREATE TABLE context_source_acls (
    tenant_id uuid NOT NULL,
    source_id uuid NOT NULL,
    allow_principals uuid[] NOT NULL,
    allow_purposes text[] NOT NULL,
    max_classification text NOT NULL,
    allow_regions text[] NOT NULL,
    version integer NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, source_id),
    CONSTRAINT context_source_acls_principals CHECK (cardinality(allow_principals) BETWEEN 1 AND 64 AND array_position(allow_principals, NULL) IS NULL),
    CONSTRAINT context_source_acls_purposes CHECK (cardinality(allow_purposes) BETWEEN 1 AND 64 AND array_position(allow_purposes, NULL) IS NULL),
    CONSTRAINT context_source_acls_regions CHECK (cardinality(allow_regions) <= 64 AND array_position(allow_regions, NULL) IS NULL),
    CONSTRAINT context_source_acls_max CHECK (max_classification IN ('public', 'internal', 'confidential', 'secret')),
    CONSTRAINT context_source_acls_version CHECK (version >= 1)
);

CREATE TABLE context_retrievals (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    principal_id uuid NOT NULL,
    purpose text NOT NULL,
    source_id uuid NOT NULL,
    query_ref text NOT NULL,
    classification text[] NOT NULL,
    destination_kind text NOT NULL,
    destination_id text NOT NULL,
    destination_region text NOT NULL,
    decision text NOT NULL,
    reason text NOT NULL DEFAULT '',
    max_classification text NOT NULL,
    allow_regions text[] NOT NULL,
    policy_digest text NOT NULL,
    acl_version integer NOT NULL,
    created_at timestamptz NOT NULL,
    idempotency_key text NOT NULL,
    CONSTRAINT context_retrievals_idempotency UNIQUE (tenant_id, idempotency_key),
    CONSTRAINT context_retrievals_decision CHECK (decision IN ('allow', 'deny') AND (decision = 'deny') = (reason <> '')),
    CONSTRAINT context_retrievals_destination CHECK (destination_kind IN ('model', 'tool')),
    CONSTRAINT context_retrievals_classification CHECK (cardinality(classification) BETWEEN 1 AND 4 AND array_position(classification, NULL) IS NULL),
    CONSTRAINT context_retrievals_query_ref CHECK (query_ref LIKE 'tenants/' || tenant_id::text || '/%'),
    CONSTRAINT context_retrievals_digest CHECK (policy_digest ~ '^sha256:[0-9a-f]{64}$')
);

CREATE INDEX context_retrievals_source ON context_retrievals (tenant_id, source_id, created_at, id);

-- Retrieval records are immutable evidence.
CREATE FUNCTION agp_context_retrieval_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'context retrievals are immutable' USING ERRCODE = '40001';
END;
$$;

CREATE TRIGGER context_retrievals_guard
    BEFORE UPDATE OR DELETE ON context_retrievals
    FOR EACH ROW EXECUTE FUNCTION agp_context_retrieval_guard();

ALTER TABLE context_source_acls ENABLE ROW LEVEL SECURITY;
ALTER TABLE context_source_acls FORCE ROW LEVEL SECURITY;
ALTER TABLE context_retrievals ENABLE ROW LEVEL SECURITY;
ALTER TABLE context_retrievals FORCE ROW LEVEL SECURITY;

CREATE POLICY context_source_acls_tenant_isolation ON context_source_acls
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

CREATE POLICY context_retrievals_tenant_isolation ON context_retrievals
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

REVOKE ALL ON context_source_acls FROM PUBLIC;
REVOKE ALL ON context_retrievals FROM PUBLIC;
REVOKE ALL ON FUNCTION agp_context_retrieval_guard() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agp_context_retrieval_guard() TO tenancy_app;
GRANT SELECT, INSERT ON context_source_acls TO tenancy_app;
GRANT UPDATE (allow_principals, allow_purposes, max_classification, allow_regions, version, updated_at) ON context_source_acls TO tenancy_app;
GRANT SELECT, INSERT ON context_retrievals TO tenancy_app;
