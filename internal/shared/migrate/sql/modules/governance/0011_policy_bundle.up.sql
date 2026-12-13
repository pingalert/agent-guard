-- P5-M03-S02-T01 signed policy/entitlement bundles for the hybrid data plane (PLAN literal
-- 0008_policy_bundle; pre-assigned governance 0011 by controller ruling R56: 0008 is
-- agent_sre, 0009 taint_ifc and 0010 hitl_approvals, which merges first).
--
-- One row is one published PolicyBundleV1 version. The signed manifest, its detached Cosign
-- 3.1.3 signature and the policy archive live in the P0 ObjectStore under the tenant prefix
-- (bundles/{tenant_id}/{bundle_id}/{version}.tar.zst, .json and .json.sig); this row is the
-- control-plane index the publisher writes in the same transaction as its audit row and
-- outbox event. Only the public signing key id is stored, never key material. Versions of a
-- bundle are strictly increasing (the publisher refuses a rollback to an older version) and
-- a published row is immutable: rotation publishes a new version, revocation is expiry.
-- Tenant-scoped with forced RLS on app.tenant_id; rows are retained with agp.hybrid off.
CREATE TABLE policy_bundles (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    bundle_id uuid NOT NULL,
    version integer NOT NULL,
    digest text NOT NULL,
    manifest_sha256 text NOT NULL,
    not_before timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    entitlements text[] NOT NULL,
    policy_paths text[] NOT NULL,
    signing_key_id text NOT NULL,
    signature text NOT NULL,
    object_key text NOT NULL,
    published_by uuid NOT NULL,
    idempotency_key text NOT NULL,
    request_sha256 text NOT NULL,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, bundle_id, version),
    CONSTRAINT policy_bundles_row_id UNIQUE (tenant_id, id),
    CONSTRAINT policy_bundles_idempotency UNIQUE (tenant_id, idempotency_key),
    CONSTRAINT policy_bundles_version CHECK (version >= 1),
    CONSTRAINT policy_bundles_digest CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT policy_bundles_manifest_sha256 CHECK (manifest_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT policy_bundles_request_sha256 CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT policy_bundles_window CHECK (expires_at > not_before),
    CONSTRAINT policy_bundles_entitlements CHECK (cardinality(entitlements) BETWEEN 1 AND 64 AND array_position(entitlements, NULL) IS NULL),
    CONSTRAINT policy_bundles_policy_paths CHECK (cardinality(policy_paths) BETWEEN 1 AND 256 AND array_position(policy_paths, NULL) IS NULL),
    CONSTRAINT policy_bundles_signing_key_id CHECK (signing_key_id ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
    CONSTRAINT policy_bundles_signature CHECK (length(signature) BETWEEN 1 AND 1024),
    CONSTRAINT policy_bundles_object_key CHECK (object_key ~ '^bundles/[0-9a-f-]{36}/[0-9a-f-]{36}/[0-9]+\.tar\.zst$')
);

CREATE INDEX policy_bundles_latest ON policy_bundles (tenant_id, bundle_id, version DESC);

-- Published bundles are immutable evidence.
CREATE FUNCTION agp_policy_bundle_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'policy bundles are immutable' USING ERRCODE = '40001';
END;
$$;

CREATE TRIGGER policy_bundles_guard
    BEFORE UPDATE OR DELETE ON policy_bundles
    FOR EACH ROW EXECUTE FUNCTION agp_policy_bundle_guard();

ALTER TABLE policy_bundles ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_bundles FORCE ROW LEVEL SECURITY;

CREATE POLICY policy_bundles_tenant_isolation ON policy_bundles
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

REVOKE ALL ON policy_bundles FROM PUBLIC;
REVOKE ALL ON FUNCTION agp_policy_bundle_guard() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agp_policy_bundle_guard() TO tenancy_app;
GRANT SELECT, INSERT ON policy_bundles TO tenancy_app;
