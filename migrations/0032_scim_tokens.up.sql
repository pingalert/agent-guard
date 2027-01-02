-- Shared 0032: SCIM bearer tokens minted by the control API (POST /v1/identity/scim-tokens). A token
-- is "agscim_" and 43 base64url characters; only the SHA-256 hex digest of the whole token is stored, never the
-- token. A token is revoked once and never deleted; a revoked row is frozen. last_used_at is the last SCIM request
-- the token authenticated, written at most once a minute. At most 10 live tokens per tenant (the service, under a
-- per-tenant advisory lock).
--
-- A SCIM bearer arrives before any tenant is known, so scim_token_tenant(digest) returns the tenant of the row that
-- holds the digest, revoked or not, and nothing else; the caller then reads the row under that tenant's RLS binding
-- and refuses a revoked one without trying CONTROL_API_SCIM_TOKENS_DIR. SECURITY DEFINER with a pinned search_path
-- and row security off, as shared 0023's audit_siem_exports_claimable: it fails, instead of finding nothing, when
-- the migration owner does not bypass row-level security (a WARNING here). EXECUTE: tenancy_app only.
--
-- Tenancy: FORCE RLS on app.tenant_id. Expand only: a new table, its guard, one index, one function.
CREATE TABLE scim_tokens (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    token_sha256 text NOT NULL CHECK (token_sha256 ~ '^[0-9a-f]{64}$'),
    label text NOT NULL CHECK (char_length(label) BETWEEN 1 AND 64),
    created_at timestamptz NOT NULL DEFAULT now(),
    created_by uuid NOT NULL,
    revoked_at timestamptz,
    revoked_by uuid,
    last_used_at timestamptz,
    CHECK ((revoked_at IS NULL) = (revoked_by IS NULL)),
    PRIMARY KEY (id),
    UNIQUE (token_sha256)
);
CREATE INDEX scim_tokens_live ON scim_tokens (tenant_id) WHERE revoked_at IS NULL;
ALTER TABLE scim_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE scim_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY scim_tokens_tenant_isolation ON scim_tokens USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
-- A revoked row is frozen: nothing of it changes again (not revoked_at, revoked_by or last_used_at).
CREATE FUNCTION scim_tokens_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.revoked_at IS NOT NULL THEN
        RAISE EXCEPTION 'scim token is revoked' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER scim_tokens_guard BEFORE UPDATE ON scim_tokens
    FOR EACH ROW EXECUTE FUNCTION scim_tokens_guard();

CREATE FUNCTION public.scim_token_tenant(token_sha256 text) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog SET row_security = off AS $$
    SELECT t.tenant_id FROM public.scim_tokens t WHERE t.token_sha256 = $1
$$;

DO $$
BEGIN
    IF NOT (SELECT rolsuper OR rolbypassrls FROM pg_catalog.pg_roles WHERE rolname = current_user) THEN
        RAISE WARNING 'scim_token_tenant fails (row_security off): the migration role does not bypass row-level security';
    END IF;
END
$$;

REVOKE ALL ON scim_tokens FROM PUBLIC;
REVOKE ALL ON FUNCTION scim_tokens_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.scim_token_tenant(text) FROM PUBLIC;
GRANT SELECT, INSERT ON scim_tokens TO tenancy_app;
GRANT UPDATE (revoked_at, revoked_by, last_used_at) ON scim_tokens TO tenancy_app;
GRANT EXECUTE ON FUNCTION public.scim_token_tenant(text) TO tenancy_app;
