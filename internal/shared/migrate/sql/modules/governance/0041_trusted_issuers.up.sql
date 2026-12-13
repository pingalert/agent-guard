-- AR-004a (AH-0132), governance 0041: per-tenant trusted issuers (ruling D19). A tenant admin files a
-- trusted_issuer change request (internal/modules/governance/sod) and a change-approver approves it; its
-- execute step writes or removes the registration here. The Tool Gateway reads every tenant's
-- registrations through agp_trusted_issuer_directory() and accepts a token of a registered issuer and
-- audience as the agent its claim maps to (internal/shared/wim/federation.go).
--
--   trusted_issuers   one approved registration: an https issuer, the one audience its tokens carry, the
--                     https jwks_uri that signs them, the claim whose value names the agent, the maximum
--                     token lifetime and the claim-value-to-agent map (at most 32 entries, live agents of
--                     the tenant). Written, replaced and removed only by the execute step of an approved
--                     trusted_issuer change request, made by an admin and checked by a change-approver, that
--                     names exactly this row; each replacement advances the revision by one. (issuer,
--                     audience) is unique across all tenants, so a token selects at most one tenant. At most
--                     10 per tenant. The agent claim is sub only (R796); an audience starting tool-gw: is the
--                     tenant's own tool-gw:<tenant id> (R795 O5).
--
-- agp_trusted_issuer_directory() returns the registrations of every active tenant, with the subject map
-- narrowed to live agents, and nothing else; agp_trusted_issuer_pair_taken() answers one boolean for the
-- filing check, for the session's bound tenant only.
-- Both are SECURITY DEFINER with a pinned search_path: they read across tenants only when the migration
-- owner is a superuser or has BYPASSRLS (as shared 0007, 0008, 0013 and governance 0037 assume).
--
-- sod_change_requests_kind admits trusted_issuer. Backfill rule: none (a new table).

ALTER TABLE sod_change_requests DROP CONSTRAINT sod_change_requests_kind;
ALTER TABLE sod_change_requests ADD CONSTRAINT sod_change_requests_kind CHECK (kind IN ('policy_change', 'benchmark_change',
    'qualification_issue', 'qualification_override', 'break_glass', 'entitlement_prod', 'kill_recovery', 'audit_admin',
    'tool_classification', 'trusted_issuer'));

CREATE TABLE trusted_issuers (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    issuer text NOT NULL,
    audience text NOT NULL,
    jwks_uri text NOT NULL,
    agent_claim text NOT NULL,
    max_lifetime_seconds integer NOT NULL,
    subjects jsonb NOT NULL,
    revision integer NOT NULL,
    change_request_id uuid NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CONSTRAINT trusted_issuers_tenant_name UNIQUE (tenant_id, name),
    CONSTRAINT trusted_issuers_change FOREIGN KEY (change_request_id, tenant_id) REFERENCES sod_change_requests (id, tenant_id),
    CONSTRAINT trusted_issuers_name_shape CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    CONSTRAINT trusted_issuers_issuer_shape CHECK (char_length(issuer) <= 512 AND issuer ~ '^https://[!-~]+$' AND issuer !~ '[?#@\\]'),
    CONSTRAINT trusted_issuers_jwks_uri_shape CHECK (char_length(jwks_uri) <= 2048 AND jwks_uri ~ '^https://[!-~]+$' AND jwks_uri !~ '[?#@\\]'),
    CONSTRAINT trusted_issuers_audience_shape CHECK (char_length(audience) BETWEEN 1 AND 256 AND audience ~ '^[!-~]+$'),
    CONSTRAINT trusted_issuers_audience_reserved CHECK (audience NOT LIKE 'tool-gw:%' OR audience = 'tool-gw:' || tenant_id::text),
    CONSTRAINT trusted_issuers_agent_claim_sub CHECK (agent_claim = 'sub'),
    CONSTRAINT trusted_issuers_lifetime CHECK (max_lifetime_seconds BETWEEN 60 AND 7200),
    CONSTRAINT trusted_issuers_subjects_shape CHECK (jsonb_typeof(subjects) = 'object' AND subjects <> '{}'::jsonb),
    CONSTRAINT trusted_issuers_revision CHECK (revision >= 1)
);

-- One registration per (issuer, audience) across every tenant.
CREATE UNIQUE INDEX trusted_issuers_issuer_audience ON trusted_issuers (issuer, audience);

-- Writes and removals need the approved, not yet executed trusted_issuer change request, made by an admin
-- and checked by a change-approver, that names this row exactly (a removal names it in the transaction
-- setting agp.trusted_issuer_change, since a DELETE has no new row); subjects map to live agents of the
-- tenant; a tenant holds at most 10; a replacement advances the revision by one with a new change request
-- and keeps id, tenant, name and created_at.
CREATE FUNCTION agp_trusted_issuer_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
DECLARE
    cr record;
    row_tenant uuid;
    row_name text;
    want_action text;
    change uuid;
BEGIN
    IF TG_OP = 'DELETE' THEN
        row_tenant := OLD.tenant_id;
        row_name := OLD.name;
        want_action := 'remove';
        change := nullif(current_setting('agp.trusted_issuer_change', true), '')::uuid;
    ELSE
        row_tenant := NEW.tenant_id;
        row_name := NEW.name;
        want_action := 'put';
        change := NEW.change_request_id;
    END IF;
    SELECT kind, state, execution_state, maker_role, checker_role, payload INTO cr
      FROM sod_change_requests WHERE id = change AND tenant_id = row_tenant;
    IF NOT FOUND OR cr.kind <> 'trusted_issuer' OR cr.state <> 'approved' OR cr.execution_state <> 'waiting'
       OR cr.maker_role IS DISTINCT FROM 'admin' OR cr.checker_role IS DISTINCT FROM 'change-approver'
       OR cr.payload->>'action' IS DISTINCT FROM want_action OR cr.payload->>'name' IS DISTINCT FROM row_name THEN
        RAISE EXCEPTION 'trusted issuers change only through an approved trusted_issuer change request' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    IF cr.payload->>'issuer' IS DISTINCT FROM NEW.issuer
       OR cr.payload->>'audience' IS DISTINCT FROM NEW.audience
       OR cr.payload->>'jwks_uri' IS DISTINCT FROM NEW.jwks_uri
       OR cr.payload->>'agent_claim' IS DISTINCT FROM NEW.agent_claim
       OR cr.payload->>'max_lifetime_seconds' IS DISTINCT FROM NEW.max_lifetime_seconds::text
       OR cr.payload->'subjects' IS DISTINCT FROM NEW.subjects THEN
        RAISE EXCEPTION 'trusted issuers change only through an approved trusted_issuer change request' USING ERRCODE = '42501';
    END IF;
    IF (SELECT count(*) FROM jsonb_each(NEW.subjects)) > 32
       OR EXISTS (SELECT 1 FROM jsonb_each(NEW.subjects) s
                   WHERE char_length(s.key) NOT BETWEEN 1 AND 256 OR jsonb_typeof(s.value) <> 'string'
                      OR NOT EXISTS (SELECT 1 FROM agents a WHERE a.tenant_id = NEW.tenant_id
                                        AND a.id::text = s.value #>> '{}' AND a.deleted_at IS NULL)) THEN
        RAISE EXCEPTION 'trusted issuer subjects map to live agents of the tenant' USING ERRCODE = '23514';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.revision <> 1 THEN
            RAISE EXCEPTION 'trusted issuer revision must start at one' USING ERRCODE = '40001';
        END IF;
        IF (SELECT count(*) FROM trusted_issuers t WHERE t.tenant_id = NEW.tenant_id) >= 10 THEN
            RAISE EXCEPTION 'a tenant holds at most 10 trusted issuers' USING ERRCODE = '23514';
        END IF;
    ELSIF NEW.revision <> OLD.revision + 1 OR NEW.change_request_id = OLD.change_request_id
       OR (NEW.id, NEW.tenant_id, NEW.name, NEW.created_at) IS DISTINCT FROM (OLD.id, OLD.tenant_id, OLD.name, OLD.created_at) THEN
        RAISE EXCEPTION 'trusted issuer revision must advance by one with a new change request' USING ERRCODE = '40001';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trusted_issuers_guard
    BEFORE INSERT OR UPDATE OR DELETE ON trusted_issuers
    FOR EACH ROW EXECUTE FUNCTION agp_trusted_issuer_guard();

ALTER TABLE trusted_issuers ENABLE ROW LEVEL SECURITY;
ALTER TABLE trusted_issuers FORCE ROW LEVEL SECURITY;

CREATE POLICY trusted_issuers_tenant_isolation ON trusted_issuers
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

-- Every active tenant's registrations for the gateway's directory: the subject map narrowed to live agents.
-- A suspended, offboarding or offboarded tenant's registrations drop out (shared 0006 tenants.state).
CREATE FUNCTION agp_trusted_issuer_directory()
RETURNS TABLE (id uuid, tenant_id uuid, issuer text, audience text, jwks_uri text, agent_claim text,
    max_lifetime_seconds integer, subjects jsonb)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT t.id, t.tenant_id, t.issuer, t.audience, t.jwks_uri, t.agent_claim, t.max_lifetime_seconds,
           coalesce((SELECT jsonb_object_agg(s.key, s.value) FROM jsonb_each(t.subjects) s
                      JOIN public.agents a ON a.tenant_id = t.tenant_id AND a.id::text = s.value #>> '{}' AND a.deleted_at IS NULL),
                    '{}'::jsonb)
      FROM public.trusted_issuers t
      JOIN public.tenants tn ON tn.id = t.tenant_id AND tn.state = 'active'
     ORDER BY t.id
$$;

-- Whether (issuer, audience) is registered other than as the calling session's tenant's registration of
-- that name. The tenant is the session's bound app.tenant_id, never an argument; unbound raises 42501.
CREATE FUNCTION agp_trusted_issuer_pair_taken(p_name text, p_issuer text, p_audience text) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    caller uuid := nullif(current_setting('app.tenant_id', true), '')::uuid;
BEGIN
    IF caller IS NULL THEN
        RAISE EXCEPTION 'agp_trusted_issuer_pair_taken needs a bound tenant' USING ERRCODE = '42501';
    END IF;
    RETURN EXISTS (SELECT 1 FROM public.trusted_issuers t WHERE t.issuer = p_issuer AND t.audience = p_audience
                      AND (t.tenant_id, t.name) IS DISTINCT FROM (caller, p_name));
END;
$$;

REVOKE ALL ON trusted_issuers FROM PUBLIC;
REVOKE ALL ON FUNCTION agp_trusted_issuer_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION agp_trusted_issuer_directory() FROM PUBLIC;
REVOKE ALL ON FUNCTION agp_trusted_issuer_pair_taken(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agp_trusted_issuer_guard() TO tenancy_app;
GRANT EXECUTE ON FUNCTION agp_trusted_issuer_directory() TO tenancy_app;
GRANT EXECUTE ON FUNCTION agp_trusted_issuer_pair_taken(text, text, text) TO tenancy_app;
GRANT SELECT, INSERT, DELETE ON trusted_issuers TO tenancy_app;
GRANT UPDATE (issuer, audience, jwks_uri, agent_claim, max_lifetime_seconds, subjects, revision, change_request_id, updated_at)
    ON trusted_issuers TO tenancy_app;
