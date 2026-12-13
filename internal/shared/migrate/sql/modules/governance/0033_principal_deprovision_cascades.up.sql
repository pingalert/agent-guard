-- AR-001a (AH-0094), governance 0033: the deprovision cascade record. One row per SCIM deprovision of a
-- user (one active-to-inactive transition, keyed by principals.deactivated_at), inserted by control-api in
-- the deprovision's own audit transaction (cmd/control-api/scim.go), so every committed deprovision of a
-- user has exactly one row. The cascade (agp.identity.DeprovisionCascadeWorkflow, or the tenant's
-- DeprovisionSweepWorkflow when that start was lost) revokes what the departed user granted and requested,
-- then completes the row once: pending -> completed | superseded, with the evidence document, its SHA-256
-- and the signature of the dedicated evidence key (internal/modules/governance/deprovision).
--
-- login_principal_id is the login principal (minted from the OIDC issuer and the user's external id) that
-- the user's sessions, delegations and approvals carry; NULL when none was recorded. scim_principal_id has
-- no foreign key to principals (shared plane); the insert trigger requires it to name a user of the bound
-- tenant that is inactive with the row's deactivated_at. last_attempt_at is the cascade's last start, the
-- sweep's ordering key.
--
-- Tenancy: FORCE RLS on app.tenant_id. Retention: kept like the audit rows it is the evidence of (365 days,
-- the audit_events class); inserted only as pending; while pending only last_attempt_at changes; updated once
-- to a terminal state with every identifying column unchanged; DELETE and TRUNCATE are refused by trigger
-- for every role.
--
-- Also an index on hitl_approval_requests for the cascade's keyset pages over a requester's requests.
-- Expand only.
CREATE TABLE principal_deprovision_cascades (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    scim_principal_id uuid NOT NULL,
    deactivated_at timestamptz NOT NULL,
    login_principal_id uuid,
    sessions_revoked integer NOT NULL,
    state text NOT NULL DEFAULT 'pending',
    created_at timestamptz NOT NULL,
    last_attempt_at timestamptz,
    completed_at timestamptz,
    evidence jsonb,
    evidence_sha256 text,
    signature text,
    key_id text,
    CONSTRAINT principal_deprovision_cascades_pkey PRIMARY KEY (id),
    CONSTRAINT principal_deprovision_cascades_transition UNIQUE (tenant_id, scim_principal_id, deactivated_at),
    CONSTRAINT principal_deprovision_cascades_sessions CHECK (sessions_revoked >= 0),
    CONSTRAINT principal_deprovision_cascades_state CHECK (state IN ('pending', 'completed', 'superseded')
        AND (state = 'pending') = (completed_at IS NULL)
        AND (state = 'pending') = (evidence IS NULL)
        AND (evidence IS NULL) = (evidence_sha256 IS NULL)),
    CONSTRAINT principal_deprovision_cascades_evidence CHECK (evidence IS NULL OR (jsonb_typeof(evidence) = 'object'
        AND octet_length(evidence::text) <= 8388608 AND evidence_sha256 ~ '^[0-9a-f]{64}$')),
    CONSTRAINT principal_deprovision_cascades_signature CHECK ((signature IS NULL) = (key_id IS NULL)
        AND (signature IS NULL OR (evidence IS NOT NULL AND signature ~ '^[A-Za-z0-9+/]{86}==$'
            AND key_id ~ '^ed25519:[0-9a-f]{32}$')))
);
CREATE INDEX principal_deprovision_cascades_pending ON principal_deprovision_cascades
    (tenant_id, (coalesce(last_attempt_at, created_at)), id) WHERE state = 'pending';
CREATE INDEX principal_deprovision_cascades_principal ON principal_deprovision_cascades (tenant_id, scim_principal_id)
    WHERE state = 'pending';
CREATE INDEX hitl_approval_requests_requester ON hitl_approval_requests (tenant_id, requester_principal_id, id);

ALTER TABLE principal_deprovision_cascades ENABLE ROW LEVEL SECURITY;
ALTER TABLE principal_deprovision_cascades FORCE ROW LEVEL SECURITY;
CREATE POLICY principal_deprovision_cascades_tenant_isolation ON principal_deprovision_cascades
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

-- A row is inserted pending for a deprovisioned user of the bound tenant and completed once; it is never
-- removed. The principals read runs as the invoker, so under the invoker's RLS.
CREATE FUNCTION principal_deprovision_cascades_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'pending' THEN
            RAISE EXCEPTION 'a deprovision cascade starts pending' USING ERRCODE = '23514';
        END IF;
        IF NOT EXISTS (SELECT 1 FROM public.principals p WHERE p.id = NEW.scim_principal_id AND p.tenant_id = NEW.tenant_id
                AND p.kind = 'user' AND NOT p.active AND p.deactivated_at = NEW.deactivated_at) THEN
            RAISE EXCEPTION 'a deprovision cascade names a deprovisioned user' USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    IF TG_OP <> 'UPDATE' THEN
        RAISE EXCEPTION 'deprovision cascades are retained' USING ERRCODE = '42501';
    END IF;
    IF OLD.state <> 'pending'
       OR (NEW.id, NEW.tenant_id, NEW.scim_principal_id, NEW.deactivated_at, NEW.login_principal_id, NEW.sessions_revoked, NEW.created_at)
          IS DISTINCT FROM (OLD.id, OLD.tenant_id, OLD.scim_principal_id, OLD.deactivated_at, OLD.login_principal_id, OLD.sessions_revoked, OLD.created_at) THEN
        RAISE EXCEPTION 'deprovision cascade transition not allowed' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER principal_deprovision_cascades_guard BEFORE INSERT OR UPDATE OR DELETE ON principal_deprovision_cascades
    FOR EACH ROW EXECUTE FUNCTION principal_deprovision_cascades_guard();
CREATE TRIGGER principal_deprovision_cascades_no_truncate BEFORE TRUNCATE ON principal_deprovision_cascades
    FOR EACH STATEMENT EXECUTE FUNCTION principal_deprovision_cascades_guard();

REVOKE ALL ON principal_deprovision_cascades FROM PUBLIC;
REVOKE ALL ON FUNCTION principal_deprovision_cascades_guard() FROM PUBLIC;
GRANT SELECT, INSERT ON principal_deprovision_cascades TO tenancy_app;
GRANT UPDATE (state, last_attempt_at, completed_at, evidence, evidence_sha256, signature, key_id) ON principal_deprovision_cascades TO tenancy_app;
