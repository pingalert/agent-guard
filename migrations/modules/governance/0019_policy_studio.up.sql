-- D16-B1 (Policy Studio, ruling R276 D1 to D3), governance 0019: a tenant's policy drafts and
-- its signed, immutable policy versions. Expand only: two new tables, nothing existing changes
-- (the sod_change_requests CHECKs of 0016 are untouched: the studio reuses kind policy_change
-- with a second payload target, policy_overlay).
--
-- A tenant never writes policy code. The product ships policy templates
-- (policies/templates/<id>/); a tenant edits an overlay, structured settings a template reads
-- as data. Both tables are tenant-scoped with forced RLS on app.tenant_id.
--
--   policy_drafts    one overlay being edited for one template, with the tenant's test cases
--                    and the result of the last server test run. A draft is edited while its
--                    state is 'draft'. Proposing it (a pending change request names it by
--                    digest) freezes its content; it is then published by that change
--                    request's approval, or reopened when the request is rejected, expires or
--                    fails to execute. A proposed draft holds a passing test run of exactly
--                    its content and cases. Only a draft in state 'draft' can be deleted.
--   policy_versions  one published version: the template and its digest, the overlay, the
--                    digests and the detached ECDSA P-256 signature over the canonical signed
--                    fields (internal/shared/contracts/policyversion). Numbers start at 1 and grow by
--                    exactly one per tenant. A row is written only for an approved
--                    policy_change change request whose payload names exactly this content,
--                    by its maker and a different checker, and is never changed or deleted.
--                    The Tool Gateway reads a tenant's highest version and verifies it.
--
-- Only the public signing key id is stored, never key material.

CREATE TABLE policy_drafts (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    template_id text NOT NULL,
    template_digest text NOT NULL,
    overlay jsonb NOT NULL,
    overlay_digest text NOT NULL,
    content_digest text NOT NULL,
    test_cases jsonb NOT NULL,
    cases_digest text NOT NULL,
    test_run jsonb,
    test_run_content_digest text,
    test_run_cases_digest text,
    test_run_passed boolean,
    test_run_at timestamptz,
    base_version integer NOT NULL,
    source_version integer NOT NULL,
    state text NOT NULL,
    change_request_id uuid,
    published_version integer,
    publish_failure text,
    revision integer NOT NULL,
    created_by uuid NOT NULL,
    updated_by uuid NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT policy_drafts_template_id CHECK (template_id ~ '^[a-z][a-z0-9_.-]{0,63}$'),
    CONSTRAINT policy_drafts_digests CHECK (template_digest ~ '^sha256:[0-9a-f]{64}$' AND overlay_digest ~ '^sha256:[0-9a-f]{64}$'
        AND content_digest ~ '^sha256:[0-9a-f]{64}$' AND cases_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT policy_drafts_overlay CHECK (jsonb_typeof(overlay) = 'object' AND octet_length(overlay::text) <= 131072),
    CONSTRAINT policy_drafts_test_cases CHECK (jsonb_typeof(test_cases) = 'array' AND jsonb_array_length(test_cases) <= 50
        AND octet_length(test_cases::text) <= 524288),
    -- The last run is present as a whole or not at all.
    CONSTRAINT policy_drafts_test_run CHECK ((test_run IS NULL) = (test_run_passed IS NULL)
        AND (test_run IS NULL) = (test_run_at IS NULL)
        AND (test_run IS NULL) = (test_run_content_digest IS NULL)
        AND (test_run IS NULL) = (test_run_cases_digest IS NULL)
        AND (test_run IS NULL OR (jsonb_typeof(test_run) = 'object' AND octet_length(test_run::text) <= 524288
            AND test_run_content_digest ~ '^sha256:[0-9a-f]{64}$' AND test_run_cases_digest ~ '^sha256:[0-9a-f]{64}$'))),
    CONSTRAINT policy_drafts_versions CHECK (base_version >= 0 AND source_version >= 0),
    CONSTRAINT policy_drafts_state CHECK (state IN ('draft', 'proposed', 'published')
        AND (state = 'draft') = (change_request_id IS NULL)
        AND (state = 'published') = (published_version IS NOT NULL)),
    -- Nothing is proposed, and so nothing is published, without a passing run of exactly it.
    CONSTRAINT policy_drafts_tested CHECK (state = 'draft' OR (test_run_passed IS TRUE
        AND test_run_content_digest = content_digest AND test_run_cases_digest = cases_digest)),
    CONSTRAINT policy_drafts_publish_failure CHECK (publish_failure IS NULL OR publish_failure ~ '^[a-z][a-z0-9_]{0,63}$'),
    CONSTRAINT policy_drafts_revision CHECK (revision >= 1),
    CONSTRAINT policy_drafts_times CHECK (updated_at >= created_at),
    CONSTRAINT policy_drafts_change FOREIGN KEY (change_request_id, tenant_id) REFERENCES sod_change_requests (id, tenant_id)
);

CREATE INDEX policy_drafts_recent ON policy_drafts (tenant_id, updated_at DESC, id);
CREATE UNIQUE INDEX policy_drafts_change_request ON policy_drafts (tenant_id, change_request_id) WHERE change_request_id IS NOT NULL;

CREATE TABLE policy_versions (
    tenant_id uuid NOT NULL,
    version integer NOT NULL,
    template_id text NOT NULL,
    template_digest text NOT NULL,
    overlay jsonb NOT NULL,
    overlay_digest text NOT NULL,
    content_digest text NOT NULL,
    signing_key_id text NOT NULL,
    signature text NOT NULL,
    change_request_id uuid NOT NULL,
    draft_id uuid NOT NULL,
    source_version integer,
    published_at timestamptz NOT NULL,
    published_by uuid NOT NULL,
    approved_by uuid NOT NULL,
    PRIMARY KEY (tenant_id, version),
    CONSTRAINT policy_versions_change_request UNIQUE (tenant_id, change_request_id),
    CONSTRAINT policy_versions_draft UNIQUE (tenant_id, draft_id),
    CONSTRAINT policy_versions_version CHECK (version >= 1),
    CONSTRAINT policy_versions_template_id CHECK (template_id ~ '^[a-z][a-z0-9_.-]{0,63}$'),
    CONSTRAINT policy_versions_digests CHECK (template_digest ~ '^sha256:[0-9a-f]{64}$' AND overlay_digest ~ '^sha256:[0-9a-f]{64}$'
        AND content_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT policy_versions_overlay CHECK (jsonb_typeof(overlay) = 'object' AND octet_length(overlay::text) <= 131072),
    CONSTRAINT policy_versions_signing_key_id CHECK (signing_key_id ~ '^[0-9a-f]{64}$'),
    CONSTRAINT policy_versions_signature CHECK (length(signature) BETWEEN 1 AND 128 AND signature ~ '^[A-Za-z0-9+/]+={0,2}$'),
    CONSTRAINT policy_versions_source CHECK (source_version IS NULL OR (source_version >= 1 AND source_version < version)),
    -- Two people: the maker who proposed it and the checker who approved it.
    CONSTRAINT policy_versions_two_people CHECK (approved_by <> published_by),
    CONSTRAINT policy_versions_change FOREIGN KEY (change_request_id, tenant_id) REFERENCES sod_change_requests (id, tenant_id),
    CONSTRAINT policy_versions_from_draft FOREIGN KEY (tenant_id, draft_id) REFERENCES policy_drafts (tenant_id, id)
);

ALTER TABLE policy_drafts ADD CONSTRAINT policy_drafts_published FOREIGN KEY (tenant_id, published_version)
    REFERENCES policy_versions (tenant_id, version);

-- A draft's identity never changes; its content changes only while it is a draft; it becomes
-- published only when its own version row exists; a published draft never changes; every
-- update advances the revision by one (the compare-and-set of a concurrent edit). Only a draft
-- in state 'draft' is deleted.
CREATE FUNCTION agp_policy_draft_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.state <> 'draft' THEN
            RAISE EXCEPTION 'a proposed or published policy draft is retained' USING ERRCODE = '40001';
        END IF;
        RETURN OLD;
    END IF;
    IF (NEW.id, NEW.tenant_id, NEW.created_by, NEW.created_at) IS DISTINCT FROM (OLD.id, OLD.tenant_id, OLD.created_by, OLD.created_at) THEN
        RAISE EXCEPTION 'policy draft identity is immutable' USING ERRCODE = '40001';
    END IF;
    IF NEW.revision <> OLD.revision + 1 THEN
        RAISE EXCEPTION 'policy draft revision must advance by one' USING ERRCODE = '40001';
    END IF;
    IF OLD.state = 'published' THEN
        RAISE EXCEPTION 'a published policy draft is immutable' USING ERRCODE = '40001';
    END IF;
    IF OLD.state = 'draft' AND NEW.state NOT IN ('draft', 'proposed') THEN
        RAISE EXCEPTION 'a policy draft is published only through its change request' USING ERRCODE = '40001';
    END IF;
    IF OLD.state = 'proposed' AND (NEW.template_id, NEW.template_digest, NEW.overlay, NEW.overlay_digest, NEW.content_digest, NEW.test_cases,
        NEW.cases_digest, NEW.test_run, NEW.test_run_content_digest, NEW.test_run_cases_digest, NEW.test_run_passed, NEW.test_run_at,
        NEW.base_version, NEW.source_version)
       IS DISTINCT FROM
       (OLD.template_id, OLD.template_digest, OLD.overlay, OLD.overlay_digest, OLD.content_digest, OLD.test_cases,
        OLD.cases_digest, OLD.test_run, OLD.test_run_content_digest, OLD.test_run_cases_digest, OLD.test_run_passed, OLD.test_run_at,
        OLD.base_version, OLD.source_version) THEN
        RAISE EXCEPTION 'a proposed policy draft is frozen' USING ERRCODE = '40001';
    END IF;
    -- Published means exactly: this draft's own version exists, written for the change request
    -- that proposed it.
    IF NEW.state = 'published' AND (OLD.state <> 'proposed' OR NEW.change_request_id IS DISTINCT FROM OLD.change_request_id
        OR NOT EXISTS (SELECT 1 FROM policy_versions v WHERE v.tenant_id = NEW.tenant_id AND v.version = NEW.published_version
            AND v.draft_id = NEW.id AND v.change_request_id = NEW.change_request_id)) THEN
        RAISE EXCEPTION 'a policy draft is published by the version its change request wrote' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER policy_drafts_guard
    BEFORE UPDATE OR DELETE ON policy_drafts
    FOR EACH ROW EXECUTE FUNCTION agp_policy_draft_guard();

-- A version is inserted only as the tenant's next number, only from the draft a change request
-- proposed, and only when that change request is an approved policy_change whose payload names
-- exactly this template, content and draft, made and checked by the two people the row names.
-- Inserts of one tenant are serialised, so numbers have no gap and no duplicate. A version is
-- never changed or deleted.
CREATE FUNCTION agp_policy_version_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    latest integer;
    cr record;
    draft record;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'policy versions are immutable' USING ERRCODE = '40001';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text || ':policy-version', 0));
    SELECT coalesce(max(version), 0) INTO latest FROM policy_versions WHERE tenant_id = NEW.tenant_id;
    IF NEW.version <> latest + 1 THEN
        RAISE EXCEPTION 'a policy version is the next number of its tenant' USING ERRCODE = '40001';
    END IF;
    SELECT kind, state, payload, maker_principal_id, checker_principal_id INTO cr FROM sod_change_requests
        WHERE id = NEW.change_request_id AND tenant_id = NEW.tenant_id;
    IF NOT FOUND OR cr.kind <> 'policy_change' OR cr.state <> 'approved'
       OR cr.payload->>'target' IS DISTINCT FROM 'policy_overlay'
       OR cr.payload->>'template_id' IS DISTINCT FROM NEW.template_id
       OR 'sha256:' || (cr.payload->>'template_digest') IS DISTINCT FROM NEW.template_digest
       OR 'sha256:' || (cr.payload->>'content_digest') IS DISTINCT FROM NEW.content_digest
       OR cr.payload->>'draft_id' IS DISTINCT FROM NEW.draft_id::text
       OR cr.maker_principal_id IS DISTINCT FROM NEW.published_by
       OR cr.checker_principal_id IS DISTINCT FROM NEW.approved_by THEN
        RAISE EXCEPTION 'a policy version is published only by an approved policy_change change request' USING ERRCODE = '42501';
    END IF;
    SELECT state, change_request_id, content_digest, overlay_digest, template_id, template_digest INTO draft FROM policy_drafts
        WHERE id = NEW.draft_id AND tenant_id = NEW.tenant_id;
    IF NOT FOUND OR draft.state <> 'proposed' OR draft.change_request_id IS DISTINCT FROM NEW.change_request_id
       OR (draft.content_digest, draft.overlay_digest, draft.template_id, draft.template_digest)
          IS DISTINCT FROM (NEW.content_digest, NEW.overlay_digest, NEW.template_id, NEW.template_digest) THEN
        RAISE EXCEPTION 'a policy version is published from the draft its change request proposed' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER policy_versions_guard
    BEFORE INSERT OR UPDATE OR DELETE ON policy_versions
    FOR EACH ROW EXECUTE FUNCTION agp_policy_version_guard();

ALTER TABLE policy_drafts ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_drafts FORCE ROW LEVEL SECURITY;
ALTER TABLE policy_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_versions FORCE ROW LEVEL SECURITY;

CREATE POLICY policy_drafts_tenant_isolation ON policy_drafts
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY policy_versions_tenant_isolation ON policy_versions
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

REVOKE ALL ON policy_drafts, policy_versions FROM PUBLIC;
REVOKE ALL ON FUNCTION agp_policy_draft_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION agp_policy_version_guard() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agp_policy_draft_guard() TO tenancy_app;
GRANT EXECUTE ON FUNCTION agp_policy_version_guard() TO tenancy_app;
GRANT SELECT, INSERT, DELETE ON policy_drafts TO tenancy_app;
GRANT UPDATE (template_digest, overlay, overlay_digest, content_digest, test_cases, cases_digest, test_run, test_run_content_digest,
    test_run_cases_digest, test_run_passed, test_run_at, source_version, state, change_request_id, published_version, publish_failure,
    revision, updated_by, updated_at) ON policy_drafts TO tenancy_app;
GRANT SELECT, INSERT ON policy_versions TO tenancy_app;
