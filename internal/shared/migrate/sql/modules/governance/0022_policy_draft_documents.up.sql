-- S7 (policy drafting from prose, rulings R318 and R320), governance 0021: a policy draft started
-- from a document keeps the record of how it was drafted. Expand only: one nullable column on
-- policy_drafts, its CHECK and a guard; nothing existing changes.
--
--   document  NULL for every other draft. For a draft from a document: the title and the source
--             file name the caller gave; how it was drafted (provenance.method "model", through
--             the model gateway, or "template", the rule-template matcher used when no model is
--             configured); the validation status ("validated" or "needs_review") and the
--             validation errors; the drafted Rego and the model's notes; the exact prompt and the
--             exact answer; and the provenance record {method, model_id, prompt_version,
--             prompt_sha256, response_sha256, created_by}. The drafted Rego is review material:
--             what a version publishes is still the draft's template and overlay, so nothing in
--             this column is ever enforced.
--
-- The record is written once, with the draft's insert. tenancy_app has no UPDATE grant on the
-- column and the guard below refuses any change to it, so what a reviewer reads is what was
-- drafted.

ALTER TABLE policy_drafts ADD COLUMN document jsonb;

ALTER TABLE policy_drafts ADD CONSTRAINT policy_drafts_document CHECK (document IS NULL OR (jsonb_typeof(document) = 'object'
    AND octet_length(document::text) <= 2097152
    AND document->>'status' IN ('validated', 'needs_review')
    AND jsonb_typeof(document->'provenance') = 'object'
    AND document->'provenance'->>'method' IN ('model', 'template')
    AND document->'provenance'->>'prompt_sha256' ~ '^[0-9a-f]{64}$'
    AND document->'provenance'->>'response_sha256' ~ '^[0-9a-f]{64}$'));

CREATE FUNCTION agp_policy_draft_document_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.document IS DISTINCT FROM OLD.document THEN
        RAISE EXCEPTION 'the document record of a policy draft is immutable' USING ERRCODE = '40001';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER policy_drafts_document_guard
    BEFORE UPDATE ON policy_drafts
    FOR EACH ROW EXECUTE FUNCTION agp_policy_draft_document_guard();

REVOKE ALL ON FUNCTION agp_policy_draft_document_guard() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agp_policy_draft_document_guard() TO tenancy_app;
