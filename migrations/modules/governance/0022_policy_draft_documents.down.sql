-- Reverses 0022_policy_draft_documents: drops the guard and the document column. Destructive (the
-- record of how every draft from a document was drafted is lost); the migrate runner never runs
-- module downs on rollout rollback (forward repair instead).
DROP TRIGGER IF EXISTS policy_drafts_document_guard ON policy_drafts;
DROP FUNCTION IF EXISTS agp_policy_draft_document_guard();
ALTER TABLE policy_drafts DROP CONSTRAINT IF EXISTS policy_drafts_document;
ALTER TABLE policy_drafts DROP COLUMN IF EXISTS document;
