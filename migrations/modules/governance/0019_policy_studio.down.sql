-- Reverses 0019_policy_studio: drops the policy drafts, the published policy versions and
-- their guards. Destructive (every tenant's drafts and signed versions are lost); the migrate
-- runner never runs module downs on rollout rollback (forward repair instead).
ALTER TABLE IF EXISTS policy_drafts DROP CONSTRAINT IF EXISTS policy_drafts_published;
DROP TABLE IF EXISTS policy_versions;
DROP TABLE IF EXISTS policy_drafts;
DROP FUNCTION IF EXISTS agp_policy_version_guard();
DROP FUNCTION IF EXISTS agp_policy_draft_guard();
