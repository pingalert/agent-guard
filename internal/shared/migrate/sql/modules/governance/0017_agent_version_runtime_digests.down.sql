-- Reverses 0017_agent_version_runtime_digests: drops the agent versions' registered runtime
-- digests. Destructive (the registered digests are lost and enforced run starts of those
-- versions then fail closed); the migrate runner never runs module downs on rollout rollback
-- (forward repair instead).
ALTER TABLE agent_versions DROP CONSTRAINT IF EXISTS agent_versions_model_digest;
ALTER TABLE agent_versions DROP CONSTRAINT IF EXISTS agent_versions_prompt_digest;
ALTER TABLE agent_versions DROP CONSTRAINT IF EXISTS agent_versions_tool_digest;
ALTER TABLE agent_versions DROP CONSTRAINT IF EXISTS agent_versions_policy_digest;
ALTER TABLE agent_versions DROP COLUMN IF EXISTS model_digest;
ALTER TABLE agent_versions DROP COLUMN IF EXISTS prompt_digest;
ALTER TABLE agent_versions DROP COLUMN IF EXISTS tool_digest;
ALTER TABLE agent_versions DROP COLUMN IF EXISTS policy_digest;
