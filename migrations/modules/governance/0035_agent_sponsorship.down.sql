-- Reverses 0035_agent_sponsorship. Kept for parity only: module migrations are repaired forward, and
-- docs/runbooks/failed-migration.md allows a down only on an empty local or CI database.
REVOKE UPDATE (state, suspended_at, sponsor_grace_until, suspension_cascade_id, sponsor_kill_cascade_id, sponsor_killed_at, sponsor_kill_attempted_at) ON agents FROM tenancy_app;
DROP TABLE IF EXISTS agent_sponsor_policies;
DROP TRIGGER IF EXISTS agents_sponsorship_guard ON agents;
DROP FUNCTION IF EXISTS agents_sponsorship_guard();
DROP INDEX IF EXISTS agents_sponsor_kill_pending;
DROP INDEX IF EXISTS agents_suspension_cascade;
DROP INDEX IF EXISTS agents_suspended;
DROP INDEX IF EXISTS agents_sponsor;
ALTER TABLE agents DROP CONSTRAINT agents_sponsor_kill;
ALTER TABLE agents DROP CONSTRAINT agents_suspension;
ALTER TABLE agents DROP CONSTRAINT agents_state;
ALTER TABLE agents DROP COLUMN sponsor_kill_attempted_at;
ALTER TABLE agents DROP COLUMN sponsor_killed_at;
ALTER TABLE agents DROP COLUMN sponsor_kill_cascade_id;
ALTER TABLE agents DROP COLUMN suspension_cascade_id;
ALTER TABLE agents DROP COLUMN sponsor_grace_until;
ALTER TABLE agents DROP COLUMN suspended_at;
ALTER TABLE agents DROP COLUMN state;
