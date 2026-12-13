-- Reverses 0050_shadow_connectors (drops the shadow connector registry and its trigger functions).
-- Kept for parity only: module migrations are repaired forward, and docs/runbooks/failed-migration.md allows
-- a down only on an empty local or CI database.
DROP TABLE IF EXISTS shadow_connectors;
DROP FUNCTION IF EXISTS shadow_connectors_admit();
DROP FUNCTION IF EXISTS shadow_connectors_guard();
