-- Reverses 0038_event_subscriptions (drops the tenant event-subscription table and its trigger functions).
-- Kept for parity only: module migrations are repaired forward, and docs/runbooks/failed-migration.md allows
-- a down only on an empty local or CI database.
DROP TABLE IF EXISTS event_subscriptions;
DROP FUNCTION IF EXISTS event_subscriptions_admit();
DROP FUNCTION IF EXISTS event_subscriptions_guard();
