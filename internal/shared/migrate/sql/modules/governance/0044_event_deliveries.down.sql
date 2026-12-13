-- Reverses 0044_event_deliveries (drops the delivery log, the fan-out marks and their trigger functions).
-- Kept for parity only: module migrations are repaired forward, and docs/runbooks/failed-migration.md allows
-- a down only on an empty local or CI database.
DROP TABLE IF EXISTS event_deliveries;
DROP TABLE IF EXISTS event_delivery_fanout;
DROP FUNCTION IF EXISTS event_deliveries_admit();
DROP FUNCTION IF EXISTS event_deliveries_guard();
