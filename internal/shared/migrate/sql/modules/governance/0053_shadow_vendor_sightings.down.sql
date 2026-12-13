-- Reverses 0053_shadow_vendor_sightings (drops the vendor sightings and their trigger functions, and restores 0050's
-- connector CHECKs). Kept for parity only: module migrations are repaired forward, and
-- docs/runbooks/failed-migration.md allows a down only on an empty local or CI database. PostgreSQL cannot drop an
-- enum value, so agp_shadow_kind keeps both vendor kinds; the restored CHECKs refuse any vendor row (the down fails
-- while one exists).
DROP TABLE IF EXISTS shadow_vendor_sightings;
DROP FUNCTION IF EXISTS shadow_vendor_sightings_admit();
DROP FUNCTION IF EXISTS shadow_vendor_sightings_guard();
ALTER TABLE shadow_connectors DROP CONSTRAINT IF EXISTS shadow_connectors_kind;
ALTER TABLE shadow_connectors ADD CONSTRAINT shadow_connectors_kind CHECK (kind = 'http_inventory');
ALTER TABLE shadow_connectors DROP CONSTRAINT IF EXISTS shadow_connectors_config;
ALTER TABLE shadow_connectors ADD CONSTRAINT shadow_connectors_config CHECK (jsonb_typeof(config) = 'object' AND config ? 'endpoint' AND config - 'endpoint' = '{}'::jsonb
    AND jsonb_typeof(config->'endpoint') = 'string' AND (config->>'endpoint') ~ '^https://[^?#@[:space:]]+$'
    AND octet_length(config->>'endpoint') <= 2048);
