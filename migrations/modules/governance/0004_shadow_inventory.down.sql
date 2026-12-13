DROP TRIGGER IF EXISTS agents_shadow_guard ON agents;
DROP FUNCTION IF EXISTS agp_shadow_agent_guard();
DROP TABLE IF EXISTS shadow_quarantine;
DROP TABLE IF EXISTS shadow_items;
DROP FUNCTION IF EXISTS agp_shadow_item_guard();
DROP TYPE IF EXISTS agp_shadow_quarantine_reason;
DROP TYPE IF EXISTS agp_shadow_kind;
