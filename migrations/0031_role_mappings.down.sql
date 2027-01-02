-- Reverses shared migration 31 (console P0-3): the role mappings and their guard. Every stored mapping is lost: roll
-- control-api back first; on the next boot with CONTROL_API_ROLE_MAP_FILE set, the older build reads the file again.
DROP TABLE role_mappings;
DROP FUNCTION role_mappings_guard();
