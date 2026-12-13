-- Reverses governance 0047 (AR-014b): the quarantines, then the pinned definitions and their guard.
DROP TABLE mcp_tool_quarantines;
DROP TABLE tool_version_mcp_definitions;
DROP FUNCTION agp_tool_version_mcp_definition_guard();
