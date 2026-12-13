-- Reverses shared migration 7 (CX-M05-S03-T01). P0 audit_events is untouched.
DROP TABLE IF EXISTS audit_trail_exports;
DROP TABLE IF EXISTS agent_trail_events;
DROP TABLE IF EXISTS audit_archive_segments;
DROP FUNCTION IF EXISTS audit_archive.guard_export_update();
DROP FUNCTION IF EXISTS audit_archive.guard_trail_delete();
DROP FUNCTION IF EXISTS audit_archive.validate_trail_link();
DROP SCHEMA IF EXISTS audit_archive;
