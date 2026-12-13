-- Reverses shared migration 8 (P3-M03-S01-T01).
DROP FUNCTION IF EXISTS kill.tenant_ids();
DROP SCHEMA IF EXISTS kill;
DROP SEQUENCE IF EXISTS kill_snapshot_version_seq;
DROP TABLE IF EXISTS kill_records;
