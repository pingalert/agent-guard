-- Reverses shared 0035: the audit trail's time index. Reads stay correct without it, only slower.
DROP INDEX IF EXISTS audit_events_tenant_time;
