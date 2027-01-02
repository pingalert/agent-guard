-- Shared 0035: index the tenant audit trail by time. GET /api/v1/audit-events filters by a time window
-- (from, to); without this index a narrow window deep in a tenant's history walks the chain by sequence.
--
-- Expand only: one index, no data change. The migrate runner runs a file in one transaction, so
-- CONCURRENTLY is unavailable; the build holds a SHARE lock on audit_events, and audit writes wait for it
-- (one pass over two narrow columns, as 0011 did on this table). lock_timeout bounds the wait for that
-- lock, so a long open writer fails this migration, to be retried, instead of queueing every audit write
-- behind it.
SET LOCAL lock_timeout = '10s';
CREATE INDEX IF NOT EXISTS audit_events_tenant_time ON audit_events (tenant_id, occurred_at DESC);
