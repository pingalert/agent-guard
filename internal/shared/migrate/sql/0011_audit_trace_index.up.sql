-- Index the (tenant_id, trace_id) lookup on audit_events. The workforce originator check
-- (internal/modules/dataeval/workforce/lease_guard.go ingestActorQuery) joins audit rows by
-- tenant and trace id under a 2s budget; without this index it scans the tenant's whole chain.
CREATE INDEX IF NOT EXISTS audit_events_tenant_trace ON audit_events (tenant_id, trace_id);
