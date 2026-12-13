-- Reverses 0039_context_injection_terms. Kept for parity only: module migrations are repaired forward, and
-- docs/runbooks/failed-migration.md allows a down only on an empty local or CI database.
REVOKE UPDATE (injection_threshold, on_injection) ON context_source_acls FROM tenancy_app;
ALTER TABLE context_retrievals DROP CONSTRAINT context_retrievals_injection;
ALTER TABLE context_retrievals DROP COLUMN on_injection;
ALTER TABLE context_retrievals DROP COLUMN injection_threshold;
ALTER TABLE context_source_acls DROP CONSTRAINT context_source_acls_injection;
ALTER TABLE context_source_acls DROP COLUMN on_injection;
ALTER TABLE context_source_acls DROP COLUMN injection_threshold;
