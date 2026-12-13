-- 0024_audit_archive_role (AR-069a, R814, D23, R830): the database side of the archive service principal.
-- The scheduled audit-archive jobs (deploy/helm/platform/templates/ops-jobs.yaml, cmd/audit-archive --all-tenants)
-- log in as a user whose only role is this NOLOGIN role, never tenancy_app; the binary refuses any other binding
-- (archive.CheckFleetBinding). Row-level security still binds every statement to the tenant the session sets
-- (app.tenant_id), one tenant at a time. The role may:
--   * list tenant ids through kill.tenant_ids() (0008; ids only, no other column);
--   * read and append audit_events (the export reads the chain; every job appends its own audit row; the 0003
--     insert trigger keeps the hash chain, and no role may update or delete a row);
--   * read and append audit_archive_segments (the WORM segment index; 0007 refuses update and delete);
--   * delete agent_trail_events links, reading only tenant_id and occurred_at (the 0007 trigger still refuses a
--     link younger than 30 days or of a tenant on legal hold);
--   * read tenants.id and legal_hold (the sweep's legal hold check);
--   * insert outbox_events (the CloudEvent of an audit row written in the same transaction; 0004's trigger).
-- Its inserts are restricted further by the two RESTRICTIVE policies below: only the archive jobs' own actions,
-- event types and idempotency keys, so a stolen job DSN cannot write another module's rows or claim its keys.
-- Nothing else: no other table, column, schema, function or role (TestAuditArchiveRoleLeastPrivilege).
-- Roles are cluster-global: create it only if absent, then pin its attributes either way.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'audit_archive_app') THEN
        CREATE ROLE audit_archive_app NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;
END;
$$;
ALTER ROLE audit_archive_app NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
GRANT USAGE ON SCHEMA public TO audit_archive_app;
GRANT USAGE ON SCHEMA kill TO audit_archive_app;
GRANT EXECUTE ON FUNCTION kill.tenant_ids() TO audit_archive_app;
GRANT SELECT, INSERT ON audit_events TO audit_archive_app;
GRANT SELECT, INSERT ON audit_archive_segments TO audit_archive_app;
GRANT SELECT (tenant_id, occurred_at) ON agent_trail_events TO audit_archive_app;
GRANT DELETE ON agent_trail_events TO audit_archive_app;
GRANT SELECT (id, legal_hold) ON tenants TO audit_archive_app;
GRANT INSERT ON outbox_events TO audit_archive_app;
CREATE POLICY audit_events_archive_app_insert ON audit_events AS RESTRICTIVE FOR INSERT TO audit_archive_app WITH CHECK (action IN ('platform.audit.archive_export', 'platform.audit.retention_sweep', 'platform.audit.archive_verify') AND resource IN ('audit_archive', 'agent_trail'));
CREATE POLICY outbox_events_archive_app_insert ON outbox_events AS RESTRICTIVE FOR INSERT TO audit_archive_app WITH CHECK (event_type IN ('platform.audit.archive-export', 'platform.audit.archive-verify') AND idempotency_key ~ '^(archive|verify):');
