-- AR-047a (AH-0095), shared migration 21: the agent an agent_version kill's version belongs to.
-- While an active agent_version kill names a version of an agent, gateways deny every call of that
-- agent whose version is not identity-proven (ruling R633 D6); the signed snapshot entry carries
-- this agent_id so they can tell (internal/shared/kill). Expand only: one nullable column, set at
-- engage for an agent_version kill and NULL for every other scope.
--
-- agent_id is an original kill fact like scope_id: tenancy_app keeps SELECT, INSERT (0008) and gets
-- no UPDATE on it (0010 grants UPDATE on the six recovery columns only). No foreign key:
-- agent_versions is a governance table and shared migrations run first.
ALTER TABLE kill_records ADD COLUMN agent_id uuid;
ALTER TABLE kill_records ADD CONSTRAINT kill_records_agent_id_scope
    CHECK (agent_id IS NULL OR scope = 'agent_version');

-- Backfill: an existing agent_version kill gets the agent of its version in the same tenant
-- (agent_versions is immutable). A fresh database has no agent_versions table yet (governance
-- migrations run after the shared ones) and no kills, so the update is skipped there. The
-- backfill needs a migration owner that bypasses row-level security (superuser or BYPASSRLS, as
-- 0007 and 0013 assume); any other owner gets a WARNING and no update. Only a UUIDv7 agent id is
-- copied, the shape Validate requires of every snapshot entry. A kill left without an owner keeps
-- agent_id NULL and is evaluated as before (docs/operator/kill-publisher.md lists them).
DO $$
BEGIN
    IF NOT (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user) THEN
        RAISE WARNING 'kill_records agent_id backfill skipped: the migration role does not bypass row-level security';
    ELSIF to_regclass('public.agent_versions') IS NOT NULL THEN
        EXECUTE 'UPDATE public.kill_records k SET agent_id = v.agent_id
                 FROM public.agent_versions v
                 WHERE k.scope = ''agent_version'' AND k.agent_id IS NULL
                   AND v.tenant_id = k.tenant_id AND v.id::text = k.scope_id
                   AND v.agent_id::text ~ ''^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$''';
    END IF;
END
$$;
