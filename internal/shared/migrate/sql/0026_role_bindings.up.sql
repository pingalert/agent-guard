-- AR-002b (AH-0144; R791, D9): resource-scoped role bindings. A binding gives its subject (one active SCIM user,
-- or the members of one active SCIM group) the scoped actions of its role (rbac.AllowedScoped) on one agent set:
-- the agents whose sponsor is a member of the binding's SCIM owner group. It counts only for a caller whose own
-- role is the binding's role (binding.Covers). Bindings are revoked once, never deleted.
CREATE TABLE role_bindings (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    subject_kind text NOT NULL CHECK (subject_kind IN ('principal', 'group')),
    subject_id uuid NOT NULL,
    role text NOT NULL REFERENCES role_definitions (name),
    scope_kind text NOT NULL CHECK (scope_kind = 'agent_set'),
    scope_group_id uuid NOT NULL,
    created_by uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_by uuid,
    revoked_at timestamptz,
    CHECK ((revoked_by IS NULL) = (revoked_at IS NULL)),
    PRIMARY KEY (id),
    FOREIGN KEY (subject_id, tenant_id) REFERENCES principals (id, tenant_id),
    FOREIGN KEY (scope_group_id, tenant_id) REFERENCES principals (id, tenant_id)
);
-- One live binding per subject, role and owner group; a revoked one may be bound again.
CREATE UNIQUE INDEX role_bindings_live ON role_bindings (tenant_id, subject_kind, subject_id, role, scope_kind, scope_group_id)
    WHERE revoked_at IS NULL;
ALTER TABLE role_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE role_bindings FORCE ROW LEVEL SECURITY;
CREATE POLICY role_bindings_tenant_isolation ON role_bindings USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
-- A revoke is one-way: only a live row may be revoked, and it must name who revoked it.
CREATE FUNCTION role_bindings_revoke_once() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL OR NEW.revoked_by IS NULL THEN
        RAISE EXCEPTION 'role binding is revoked once' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER role_bindings_revoke_once BEFORE UPDATE ON role_bindings
    FOR EACH ROW EXECUTE FUNCTION role_bindings_revoke_once();
REVOKE ALL ON role_bindings FROM PUBLIC;
REVOKE ALL ON FUNCTION role_bindings_revoke_once() FROM PUBLIC;
GRANT SELECT, INSERT ON role_bindings TO tenancy_app;
GRANT UPDATE (revoked_by, revoked_at) ON role_bindings TO tenancy_app;
