-- Fixed install-scoped vocabulary only: no tenant/customer role assignments are global.
CREATE TABLE role_definitions (name text PRIMARY KEY);
INSERT INTO role_definitions (name) VALUES ('admin'), ('operator'), ('reviewer'), ('adjudicator'), ('agent-owner'), ('auditor');

CREATE TABLE entitlements (
    tenant_id uuid NOT NULL,
    pack_id text NOT NULL CHECK (pack_id <> ''),
    state text NOT NULL CHECK (state IN ('off', 'licensed', 'enabled')),
    PRIMARY KEY (tenant_id, pack_id)
);
ALTER TABLE entitlements ENABLE ROW LEVEL SECURITY;
ALTER TABLE entitlements FORCE ROW LEVEL SECURITY;
CREATE POLICY entitlements_tenant_isolation ON entitlements
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
GRANT SELECT, INSERT ON entitlements TO tenancy_app;
GRANT UPDATE (state) ON entitlements TO tenancy_app;
