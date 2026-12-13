CREATE TABLE organizations (
    id uuid PRIMARY KEY,
    name text NOT NULL,
    tenant_id uuid NOT NULL
);

CREATE TABLE tenants (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES organizations (id),
    slug text NOT NULL,
    state text NOT NULL,
    tenant_id uuid NOT NULL,
    CONSTRAINT tenants_tenant_id_matches_id CHECK (tenant_id = id),
    CONSTRAINT tenants_slug_per_tenant UNIQUE (tenant_id, slug)
);

ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE organizations FORCE ROW LEVEL SECURITY;
ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;

CREATE POLICY organizations_tenant_isolation ON organizations
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

CREATE POLICY tenants_tenant_isolation ON tenants
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

CREATE ROLE tenancy_app NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;

GRANT USAGE ON SCHEMA public TO tenancy_app;
GRANT SELECT ON organizations, tenants TO tenancy_app;
GRANT INSERT ON organizations, tenants TO tenancy_app;
GRANT UPDATE (name) ON organizations TO tenancy_app;
GRANT UPDATE (state) ON tenants TO tenancy_app;
