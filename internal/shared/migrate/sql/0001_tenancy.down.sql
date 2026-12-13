REVOKE ALL ON TABLE tenants FROM tenancy_app;
REVOKE ALL ON TABLE organizations FROM tenancy_app;
REVOKE ALL ON SCHEMA public FROM tenancy_app;
DROP POLICY IF EXISTS tenants_tenant_isolation ON tenants;
DROP POLICY IF EXISTS organizations_tenant_isolation ON organizations;
DROP TABLE IF EXISTS tenants;
DROP TABLE IF EXISTS organizations;
DROP ROLE IF EXISTS tenancy_app;
