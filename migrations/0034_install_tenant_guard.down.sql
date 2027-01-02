-- Reverses shared 0034: the install-tenant boot check. Roll control-api back first: the newer build calls it at
-- boot whenever the install tenant's row is absent.
DROP FUNCTION tenancy.holds_other_tenant(uuid);
DROP SCHEMA tenancy;
