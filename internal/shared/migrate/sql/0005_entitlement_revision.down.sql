REVOKE UPDATE (revision) ON entitlements FROM tenancy_app;
ALTER TABLE entitlements DROP COLUMN revision;
