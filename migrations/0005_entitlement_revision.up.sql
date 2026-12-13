ALTER TABLE entitlements ADD COLUMN revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0);
GRANT UPDATE (revision) ON entitlements TO tenancy_app;
