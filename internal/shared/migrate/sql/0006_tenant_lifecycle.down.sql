-- Local/CI only (the runner refuses data-bearing downs); lifecycle and legal-hold state is lost.
REVOKE UPDATE (lifecycle_revision, state_changed_at, legal_hold, legal_hold_reason, legal_hold_at, legal_hold_actor_id)
    ON tenants FROM tenancy_app;
DROP TRIGGER IF EXISTS tenants_lifecycle_guard ON tenants;
DROP FUNCTION IF EXISTS tenants_lifecycle_guard();
ALTER TABLE tenants DROP CONSTRAINT IF EXISTS tenants_legal_hold_shape;
ALTER TABLE tenants DROP CONSTRAINT IF EXISTS tenants_lifecycle_state;
ALTER TABLE tenants
    DROP COLUMN IF EXISTS legal_hold_actor_id,
    DROP COLUMN IF EXISTS legal_hold_at,
    DROP COLUMN IF EXISTS legal_hold_reason,
    DROP COLUMN IF EXISTS legal_hold,
    DROP COLUMN IF EXISTS state_changed_at,
    DROP COLUMN IF EXISTS lifecycle_revision;
