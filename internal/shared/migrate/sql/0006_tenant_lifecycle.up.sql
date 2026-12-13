-- CX-M04-S03-T01 tenant lifecycle: additive columns on the P0 tenants table only.
-- State machine: active -> suspended | offboarding; suspended -> active | offboarding;
-- offboarding -> offboarded (terminal). A held tenant legal hold blocks every offboard step.
ALTER TABLE tenants
    ADD COLUMN lifecycle_revision bigint NOT NULL DEFAULT 1 CHECK (lifecycle_revision >= 1),
    ADD COLUMN state_changed_at timestamptz NOT NULL DEFAULT now(),
    ADD COLUMN legal_hold boolean NOT NULL DEFAULT false,
    ADD COLUMN legal_hold_reason text NOT NULL DEFAULT '' CHECK (length(legal_hold_reason) <= 512),
    ADD COLUMN legal_hold_at timestamptz,
    ADD COLUMN legal_hold_actor_id uuid;

-- NOT VALID: enforced for every new or updated row without rewriting pre-existing rows.
ALTER TABLE tenants ADD CONSTRAINT tenants_lifecycle_state
    CHECK (state IN ('active', 'suspended', 'offboarding', 'offboarded')) NOT VALID;
ALTER TABLE tenants ADD CONSTRAINT tenants_legal_hold_shape
    CHECK ((legal_hold AND legal_hold_reason <> '' AND legal_hold_at IS NOT NULL AND legal_hold_actor_id IS NOT NULL)
        OR (NOT legal_hold AND legal_hold_reason = '')) NOT VALID;

-- Defense in depth: the database rejects illegal transitions and held offboarding even for
-- raw application-role writes that bypass the Go state machine.
CREATE FUNCTION tenants_lifecycle_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog AS $$
BEGIN
    IF NEW.state IS DISTINCT FROM OLD.state THEN
        IF NOT ((OLD.state = 'active' AND NEW.state IN ('suspended', 'offboarding'))
             OR (OLD.state = 'suspended' AND NEW.state IN ('active', 'offboarding'))
             OR (OLD.state = 'offboarding' AND NEW.state = 'offboarded')) THEN
            RAISE EXCEPTION 'illegal tenant lifecycle transition' USING ERRCODE = '23514';
        END IF;
        IF NEW.state IN ('offboarding', 'offboarded') AND NEW.legal_hold THEN
            RAISE EXCEPTION 'legal hold blocks offboard' USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER tenants_lifecycle_guard BEFORE UPDATE ON tenants
    FOR EACH ROW EXECUTE FUNCTION tenants_lifecycle_guard();

GRANT UPDATE (lifecycle_revision, state_changed_at, legal_hold, legal_hold_reason, legal_hold_at, legal_hold_actor_id)
    ON tenants TO tenancy_app;
