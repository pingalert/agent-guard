-- P5-M01-S02-T01 taint information-flow control (governance 0009, next free number per
-- R15; the SPEC/PLAN literal is 0007). taint_destinations is the tenant's registry of
-- model/tool destinations and their visibility (public: a third-party/public provider;
-- private: tenant-controlled). The IFC decision trusts only this registry, never a
-- caller-supplied visibility; an unregistered destination is a deny. taint_flow_decisions
-- is the immutable record of every IFC flow decision (allow or deny): the destination,
-- the joined run taint (lattice level plus taint labels, never content) and the fixed
-- reason. Both tables are tenant-scoped with forced RLS on app.tenant_id. The migration
-- runs with agp.context off; retained rows are never deleted.
CREATE TABLE taint_destinations (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    kind text NOT NULL,
    destination_id text NOT NULL,
    visibility text NOT NULL,
    version integer NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, kind, destination_id),
    CONSTRAINT taint_destinations_row_id UNIQUE (tenant_id, id),
    CONSTRAINT taint_destinations_kind CHECK (kind IN ('model', 'tool')),
    CONSTRAINT taint_destinations_destination_id CHECK (destination_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    CONSTRAINT taint_destinations_visibility CHECK (visibility IN ('public', 'private')),
    CONSTRAINT taint_destinations_version CHECK (version >= 1)
);

CREATE TABLE taint_flow_decisions (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    destination_kind text NOT NULL,
    destination_id text NOT NULL,
    destination_region text NOT NULL,
    visibility text NOT NULL,
    level text NOT NULL,
    classification text[] NOT NULL,
    labels text[] NOT NULL,
    decision text NOT NULL,
    reason text NOT NULL DEFAULT '',
    destination_version integer NOT NULL,
    created_at timestamptz NOT NULL,
    idempotency_key text NOT NULL,
    CONSTRAINT taint_flow_decisions_idempotency UNIQUE (tenant_id, idempotency_key),
    CONSTRAINT taint_flow_decisions_decision CHECK (decision IN ('allow', 'deny') AND (decision = 'deny') = (reason <> '')),
    CONSTRAINT taint_flow_decisions_kind CHECK (destination_kind IN ('model', 'tool')),
    CONSTRAINT taint_flow_decisions_visibility CHECK (visibility IN ('public', 'private', '')),
    CONSTRAINT taint_flow_decisions_level CHECK (level IN ('public', 'internal', 'confidential', 'secret')),
    CONSTRAINT taint_flow_decisions_classification CHECK (cardinality(classification) BETWEEN 1 AND 4 AND array_position(classification, NULL) IS NULL),
    CONSTRAINT taint_flow_decisions_labels CHECK (cardinality(labels) <= 64 AND array_position(labels, NULL) IS NULL),
    CONSTRAINT taint_flow_decisions_allow_registered CHECK (decision = 'deny' OR (visibility <> '' AND destination_version >= 1))
);

CREATE INDEX taint_flow_decisions_destination ON taint_flow_decisions (tenant_id, destination_kind, destination_id, created_at, id);

-- Flow decisions are immutable evidence.
CREATE FUNCTION agp_taint_flow_decision_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'taint flow decisions are immutable' USING ERRCODE = '40001';
END;
$$;

CREATE TRIGGER taint_flow_decisions_guard
    BEFORE UPDATE OR DELETE ON taint_flow_decisions
    FOR EACH ROW EXECUTE FUNCTION agp_taint_flow_decision_guard();

ALTER TABLE taint_destinations ENABLE ROW LEVEL SECURITY;
ALTER TABLE taint_destinations FORCE ROW LEVEL SECURITY;
ALTER TABLE taint_flow_decisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE taint_flow_decisions FORCE ROW LEVEL SECURITY;

CREATE POLICY taint_destinations_tenant_isolation ON taint_destinations
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

CREATE POLICY taint_flow_decisions_tenant_isolation ON taint_flow_decisions
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

REVOKE ALL ON taint_destinations FROM PUBLIC;
REVOKE ALL ON taint_flow_decisions FROM PUBLIC;
REVOKE ALL ON FUNCTION agp_taint_flow_decision_guard() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agp_taint_flow_decision_guard() TO tenancy_app;
GRANT SELECT, INSERT ON taint_destinations TO tenancy_app;
GRANT UPDATE (visibility, version, updated_at) ON taint_destinations TO tenancy_app;
GRANT SELECT, INSERT ON taint_flow_decisions TO tenancy_app;
