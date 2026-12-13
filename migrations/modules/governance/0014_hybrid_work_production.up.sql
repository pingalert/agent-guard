-- P5-M03-S01-T03 (NT4) hybrid work-item producer: governance 0014 pre-assigned by R135 I12
-- (after N3's 0013_risk_context; NT7's 0015 follows). Expand-only.
--
-- hybrid_work_production is the producer's idempotency ledger: one row per produced source
-- (today only source_kind eval_run, an evaluation run placed on a data plane). A replay of the
-- same source with the same data plane and item count writes nothing; any other data plane or
-- item count is a conflict. lease_until bounds every item of the source (items.expires_at);
-- the per-data-plane retention sweep moves a lapsed row to expired exactly once.
--
-- hybrid_work_items (N1, 0012) gains:
--   * expires_at: work-pull never delivers an item whose lease has passed. Existing rows (and
--     items of producers that set no lease) never expire ('infinity').
--   * descriptor: the bounded, payload-free work definition (IDs and tenant-prefixed object
--     keys only, R135 C2), capped at 64 KiB.
CREATE TABLE hybrid_work_production (
    tenant_id uuid NOT NULL,
    source_kind text NOT NULL,
    source_id uuid NOT NULL,
    dataplane_id text NOT NULL,
    item_count integer NOT NULL,
    state text NOT NULL,
    lease_until timestamptz NOT NULL,
    created_at timestamptz NOT NULL,
    CONSTRAINT hybrid_work_production_source UNIQUE (tenant_id, source_kind, source_id),
    CONSTRAINT hybrid_work_production_dataplane FOREIGN KEY (tenant_id, dataplane_id) REFERENCES hybrid_dataplanes (tenant_id, dataplane_id),
    CONSTRAINT hybrid_work_production_kind CHECK (source_kind IN ('eval_run')),
    CONSTRAINT hybrid_work_production_count CHECK (item_count BETWEEN 1 AND 100000),
    CONSTRAINT hybrid_work_production_state CHECK (state IN ('enqueued', 'expired')),
    CONSTRAINT hybrid_work_production_lease CHECK (lease_until > created_at)
);

CREATE INDEX hybrid_work_production_lease ON hybrid_work_production (tenant_id, dataplane_id, state, lease_until);

-- The ledger is append-only apart from the single enqueued -> expired transition.
CREATE FUNCTION hybrid_work_production_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'hybrid work production rows are never deleted' USING ERRCODE = '42501';
    END IF;
    IF NOT (OLD.state = 'enqueued' AND NEW.state = 'expired') THEN
        RAISE EXCEPTION 'hybrid work production may only move enqueued -> expired' USING ERRCODE = '55000';
    END IF;
    IF NEW.tenant_id <> OLD.tenant_id OR NEW.source_kind <> OLD.source_kind OR NEW.source_id <> OLD.source_id
        OR NEW.dataplane_id <> OLD.dataplane_id OR NEW.item_count <> OLD.item_count
        OR NEW.lease_until <> OLD.lease_until OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'hybrid work production rows change only their state' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER hybrid_work_production_guard
    BEFORE UPDATE OR DELETE ON hybrid_work_production
    FOR EACH ROW EXECUTE FUNCTION hybrid_work_production_guard();

ALTER TABLE hybrid_work_items ADD COLUMN expires_at timestamptz NOT NULL DEFAULT 'infinity';
ALTER TABLE hybrid_work_items ADD COLUMN descriptor jsonb;
ALTER TABLE hybrid_work_items ADD CONSTRAINT hybrid_work_items_descriptor
    CHECK (descriptor IS NULL OR (jsonb_typeof(descriptor) = 'object' AND pg_column_size(descriptor) <= 65536));

ALTER TABLE hybrid_work_production ENABLE ROW LEVEL SECURITY;
ALTER TABLE hybrid_work_production FORCE ROW LEVEL SECURITY;
CREATE POLICY hybrid_work_production_tenant_isolation ON hybrid_work_production
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

REVOKE ALL ON hybrid_work_production FROM PUBLIC;
REVOKE ALL ON FUNCTION hybrid_work_production_guard() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION hybrid_work_production_guard() TO tenancy_app;
GRANT SELECT, INSERT ON hybrid_work_production TO tenancy_app;
GRANT UPDATE (state) ON hybrid_work_production TO tenancy_app;
REVOKE TRUNCATE ON hybrid_work_production FROM tenancy_app;
