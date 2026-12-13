-- P0-M02-S01-T03 (R192 1): durable, tenant-isolated SCIM principals behind the control API's
-- SCIM mount. A principal is a SCIM user or group; it is disabled (active = false), never
-- deleted, so the application role holds no DELETE. `audited` records that the deprovision
-- audit row and outbox event of the current deactivation committed (the SCIM replay guard).
-- `deactivated_at` is the instant of the latest active-to-inactive transition (set by the
-- store on every such transition, never cleared); with the principal id it derives the
-- deprovision's outbox key, so a retry of one deprovision is a replay and a deprovision after
-- reactivation is audited again. The transition also clears `audited`; nothing else but
-- MarkAudited writes it.
CREATE TABLE principals (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    external_id text NOT NULL CHECK (octet_length(external_id) BETWEEN 1 AND 256),
    kind text NOT NULL CHECK (kind IN ('user', 'group')),
    user_name text NOT NULL DEFAULT '' CHECK (octet_length(user_name) <= 256),
    display_name text NOT NULL DEFAULT '' CHECK (octet_length(display_name) <= 256),
    active boolean NOT NULL,
    members uuid[] NOT NULL DEFAULT '{}' CHECK (cardinality(members) <= 10000),
    audited boolean NOT NULL DEFAULT false,
    deactivated_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK (kind = 'group' OR (user_name <> '' AND cardinality(members) = 0)),
    PRIMARY KEY (id),
    UNIQUE (id, tenant_id),
    UNIQUE (tenant_id, kind, external_id)
);
-- The login gate's user-name fallback (lower(user_name) per tenant, users only).
CREATE INDEX principals_login ON principals (tenant_id, lower(user_name)) WHERE kind = 'user';
ALTER TABLE principals ENABLE ROW LEVEL SECURITY;
ALTER TABLE principals FORCE ROW LEVEL SECURITY;
CREATE POLICY principals_tenant_isolation ON principals USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
-- No DELETE or TRUNCATE: a principal is disabled, never removed.
REVOKE ALL ON principals FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE (external_id, user_name, display_name, active, members, audited, deactivated_at, updated_at) ON principals TO tenancy_app;
