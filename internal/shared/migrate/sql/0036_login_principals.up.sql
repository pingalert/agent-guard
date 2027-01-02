-- Shared 0036: the principal a provider sign-in acts as, kept in the database. A sign-in's principal id was minted
-- at the first sign-in and held only in the session store for 365 days: when the key expired or the store was lost,
-- the same person came back under another id, which a check that maker and approver differ cannot see. A row is
-- written at the first sign-in after this migration, with the id the session store holds; the first writer wins, and
-- the application role can neither change that id nor delete the row.
--
-- subject is the provider's own identifier (OIDC sub, SAML NameID), never a user name or an email address by choice
-- of ours. For an OIDC sign-in it is also the link to the directory: the tenant's SCIM user whose external_id equals
-- it is the same person. protocol says which rows may be linked that way (oidc only).
--
-- directory_id is the directory entry the sign-in belonged to at its latest sign-in that had one, by the rule of the
-- login gate: the user whose external_id is the subject, else the only user with the sign-in's user name in any case,
-- unless that user's external_id is the subject of another recorded sign-in. A sign-in without an answer leaves it. NULL
-- is "nobody could tell yet". It is the one column that a sign-in may change. It serves finding every sign-in of an
-- entry, never a name or an access: a user name may change hands. There is no foreign key, because entries are never
-- deleted and a sign-in must not wait for a SCIM request.
--
-- It also clears the names SCIM stored before it kept the provider's display name: until now the display name of a
-- user was a copy of the user name, and an older copy after a rename. A value that holds an @, equals the user name
-- or holds no space is such a copy. The next sync that sends a name fills it in. Groups are not touched.
--
-- Tenancy: FORCE RLS on app.tenant_id. Expand only: a new table, two indexes, and the names above. The UPDATE needs a
-- migration role that bypasses row-level security, as shared 0023 already does. Without one it changes nothing, so the
-- operator clears them after every upgrade (docs/runbooks/scim-provisioning.md, "Names of people"). It waits at most
-- 10 s for a row that another transaction holds; then the whole migration fails and leaves nothing.
SET LOCAL lock_timeout = '10s';
CREATE TABLE login_principals (
    tenant_id uuid NOT NULL,
    issuer text NOT NULL CHECK (octet_length(issuer) BETWEEN 1 AND 1024),
    subject text NOT NULL CHECK (octet_length(subject) BETWEEN 1 AND 1024),
    protocol text NOT NULL CHECK (protocol IN ('oidc', 'saml')),
    principal_id uuid NOT NULL,
    directory_id uuid,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, issuer, subject)
);
CREATE INDEX login_principals_principal ON login_principals (tenant_id, principal_id);
CREATE INDEX login_principals_directory ON login_principals (tenant_id, directory_id) WHERE directory_id IS NOT NULL;
ALTER TABLE login_principals ENABLE ROW LEVEL SECURITY;
ALTER TABLE login_principals FORCE ROW LEVEL SECURITY;
CREATE POLICY login_principals_tenant_isolation ON login_principals USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
-- No other UPDATE, no DELETE or TRUNCATE: which principal an identity acts as never changes.
REVOKE ALL ON login_principals FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE (directory_id) ON login_principals TO tenancy_app;

UPDATE principals SET display_name = ''
    WHERE kind = 'user' AND display_name <> ''
      AND (strpos(display_name, '@') > 0 OR lower(btrim(display_name)) = lower(btrim(user_name)) OR btrim(display_name) !~ '\s');
