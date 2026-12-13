# SCIM Provisioning

**Runbook ID:** `scim-provisioning`
**Run by:** the platform operator with access to the release's Secrets and the identity provider's SCIM application
**Trigger:** connecting an identity provider (Okta, Entra ID) to the control API's SCIM API, rotating a SCIM bearer token, investigating a deprovisioned user who can still act, or rolling SCIM back.
**Status:** tested locally: the mount, the principal store and the login gate run against PostgreSQL 18.6 and Valkey 9.1.2. It has not been run against a hosted environment. The chart's control-api receives `CONTROL_API_DATABASE_URL_FILE` and `CONTROL_API_VALKEY_*` (`deploy/helm/platform/templates/control-api.yaml`).

## What SCIM does here

- The control API serves eight routes when `CONTROL_API_SCIM=enabled`: `POST /scim/v2/Users`, `GET|PUT|PATCH|DELETE /scim/v2/Users/{id}`, `POST /scim/v2/Groups` and `GET|DELETE /scim/v2/Groups/{id}`.
- The routes authenticate their own bearer token. No session cookie, CSRF token or pack applies.
- When the variable is unset, every SCIM route answers `503`.
- Principals are stored in the shared `principals` table (migration `0016_principals`). The table is under FORCE row-level security, so one tenant's token can never read or change another tenant's principal (`404`). A principal is never deleted. A SCIM `DELETE`, or `active: false` in a `PUT` or `PATCH`, disables it. `active: true` in a `PUT` or `PATCH` reactivates it. A `POST` whose `externalId` belongs to a disabled user provisions that same user again (`201`, same `id`, the request's `userName` and active state) instead of answering `409`; a `POST` that repeats an active user's `externalId` is still `409`.
- Each deprovision writes one audit row (`identity.principal.deprovisioned`, actor `scim:provisioner`) and one outbox event in the same transaction. The audit payload holds digests and a count only. A replay or a retry of the same deprovision writes nothing new; a deprovision after the IdP reactivated the user (PUT `active: true`) is a new deprovision and writes one more audit row and outbox event. The handler answers a request from its replay cache only when the IdP sent an `Idempotency-Key` header, so a repeated DELETE without one always re-checks the principal.

## Deprovision semantics

A deprovisioned user is refused at their next request, at most 60 seconds after the deprovision:

- Login sessions are keyed by an id derived from the IdP issuer and subject, not the SCIM id. A deprovision of a user therefore revokes two sets of sessions before it disables the principal:
  - the sessions of the SCIM id;
  - the sessions of the user's login principal, when the user's `externalId` is the OIDC subject and the user has logged in (the id minted for `CONTROL_API_OIDC_ISSUER`, trailing `/` trimmed, and that subject). They go at once, in that tenant only.
  - `revoked_sessions` is the sum of both revocations (from the attempt that committed, so a lower bound after a retried deprovision).
  - A login matched by user name only (the subject is not the `externalId`), or minted more than 365 days before, is not resolved: the login gate below still refuses its sessions within 60 seconds.
- If the login lookup or the login-session revoke fails, the deprovision answers `503` with the principal still active, and the IdP retries.
- The deprovision also records a pending cascade row in `principal_deprovision_cascades`, in its own audit transaction, and control-api starts the cascade (`agp.identity.DeprovisionCascadeWorkflow`). The cascade revokes the delegations the user granted (and their descendants) and cancels the user's pending approvals and approved, not yet resumed calls, with a signed evidence record. A per-tenant sweep (every 15 minutes) runs a cascade whose start was lost. See [Worker governance workflows](../operator/worker-governance-workflows.md), section "Deprovision cascade". The cascade also suspends every live agent the user sponsors (by SCIM id or login id) and removes its SPIRE registration; a suspended agent starts no run, only an admin re-sponsors it, and after the tenant's grace period (168 hours by default) the sweep kills it at agent scope (same document, "Sponsorless agents").
- The deprovision answers `503` (and the IdP retries the now idempotent deprovision) when the tenant's sweep schedule could not be ensured and either a cascade of the user is pending or the pending read failed. A failed cascade start with the schedule in place is only counted: the sweep runs it.
- On every authenticated session request, `GET /auth/session` included, the control API's login gate checks the session against `principals`:
  - First by the SCIM `externalId`, which must equal the IdP login subject.
  - Otherwise by user name. For OIDC sessions, the user name is the lower-cased `preferred_username`, falling back to `email`. SAML sessions match by subject only.
- If the matched principal is inactive, the gate does four things:
  - deletes the session;
  - clears both cookies (`ag_session` and `ag_csrf`);
  - writes one `identity.session.refused` audit row;
  - answers `401`.
- A new login by that user is refused the same way at its first request.
- The gate caches each session's result for 60 seconds. So a deprovision takes effect within 60 seconds, and the gate runs at most one database query per session per minute (per replica).
- If the database cannot answer, the gate returns `503` and keeps the session. A database outage never logs users out, and it never admits a refused user either.
- A user name match can only deny access, never grant it. If two users share a user name and either one is inactive, both are refused. Fix such collisions in the identity provider.

## Preconditions

1. Migration `0016_principals` is applied (the migrate runner, expand phase).
2. The control API has a database (`CONTROL_API_DATABASE_URL_FILE`), a Valkey address (`CONTROL_API_VALKEY_ADDR`) and a non-empty Valkey password file (`CONTROL_API_VALKEY_PASSWORD_FILE`). With SCIM enabled, boot refuses to start if any of these is missing.
3. The tenant exists, and you know its UUIDv7.

## Recovery Steps

### 1. Mint a token

- Generate a random bearer token with at least 32 bytes of entropy, for example `openssl rand -hex 32`. Never write it to a ticket, a log or the repository.
- Compute its key: `printf '%s' "$TOKEN" | sha256sum | cut -d' ' -f1`. The key is 64 lower-case hex characters.
- Create or extend the token Secret (default name `scim-bearer-token`, values key `scim.tokenSecretName`):
  - one key per token: the key is the digest, the value is the tenant UUIDv7;
  - for example: `kubectl create secret generic scim-bearer-token --from-literal=<digest>=<tenant uuidv7>`.
- The control API reads `<CONTROL_API_SCIM_TOKENS_DIR>/<digest>`. The raw token is never stored, logged or used as a file name.

### 2. Enable

- Set `scim.entitlement: enabled`, and optionally `scim.issuerName`, which must match `^[a-z0-9][a-z0-9.-]{0,62}$` (default `agent-guard`).
- The chart then renders `CONTROL_API_SCIM=enabled`, `CONTROL_API_SCIM_ISSUER_NAME` and `CONTROL_API_SCIM_TOKENS_DIR=/etc/control-api/scim-tokens`, and mounts the Secret there read-only.
- The render fails if `scim.tokenSecretName` is unset.
- Set `scim.ingress.enabled` separately to expose `/scim/v2`.
- Boot refuses each of these, naming the variable:
  - any `CONTROL_API_SCIM` value other than `enabled`;
  - a missing database, Valkey address or Valkey password;
  - a missing or relative token directory;
  - a bad issuer name;
  - SCIM companion variables set while SCIM is off.

### 3. Point the identity provider at the SCIM base URL

- Use `https://<scim ingress host>/scim/v2` with the raw token as the bearer.
- Set the provider's `externalId` to the same value as the login subject (OIDC `sub` or SAML `NameID`), so the gate can match it.

### 4. Rotate a token

1. Add the new digest to the Secret.
2. Switch the identity provider to the new token.
3. Remove the old digest.

Kubernetes refreshes the mounted Secret without a restart. A removed or emptied key gets `401` at the next request.

### 5. Investigate a deprovisioned user who still acts

1. Check that the principal is inactive: `GET /scim/v2/Users/{id}` returns `"active": false`.
2. Check that its `externalId` equals the IdP subject, or that its user name equals the session's user name.
3. Wait 60 seconds: the gate serves a cached result for up to that long.
4. If the user still acts, look for `identity.session.refused` rows and the `control_api_scim_login_refusals_total{result}` metric:
   - `unavailable` means the gate could not reach the database;
   - `audit_failed` means a refusal happened but its audit row did not commit.

## Verification

- `control_api_scim_operations_total{kind,result}` counts sync and deprovision results.
- `control_api_scim_sessions_revoked_total` counts sessions the revoker deleted (the SCIM id's and the login principal's).
- `control_api_deprovision_cascade_starts_total{result}` counts cascade starts after a deprovision: `started` (per workflow started), `not_entitled` (agp.identity is off for the tenant; the sweep runs it), `start_failed`, and `schedule_failed` (with a pending cascade, the deprovision answered `503`).
- `control_api_scim_login_refusals_total{result}` counts refused, `audit_failed` and `unavailable` gate outcomes.
- The audit trail holds:
  - one `identity.principal.deprovisioned` row per deprovision, with `principal_sha256`, `envelope_sha256` and `revoked_sessions`;
  - one `identity.session.refused` row per refused session.

## Rollback

- Unset `CONTROL_API_SCIM`, or set `scim.entitlement` back to `off`. Every SCIM route answers `503` again and the login gate stops.
- Rows in `principals` stay. Disabled principals are not re-enabled by a rollback.
- The migration runner refuses a down migration that would drop rows, so `0016_principals` is not rolled back while it holds data.
