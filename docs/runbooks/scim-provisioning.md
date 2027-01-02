# SCIM Provisioning

**Runbook ID:** `scim-provisioning`
**Run by:** the platform operator with access to the release's Secrets and the identity provider's SCIM application
**Trigger:** connecting an identity provider (Okta, Entra ID) to the control API's SCIM API, minting, rotating or revoking a SCIM bearer token, investigating a deprovisioned user who can still act, or rolling SCIM back.
**Status:** tested locally: the mount, the principal store and the login gate run against PostgreSQL 18.6 and Valkey 9.1.2. It has not been run against a hosted environment. The chart's control-api receives `CONTROL_API_DATABASE_URL_FILE` and `CONTROL_API_VALKEY_*` (`deploy/helm/platform/templates/control-api.yaml`).

## What SCIM does here

- The control API serves eight routes when `CONTROL_API_SCIM=enabled`: `POST /scim/v2/Users`, `GET|PUT|PATCH|DELETE /scim/v2/Users/{id}`, `POST /scim/v2/Groups` and `GET|DELETE /scim/v2/Groups/{id}`.
- The routes authenticate their own bearer token. No session cookie, CSRF token or pack applies.
- A bearer token is looked up in two places, in this order:
  - the `scim_tokens` table (migration `0032_scim_tokens`), which holds the tokens an admin mints through the API (section 1). A live token there is admitted. A revoked one is refused, even if the token directory also holds it.
  - the token directory `CONTROL_API_SCIM_TOKENS_DIR`, the operator's token Secret. Only a token the table does not know is looked up there.
  - If the table cannot answer (the database is down, or the lookup times out), the answer is `503`, for a good token and a bad one alike, and the directory is not tried. The provider must try again. control-api then logs `scim token store unavailable`, with no token, digest or tenant. A file in the token directory that exists and cannot be read is answered the same way.
  - `401` means only that the token is missing, unknown or revoked.
  - The lookup runs before the bearer is authenticated. So each replica runs at most 8 table lookups at once, each for at most 2 seconds. A bearer that cannot get a slot in time is answered `503`.
- When the variable is unset, every SCIM route answers `503`.
- Principals are stored in the shared `principals` table (migration `0016_principals`). The table is under FORCE row-level security, so one tenant's token can never read or change another tenant's principal (`404`). A principal is never deleted. A SCIM `DELETE`, or `active: false` in a `PUT` or `PATCH`, disables it. `active: true` in a `PUT` or `PATCH` reactivates it. A `POST` whose `externalId` belongs to a disabled user provisions that same user again (`201`, same `id`, the request's `userName`; a request that is itself inactive stores the `userName` and leaves the user disabled) instead of answering `409`; a `POST` that repeats an active user's `externalId` is still `409`.
- Each deprovision writes one audit row (`identity.principal.deprovisioned`, actor `scim:provisioner`) and one outbox event in the same transaction. The audit payload holds digests and a count only. A replay or a retry of the same deprovision writes nothing new; a deprovision after the IdP reactivated the user (PUT `active: true`) is a new deprovision and writes one more audit row and outbox event.
- The handler reads the `Idempotency-Key` header for one request only: a `POST` that creates a user. The same body with the same key and tenant gets the first answer again, as it was then, even if the user has changed since. Another body with the same key is another user and is created. A `DELETE`, and every request that says `active: false`, is always carried out, whatever key it carries.

## Deprovision semantics

A deprovisioned user is refused at their next request, at most 60 seconds after the deprovision:

- The deprovision marks the principal inactive first. From then on the login gate below refuses the user's sessions, a sign-in at that same moment included.
- Then it ends the user's sessions, in that tenant only. It reads the live sessions and ends each one:
  - that is kept under the SCIM id, or under a login of the user (see "Which logins a deactivation covers");
  - whose subject is the user's `externalId`;
  - whose user name is the user's `userName`, in any case, unless another user of the tenant has the session's subject as `externalId`. That user's entry decides then, as in the login gate.
  - When the same request also changes the `externalId` or the `userName`, the old and the new ones both count.
- `revoked_sessions` counts the sessions that ended (from the attempt that committed, so a lower bound after a retried deprovision).
- If the session store, the login lookup or the audit database fails on the way, the deprovision answers `503`. The user is then inactive and the login gate refuses them, but the audit row and the cascade are missing until the IdP repeats the request. Section 6, step 4 lists users whose deprovision was never completed.
- One pass over the session store reads up to 1,000 keys a round trip, for at most 1,000 round trips and 5 seconds, and is tried twice. The keys of all tenants count, about three for each live session and one for each person who ever signed in. With more than about 1,000,000 keys every deprovision answers `503`. With about 100,000 live sessions, let the provider send no more than 8 deactivations at once.
- The deprovision also records a pending cascade row in `principal_deprovision_cascades`, in its own audit transaction, and control-api starts the cascade (`agp.identity.DeprovisionCascadeWorkflow`). For every login it covers, the cascade revokes the delegations the user granted (and their descendants) and cancels the user's pending approvals and approved, not yet resumed calls, with one signed evidence record. A per-tenant sweep (every 15 minutes) runs a cascade whose start was lost. See [Worker governance workflows](../operator/worker-governance-workflows.md), section "Deprovision cascade". The cascade also suspends every live agent the user sponsors (by SCIM id or by a covered login) and removes its SPIRE registration; a suspended agent starts no run, only an admin re-sponsors it, and after the tenant's grace period (168 hours by default) the sweep kills it at agent scope (same document, "Sponsorless agents").
- **Only the sessions end without the Temporal worker.** The cascade runs only where `temporal.enabled` is `true`, `temporal.entitledPacks` contains `agp.identity`, and `temporal.worker.workflows` lists both `agp.identity.DeprovisionCascadeWorkflow` and `agp.identity.DeprovisionSweepWorkflow`. The chart's defaults are `false` and two empty lists. Without them a deprovision is still answered as done, and the user is refused, but the delegations, approvals and agents stay in force and the cascade row stays `pending`.
  - To see whether they run: `kubectl -n <namespace> get deployment worker-temporal` shows `1/1`, and `helm get values <release> -n <namespace> -a` shows these three values. That section 8 lists no `pending` row does not prove it. A row that is pending for more than an hour is a [stale cascade](../operator/worker-governance-workflows.md#stale-cascades).
  - **Before you switch them on, do section 8, step 1, and read its `back` rows:** these people work with you again, and the waiting cascade ends what they hold now, unless their return is proven (next point). A `pending` row can be one of them too, if they have not signed in since the upgrade. **Do not switch them on in the same upgrade:** first let everybody who came back sign in to the new version. Then do section 9: it says for each waiting sign-in what the worker will do, and how to keep what a colleague holds. Then switch them on: [Turn the Temporal worker on](../operator/worker-governance-workflows.md#turn-the-temporal-worker-on) has the Temporal server, every value and every object that the worker needs. Then repeat the `DELETE` of one deactivated user in each tenant (section 6, step 3): it creates the tenant's sweep, which settles the rows that waited. With `topology` `airgap` the chart refuses Temporal: there, end by hand what section 8 lists.
  - Until then, do section 8 after each deactivation, and end by hand what it lists.
- **Somebody who came back before the cascade ran keeps what they hold only if their return is proven.** The cascade leaves a login alone when its subject is the `externalId` of an active user and its latest sign-in belonged to that user. Agents whose sponsor is the old user itself are still suspended. The signed record [names the login](../operator/worker-governance-workflows.md#the-evidence-key). In every other case the cascade ends what the login holds, also what was granted since. The person is then granted it again, and an admin gives their agents a sponsor from the directory:
  - **The sign-in belongs to an active user by the `userName` only.** It can be a colleague who got the name, or somebody who left and still signs in under it. With Microsoft Entra ID it is always so.
  - **An active user has the subject as `externalId`, but the last recorded sign-in was not as that user, or there is none.** Sign-ins are recorded since the upgrade only. What the login holds can be from before the person left, or from a return before the upgrade. If they work with you, let them sign in once before the workflows run.
  - **Somebody gave the deactivated user a colleague's login subject as `externalId`, by mistake, and deactivated them again.** The cascade then covers the colleague's login, also after the value was corrected. If the colleague's own user has another `externalId`, only the `userName` speaks for them, and the cascade ends what they hold.
  - **You can keep what such a person holds**, if you know that they work with you: section 9, before the workflows run.
  - A delegation that hangs below one that the cascade revokes ends with it, whoever granted it.
  - If the provider gave an active user the `externalId` of somebody who left, by mistake, and that person signed in, the cascade leaves their login alone. Correct that user's `externalId`, here and in the provider. Section 7 then lists the sign-in as `decide`, if it still holds something: finish it there. `signs_in_now_as` is then the name of the user you corrected: that is no reason to leave it.
- The deprovision answers `503` (and the IdP retries the now idempotent deprovision) when the tenant's sweep schedule could not be ensured and either a cascade of the user is pending or the pending read failed. A failed cascade start with the schedule in place is only counted: the sweep runs it.
- On every authenticated session request, `GET /auth/session` included, the control API's login gate checks the session against `principals`:
  - First by the SCIM `externalId`, which must equal the IdP login subject.
  - Otherwise by user name. For OIDC sessions, the user name is the lower-cased `preferred_username`, falling back to `email`. SAML sessions match by subject only.
  - Otherwise, when neither leads to a user, by the login itself: a login that a user's latest deactivation covered is refused while that user is inactive (see "Which logins a deactivation covers").
- If the matched principal is inactive, or the login is covered, the gate does four things:
  - deletes the session;
  - clears both cookies (`ag_session` and `ag_csrf`);
  - writes one `identity.session.refused` audit row;
  - answers `401`.
- A new login by that user is refused the same way at its first request.
- The gate caches each session's result for 60 seconds. So a deprovision takes effect within 60 seconds, and the gate runs at most one database query per session per minute (per replica), or two for a session that leads to no user.
- The gate uses a user name only to refuse. An approval also uses it, to find who the approver is: see "Sponsors and approvals".
- **Somebody who comes back is refused until the directory says so.** A person whose login was covered, also by a deactivation before this release, gets in again when an active user has their login subject as `externalId` or their login name as `userName`, or when their old user is active again. They then sign in once more. A sign-in before the provider's sync brings that user is refused.
  - **This can also refuse somebody who works with you now.** They came back under a new user that is matched by `userName` only, the provider renamed them, and they signed in before SCIM brought the new name. Wait for the next sync, then they sign in again. To prevent it, map `externalId` to the login subject (section 3).
- If the database cannot answer, the gate returns `503` and keeps the session. A database outage never logs users out, and it never admits a refused user either.
- A user name match can only deny access, never grant it. If two users share a user name and either one is inactive, both are refused. Give one of them another `userName` in the identity provider. A `PUT` or `PATCH` stores it, for an inactive user too.

### Which logins a deactivation covers

A person acts under the id of their sign-in, and can have several: one for each `externalId` they had and for each issuer address you used. The `login_principals` table (migration `0036_login_principals`) records each sign-in with its subject and the user it belonged to at that time.

- **Covered**: the sign-in's subject equals the user's `externalId`, or the one that the same request brings, at `CONTROL_API_OIDC_ISSUER`; or at any other issuer, when the sign-in also belonged to this user. For a person who has not signed in since that migration, the id is read from Valkey. The deactivation ends the sessions of all these logins, and one cascade settles what they granted, asked for and sponsor.
- **Left to you**: a sign-in that belonged to this user only by the `userName` of that day, or under an earlier `externalId`. The user may have been another person then, so nothing under it is ended. The deactivation counts it, names its id in the signed evidence, and you finish it with section 7.
- **Not this user's**: a sign-in at `CONTROL_API_OIDC_ISSUER` whose subject is the `externalId` of another user. It is that user's. At an earlier issuer the same subject can be somebody else, so such a sign-in is left to you.

This holds as long as two issuers never give one subject to two people (see "Before you change the issuer").

With a provider whose `externalId` is not the login subject, every sign-in is of the second kind. If the provider can send the login subject as `externalId`, map it (section 3). Microsoft Entra ID gives each application its own `sub`, which its provisioning does not know: there, do section 7 after each deactivation, and section 8 too for a person who has not signed in since that migration.

When an inactive user is given another `externalId`, or their deactivation is repeated, the control API looks again: a login that is covered now and was not before gets its own cascade and evidence record. The user stays inactive.

## What a PUT or a PATCH changes

A `PATCH` follows RFC 7644, section 3.5.2: the operations count in their order, the path is optional, attribute names ignore case, and `urn:ietf:params:scim:schemas:core:2.0:User:active` is `active`.

| The request names | Answer |
|---|---|
| `active`, with a boolean or the text `"True"` or `"False"` in any case | `200`, applied |
| `userName` or `externalId`, with a text of 1 to 256 bytes | `200`, applied, also for an inactive user; `409` when another user of the tenant has the `externalId` |
| `displayName` | `200`. Stored when it is a name, not a login (see "Names of people"). It signs nobody out |
| Any other attribute (a title, an address, an attribute of the enterprise extension) | `200`, not stored and not shown in the answer. Access does not depend on it |

**A `400` or a `409` changes nothing, also when the same request says `active: false`: the user keeps their access.** Correct the request, or deactivate them as in section 6, step 3. The answer is `400` when a request names:

- `active`, `userName` or `externalId` with any other value (a longer text, or one with the character U+0000), with a sub-attribute or a filter, or in a `remove`;
- one attribute twice, also in different spellings (`active` and `Active`), in the body, in an operation or in its value;
- an `active` of another schema, a path or a member's name that is not a SCIM attribute (`/active`, `_links`), a value without a path that is not an object, or no operation;
- `active`, `userName` or `externalId` in a `PATCH` with operations, but outside an operation's path and value: beside `Operations`, beside `op` and `path`, or in either place inside a schema's object.

Most of these messages end with the RFC's keyword: `invalidPath`, `invalidValue`, `invalidSyntax`, `noTarget` or `mutability`.

**A `503` means that the request was not completed.** The provider must send it again, which completes it. Until then the user may already be inactive, or signed out under the old names, and the new names are not stored. A `503` also comes when two requests change one user at the same moment: the later one is not applied, so it does not undo a deactivation. If the provider then repeats a request that says `active: true`, that is a new activation: check with section 6, step 2.

Also:

- **A `PUT` without `active`, or with `"active": null`, activates the user**, an inactive one too. Always send `active`. A `PATCH` without `active` leaves the state as it is.
- A `PUT` without `externalId`, or with an empty one, keeps the stored one. It must then repeat the user's `id`.
- **A new `externalId` or `userName` signs the user out where only the old one led to the session.** Those sessions end before the new names are stored, in that tenant only. One `identity.principal.sessions_ended` audit row records how many, with a digest of the user's id and no name. If the row cannot be written, no session ends and the answer is `503`. A session that the new names also lead to goes on, and so does everyone's when only the case of a `userName` changes. For a user who stays inactive, the sessions that the new names lead to end too.
- `404` means that the user or group does not exist in this tenant.
- A group's members cannot be changed: `PATCH` and `PUT` on `/scim/v2/Groups/{id}` answer `405`.

What a later deactivation does not reach:

- **Delegations, approvals and agent sponsorships under an earlier sign-in.** After a new `externalId`, what the user holds under the old sign-in stays in force. So does what a user holds whose sign-in is matched by `userName` only. The deactivation counts such a sign-in, and section 7 finishes it. If the person has not signed in since `0036_login_principals`, it is not counted: section 8 lists what it holds.
- **A session under a new name that SCIM does not know yet.** When the provider renames a person whose `externalId` is not the login subject, and the person signs in before SCIM brings the new name, that session leads to no user. It lasts until its limit, at most 24 hours, and the provider decides about new sign-ins. Section 7 ends it. **If the person never signed in before the rename, nobody is told:** the sign-in counts as `none`, and section 7 lists it, as `no user`, only while it holds something.
- **A sign-in under the login name of an active colleague.** It belongs to the colleague's user from then on. If it happened before the deactivation, the deactivation does not count it and section 7 does not list it. So people must not be able to change their own login name or email in the identity provider (see "Sponsors and approvals").
- **A new sign-in with an old subject.** A login that the deactivation covered is refused. One that was left to you no longer leads to this user when its name is another one too: block it in the identity provider.
- **A sign-in at the moment of a change of names.** A session that begins under the old names while the new ones are being stored can be missed. It lasts until its limit, at most 24 hours. To end it at once, use `docs/operator/identity-provider.md`, section 8, step 3.
- The first two are avoided when `externalId` is the login subject from the start (section 3).

## Preconditions

1. Migrations `0016_principals` and `0032_scim_tokens` are applied (the migrate runner, expand phase).
   - The migration role must bypass row-level security (a superuser, or a role with `BYPASSRLS`), as shared `0023` already requires.
   - Without it, the migration logs the WARNING `scim_token_tenant fails (row_security off)`. Every SCIM request is then answered `503`, with a directory token too, and control-api logs `scim token store unavailable`.
   - Fix the migration owner. The next request works; no restart is needed.
   - `0036_login_principals` is applied too. Every sign-in is recorded there, with or without SCIM. When it cannot be recorded the sign-in is answered `503` (see "Sign-in records").
   - Before an upgrade that applies `0036_login_principals`, pause the provider's sync ([why](#after-the-upgrade-remove-stored-logins-then-sync)).
2. The control API has a database (`CONTROL_API_DATABASE_URL_FILE`), a Valkey address (`CONTROL_API_VALKEY_ADDR`) and a non-empty Valkey password file (`CONTROL_API_VALKEY_PASSWORD_FILE`). With SCIM enabled, boot refuses to start if any of these is missing.
3. The tenant exists, and you know its UUIDv7.
   - On a self-hosted install it is the install tenant, which control-api creates at first start: the `Tenant:` id that `helm install` prints in its notes (`tenant.id` when you pinned it). Every sign-in belongs to that tenant, so mint API tokens from its sessions and register directory tokens under that id; a directory token naming another tenant provisions people who can never sign in.
4. The Temporal worker runs the two deprovision workflows, which are off by default (three chart values, see "Deprovision semantics"). Without them a deactivation ends only the person's sessions.

## Recovery Steps

### 1. Mint a token

Through the API (the console's "Connect SCIM" step uses this):

- A tenant admin (`entitlement.manage`) calls `POST /v1/identity/scim-tokens` with `{"label": "<1 to 64 characters>"}` and the session's CSRF token.
- The `201` answer holds:
  - `token`, which is `agscim_` followed by 43 characters. It is shown in this answer only. Give it to the identity provider at once; it cannot be read again.
  - `id`, `created_at`, and `scim_base_url` (section 3).
- Only the token's SHA-256 digest is stored. Each create writes one `identity.scim_token.create` audit row, which never holds the token.
- `GET /v1/identity/scim-tokens` lists the tenant's tokens: id, label, creator, `created_at`, `last_used_at` and `revoked_at`.
  - It shows at most 100 tokens: live ones first, then the newest revoked ones.
  - `last_used_at` is updated at most once a minute.
- A tenant has at most 10 live tokens. One more create is refused with `429`.
- API tokens do not expire. Control them by rotation and revocation (section 4). `last_used_at` shows tokens that are no longer used.

Through the token Secret (existing installs; still supported):

- Generate a random bearer token with at least 32 bytes of entropy, for example `openssl rand -hex 32`. Never write it to a ticket, a log or the repository.
- Compute its key: `printf '%s' "$TOKEN" | sha256sum | cut -d' ' -f1`. The key is 64 lower-case hex characters.
- Create or extend the token Secret (default name `scim-bearer-token`, values key `scim.tokenSecretName`):
  - one key per token: the key is the digest, the value is the tenant UUIDv7;
  - for example: `kubectl create secret generic scim-bearer-token --from-literal=<digest>=<tenant uuidv7>`.
- The control API reads `<CONTROL_API_SCIM_TOKENS_DIR>/<digest>`. The raw token is never stored, logged or used as a file name.
- The API neither lists nor revokes directory tokens. Remove them from the Secret (section 4).

### 2. Enable

- Set `scim.entitlement: enabled`, and optionally `scim.issuerName`, which must match `^[a-z0-9][a-z0-9.-]{0,62}$` (default `agent-guard`).
- The chart then renders `CONTROL_API_SCIM=enabled` and `CONTROL_API_SCIM_ISSUER_NAME`.
- The token Secret is optional:
  - With `scim.tokenSecretName` set (the default is `scim-bearer-token`), the chart also renders `CONTROL_API_SCIM_TOKENS_DIR=/etc/control-api/scim-tokens` and mounts the Secret there read-only.
  - The pod does not start until a Secret of that name exists.
  - An install that uses only API tokens sets `scim.tokenSecretName: ""`. The chart then renders no token directory, mount or volume.
- Set `scim.ingress.enabled` separately to expose `/scim/v2`. With it on, the chart also renders `CONTROL_API_SCIM_BASE_URL=https://<scim.ingress.host>/scim/v2` (section 3).
- Boot refuses each of these, naming the variable:
  - any `CONTROL_API_SCIM` value other than `enabled`;
  - a missing database, Valkey address or Valkey password;
  - a relative or missing token directory, when one is set;
  - a `CONTROL_API_SCIM_BASE_URL` that is not an `https` URL with a host, or that has a query, a fragment or a trailing `/`;
  - a bad issuer name;
  - SCIM companion variables set while SCIM is off.

### 3. Point the identity provider at the SCIM base URL

- Use `https://<scim ingress host>/scim/v2` with the raw token as the bearer.
- A token's create answer gives this URL as `scim_base_url`. It is taken from:
  1. `CONTROL_API_SCIM_BASE_URL`, rendered from the SCIM ingress;
  2. otherwise `CONTROL_API_PUBLIC_BASE_URL` plus `/scim/v2`, but only when that is itself a valid `https` URL. The main ingress does not route `/scim/v2`, so check it.
  3. Otherwise `scim_base_url` is left out.
- Set the provider's `externalId` to the same value as the login subject (OIDC `sub` or SAML `NameID`), so the gate can match it. For OIDC it is also what gives a person's requests their name (see "Names of people").
- Before you switch to a provider that may give the same subjects to other people, change the `externalId` values here. Otherwise a sign-in leads to somebody else's entry.

### 4. Rotate a token

An API token:

1. Call `POST /v1/identity/scim-tokens` with `{"label": "...", "replaces": "<old id>"}`. The old token is revoked in the same transaction, which writes one `identity.scim_token.revoke` audit row with reason `replaced`.
2. Switch the identity provider to the new token. The old one gets `401` at once.

If the rotation's answer is lost (for example, the connection drops):

- The old token is revoked, and the new token was never seen.
- Retrying with the same `replaces` gets `404`.
- Recover in two steps:
  1. Create a token without `replaces`, and give it to the identity provider.
  2. Find the unseen token in `GET /v1/identity/scim-tokens` (live, with no `last_used_at`), and revoke it with `DELETE`.

To revoke an API token, call `DELETE /v1/identity/scim-tokens/{id}`:

- The answer is `204`. Its bearer gets `401` at the next request.
- A repeated `DELETE` answers `204` again and writes nothing.
- Another tenant's id, or an unknown id, answers `404`.

A directory token:

1. Add the new digest to the Secret.
2. Switch the identity provider to the new token.
3. Remove the old digest.

Kubernetes refreshes the mounted Secret without a restart. A removed or emptied key gets `401` at the next request. Rotating or revoking API tokens does not touch directory tokens: remove those from the Secret.

### 5. Investigate a deprovisioned user who still acts

1. Check that the principal is inactive: `GET /scim/v2/Users/{id}` returns `"active": false`.
2. Check that its `externalId` equals the IdP subject, or that its user name equals the session's user name. If neither does, the entry does not lead to this sign-in: do section 7.
3. Wait 60 seconds: the gate serves a cached result for up to that long.
4. If the user still acts, look for `identity.session.refused` rows and the `control_api_scim_login_refusals_total{result}` metric:
   - `unavailable` means the gate could not reach the database;
   - `audit_failed` means a refusal happened but its audit row did not commit.

### 6. After the upgrade: find users who kept access

Earlier releases could leave a user with access after the identity provider had deactivated them:

- **Accepted and ignored (`200`).** A `PATCH` whose operation had no path, or spelled `active` in another way (`Active`, or with the schema's URN). Any request that named `active` twice, or a `DELETE` with an `Idempotency-Key` that had been used before. The user is still active, with their sessions, role bindings, delegations and agents.
- **Not done during a database outage.** Such a request got `401` ("authentication required") or `404` ("not found"). The provider may not have tried again, and the user is still active.
- **Never created.** A `POST` for a user with an `Idempotency-Key` that an earlier request had used was answered with that request's result. The provider may then hold one user's `id` for two people. If two users in the provider have the same `id` here, give the second one an entry of its own: send its `POST` again with a new key.
- **Undone.** An update of the same user that arrived at the same moment as the deactivation could make the user active again.
- **Done in part.** A `PUT` that deactivated a user and brought another `externalId`, or no `externalId` beside the user's `id`, or another `userName` for a user whose login subject is not the `externalId`, disabled the user but not their login. Sessions open at that moment lasted until their limit, at most 24 hours. Delegations, approvals and agent sponsorships held under the login's id are still in force.

The control API kept no list of these requests. Do this once for each tenant that uses SCIM, after every control-api replica runs the new release: `kubectl -n <namespace> rollout status deployment/control-api` ends with "successfully rolled out", and `kubectl -n <namespace> get pods` shows no older control-api pod, a terminating one included. After a database outage, repeat steps 1 to 4. Run the queries as the database owner or as the application role.

1. In the identity provider, list everyone who was deactivated, or removed from this application, since SCIM was connected, with their `externalId` or user name. Check that each of them is blocked from signing in there.
2. List the users who are still active here. Everyone in both lists was left active:

   ```sql
   BEGIN; SET LOCAL app.tenant_id = '<tenant>';
   SELECT id, external_id, user_name FROM principals
   WHERE tenant_id = '<tenant>' AND kind = 'user' AND active ORDER BY user_name;
   ROLLBACK;
   ```

3. Deactivate each of them with a `DELETE` and the tenant's SCIM bearer token, without an `Idempotency-Key`. Keep the token out of the command line, for example in a file only you can read that holds the line `Authorization: Bearer <token>`:

   ```sh
   curl -sS -o /dev/null -w '%{http_code}\n' -X DELETE -H @scim-header.txt "https://<scim ingress host>/scim/v2/Users/<id>"
   ```

   The answer must be `204`. After any other answer the user may still have access: repeat the `DELETE` until it is `204`. Then `GET /scim/v2/Users/<id>` shows `"active": false`. A full sync from the identity provider also repairs these users, but only if it sends the deactivated ones again, so do not rely on it alone.
4. List the users whose deactivation was not completed, those whose `externalId` was replaced by their `id`, and those whose last deactivation found no login:

   ```sql
   BEGIN; SET LOCAL app.tenant_id = '<tenant>';
   SELECT * FROM (
     SELECT p.id, p.external_id, p.user_name, p.active,
       NOT p.active AND NOT p.audited AS not_completed,
       p.external_id = p.id::text AS replaced,
       NOT p.active AND coalesce((
         SELECT bool_and(c.login_principal_id IS NULL) FROM principal_deprovision_cascades c
         WHERE c.tenant_id = p.tenant_id AND c.scim_principal_id = p.id
           AND c.deactivated_at = p.deactivated_at), false) AS no_login
     FROM principals p WHERE p.tenant_id = '<tenant>' AND p.kind = 'user') u
   WHERE not_completed OR replaced OR no_login ORDER BY user_name;
   ROLLBACK;
   ```

   - `not_completed`: send the `DELETE` of step 3. It completes the deactivation. Where the two deprovision workflows do not run, step 7 finds what is still in force.
   - `replaced` or `no_login`: do step 5. `no_login` also lists users who never signed in: leave those as they are.
5. Set the right `externalId` (the login subject) of each of these users, one user at a time. First map `externalId` to the login subject in the identity provider (section 3). Otherwise its next sync puts the old value back. Send `"active":false` for a user who should be inactive, and `"active":true` for one who should not:

   ```sh
   curl -sS -w '\n%{http_code}\n' -X PUT -H @scim-header.txt -H 'Content-Type: application/scim+json' "https://<scim ingress host>/scim/v2/Users/<id>" -d '{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"id":"<id>","externalId":"<login subject>","userName":"<user name>","active":false}'
   ```

   - `200` with `"active":false`: the login was found by its subject, its sessions are ended, and a cascade settles what is held under it. The user is inactive throughout. Repeat the request after any answer but `200` and `409`.
   - `409` means that another entry already has this `externalId`, often because the provider created the person again. That entry leads to the login, so leave this one as it is. If the person should be inactive, send the `DELETE` of step 3 for the other entry. If that entry is already inactive and is listed in step 4, repair it there.
6. Run the query of step 4 again. Users you repaired are gone from it.
7. Do section 7 for the sign-ins under an earlier `externalId` or a `userName`, and section 8 for what is held under an id that nobody has signed in with since the upgrade, or that a deactivation covered and no worker has settled. Section 7's list alone is not complete for earlier deactivations.
8. After the provider's next sync, repeat step 2: a `PUT` without `active` activates a user again.
9. In the audit trail, each deactivation has one new `identity.principal.deprovisioned` row. Review there what each user you found, and the agents they sponsor, did since the date in the identity provider.

Delete the file with the token afterwards.

### 7. Finish a deactivation that left sign-ins to you

The alert `signal: scim_deprovision_logins_unclear`, the log line `identity.deprovision_logins_unclear` and `control_api_scim_deprovision_logins_total{result="unclear"}` say that a deactivated user had sign-ins that nothing proves to be theirs. The log line has counts only.

1. List them, for every tenant that uses SCIM, as the database owner or as the application role. Neither the alert nor the log line says which tenant it is. `<issuer>` is the value of `CONTROL_API_OIDC_ISSUER` without a `/` at its end:

   ```sql
   BEGIN; SET LOCAL app.tenant_id = '<tenant>';
   WITH told AS ( -- what the latest deactivation of each inactive user covered and what it left, and what any cascade left alone
     SELECT c.scim_principal_id AS user_id, q.external_id, x.login, x.covered AND NOT x.left_alone AS settled
     FROM principal_deprovision_cascades c
     JOIN principals q ON q.tenant_id = c.tenant_id AND q.id = c.scim_principal_id AND NOT q.active
     CROSS JOIN LATERAL (SELECT v AS login, true AS covered, EXISTS (SELECT 1 FROM unnest(c.steps_done) AS e
         WHERE e LIKE 'left:%' AND strpos(e, v::text) > 0) AS left_alone
       FROM unnest(coalesce(c.login_principal_ids, ARRAY[c.login_principal_id])) AS v
       UNION ALL SELECT unnest(c.unclear_login_ids), false, false) x
     WHERE c.tenant_id = '<tenant>' AND (q.deactivated_at = c.deactivated_at OR x.left_alone)
   ), listed AS ( -- the inactive users whom a sign-in is listed for
     SELECT l.issuer, l.subject, p.id AS user_id FROM login_principals l
     JOIN principals p ON p.tenant_id = l.tenant_id AND p.id = l.directory_id
     WHERE l.tenant_id = '<tenant>' AND p.kind = 'user' AND NOT p.active
     UNION SELECT l.issuer, l.subject, p.id FROM login_principals l
     JOIN principals p ON p.tenant_id = l.tenant_id AND p.external_id = l.subject
     WHERE l.tenant_id = '<tenant>' AND p.kind = 'user' AND NOT p.active
     UNION SELECT l.issuer, l.subject, t.user_id FROM login_principals l
     JOIN told t ON t.login = l.principal_id AND NOT t.settled
     WHERE l.tenant_id = '<tenant>'
   )
   SELECT CASE WHEN u.id IS NULL THEN 'no user' WHEN l.subject <> u.external_id THEN 'decide'
       WHEN l.protocol = 'oidc' AND (l.issuer = '<issuer>' OR l.directory_id = u.id) THEN 'repeat' ELSE 'by hand' END AS what,
     u.user_name, u.external_id, u.id AS user_id, l.subject, l.issuer, l.principal_id AS login,
     l.created_at AS first_sign_in, e.user_name AS signs_in_now_as, h.holds
   FROM login_principals l
   LEFT JOIN listed i ON i.issuer = l.issuer AND i.subject = l.subject
   LEFT JOIN principals u ON u.tenant_id = l.tenant_id AND u.id = i.user_id
   LEFT JOIN principals e ON e.tenant_id = l.tenant_id AND e.id = l.directory_id
   CROSS JOIN LATERAL (SELECT
     (SELECT count(*) FROM delegations d WHERE d.tenant_id = l.tenant_id AND d.grantor_principal_id = l.principal_id
        AND d.state = 'active' AND d.expires_at > now())
     + (SELECT count(*) FROM hitl_approval_requests r WHERE r.tenant_id = l.tenant_id AND r.requester_principal_id = l.principal_id
        AND r.expires_at > now() AND (r.state = 'pending' OR r.state = 'approved' AND r.resume_state = 'waiting'))
     + (SELECT count(*) FROM agents a WHERE a.tenant_id = l.tenant_id AND a.sponsor_principal_id = l.principal_id
        AND a.state = 'active' AND a.deleted_at IS NULL) AS holds) h
   WHERE l.tenant_id = '<tenant>' AND (u.id IS NOT NULL OR l.directory_id IS NULL)
     AND (h.holds > 0 OR u.deactivated_at > now() - interval '7 days')
     AND NOT EXISTS (SELECT 1 FROM principals o WHERE o.tenant_id = l.tenant_id AND o.kind = 'user' AND o.external_id = l.subject
       AND o.active AND l.issuer = '<issuer>')
     AND NOT EXISTS (SELECT 1 FROM told t WHERE t.settled AND t.login = l.principal_id
       AND (u.id IS NULL OR t.user_id = u.id OR t.external_id = l.subject))
   ORDER BY 1, u.user_name, l.subject;
   ROLLBACK;
   ```

   **An empty list does not mean that nothing is left.** It has only sign-ins recorded since `0036_login_principals`. It also leaves out every sign-in that a deactivation covered, whether or not its cascade has run: without the two workflows (see "Deprovision semantics") everything held under it is still in force. Section 8 lists both. One exception: a sign-in that a cascade left alone because its person was back is listed here as soon as the directory no longer says so.

   `holds` counts the live delegations, open approvals and active agents under the sign-in. A sign-in that holds nothing is listed for 7 days, because it can still have a session. `signs_in_now_as` is the user that the sign-in belongs to at present: after a change of names it can be another one than `user_name`.

   - `repeat`: the sign-in is the user's. Send the `DELETE` of section 6, step 3, again.
   - `decide`: do step 2. **A colleague's name in `signs_in_now_as` does not prove that the sign-in is theirs.** Leave it only if that person still works with you, and either your notes say that you kept it for them by section 9, or its `subject` is that person, back at an earlier issuer.
   - `by hand`: the subject is the user's `externalId`, but the sign-in is at another issuer, where the subject can be somebody else, or it is a SAML sign-in. Decide as in step 2. If it is theirs, act by hand.
   - `no user`: nobody could tell which user of the directory signed in. If its `subject` is a person whom you deactivated, do step 2 with that user's id. If it is a person who still works with you, leave it.

   **Act by hand** means four things: revoke the delegations that the login granted, reject its pending approval requests (an approved one ends within 24 hours), give each agent it sponsors a new sponsor (`PATCH /v1/agents/{id}`; the console does that only for an agent that is suspended), and, if the sign-in can still have a session, end it ([Identity provider](../operator/identity-provider.md), section 8, step 3, with the tenant and the `login` id). `login` is the id they are all stored under.
2. Decide whose sign-in it is. First look in your notes of step 5: the list cannot remember an earlier "not theirs". A person who works with you again keeps the sign-in: do not do this step for it.
   - Look up the `subject` in the identity provider: it names one person.
   - **Where the provider does not show it** (Microsoft Entra ID), use the provider's audit log: who has held this user's entry and this user name since `first_sign_in`? If only the deactivated person did, the sign-in is theirs. If somebody else did too, or you cannot tell, act by hand on what you recognise, or leave it.
   - Not theirs: change nothing. The user was somebody else before.
   - Theirs: **go on only when the identity provider blocks the person.** During this step a sign-in that the deactivation did not cover can get in. **If the row's `issuer` is not `<issuer>`, go on only when both issuers mean the same person by this `subject`; otherwise act by hand.** The subject can be somebody else at `<issuer>` who has no user in the directory. The answer is then `200`, not `409`, and that person's login is settled.
     Give the user the sign-in's `subject` as `externalId`, with `"active":false`, by the `PUT` of section 6, step 5.
     - `200`: the sign-in's sessions are ended, and a cascade of its own settles what it holds.
     - `409`: another user has that `externalId`. At `<issuer>` the sign-in is that user's: leave it if they are active. At another issuer the subject can be two people: act by hand.
     - The sign-in is still listed: it is one from an earlier issuer, or a SAML sign-in. Act by hand.
     - `503`: repeat the request.
3. **Send the same `PUT` with the old `externalId` at once** (the column `external_id`). Without it, the provider finds no user when the person comes back, and creates a second one. What was settled stays settled, and the login stays refused.
4. Repeat steps 2 and 3 for the user's next sign-in. Then run the query again: what you finished is gone from it. **Where the two deprovision workflows do not run, it is gone too, but nothing was settled:** the cascade waits, and section 8 lists it as `pending`. `GET /scim/v2/Users/<id>` must show the old `externalId` and `"active":false`.
5. Write down the `login`, the decision and the date.

If you proved the wrong login, do step 3 first. Only then give that person a user of their own: an active user with their subject as `externalId`. **Not before step 3:** while the deactivated user still has that subject, the `POST` answers `201` but hands that user's entry to the person, with the same `id`, and step 3 then deactivates them again. The new user lets them in again. Grant again what was revoked; the evidence record lists it.

**One alert can stand for several people.** While it fires, further cases do not send another one, and it ends after an hour whether or not somebody decided. Where `externalId` is not the login subject, run the query on a schedule too, for example once a week.

A user who is deactivated without any sign-in counts as `none`: usually they never signed in. If you know that they did, look for them under `no user`, and in section 8.

### 8. Find what people who left still hold

Section 7 lists only sign-ins that `login_principals` has recorded, and only a sign-in since the migration `0036_login_principals` writes that table. Somebody who was deactivated before the upgrade, or before their first sign-in after it, can still hold delegations, approvals and agents under an id that no other list names. Section 7 also leaves out what a deactivation covered, even if its cascade never ran. Do this section after the upgrade, once every control-api replica runs the new release (section 6 says how to see it), and after each deactivation where the two deprovision workflows do not run.

1. List every id that holds something in force and that nothing ties to a present person, for every tenant that uses SCIM, as the database owner or as the application role:

   <!-- query: held-by-nobody-present -->
   ```sql
   BEGIN; SET LOCAL app.tenant_id = '<tenant>';
   SELECT count(*) AS people FROM principals WHERE tenant_id = '<tenant>' AND kind = 'user';
   WITH held AS ( -- what is in force, by the id that granted it, asked for it or sponsors it
     SELECT x.login, count(*) FILTER (WHERE x.kind = 'delegation') AS delegations,
       count(*) FILTER (WHERE x.kind = 'approval') AS approvals, count(*) FILTER (WHERE x.kind = 'agent') AS agents,
       string_agg(x.id::text, E'\n' ORDER BY x.id) FILTER (WHERE x.kind = 'delegation') AS delegation_ids,
       string_agg(x.id::text, E'\n' ORDER BY x.id) FILTER (WHERE x.kind = 'agent') AS agent_ids
     FROM (SELECT d.id, d.grantor_principal_id AS login, 'delegation' AS kind FROM delegations d
       WHERE d.tenant_id = '<tenant>' AND d.state = 'active' AND d.expires_at > now()
       UNION ALL SELECT r.id, r.requester_principal_id, 'approval' FROM hitl_approval_requests r
       WHERE r.tenant_id = '<tenant>' AND r.expires_at > now() AND (r.state = 'pending' OR r.state = 'approved' AND r.resume_state = 'waiting')
         AND r.requester_principal_type IS DISTINCT FROM 'service'
       UNION ALL SELECT a.id, a.sponsor_principal_id, 'agent' FROM agents a
       WHERE a.tenant_id = '<tenant>' AND a.state = 'active' AND a.deleted_at IS NULL) x
     GROUP BY x.login
   ), gone AS ( -- the ids of inactive users: their own, and the sign-ins that a deactivation covered
     SELECT x.login, string_agg(DISTINCT p.user_name, ', ') AS user_name, coalesce(bool_or(c.state = 'pending'), false) AS pending
     FROM principals p
     LEFT JOIN principal_deprovision_cascades c ON c.tenant_id = p.tenant_id AND c.scim_principal_id = p.id
     CROSS JOIN LATERAL unnest(c.login_principal_ids || ARRAY[c.login_principal_id, p.id]) AS x(login)
     WHERE p.tenant_id = '<tenant>' AND p.kind = 'user' AND NOT p.active
     GROUP BY x.login
   )
   SELECT CASE WHEN g.login IS NULL THEN 'unknown' WHEN s.back THEN 'back' WHEN g.pending THEN 'pending' ELSE 'left' END AS what,
     g.user_name, h.login, h.delegations, h.approvals, h.agents, h.delegation_ids, h.agent_ids
   FROM held h LEFT JOIN gone g ON g.login = h.login
   CROSS JOIN LATERAL ( -- is a sign-in recorded under the id, and does one belong to an active user
     SELECT count(*) > 0 AS recorded, coalesce(bool_or(p.active), false) AS back
     FROM login_principals l LEFT JOIN principals p ON p.tenant_id = l.tenant_id AND p.id = l.directory_id
     WHERE l.tenant_id = '<tenant>' AND l.principal_id = h.login) s
   WHERE NOT EXISTS (SELECT 1 FROM principals p WHERE p.tenant_id = '<tenant>' AND p.id = h.login AND p.kind = 'user' AND p.active)
     AND (h.agents > 0 OR NOT EXISTS (SELECT 1 FROM agents a WHERE a.tenant_id = '<tenant>' AND a.id = h.login))
     AND CASE WHEN g.login IS NULL THEN NOT s.recorded ELSE g.pending OR NOT s.back END
   ORDER BY 1, 2, 3;
   ROLLBACK;
   ```

   The first number is the control: if `people` is not about the number of users you expect, the tenant id is wrong, and an empty list proves nothing. In the list, the three numbers count what the id in `login` holds. `delegation_ids` and `agent_ids` name these delegations and agents, one id a line (`psql` ends a line that goes on with `+`).

   - `left`: the id is the one of an inactive user, `user_name`, or of a sign-in that their deactivation covered, and no cascade for it is open. Do step 3.
   - `pending`: the same, but a cascade is open, so everything counted here is still in force. Where the two workflows run, the row is gone within an hour; if not, see [Stale cascades](../operator/worker-governance-workflows.md#stale-cascades). Where they do not run (the chart's default), it never ends by itself: do step 3, or switch them on ("Deprovision semantics").
   - `back`: a deactivation covered this id, but the person has signed in since under another user. Leave it, unless you know that this person has left (the sign-in can belong to a colleague with the same login name): then do step 3. When a worker runs the cascade that is still open, it leaves the id alone only if the other user's `externalId` is the login subject. Otherwise, and always with Microsoft Entra ID, it ends what is counted here: they grant again, and an admin gives their agents a sponsor from the directory (section 9 shows which, and how to keep it).
   - `unknown`: nobody has signed in under this id since the upgrade, and nothing in the database says whose it is. Do step 2.
2. Find out whose an `unknown` id is. **Active colleagues who have not signed in since the upgrade are listed too**, because only their next sign-in records their id. So:
   - **At once, look for the people you know have left** (section 6, step 1). For each of them whose login subject you know, and for each issuer address you used, take the digest from [Identity provider](../operator/identity-provider.md#8-end-one-persons-sessions-while-the-audit-database-is-down), step 3a (its first command), read the id from Valkey, and look for it in the list:

     ```sh
     kubectl -n <namespace> exec valkey-0 -- sh -c 'valkey-cli --no-auth-warning -a "$VALKEY_PASSWORD" GET session:opaque:principal:<sha256>'
     ```

     Valkey keeps an id for 365 days after its last sign-in. An empty answer or `(nil)` means that it is not there, which proves nothing; an error is no answer. With an external Valkey, which is the chart's default, there is no pod `valkey-0`: run the same `GET` with `valkey-cli` against your own server, with its host, port, user name and TLS settings ([Valkey TLS](../operator/valkey-tls.md)).
   - **Run this query and section 7's again after a week**, and then weekly until no `unknown` row is left that you cannot explain. An id that is gone here has signed in: if it was somebody who left, section 7 lists it now.
   - **For an id that stays**, open, with a role that reads the audit trail, `/audit/trail?actor_principal_id=<login>&action=identity.login&from=2026-12-01T00:00:00Z&to=2026-12-31T00:00:00Z` in the console, with your own dates: at most 31 days, first the month before the upgrade, then further back. Without dates it shows only the last 24 hours, and an empty page proves nothing. It shows when the id signed in, without a name. Compare two or three of these times with the identity provider's sign-in log. Without `action` it shows what the id did. Also ask the people who work with the agents.
   - It can be an earlier id of a colleague (see "A person had two ids"). Their next sign-in does not take it off the list. Finish it too, and let them grant again: a later deactivation does not reach it.
   - It can be an agent's id (`/operate/agents/<login>` in the console opens it) that somebody gave as a sponsor. Give the agents in `agent_ids` a person instead.
   - Only if several weeks, the audit trail and these people do not explain the id, treat it as somebody who left. A colleague on long leave can grant again.
3. Finish an id that belongs to somebody who left. First check that they have not come back under another user: what a present colleague holds stays. The worker knows them only by their `externalId`; you may know more. Then, for each id in the row:
   - `delegation_ids`: open `/govern/delegations/<id>` in the console and revoke it.
   - `agent_ids`: give the agent a new sponsor from the directory (`PATCH /v1/agents/{id}`). For a `left` or `pending` row only an admin can. Delegations to this agent still name the old sponsor, and a call of a high-risk or irreversible tool under them is refused until they are granted again.
   - Approvals: nothing to do. Each ends 24 hours after it was asked for. To stop one earlier, reject it in `/operate/approvals` while it is pending (its requester is the `login`); an approved one cannot be rejected.
   - End a session as in section 7, step 1, under "Act by hand".

   If you read the id from Valkey for the `<issuer>` of section 7, and the user is inactive here, you can instead do section 7's steps 2 and 3 with that login subject. That needs the two workflows, and the provider must block the person.
4. Run the query again: what you finished is gone from it, approvals within a day. Write down the `login`, the decision and the date.

**What this list cannot show:**

- **A sign-in recorded since the upgrade** that no deactivation covered. That is section 7's list, with its own limits ("What a later deactivation does not reach"). You need both.
- **A user who is still active here although they left**: section 6, steps 1 and 2.
- **A sign-in that now belongs to an active user who is somebody else**: under a colleague's login name, or after the entry was given to another person. Section 7 lists it only if a cascade left it alone; here it can be a `back` row. Finish what somebody holds before you give their entry away.
- **An id that holds nothing.** It can still have a session, for at most 24 hours after its last sign-in.
- **Open change requests.** They end after at most 72 hours. "A person had two ids" has a query for them.
- **Delegations that an agent passed on, and approvals that an agent or a service asked for.** They are not a person's. Revoking the delegation at the top of a chain ends those below it.

### 9. Keep what a colleague holds before the workflows run

The first run of the two workflows settles every deactivation that waited. It can take something from a person who works with you: somebody who came back, or a colleague whose sign-in a deactivation covered by mistake. Do this section before you switch them on, for every tenant that uses SCIM.

1. List the sign-ins that wait, as the database owner or as the application role:

   <!-- query: waiting-sign-ins -->
   ```sql
   BEGIN; SET LOCAL app.tenant_id = '<tenant>';
   WITH waiting AS ( -- the sign-ins that a cascade still has to settle
     SELECT c.id, o.user_name, x.login, EXISTS (SELECT 1 FROM unnest(c.steps_done) AS e
       WHERE e LIKE 'left:%' AND strpos(e, x.login::text) > 0) AS left_alone
     FROM principal_deprovision_cascades c
     JOIN principals o ON o.tenant_id = c.tenant_id AND o.id = c.scim_principal_id AND NOT o.active
     CROSS JOIN LATERAL unnest(coalesce(c.login_principal_ids, array_remove(ARRAY[c.login_principal_id], NULL))) AS x(login)
     WHERE c.tenant_id = '<tenant>' AND c.state = 'pending'
   )
   SELECT CASE WHEN w.left_alone OR coalesce(bool_or(l.protocol = 'oidc' AND n.kind = 'user' AND n.active AND n.external_id = l.subject)
         OVER (PARTITION BY w.id, w.login), false) THEN 'keeps' WHEN l.subject IS NULL THEN 'no sign-in' ELSE 'ends' END AS worker,
     w.user_name AS deactivated_user, w.login, l.subject, n.user_name AS signs_in_as, n.id AS user_id, n.external_id, n.active
   FROM waiting w
   LEFT JOIN login_principals l ON l.tenant_id = '<tenant>' AND l.principal_id = w.login
   LEFT JOIN principals n ON n.tenant_id = l.tenant_id AND n.id = l.directory_id
   ORDER BY n.active DESC NULLS LAST, 1, 2, w.login;
   ROLLBACK;
   ```

   `worker` is what the worker will do with what the sign-in holds: `keeps` or `ends`. At `no sign-in` it ends it too: nobody has signed in under it since the upgrade. For somebody who left, that is right.

   **A name in `signs_in_as` does not prove that the person works here:** somebody who left can sign in under it. Go on only for a sign-in that you can explain. The worker takes your word for it, and somebody who left would keep everything.

   Look at the `keeps` rows too: if `signs_in_as` is not the person who uses this sign-in, or that person has left, that user has a wrong `externalId` or should be inactive. Correct it first, here and in the provider; otherwise somebody who left keeps everything.

   For a person who works with you, every row of theirs must say `keeps`. At `no sign-in`, or where `signs_in_as` is not their own active user, first let them sign in, and run the query again. Then one of these points fits each row that does not say `keeps`:

   - **Still `no sign-in`:** they sign in under another id now, and what this one holds cannot be kept. Let them be granted it again.
   - **`signs_in_as` is a deactivated user, and `external_id` is the `subject`:** that user has this person's subject as `externalId`, and the person is refused. Send the `PUT` of section 6, step 5, for the deactivated user, with their right `externalId` and **`"active":false`**. Correct it in the provider too: otherwise its next sync would end what you kept. Then let the person sign in, and run the query again.
   - **`signs_in_as` is a deactivated user, and `external_id` is not the `subject`:** both users have the same `userName`, and the person is refused. Give the deactivated one another `userName`, by the `PUT` of section 6, step 5, with their `external_id` as it is and **`"active":false`**, and in the provider. Then let the person sign in again, and run the query again. If the row still does not change, check that this person has an active user with the name they sign in with. If not, provision them, or correct the name, and let them sign in again. If they have one, this sign-in cannot be kept: let them be granted again what it holds.
   - **`signs_in_as` is somebody else, or empty:** two users probably share the name: give one of them another `userName` in the provider, and let the person sign in again. Then run the query again. If the row still does not change, check that this person has an active user with the name they sign in with. If not, provision them, or correct the name, and let them sign in again. If they have one, this sign-in cannot be kept: let them be granted again what it holds.
   - **`signs_in_as` is their own active user:** if your provider can send the login subject as `externalId` (section 3), change it there, wait for the sync, and run the query again. If it cannot, as with Microsoft Entra ID, do steps 2 to 10 for them.

   **This list has sign-ins only.** Agents whose sponsor is the deactivated user itself are suspended in any case, also at `keeps`. Section 8, step 1, lists them as `pending` under that user's `user_name` (`agent_ids`). If that person works with you, an admin first gives these agents the person's own active user as sponsor (`PATCH /v1/agents/{id}`). An agent that is suspended already is active again once an admin does the same before its grace period ends (168 hours by default); for such an agent the console offers it too.

   If, in every tenant, nobody who works with you is left at `ends` or `no sign-in`, apart from what cannot be kept, switch the workflows on ("Deprovision semantics"). You are done.
2. Prepare the switch-on: do steps 1 to 3 of [Turn the Temporal worker on](../operator/worker-governance-workflows.md#turn-the-temporal-worker-on), so that only its step 4, the upgrade, is left.
3. Pause the provider's sync. **While it is paused nobody is deactivated here.** If somebody leaves meanwhile, send the `DELETE` of section 6, step 3, yourself.
4. Run the query once more and save its answer. Step 8 needs the `external_id` that step 5 replaces.
5. Send the `PUT` of section 6, step 5, for the person's `user_id`, with the `subject` as `externalId`, `signs_in_as` as `userName`, and `"active":true`. After `200` go on. `409` means that another user has this subject. With the tenant set as in step 1, `SELECT id, external_id, user_name, active FROM principals WHERE tenant_id = '<tenant>' AND kind = 'user' AND external_id = '<subject>'` shows who:
   - **An active user:** the sign-in is that user's. Change nothing, and leave this person out.
   - **An inactive user:** correct that user as in step 1, here with **`"active":false`** and in the provider. Then repeat this step.
6. Run the query. **Do not go on before it says `keeps`.** If it does not, the sign-in cannot be kept (a SAML sign-in, for example): do step 8 for this person, and let them be granted it again.
7. Switch the workflows on, and repeat the `DELETE` of one deactivated user in each tenant (section 6, step 3), which starts the tenant's sweep. Wait until the query no longer lists the person's sign-in. If it still does after an hour, see [Stale cascades](../operator/worker-governance-workflows.md#stale-cascades).
8. Send the `PUT` of step 5 again, with the `external_id` that you saved and `"active":true`. The `GET` of section 6, step 3, must show it. Leave out anybody who was deactivated meanwhile: `"active":true` would let them in again. For them send the same `PUT` with `"active":false`.
9. Resume the sync. **Only after step 8:** otherwise the provider can create a second user for the person, and a later deactivation would not reach them.
10. Do section 6, steps 1 to 4, for everybody who was deactivated in the provider meanwhile.

With several people or tenants, do steps 1 to 6 for all of them before step 7, and steps 8 to 10 for all of them after it. If you have to stop before step 7, do steps 8 to 10 at once.

A user has one `externalId`, so of two sign-ins with different subjects you can keep only one. While a sign-in that you kept this way holds something, section 7 lists it as `decide`: leave it there while the person works with you. So write down its `login`, the person and the date. When the person leaves one day, their deactivation leaves it to you: finish it with section 7.

## Verification

- `control_api_scim_operations_total{kind,result}` counts each step that succeeded and each request that did not:
  - `kind` is `deprovision` for a `DELETE` and for a body that says `active: false`, else `sync`. A body that is refused with `400` always counts as `sync`, because nobody can say what it meant.
  - `replay` is a deprovision of a user who is already inactive and has no login that is not covered yet: nothing new is written, and the cascade is started again.
  - `result` is `ok`, `replay`, `invalid` (`400` or `404`), `conflict` (`409`) or `unavailable` (`503`). A `401` is not counted, nor a `GET` that finds nothing.
  - **`kind="deprovision"` with `invalid`, `conflict` or `unavailable` is a deactivation that was not completed, and `kind="sync"` with `invalid` may be one.** Look for the request in the provider's log, and use section 6 if the provider does not repeat it.
- `control_api_scim_sessions_revoked_total` counts the sessions that SCIM ended, by a deprovision or by a change of names, also when the request then failed.
- `control_api_scim_deprovision_logins_total{result}` counts the logins of deactivated users: `covered` (a cascade settles them) and `unclear` (left to you: section 7). `none` counts users who were deactivated without either. An attempt that was interrupted after its record can count its unclear logins twice. A repeated deactivation counts only a login that is covered now for the first time.
- `control_api_deprovision_cascade_starts_total{result}` counts cascade starts after a deprovision: `started` (per workflow started), `not_entitled` (agp.identity is off for the tenant; the sweep runs it), `start_failed`, and `schedule_failed` (with a pending cascade, the deprovision answered `503`).
- `control_api_login_records_total{result}` counts sign-ins recorded and refused (see "Sign-in records").
- WARN `identity.deprovision_unrecorded`: a deprovision was answered `503`, because it could not be recorded (`op=record`) or the logins covered before could not be read (`op=covered`). The `cause` is one of those under "Sign-in records"; `schema` means that `governance/56` has not run.
- `control_api_scim_login_refusals_total{result}` counts refused, `audit_failed` and `unavailable` gate outcomes.
- The audit trail holds:
  - one `identity.principal.deprovisioned` row per deprovision, with `principal_sha256`, `envelope_sha256`, `revoked_sessions`, and for a user the numbers `logins` and `logins_unclear`;
  - one `identity.principal.logins_deprovisioned` row, with the same fields, for each time that further logins of an inactive user were covered;
  - one `identity.principal.sessions_ended` row for each change of names that ended sessions, with `principal_sha256` and `revoked_sessions`;
  - one `identity.session.refused` row per refused session.

## Sponsors and approvals

A sign-in acts under an id of its own, and an agent's sponsor is usually stored under the directory id of the same person. A high-consequence call needs two approvers, and neither may be the agent's sponsor. So each approval and co-approval looks the approver up in `principals`, in the approver's tenant, and records what it finds with the approval (`hitl_approval_approvers`). The control API and the Tool Gateway both count from that record.

**Who is refused**

- The lookup uses the `externalId` (it must equal the login subject), and also the user name: the subject itself or the login name of the session must equal the `userName`. Letter case and outer spaces do not matter. An inactive user is found too.
- An approver who is the sponsor under any of these ids is refused: `403`, details `reason=approver_is_sponsor`. The request stays pending, so another person can decide it.
- If the sponsor is a user of the directory and the approver is not found in it, the platform cannot tell them apart. The approver is refused: `403`, details `reason=approver_unknown`. Let another person approve, or add the approver to the directory with an `externalId` equal to their login subject. If their login name changed, they sign out and in again, because a session keeps the name from its sign-in. A login name that more than 16 users share counts as not found.
- If the sponsor is not a user of the directory (no directory, or the agent names a login id), only the id of the sign-in is compared, and nobody is refused for not being found.
- A call that is not high-consequence needs one approver, and that may be the sponsor.
- **This holds even while the Tool Gateway's two-approver rule is off**, which is the chart's default (`agp.autonomy.l4.enabled: false`). The control API does not know that setting, and a tool version that nobody declared counts as high-consequence. One approver who is not the sponsor is then enough for the gateway, but the console offers Approve only after another person's co-approval. If you have only one approver besides the sponsor, that person approves through the API (`POST /v1/approvals/{id}/approve`), whether or not they co-approved. To let the sponsor approve too, declare the tool version not high-consequence: an admin or operator files a `policy_change` change request with the target `tool_high_consequence` (`POST /v1/change-requests`; the console has no form for it), and another person with the role `change-approver` approves it. An admin or operator cannot approve it.
- If the control API cannot read whether the call is high-consequence, it answers a refused approver with `503` and writes nothing. They try again.

**A request that nobody can complete.** With the two-approver rule on, a high-consequence call needs two people who are not the sponsor and, when the sponsor is in the directory, are in it too. The console asks for the same two while the rule is off. With fewer the request stays pending until it expires (24 hours by default). Add an approver, or give the agent a sponsor who does not approve its calls (`PATCH /v1/agents/{id}`; the console changes a sponsor only while the agent is suspended for want of one). Both help a request that is still pending. If it expired, request the call again.

**Approvals given before migration governance `0055`**, or by an older control-api replica during the upgrade, have no record. While the agent's sponsor is a user of the directory they do not count. An approved call that has not run yet is refused at the gateway and must be requested again. A pending call asks for one more co-approval. The console offers the earlier co-approver nothing more, so there a third person must decide it. With two people only, the earlier co-approver approves through the API (`POST /v1/approvals/{id}/approve`), or you request the call again.

**What this does not see**

- A person with two directory accounts is two people here, unless the sign-in matches both. Do not name the everyday account as sponsor when the same person approves with an admin account.
- The login name is the provider's `preferred_username`, or the `email` when that is missing. The platform does not check that the email is verified, and it uses the name from the sign-in, not from the moment of the approval.
- Who holds the SCIM token decides who is who: a SCIM client can change an `externalId` and a `userName`.
- An agent that names a login id as sponsor, and a person who got a new login id since (the session store was lost, or 365 days passed, before `0036_login_principals`): the two are not matched. Choose sponsors from the directory.

So set the `externalId` to the login subject wherever the provider allows it. Where it does not (Microsoft Entra ID gives each application its own subject), approvers are recognised by login name:

- people must not be able to change their own login name or email at the provider;
- do not give a user name to another person while the first may still be signed in, or while an agent still names the first as its sponsor: the new person is then refused as that sponsor. Two people whose entries have the same user name count as one approver.

This lists the approvals that were matched by name. Run it as the database owner or as the application role:

<!-- query: matched-by-name -->
```sql
BEGIN;
SET LOCAL app.tenant_id = '<tenant>';
SELECT h.id AS approval, h.capability, w.step, w.approver_principal_id AS approver, p.user_name AS matched, w.recorded_at
  FROM hitl_approval_approvers w
  JOIN hitl_approval_requests h ON h.id = w.approval_id AND h.tenant_id = w.tenant_id
  JOIN principals p ON p.id = ANY (w.directory_ids) AND p.tenant_id = w.tenant_id
 WHERE w.tenant_id = current_setting('app.tenant_id')::uuid AND w.matched_by = 'user_name'
 ORDER BY w.recorded_at, h.id, w.step, p.user_name;
ROLLBACK;
```

**Check calls approved before the upgrade.** Until this release a sponsor from the directory could be counted. This lists every co-approved call that may have run, one row per approver. Run it once for each tenant, as the database owner or as the application role. The first number is the control: if it is 0 although you use approvals, the tenant id is wrong or missing, and an empty list proves nothing.

<!-- query: approved-by-sponsor -->
```sql
BEGIN;
SET LOCAL app.tenant_id = '<tenant>';
SELECT count(*) AS control FROM hitl_approval_requests WHERE tenant_id = current_setting('app.tenant_id')::uuid;
WITH given AS (
  SELECT tenant_id, id AS approval_id, decider_principal_id AS approver, decided_at, 'approved' AS action
    FROM hitl_approval_requests WHERE state = 'approved'
  UNION ALL
  SELECT tenant_id, approval_id, approver_principal_id, decided_at, 'co-approved' FROM hitl_approval_co_approvals)
SELECT h.id AS approval, h.capability, h.tool_version, h.resume_state, a.name AS agent, p.user_name AS sponsor,
       g.action, g.approver, g.decided_at
  FROM given g
  JOIN hitl_approval_requests h ON h.id = g.approval_id AND h.tenant_id = g.tenant_id
  JOIN agent_runs r ON r.id = h.agent_run_id AND r.tenant_id = h.tenant_id
  JOIN agent_versions v ON v.id = r.agent_version_id AND v.tenant_id = r.tenant_id
  JOIN agents a ON a.id = v.agent_id AND a.tenant_id = v.tenant_id
  JOIN principals p ON p.id = a.sponsor_principal_id AND p.tenant_id = a.tenant_id AND p.kind = 'user'
 WHERE h.tenant_id = current_setting('app.tenant_id')::uuid AND h.token_state <> 'none'
   AND EXISTS (SELECT 1 FROM hitl_approval_co_approvals c WHERE c.approval_id = h.id AND c.tenant_id = h.tenant_id)
 ORDER BY h.id, g.decided_at;
ROLLBACK;
```

`resume_state` is the outcome the platform recorded: `resumed` means that the call ran; `failed` and `waiting` mean that it may have run, so check the tool's own log. A call is affected when the sponsor's sign-in id is in its `approver` column and fewer than two other people are.

**Logs**, all without ids of people:

- `hitl.approver_refused` (control API): an approver refused as above, with `reason` and `request_id`.
- `hitl.approver_read_failed` (control API): an approval answered `503`, with `request_id` and the `step` that could not be read or written: `directory`, `owners`, `approvers`, `consequence` or `record`.
- `hitl.two_approver_absent` (Tool Gateway): the lookup refused a call. `reason` is `not_enough_approvers`, `no_owner`, `timeout` or `read_failed`; the last two have a `step`. The lookup has 500 milliseconds and a call is resumed once, so after a `timeout` the call must be requested and approved again.

## Names of people

- **What is stored.** The first real name the provider sends: `displayName`, else `name.formatted`, else `name.givenName` and `name.familyName`. In a `PATCH`, only `displayName` counts. A request without a name, or one that removes it, keeps the stored name.
- **What is not a name.** A value that holds an `@`, equals the old or the new `userName`, is longer than 256 bytes, has no letter, or holds a character that does not print or cannot be seen. It is left out and the request still succeeds. The joiners U+200C and U+200D between letters are allowed. A name with a variation selector (some Japanese names) is left out: send it without one.
- **An entry that passes to another person.** When one request changes both the `externalId` and the `userName`, and brings no name, the stored name is removed. When it changes only one of them, the name stays: so when an entry goes to somebody else, change both in one request, or send the new name.
- **Where it shows.** The people list and a person's page show the name of a directory entry. A change request shows the names of the people who asked for it and decided it. A person without a stored name appears by user name where the reader may see it, else by id or as "No name given".
- **Who reads it.** The people list: the roles `admin`, `operator`, `agent-owner` and `auditor`. Change requests: these, `change-approver` and `security-lead`. Each of them only in their own tenant. Names are not written to logs, the audit trail or events.
- **A name proves nothing.** It is the text the provider sends. Two people can have the same name, and many providers let people edit their own, for example to `Ruth Placeholder (approved)`. Before you decide a request, read the id beside the name. A SCIM change of a name writes no audit row: records and decisions keep the id, which never changes.
- **When a person who signs in has a name.** Only when their entry's `externalId` is the OIDC `sub` of the sign-in. A user name does not give one: it can pass to another person, and that person's requests would then carry the wrong name. So people of a provider that sends another `externalId` appear without a name on change requests. Microsoft Entra ID is one when it gives each application its own `sub`. People who sign in with SAML have no name there either.
- **Requests from before the upgrade** show the name once the person has signed in again.
- **Two requests at once.** A request that read the person before another one stored a new name answers `503` and stores nothing. The provider must send it again.

### After the upgrade: remove stored logins, then sync

Earlier releases stored the user name as the display name. Do both steps once, after every upgrade from a release before `0036_login_principals`, when every control-api replica runs the new release (an older one that still runs answers `200`, but stores the user name instead of the name, or leaves the name out).

SCIM writes wait while `0036_login_principals` runs, in a large directory long enough for the provider to give up. Pause the provider's sync during the upgrade, or repeat it after: step 2 is such a sync. A sync may not send deactivated people again: for everyone who was deactivated in the provider meanwhile, do section 6, steps 1 to 4.

1. For each tenant, as the database owner or as the application role, count the stored names that are only a login, and remove them. The migration removes them only if its role bypasses row-level security, and the migrate job does not say whether it did. If `people` is 0 although the tenant has people, the tenant id is wrong and nothing was changed. If `logins` is 0, there was nothing left to remove:

   ```sql
   BEGIN; SET LOCAL app.tenant_id = '<tenant>';
   SELECT count(*) AS people, count(*) FILTER (WHERE display_name <> ''
     AND (strpos(display_name, '@') > 0 OR lower(btrim(display_name)) = lower(btrim(user_name)) OR btrim(display_name) !~ '\s')) AS logins
   FROM principals WHERE tenant_id = '<tenant>' AND kind = 'user';
   UPDATE principals SET display_name = '' WHERE tenant_id = '<tenant>' AND kind = 'user' AND display_name <> ''
     AND (strpos(display_name, '@') > 0 OR lower(btrim(display_name)) = lower(btrim(user_name)) OR btrim(display_name) !~ '\s');
   COMMIT;
   ```

   This also removes real names of one word. Step 2 brings them back, so do not run it later without a sync.
2. Run a full sync from the identity provider. It fills in the names: one write for each person the first time, none when the same name comes again, and it ends no session. Repeat the sync if `control_api_scim_operations_total{kind="sync",result="unavailable"}` rose meanwhile.

## Sign-in records

`login_principals` keeps, for each tenant, issuer and subject (the OIDC `sub` or the SAML `NameID`), the id that the person acts under. It is written at the first sign-in, with or without SCIM. One person must have one id, or they could approve their own requests.

### Signals

- `control_api_login_records_total{result}` counts sign-ins: `ok` (the id was recorded), `failed` (refused: nobody signed in) and `differs` (recorded, see below). If the session store fails right after the record, the sign-in is still answered `503` and counts as `ok`.
- WARN `identity.login_record_unavailable`: the table could not be written (`op=write`: a sign-in was answered `503`) or read (`op=read`: a deprovision or an admin session route was answered `503`; `op=entry`: a deprovision was). Each has 2 seconds. If sign-ins hang without this line, control-api has lost the connection to the database: check the database host and the network. The `cause` says what to do:

  | `cause` | What to do |
  |---|---|
  | `schema` | The database is older than control-api: `0036_login_principals` has not run. Every sign-in fails until you run `/migrate up` |
  | `privilege` | The application role has lost its grants on the table. Restore them as the migration states them |
  | `read_only` | control-api is connected to a standby, which takes no writes. Point it at the primary |
  | `timeout` | The database is slow or a lock is held. Look at its load and its long transactions |
  | `unavailable` | The database is down or refuses connections. A single line can also be a person who closed the page |

- WARN `identity.login_identity_refused`: the provider sent an issuer or a subject over 1,024 bytes, or one that is not text. This person is answered `401` until the provider sends another.
- WARN `sod.change_review_unreadable` with `table=principals,login_principals`: change requests are answered `503` because their names could not be read. Check both tables.

A person whose sign-in was answered `503` must start again from the sign-in page. Reloading the page gives `401`.

### A person had two ids: `identity.login_principal_differs`

The session store held another id for a person than the database, and the database's was used. The line carries no id. It can follow a rollback and a second upgrade. It also appears at every change of tenant where one issuer serves several tenants, because the session store's key has no tenant; there it needs no action.

Otherwise the person may have open requests under the other id, and could now approve them. List the open requests of the tenant whose maker is not a recorded sign-in, as the database owner or as the application role:

```sql
BEGIN; SET LOCAL app.tenant_id = '<tenant>';
SELECT 'change request' AS what, r.id, r.maker_principal_id AS asked_by, r.expires_at FROM sod_change_requests r
WHERE r.tenant_id = '<tenant>' AND r.state = 'pending' AND r.expires_at > now()
  AND NOT EXISTS (SELECT 1 FROM login_principals l WHERE l.tenant_id = r.tenant_id AND l.principal_id = r.maker_principal_id)
UNION ALL
SELECT 'approval', h.id, h.requester_principal_id, h.expires_at FROM hitl_approval_requests h
WHERE h.tenant_id = '<tenant>' AND h.state = 'pending' AND h.expires_at > now() AND coalesce(h.requester_principal_type, 'user') = 'user'
  AND NOT EXISTS (SELECT 1 FROM login_principals l WHERE l.tenant_id = h.tenant_id AND l.principal_id = h.requester_principal_id)
ORDER BY 4;
ROLLBACK;
```

Reject each of them and let the person ask again. The list also holds requests of people who have not signed in since the upgrade; nothing in the database tells the two apart, so treat them alike. Requests end by themselves after at most 72 hours.

A session that the person still has under the other id goes on until its limit, at most 24 hours after its sign-in. The admin session routes do not reach it: they look only for the recorded id. To end it at once, end everyone's sessions ([Identity provider](../operator/identity-provider.md), section 7).

Also review what the other id granted or sponsors; a later deactivation does not reach it.

### Before you change the issuer, or when Valkey loses its data

Decide or reject the open requests first. In both cases a person can get a second id and approve what they asked for under the first:

- **A new issuer address gives everybody a new id**, and names appear again only when the `externalId` values are the new provider's subjects.
- **A subject must mean one person at both issuers.** A deactivation takes a sign-in at the old issuer for a user's own when it belonged to that user and its subject is their `externalId`. If the two providers give the same subjects to different people (both count from 1, for example), first bring every user's `externalId` to the new provider's subject, and do not hand a user on to somebody else.
- **Until a person has signed in after the upgrade, only Valkey holds their id.** So keep Valkey's data during the upgrade.
- **An older control-api replica reads only Valkey.** If Valkey loses its data during the rollout, it gives recorded people a new id too. A new replica corrects this at the person's next sign-in and logs `identity.login_principal_differs`.

### The provider gave a subject to another person

The new person then acts under the first person's id, for good: they see and hold what belongs to that id, and have the first person's name until SCIM changes the entry. Subjects must never be reused. If it has happened, give the new person an id of their own:

1. Block the new person in the provider, and decide or reject the open requests of the id.
2. As the database owner (the application role may not delete), remove the record. The answer must be `DELETE 1`:

   ```sql
   BEGIN; SET LOCAL app.tenant_id = '<tenant>';
   DELETE FROM login_principals WHERE tenant_id = '<tenant>' AND issuer = '<issuer>' AND subject = '<subject>';
   COMMIT;
   ```

3. Delete the key `session:opaque:principal:<sha256>` of the same issuer and subject from Valkey, and the id's sessions ([Identity provider](../operator/identity-provider.md), section 8, step 3, shows both). Do steps 2 and 3 together: either one alone brings the old id back.
4. Revoke what the id holds and the new person must not have (delegations, sponsorships), then unblock the person.

### Size and removal

The table has one row for each person, tenant and issuer. Rows stay when a person leaves, on purpose: without the row, the person would come back under another id. Only the database owner can delete one, for the case above or when a tenant is purged, and only when the id has no open request. Older change requests then show that id without a name.

## Rollback

- Rolling control-api back to a release before `0036_login_principals`: the table stays and does no harm, and the older release finds each person's id in Valkey, where every sign-in renews it. If Valkey loses its data while the older release runs, people who sign in get a new id, and could then approve their own open requests. So decide or reject open requests first, before you upgrade again.
- Unset `CONTROL_API_SCIM`, or set `scim.entitlement` back to `off`. Every SCIM route answers `503` again and the login gate stops.
- Rolling control-api back to a release before API tokens:
  - API tokens stop authenticating, because the older release reads only the token directory.
  - So first switch the identity provider to a directory token (section 1, "Through the token Secret").
  - An install with `scim.tokenSecretName: ""` has no directory yet. Before rolling back, it must:
    1. create the Secret;
    2. add a directory token to it;
    3. set `scim.tokenSecretName`;
    4. switch the identity provider to that token.
- The `scim_tokens` table stays and does no harm. Its down migration runs only on an empty local or CI database.
- Rows in `principals` stay. Disabled principals are not re-enabled by a rollback.
- The migration runner refuses a down migration that would drop rows, so `0016_principals` is not rolled back while it holds data.
