# Identity provider and licence at install

**Run by:** the platform operator who installs or upgrades the `platform` chart, with admin access to the
organisation's identity provider (IdP) and to the release's namespace.

People sign in to the console through your OpenID Connect (OIDC) identity provider. There is no local password and no
setup wizard: the IdP, the first admin group, the install's tenant and the enterprise licence are install
configuration, set as Helm values and Kubernetes Secrets and applied with `helm install` or `helm upgrade`. Everything
else (role mappings, SCIM tokens, policies) is configured later in the console by an admin.

## 1. Before you start

- **The tenant.** The install creates its one tenant at first start, and every sign-in from your IdP belongs to it.
  There is nothing to configure in the IdP for it. `helm install` prints the tenant's id (the `Tenant:` line). Copy
  that id into `tenant.id` (pin it), so that a later change of the release name, the namespace or the IdP application
  keeps the same tenant. Register agents and SCIM tokens under that id.
- **The admin group.** Pick one IdP group whose members become admins at their first sign-in, for example
  `agent-guard-admins`. Put yourself in it. This is the bootstrap admin group; it is always admin and cannot be
  mapped to another role or removed in the console. Choose it with care:
  - a group whose membership only your IdP admins change: no self-service join, and no dynamic group built on
    attributes users can edit. In Entra ID, a security group named by its object id, never a public Microsoft 365
    group;
  - a name unique across every group source the `groups` claim carries (groups imported from Active Directory or other
    applications can share names; an Entra ID `sAMAccountName` can repeat across domains). Never use a default or
    everyone group (Okta's Everyone, a Keycloak default group, an Entra ID all-users dynamic group): every user would be
    admin;
  - Keep it small. Its members are admin at every sign-in, and only IdP membership or `helm upgrade` removes that.
- **Who may sign in.** Anyone your IdP authenticates for this application gets a session (with no role until a role
  mapping or the bootstrap admin group grants one). Restrict the application to your organisation's people in the IdP:
  Entra ID **Assignment required** on the enterprise application and an app registered for **Accounts in this
  organizational directory only**; Okta app assignment to your organisation's groups; Google Workspace user type
  **Internal**; Keycloak with a dedicated realm, or client access restricted in the authentication flow
  (self-registration off alone is not enough).
- **The public origin.** The console's https origin, for example `https://agent-guard.example.com`. With
  `ingress.enabled` the chart uses `https://<ingress.host>`.

### Build the images

No container images are published, and the image values in the chart are placeholders that cannot be pulled. Build the
images from the release tag you install, and push them to a registry that your cluster can pull from. From the repository
root, with Docker:

```sh
REGISTRY=registry.example.com/agent-guard   # your registry
TAG=$(git describe --tags --abbrev=0)       # the release tag you checked out
PLATFORM=linux/amd64                        # the platform of your cluster's nodes
docker buildx build --platform "$PLATFORM" --push --tag "$REGISTRY/control-api:$TAG" .
docker buildx build --platform "$PLATFORM" --push --tag "$REGISTRY/console:$TAG" console
docker buildx build --platform "$PLATFORM" --push --tag "$REGISTRY/ui:$TAG" ui
docker buildx imagetools inspect "$REGISTRY/console:$TAG"   # prints the digest; repeat for each image
```

Set each value to `<registry>/<name>@sha256:<digest>`. The chart refuses a tag without a digest.

| Value | Dockerfile | Needed |
|---|---|---|
| `controlApi.image` | `Dockerfile` | always |
| `console.image` | `console/Dockerfile` | while `console.enabled` is `true`, the default |
| `ui.image` | `ui/Dockerfile` | always, also with the console on |
| `agp.tools.gateway.image` | `deploy/images/tool-gw.Dockerfile` | with the Tool Gateway |
| `temporal.worker.image` | `deploy/images/worker-temporal.Dockerfile` | with the Temporal worker |
| `migrations.image` | `deploy/local/Dockerfile.migrate` | with `migrations.enabled`; written for the local stack |

For the last three, add `--file <Dockerfile>` and build from the repository root (`.`). The topology `airgap` runs neither
the console nor the demo UI.

With `migrations.enabled: false`, the default, you still need the `/migrate` program for section 9, and the migrate image
holds it. The image starts `/migrate up`, so run any other command, such as `version`, with `--entrypoint /migrate`. It holds
no CA certificates: for a database connection with `sslmode=verify-full`, mount a CA file and name it in `sslrootcert`.

## 2. Register the application in the IdP

Create one confidential OIDC web application (authorization code flow with PKCE) with:

| Setting | Value |
|---|---|
| Redirect URI | `https://<your origin>/auth/callback` |
| Sign-out (post-logout) URL | `https://<your origin>/` |
| Scope requested | `openid profile email`, plus any `idp.extraScopes`; the claims below must be in the ID token itself, not only in userinfo |
| ID token claim `groups` | the user's group names, matched exactly (case and spaces count) |
| ID token claim `sub` | stable, and never given to another person, also after somebody has left: it decides who a person is ([what to do if it happened](../runbooks/scim-provisioning.md#the-provider-gave-a-subject-to-another-person)) |
| ID token claim for the display name | `name`, else `preferred_username` |
| ID token claim for the login name | `preferred_username`, else `email` (SCIM matches people by it) |
| Signing algorithm | RS256, RS384, RS512, ES256 or ES384 (never HS256 or none) |

Send no `tenant_id` claim. One that arrives must equal the install's tenant id, or the sign-in is refused (control-api
logs `identity.login_tenant_refused` with reason `tenant_claim`).

**Extra scopes** (`idp.extraScopes`, for example `groups` where the IdP adds the groups claim only for that scope):
list only scopes that add ID-token claims. A claim that grants a role or names a tenant must come from a mapper that is
always in the ID token, or from a scope listed in `idp.extraScopes`; never from an Optional scope the install does not
request (a visitor can add one to the sign-in request). After changing `idp.extraScopes`, sign in with a test user and
check the role it gets before you close the change. Do not list `offline_access`: refresh tokens are not used. Never
put anything sensitive in a scope name: the list is sent to every visitor's browser.

`helm install` prints the redirect URI, the sign-out URL, the scope, the claims and the tenant for your values after it
finishes.

### Microsoft Entra ID

- Register the application for **Accounts in this organizational directory only**.
- Add the groups claim under **Token configuration > Add groups claim**, for the ID token. Choose **Groups assigned
  to the application** so a user in many groups does not hit the overage limit: above 200 groups Entra ID omits the
  claim and sends a pointer to Microsoft Graph instead, which this product does not follow, so such a user signs in
  with no groups. That choice emits only assigned groups: assign the bootstrap admin group and every mapped group to the
  enterprise application, or their members sign in with no groups.
- Entra ID sends group **object ids** (GUIDs), not names. Use the object id as `idp.bootstrapAdminGroup` and in the
  role mapping; do not switch to `sAMAccountName`, which can repeat across domains.
- Under **API permissions**, add `profile` and `email` (Microsoft Graph, delegated) and **grant admin consent** for
  them. Where user consent is restricted, every sign-in otherwise stops at "admin approval required".
- Set **Assignment required** on the enterprise application (section 1).
- Entra ID gives each application its own `sub` for a person, which its SCIM client may be unable to send as
  `externalId`. Then approvers see people without a name on change requests, and approvals are matched by login name
  ([Names of people](../runbooks/scim-provisioning.md#names-of-people)).
  - **Each deactivation then leaves the person's sign-ins for you to decide**: nothing ties them to the person for
    certain, so their delegations, approvals and agents stay in force until you
    [finish it](../runbooks/scim-provisioning.md#7-finish-a-deactivation-that-left-sign-ins-to-you). An alert tells you.
  - A session that began under a new name, before SCIM brought that name, can last up to 24 hours after the
    deactivation. So block the person in Entra ID too.

### Okta

- In the application's **Sign On > OpenID Connect ID Token**, set a **Groups claim filter** and name the claim
  `groups`. Without a filter Okta sends no groups. Use **Matches regex** with the exact names you use, for example
  `^(agent-guard-admins|agent-guard-auditors)$`; use "Starts with" a prefix only when no group imported from Active
  Directory or another application shares it.
- With a custom authorization server, add the groups claim there with **Include in: ID Token, Always**, not only for a
  scope.
- With a custom authorization server whose access-policy rule lists the allowed scopes, allow `profile` and `email` in
  that rule; otherwise every sign-in fails with `invalid_scope`.
- Assign the application to your organisation's groups only (section 1).

### Google Workspace

- Google's OIDC ID token carries no group membership, and Google Workspace has no generic SCIM client. Use a broker
  (Keycloak, Okta, Entra ID or another OIDC provider federated to Google) that adds `groups`, and register the
  application in the broker. Configure the broker's Google connection with your hosted domain and no automatic account
  creation, so only your domain's existing users get through.
- Set the OAuth consent screen's user type to **Internal** (section 1).

### Keycloak

- Use a confidential client with **Standard flow** on, in a dedicated realm for your organisation's people (or restrict
  the client's access in the realm's authentication flow).
- Add a **Group Membership** mapper with claim name `groups`, **Full group path** on and **Add to ID token** on. With
  full paths a group is named from the root, for example `/agent-guard-admins`: use that full path in
  `idp.bootstrapAdminGroup` and in the role mapping. With full paths off, every group with the same name under any
  parent sends the same name; if you keep it off, use only top-level, uniquely named groups and no delegated subgroup
  admins.
- Put the `groups` mapper on the client or on a client scope assigned as **Default**. A user can request an
  **Optional** scope in the browser, so an Optional scope is no boundary.
- Turn self-registration off in the realm; self-registration off alone is not enough when the realm holds other
  people (section 1).

### Other OIDC providers

- The issuer must serve `<issuer>/.well-known/openid-configuration` over https, with its `issuer` equal to the
  configured issuer (a trailing slash aside), and every endpoint on the issuer's own origin.
- The ID token must carry `groups` (a list of strings).

## 3. Install values

Create the client secret without putting it on a command line. Never put the client secret on a command line (it
would land in your shell history and the process list):

```sh
read -rs CLIENT_SECRET   # paste the secret, then Enter; nothing is shown
printf '%s' "$CLIENT_SECRET" | kubectl -n <namespace> create secret generic oidc-client-secret --from-file=client-secret=/dev/stdin
unset CLIENT_SECRET
```

Create the role map Secret `control-api-role-map` (key `role-map.json`), which the chart requires. It maps IdP groups
to roles, for example `{"groups":{"agent-guard-auditors":"auditor"}}`, and must map at least one group:

```sh
kubectl -n <namespace> create secret generic control-api-role-map --from-file=role-map.json=./role-map.json
```

control-api seeds each tenant's first role mapping once from it; after that, admins change the mapping in the console.
Never map the bootstrap admin group in it: control-api refuses to start, at every start, with a role map that maps
that group.

Then set five values:

| Value | Meaning |
|---|---|
| `idp.protocol` | `oidc` |
| `idp.issuer` | the issuer URL exactly as the IdP's discovery document states it; an https URL |
| `idp.clientID` | the application's client id |
| `idp.secretName` | the Secret above; its key must be `client-secret` |
| `idp.bootstrapAdminGroup` | the bootstrap admin group, exactly as the `groups` claim spells it |

`idp.bootstrapAdminGroup` is required with OIDC: an install or upgrade that sets the IdP without it fails at render
with `idp.bootstrapAdminGroup required`. An issuer that is not https fails at render with `idp.issuer must be an https
URL outside topologies local and ci`.

Optional values:

| Value | Meaning |
|---|---|
| `tenant.id` | the install tenant's id, a lowercase UUIDv7; empty derives a fixed id from the release namespace and name and the IdP application (`idp.issuer`, `idp.clientID`). Pin it: copy the id `helm install` prints |
| `tenant.organizationName` | the organisation's name when the tenant is created |
| `idp.extraScopes` | scopes requested after `openid profile email` (section 2), at most 8 |

## 4. The discovery check

Before every `helm install` and `helm upgrade` with OIDC, a hook Job (`platform-oidc-discovery-check`) runs the
control-api image once. It fetches `<idp.issuer>/.well-known/openid-configuration` within 10 seconds and applies the
same discovery rules as sign-in. If it fails, Helm stops before anything else is created or changed. Its network
policy allows only DNS and the issuer's port (443 for an https issuer without a port); it confines the check only on an
upgrade, or under a default-deny policy your namespace already has, because the chart's own default-deny is created
after the hooks on a first install.

An issuer that is not https never reaches the check: outside the local and CI topologies the render stops with
`idp.issuer must be an https URL outside topologies local and ci`.

When the check fails, Helm stops with an error that names the Job and `BackoffLimitExceeded` or `DeadlineExceeded`.
Read the check's one line:

```sh
kubectl -n <namespace> logs job/platform-oidc-discovery-check
```

| Line | Fix |
|---|---|
| `... CONTROL_API_OIDC_ISSUER is not set` or `is not an http(s) URL ...` | set `idp.issuer` to the issuer's plain https URL (no user, query or fragment) |
| `unreachable: no discovery document within 10s` | DNS, egress or firewall from the cluster to the IdP; with egress only through an HTTP proxy, the check and sign-in fail: they need direct egress to the issuer's port |
| `unreachable: the discovery document could not be fetched` | the URL, TLS (an untrusted certificate: the image trusts the public CA roots only, and an IdP whose certificate is signed by a private CA is not supported yet), or a redirect to another origin |
| `malformed: ...` | the URL is not the issuer (a 404 or an HTML page), or the IdP publishes endpoints on another origin |
| `issuer mismatch: ...` | copy `idp.issuer` from the `issuer` field of the discovery document |
| `ok: the issuer's discovery document is valid` | nothing; the install continues |
| no line at all | the pod never ran: `kubectl -n <namespace> describe job/platform-oidc-discovery-check` and `kubectl -n <namespace> describe pod -l batch.kubernetes.io/job-name=platform-oidc-discovery-check` show an image pull, admission or quota, or scheduling problem; the pod must finish within 3 minutes |

The line never contains the IdP's own answer. The Job and its log stay until the next install or upgrade. The local
and CI topologies skip the check, because their test IdPs start with the release.

While the IdP is unreachable, every install and upgrade stops at the check. Re-run `helm upgrade` once it answers (the
Job is created again). Never use `--no-hooks` to get past it: that also skips the database migrations.

After a failed `helm install` the release is left failed: run `helm uninstall <release>` and install again, or use
`helm upgrade --install`.

## 5. First sign-in

1. Open `https://<your origin>/` and sign in as a member of the bootstrap admin group.
2. If sign-in fails, open `https://<your origin>/auth/setup-status`. It needs no sign-in and lists four checks,
   `issuer_discovery`, `groups_claim`, `bootstrap_group` and `scim_sync`, each `ok`, `failing` or `unknown` with what
   to do. It shows no URL, group, user or secret.
3. As admin, map the other IdP groups to roles in the console. A group that is not mapped grants no role: an unmapped
   group's members have a session with no role; every role-gated page and API refuses them.

When sign-in or start-up fails, control-api's log names the cause (`kubectl -n <namespace> logs deploy/control-api`):

| Log line | Fix |
|---|---|
| `identity.login_tenant_refused` with reason `tenant_claim` | remove the IdP's `tenant_id` claim, or make it the install's tenant id |
| `identity.oidc.callback_error` with `invalid_scope`, `consent_required` or `access_denied` | allow `profile` and `email` for the application in the IdP (section 2), or remove the scope you added to `idp.extraScopes` and run `helm upgrade` |
| start-up stops with `... already holds data of another tenant ...` (the new pods restart again and again while the old ones serve) | set `tenant.id` to the existing tenant's id and run `helm upgrade` again (section 9) |
| start-up stops with `(phase: ..., cause: unreachable)` | the database address or its network policy |
| start-up stops with `(phase: ..., cause: timeout)` | another pod holds the start-up lock, or the database is slow |
| start-up stops with `(phase: ..., cause: not_migrated)` | run the database migrations first |
| start-up stops with `(phase: ..., cause: permission)` | the database role of the connection string, or the owner of the tenant-check function, which must bypass row security |
| start-up stops with `CONTROL_API_OIDC_ISSUER needs CONTROL_API_INSTALL_TENANT_ID outside local and ci` | an environment override or a hand-written manifest without the chart's tenant value; install with the chart |
| start-up stops with `CONTROL_API_ROLE_MAP_FILE: ...` | the role map Secret: it must map at least one group and never the bootstrap admin group (section 3) |

## 6. The licence

Without a licence the installation runs the open-source edition. An enterprise licence is install configuration,
like the IdP values: a Secret, a value, and `helm upgrade`.

1. Create a Secret holding the licence file under the key `licence.json`. Use a new Secret name for each licence:

   ```sh
   kubectl -n <namespace> create secret generic agent-guard-licence-2027 --from-file=licence.json=./licence.json
   ```

2. Point the release at it in your values file:

   ```yaml
   licence:
     secretName: agent-guard-licence-2027
   ```

   then `helm upgrade <release> <chart> -n <namespace> -f <your values file>`.

   The chart mounts it read-only into control-api and the shadow-sync job as `PLATFORM_LICENCE_FILE`. The licence is
   read once, at start: the new Secret name changes the pods, so the upgrade restarts them. Changing the content of
   the Secret already in use does nothing until the pods restart.
3. Check `GET /v1/edition`: `status` is `active`, and each feature you bought is on. An unreadable, malformed or wrongly
   signed licence file runs the open-source edition and logs a warning at start; it does not stop control-api.

A Secret that does not exist, or that has no key `licence.json`, is different: the new control-api pods stay in
`ContainerCreating` (`kubectl -n <namespace> describe pod` shows the missing Secret or key) while the old pods keep
serving, and the shadow-sync runs fail. Create the Secret first, or set the value back. The same holds for
`idp.secretName` and its key `client-secret`.

To renew, repeat with a new Secret name. To remove the licence, set `licence.secretName` to `""`.

## 7. Session lifetime

| Value | Default | Meaning |
|---|---|---|
| `session.idleTTL` | `30m` | a session ends after this long without a request |
| `session.absoluteTTL` | `12h` | a session ends this long after sign-in, however active |

Both are Go durations with `1m <= idleTTL <= absoluteTTL <= 24h`; control-api refuses to start otherwise.

**After lowering either value, live sessions keep part of the old lifetime:**

- A lower `session.idleTTL` applies to each live session at its next request. A session that is idle when you upgrade
  can stay valid for the old idle time.
- A lower `session.absoluteTTL` applies only to sessions signed in after the upgrade. A live session keeps the
  absolute end it got at sign-in, at most 24 hours.

To end live sessions now:

- **One person:** the person uses "sign out everywhere" in the console (`POST /auth/sessions/revoke-all`), or an
  admin ends that person's sessions (`POST /v1/principals/{id}/sessions/revoke`). Both are audited.
- **Everyone:** delete every session record from Valkey. Everyone must sign in again; nothing else is lost. This is
  not audited, so record it in your change log.

  ```sh
  kubectl -n <namespace> exec valkey-0 -- sh -c 'valkey-cli --no-auth-warning -a "$VALKEY_PASSWORD" --scan --pattern "session:session:*" | xargs -r -n 100 valkey-cli --no-auth-warning -a "$VALKEY_PASSWORD" del'
  ```

  The pattern `session:session:*` matches only session records and their indexes. Never delete `session:opaque:*`:
  those keys hold the sign-in principals (`session:opaque:principal:<sha256>`). The `login_principals` table records
  them too, but only for people who have signed in since it was added. Anyone else would get a new principal id. With an
  external Valkey, run the same `valkey-cli` commands against it.

## 8. End one person's sessions while the audit database is down

The console's session routes record every revocation in the audit database first, so while PostgreSQL is down they
answer `503` and end nothing. That never admits anyone new, but it also cannot remove someone now.

1. **Block the person in the IdP first** (disable the user or remove them from the application), so no new session
   starts.
2. **If the person is provisioned by SCIM**, deprovision them from the IdP's SCIM application too. While the database is
   down this answers `503` and ends nothing, so do step 3 now. Once the database is back, check that the deprovision has
   arrived (`docs/runbooks/scim-provisioning.md`, section 6).
3. **Delete their sessions from Valkey.** This is not audited: record who, when and why, and add it to the
   audit trail once the database is back. Session ids and session keys are live credentials: never copy one into a
   ticket or change log; record the principal id, the tenant and the count. The scripts below run inside Valkey and
   print no session id.

   A person's sessions are the records `session:session:id:<id>`, the index keys
   `session:session:t/<tenant>/p/<principal>/<id>` and the members of the set
   `session:session:set:t/<tenant>/p/<principal>`.

   a. Find the person's tenant and principal id. The principal is stored under a digest of the issuer (without a
      trailing `/`), a NUL byte and the person's IdP subject (`sub`):

      ```sh
      printf '%s\0%s' 'https://idp.example.com/realm' '<subject>' | sha256sum
      valkey-cli GET session:opaque:principal:<sha256>
      ```

      Without the subject, save this script as `find-principal.lua`. It returns only `tenant_id principal_id` for
      the sessions whose login name is the one you pass:

      ```lua
      local found, seen, cursor = {}, {}, "0"
      repeat
        local page = redis.call("SCAN", cursor, "MATCH", "session:session:id:*", "COUNT", 1000)
        cursor = page[1]
        for _, key in ipairs(page[2]) do
          local ok, s = pcall(cjson.decode, redis.call("GET", key) or "")
          if ok and type(s) == "table" and s.user_name == ARGV[1] then
            local pair = tostring(s.tenant_id) .. " " .. tostring(s.principal_id)
            if not seen[pair] then seen[pair] = true; found[#found + 1] = pair end
          end
        end
      until cursor == "0"
      return found
      ```

      ```sh
      kubectl -n <namespace> exec -i valkey-0 -- sh -c 'valkey-cli --no-auth-warning -a "$VALKEY_PASSWORD" -x SCRIPT LOAD' < find-principal.lua
      kubectl -n <namespace> exec valkey-0 -- sh -c 'valkey-cli --no-auth-warning -a "$VALKEY_PASSWORD" EVALSHA <script sha> 0 "<user name>"'
      ```

   b. Save this script as `end-sessions.lua`. It deletes the person's session records, index keys and session set,
      and returns only the number of sessions it ended:

      ```lua
      if not (string.match(ARGV[1], "^[0-9a-f-]+$") and string.match(ARGV[2], "^[0-9a-f-]+$")) then
        return redis.error_reply("pass the tenant id and the principal id")
      end
      local base = "session:session:"
      local person = "t/" .. ARGV[1] .. "/p/" .. ARGV[2]
      local ids, cursor = {}, "0"
      repeat
        local page = redis.call("SCAN", cursor, "MATCH", base .. person .. "/*", "COUNT", 1000)
        cursor = page[1]
        for _, key in ipairs(page[2]) do
          ids[string.match(key, "[^/]+$")] = true
          redis.call("DEL", key)
        end
      until cursor == "0"
      for _, id in ipairs(redis.call("SMEMBERS", base .. "set:" .. person)) do ids[id] = true end
      redis.call("DEL", base .. "set:" .. person)
      local ended = 0
      for id in pairs(ids) do ended = ended + redis.call("DEL", base .. "id:" .. id) end
      return ended
      ```

      ```sh
      kubectl -n <namespace> exec -i valkey-0 -- sh -c 'valkey-cli --no-auth-warning -a "$VALKEY_PASSWORD" -x SCRIPT LOAD' < end-sessions.lua
      kubectl -n <namespace> exec valkey-0 -- sh -c 'valkey-cli --no-auth-warning -a "$VALKEY_PASSWORD" EVALSHA <script sha> 0 <tenant> <principal>'
      ```

   c. Check without the scripts. Both commands must print `0`; the first prints only a count, never a key. Run them
      before step b too: a count above `0` there shows that the tenant and principal ids are right. Then the person's
      next request answers `401`.

      ```sh
      kubectl -n <namespace> exec valkey-0 -- sh -c 'valkey-cli --no-auth-warning -a "$VALKEY_PASSWORD" --scan --pattern "session:session:t/<tenant>/p/<principal>/*" | wc -l'
      kubectl -n <namespace> exec valkey-0 -- sh -c 'valkey-cli --no-auth-warning -a "$VALKEY_PASSWORD" SCARD session:session:set:t/<tenant>/p/<principal>'
      ```

   Both scripts scan the whole session keyspace inside Valkey, which pauses other requests for the scan's length; with
   many sessions, run them at a quiet moment. With an external Valkey, run the same `valkey-cli` commands against it.
   Deleting the person's sessions does not stop a person the IdP still lets sign in: step 1 is what keeps them out.

## 9. Upgrading

**With SCIM, pause the provider's sync first**, until the upgrade is done: SCIM writes wait while `shared` 36 runs. That
is in step 5, or in step 6 if `migrations.enabled` is `true`, because the chart then migrates in a job before the
upgrade. If somebody was deactivated in the provider meanwhile, sent or not,
[find the people who kept access](../runbooks/scim-provisioning.md#6-after-the-upgrade-find-users-who-kept-access).

**Build the images of the new release first** ([how](#build-the-images)) and put their digests in your values file. If your
installation has no console yet, set `console.enabled=false` for step 6, because the console comes last: when every
control-api replica runs the new version, set `console.image` and `console.enabled=true`, and upgrade again.

Do these steps in this order, then run one upgrade:

1. **Grant `profile` and `email`** in the IdP if you are upgrading from a version that requested `openid` only
   (below).
2. **Set `idp.bootstrapAdminGroup`** in your values file: the render fails without it with OIDC. Before upgrading,
   remove the bootstrap admin group from the `control-api-role-map` Secret if it maps it: control-api refuses to start
   with a role map that maps that group (section 3). Bring the Secret up to date as well, with a group for
   `change-approver`: the new control-api copies the role map into the database once, at its first start, and a later
   change to the Secret changes nobody's role.
3. **Set `tenant.id`** in your values file if the install already has a tenant (below).
4. **Preview**: `helm upgrade <release> <chart> -n <namespace> -f <your values file> --dry-run=server` renders the
   release against the cluster and prints the install notes before anything changes. Read the `Tenant:` line and any
   warning.
5. **Migrate first if `migrations.enabled` is `false`** (the default): run `/migrate up` of the new release, and check that
   `/migrate version` prints `module=shared version=36` and `module=governance version=56`, or higher. On an older
   database the new control-api starts and reports ready, but:
   - without `shared` 36 it answers every sign-in `503`, an administrator's too, and logs
     `identity.login_record_unavailable` with `cause=schema`;
   - with SCIM and without `governance` 56 it answers every deactivation `503` (the person is inactive, but what they
     granted stays) and logs `identity.deprovision_unrecorded` with `cause=schema`. Sessions of people without a user in
     the directory are answered `503` too: in a tenant that does not use SCIM that is everybody, as long as SCIM is on
     for the installation.
   - With a large audit trail, migrate at a quiet time: while an index on it is built, tool calls can be answered `503`.
     The same holds for step 6 if the chart migrates.
   - If you roll out the services one by one, take this order: the migration, then worker-temporal, then control-api.
6. **Upgrade**: `helm upgrade <release> <chart> -n <namespace> -f <your values file>`. With Helm 4, add `--wait
   --rollback-on-failure` to roll a failed rollout back (Helm 3: `--atomic`), except in the upgrade that
   [turns the Temporal worker on](worker-governance-workflows.md#turn-the-temporal-worker-on): it would be rolled back.
   `helm get notes <release>` prints the notes again later.

7. **Sign in**, and look at `control_api_login_records_total`: `ok` rises with each sign-in. If `failed` rises, or the log
   shows `identity.login_principal_differs`, follow
   [Sign-in records](../runbooks/scim-provisioning.md#sign-in-records). With SCIM, do its
   [two steps after the upgrade](../runbooks/scim-provisioning.md#after-the-upgrade-remove-stored-logins-then-sync).
8. **With SCIM, look for what earlier deactivations left**, for each tenant. First do
   [section 6 of the SCIM runbook](../runbooks/scim-provisioning.md#6-after-the-upgrade-find-users-who-kept-access): it finds
   people who left and are still active here, and neither query below shows them. Then run two queries and finish what
   they list:
   - [section 7](../runbooks/scim-provisioning.md#7-finish-a-deactivation-that-left-sign-ins-to-you) lists sign-ins recorded
     since the upgrade. Right after it there are almost none, so an empty list proves nothing;
   - [section 8](../runbooks/scim-provisioning.md#8-find-what-people-who-left-still-hold) lists what is held under an id that
     nobody has signed in with since, or that a deactivation covered and no worker has settled. Colleagues who have not
     signed in yet are in it too: run both again after a week. Where the two deprovision workflows do not run, repeat
     section 8 after each deactivation.

   Somebody who was deactivated and came back without a user in the directory is refused from now on: provision them.

To roll back, control-api goes first, then worker-temporal, after the rows that an older worker cannot complete are done.
Check that for every tenant that uses SCIM, with the tenant bound
([Stale cascades](worker-governance-workflows.md#stale-cascades)). Leave the migrations. An older control-api admits a
deactivated person's session that leads to no user, so make sure that the identity provider blocks the people who left.

Before you change the issuer, decide or reject the open requests: everybody gets a new id
([why](../runbooks/scim-provisioning.md#before-you-change-the-issuer-or-when-valkey-loses-its-data)). With SCIM, both
issuers must give a `sub` to the same person only: a deactivation relies on it.

Use your values file (`-f <your values file>`), the record of your install, rather than reusing the old release's
values: a new chart version's defaults then apply.

### An install that already has a tenant

Outside topologies `local` and `ci` an installation serves one tenant: people of any other tenant can no longer sign in
after the upgrade. So do not upgrade an installation that serves several.

Before `helm upgrade` of an install that already has a tenant, set `tenant.id` to that tenant's id:

- while signed in, read `tenant_id` from `GET /auth/session`; or
- run `SELECT id, slug FROM tenants` as the database owner (the application role cannot list tenants);
- an install that signed in by the `tenant_id` claim sets `tenant.id` to that claim's value.

Without it the new control-api pods stop with `... already holds data of another tenant ...` while the old pods keep
serving: `kubectl -n <namespace> logs deploy/control-api` shows it, the new pods restart again and again, and the
database migrations have already run. `helm upgrade` without `--wait` still reports success. Set `tenant.id` and run
`helm upgrade` again. After the upgrade, sessions of any other tenant end at once. The install notes print a warning
on an upgrade without `tenant.id`, but only after the upgrade is applied: the preview (step 4) shows it before.

### Upgrading from `openid` only

From this version every sign-in asks for `openid profile email`. **Before** `helm upgrade`, allow `profile` and
`email` for the application in the IdP (Entra ID: grant admin consent for them; Okta custom authorization server: add
them to the access-policy rule). The grant does not affect the running version, which asks for `openid` only.

After the upgrade, sign in once with a test user and check the role it gets. If every sign-in fails, read
control-api's `identity.oidc.callback_error` log line: `invalid_scope`, `consent_required` or `access_denied` point at
the grant. Grant the two scopes, or `helm rollback` to the previous release.
