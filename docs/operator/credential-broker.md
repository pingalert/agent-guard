# The credential broker

The Tool Gateway's webhook executor sends each live tool call to the customer's executor. The credential broker decides which downstream credential that call carries, so a customer executor need not hold standing keys. Each tool of each tenant is in one of three modes:

- `token_exchange`: for every live call the gateway asks the tool's security token service for an access token by an OAuth 2.0 token exchange (RFC 8693). The token is for one audience and scope, acts for the human the gateway's delegation check proved through the principals that check proved between them, is bound to the call's capability, arguments and action, and lives at most the mint TTL (60 seconds by default, never more than 5 minutes). The callback carries it; nothing else holds it.
- `dynamic_secret`: for every live call the gateway asks HashiCorp Vault for a secret leased for that call alone (a secrets engine path, such as `database/creds/<role>`), living at most the mint TTL, and revokes the lease as soon as the call is over, whatever its outcome. The callback carries the secret; nothing else holds it.
- `static`: the executor uses a credential it holds itself. This is every tool the configuration does not name, so a gateway without the setting behaves as before. Its calls are recorded as standing.

## Configure

`TOOLGW_WEBHOOK_BROKER` holds the configuration as JSON, or `TOOLGW_WEBHOOK_BROKER_FILE` names a file that holds it (at most 64 KiB; setting both is an error). Unset, every tool is `static`.

    {"tools": [
      {"tenant_id": "<tenant uuid>", "capability": "tickets.search", "mode": "token_exchange",
       "token_endpoint": "https://sts.example.com/oauth2/token", "client_id": "ent-tool-gw",
       "audience": "https://tickets.example.com", "scope": "tickets.read"},
      {"tenant_id": "<tenant uuid>", "capability": "crm.report", "mode": "dynamic_secret",
       "secret_path": "database/creds/crm-read"},
      {"tenant_id": "<tenant uuid>", "capability": "legacy.export", "mode": "static"}
    ]}

- One entry per tenant and capability, at most 1000 entries, no unknown member. A `static` entry names nothing else; a `dynamic_secret` entry names only its `secret_path`.
- `token_endpoint` is an `https` URL with no user, query or fragment. The gateway calls it with the executor's TLS client: no proxy, no redirects, and no link-local, multicast or unspecified destination. That client trusts the executor's CA bundle: when `TOOLGW_WEBHOOK_CA_FILE` is set it replaces the system roots for the token service too, so the bundle must also hold the CA that signed the token service's certificate.
- The token endpoint need not be in `TOOLGW_WEBHOOK_ALLOWED_HOSTS`, and is not checked against it: the configuration is the only allowlist of token service hosts. Change-control `TOOLGW_WEBHOOK_BROKER` (and its file) exactly as you change-control the executor allowlist.
- `client_id` is 1 to 128 of `A-Z a-z 0-9 . _ ~ -`; `audience` is one word of visible ASCII; `scope`, optional, is space-separated scope tokens (RFC 6749). Both are at most 512 characters. Give each tenant its own `client_id` at the token service: tenants that share one share its rate limit, and one tenant's traffic can then refuse another's calls (`sts_rate_limited`).
- `TOOLGW_WEBHOOK_MINT_TTL_SECONDS` (1 to 300, default 60) is the longest lifetime the gateway accepts for a minted token. A token service whose shortest access-token lifetime is longer than it fails every call of the tool with `credential_ttl_refused`: set the service's lifetime for this client to at most the mint TTL.

- `secret_path` is the Vault path the lease is read from: up to 16 `/`-separated segments of letters, digits, `.`, `_` and `-`, at least two, none starting with `.`, and not under Vault's `sys`, `auth`, `identity` or `cubbyhole` mounts. No two tenants may name the same path (each tenant gets its own Vault role). Name each tenant's dynamic-secret role with its tenant id (for example `database/creds/<tenant_id>-crm-read`), with its own policy line: the gateway refuses two tenants naming one path, but only that naming ties a role to its tenant. The Vault connection is `TOOLGW_VAULT_*` ([Secret backends](secret-backends.md)); a `dynamic_secret` entry without it is an invalid configuration. Grant the revocation with `allowed_parameters` listing each entry's lease-id prefix (the policy in [Secret backends](secret-backends.md#vault-policy)). Set the Vault role's `default_ttl` and `max_ttl` to at most the mint TTL: a longer lease is revoked at once and the call fails (`lease_ttl_refused`), and that TTL is the only bound on a lease whose answer was lost.
- `dynamic_secret` does not apply to tools that call an upstream MCP server: such a call is refused 503 (`credential_unavailable`) and no lease is taken.

Two secrets per `token_exchange` tool come from the gateway's SecretProvider (the `TOOLGW_SECRET_DIR` files, or Vault with `TOOLGW_SECRET_BACKEND=vault`: [Secret backends](secret-backends.md)), read on every call (or at most `TOOLGW_VAULT_CACHE_TTL_SECONDS` apart with Vault), so rotating one is a provider write and the next call uses the new value:

| Secret name | What it is |
|---|---|
| `toolgw/webhook/<tenant>/<capability>/sts-client-secret` | the gateway's client secret at the token service |
| `toolgw/webhook/<tenant>/<capability>/subject-assertion-key` | the key (at least 32 bytes) that signs the subject assertion; the token service holds the same key |

An invalid configuration registers no webhook executor (the start-up log says `tool-gw: webhook executor not installed`, with the entry and field at fault): every live call of every tenant is refused (503) and dry runs keep working. One bad entry is enough, so check a change before the restart.

A `token_exchange` tool needs `agp.identity` on for the tenant: the token acts for the human the delegation check proved. With it off, every live call of that tool is refused (`subject_unproven`).

## What the token service receives

One `POST` to `token_endpoint` per live call, `application/x-www-form-urlencoded`, with the client id and secret in HTTP Basic (RFC 6749 section 2.3.1):

| Field | Value |
|---|---|
| `grant_type` | `urn:ietf:params:oauth:grant-type:token-exchange` |
| `subject_token` | the subject assertion |
| `subject_token_type` | `urn:ietf:params:oauth:token-type:jwt` |
| `requested_token_type` | `urn:ietf:params:oauth:token-type:access_token` |
| `audience` | the entry's audience |
| `scope` | the entry's scope, when it names one |

The subject assertion is a JWT signed HS256 with the subject assertion key, made for this call alone:

| Claim | Value |
|---|---|
| `iss` | the client id |
| `sub` | the user the call acts for: the root of the delegation chain the gateway proved, or the calling user acting for themselves. It is the platform's user id (a UUIDv7), not the user's name or address at your identity provider: the token service maps it to its own subject |
| `act` | the actors the delegation check proved, nested as RFC 8693 section 4.1 orders them: `act.sub` is the authenticated caller (an agent, a user or a service), `act.act.sub` the grantee before it in the chain, and so on back to the grantee of the root user. Absent only when a user acts for themselves |
| `aud` | the token endpoint |
| `iat`, `exp` | now, and one minute later |
| `jti` | 16 random bytes, hex |
| `tid` | the tenant |
| `capability`, `tool_version`, `action_id` | the call's |
| `args_sha256` | the SHA-256 (hex) of the callback's `arguments` member exactly as sent |

The token service must:

- pick the key by (`iss`, `tid`, `capability`) and refuse an assertion whose `tid` or `capability` is not the tenant and tool that key belongs to;
- check that `aud` is its own token endpoint;
- check `exp` and `iat` (with a small clock skew at most);
- refuse a `jti` it has already seen within the assertion's minute;
- then mint a token for `sub` acting through the `act` chain (RFC 8693 section 4.1).

It may carry the capability and the arguments digest into the token so the downstream API can check them. The gateway uses the answer only when it is a `200` JSON object of at most 64 KiB with an `access_token` of 16 bytes to 8 KiB in the RFC 6750 `b64token` form (letters, digits and `- . _ ~ + /`, then optional `=`: nothing that needs quoting in an `Authorization: Bearer` header), `issued_token_type` `urn:ietf:params:oauth:token-type:access_token`, `token_type` `Bearer`, an integer `expires_in` from 1 to the mint TTL, and a `scope`, if it names one, in RFC 6749 scope syntax and within the requested scope.

## What the executor receives

The callback's `credential` member (the body is HMAC-signed as before):

- `token_exchange`: `{"mode":"token_exchange","standing":false,"access_token":"...","token_type":"Bearer","audience":"...","scope":"...","expires_at":"<RFC 3339>"}`. The executor calls the downstream API with this token and keeps nothing.
- `dynamic_secret`: `{"mode":"dynamic_secret","standing":false,"secret":{"username":"...","password":"..."},"expires_at":"<RFC 3339>"}`. `secret` holds the string members of the lease's data exactly as Vault answered them (for a database role `username` and `password`; for an AWS role `access_key`, `secret_key` and, when not null, `security_token`). The lease is revoked once the executor has answered, so the executor uses the secret for this call only and keeps nothing.
- `static`: `{"mode":"static","standing":true}`. The executor uses its own credential.

An executor reads `mode`; the response carries no `handle` member.

The gateway scrubs a minted token, and every member of a leased secret, from everything the model sees, as it scrubs the SecretProvider values: an executor that echoes one back cannot hand it to the agent. Neither is ever logged, nor in a decision row, an audit row or an error; the lease id never leaves the gateway.

A callback the executor refuses (429 or 503) or that never reached it is sent again as before, with the same token or secret, but only while it outlives the wait and the whole next attempt; otherwise the call ends (`credential_expired`).

A `dynamic_secret` lease is revoked (`sys/leases/revoke`) after the call, delivered or not, within the executor timeout. A failed revocation does not change the call's answer: the log line `toolgw.webhook.lease_revoke_failed` names the reason (`revoke_denied`, `revoke_not_found` or `revoke_unavailable`), `toolgw_webhook_lease_revocations_total{outcome="failed"}` counts it, and the lease ends at its own expiry, at most the mint TTL later for a lease the call used (a refused lease, or one whose answer never arrived, lives to the Vault role's TTL).

## When minting fails

The call answers 503, and its decision log has the `allowed` row and a `failed` row (stage `executor`), both with the tool's `credential_mode`. The log line `toolgw.webhook.failed` names the reason, and nothing of the token service's answer. Every reason but `credential_expired` stops the call before anything is sent to the executor:

| Reason | Cause |
|---|---|
| `subject_unproven` | `agp.identity` is off for the tenant, so no user was proven |
| `client_secret_unavailable`, `subject_key_unavailable` | a secret is missing, or the key is shorter than 32 bytes |
| `assertion_failed` | the subject assertion could not be made (no randomness available) |
| `sts_unreachable` | no connection, or no complete answer within the executor timeout (`TOOLGW_WEBHOOK_TIMEOUT_SECONDS`), the body included |
| `sts_rate_limited` | the token service answered 408 or 429 |
| `sts_refused` | the token service answered any other 4xx (for example `invalid_grant`) |
| `sts_failed` | any other status but 200, a redirect included (never followed) |
| `sts_answer_invalid` | the answer is not a usable token answer (above) |
| `credential_ttl_refused` | `expires_in` is missing, below 1 or above the mint TTL |
| `credential_scope_widened` | the answer's scope names a scope that was not asked for (any scope, when the entry asks none) |
| `secret_denied` | `dynamic_secret`: Vault refused the gateway's login or its policy for the path |
| `secret_not_found` | `dynamic_secret`: Vault has nothing at the path (404) |
| `secret_unavailable` | `dynamic_secret`: Vault unreachable, failing or answering something that is not a usable lease (such an answer's lease is revoked) |
| `lease_ttl_refused` | `dynamic_secret`: the lease lives longer than the mint TTL (it is revoked at once) |
| `conceal_failed` | the gateway could not register the token or secret for scrubbing (outside a gateway call: not expected in service) |
| `mode_unavailable` | the tool's mode has no broker in this build (not expected: the configuration refuses it) |
| `credential_unavailable` | any other failure to mint (not expected) |
| `credential_needs_https` | the executor URL is `http://` (the local plain-HTTP mode): a minted token or leased secret travels over TLS only, so nothing is minted or leased |
| `credential_expired` | a callback the executor refused (429, 503) or never received would be sent again, but the token would expire before the next attempt ends; nothing more is sent |

The gateway does not retry an exchange or a lease. A failed mint has used the call's idempotency key: the agent sends the call again with a new key (the same key answers 409). Nothing was sent to the executor. The `toolgw.webhook.failed` log reason tells this apart from an executor failure whose outcome is unknown; the `failed` row alone does not (both are stage `executor`, reason `executor_error`).

## Coverage: no standing keys

`toolgw_webhook_credentials_total{mode, outcome}` counts live webhook calls that reached the credential step, by mode (`token_exchange`, `dynamic_secret`, `static`) and outcome (`minted`, `failed`). A `credential_needs_https` refusal counts as a failed call of the tool's mode; a static call's `minted` means its standing label was issued. A call refused earlier (tenant, circuit breaker, executor URL or signing key) is not counted. The reason of a failure is in the log line, not in a label.

The decision log records the mode on every allowed live call, so the share of calls that ran on a standing credential, per tool version, is (as the application role, for one tenant at a time; row-level security shows that tenant's rows only):

    BEGIN;
    SELECT set_config('app.tenant_id', '<tenant uuid>', true);
    SELECT capability, tool_version, credential_mode,
           count(*) AS calls, count(*) FILTER (WHERE standing) AS standing_calls
    FROM policy_decisions
    WHERE outcome = 'allowed' AND NOT dry_run AND credential_mode IS NOT NULL
      AND occurred_at > now() - interval '30 days'
    GROUP BY 1, 2, 3 ORDER BY standing_calls DESC;
    COMMIT;

"No standing keys" holds for a tool version when its `standing_calls` is 0. Calls made before every gateway runs a build that writes the column have it NULL and are not counted. A report across tenants needs a read path that does not exist yet; do not run the query as the database owner or the migration role for it.

## Rollout

1. Migrate first: control-api applies shared migration 0029 (`/migrate version` reports `module=shared version=29` or higher). A gateway on this build against a database without it fails every decision write (503).
2. Roll the gateways. With no configuration every tool is `static`, so callers see no change; the decision rows start recording `static` and `standing` `true`.
3. Per tool: give the token service the client and the subject assertion key, put both secrets in the SecretProvider, add the entry, and restart the gateway. Then confirm the entry took effect: the start-up log shows no `webhook executor not installed`, and the tool's next live call has `credential_mode = 'token_exchange'` on its `allowed` row (or `toolgw_webhook_credentials_total{mode="token_exchange",outcome="minted"}` rises). An entry whose tenant or capability does not match a call leaves the tool `static` without any other notice. Then watch `toolgw_webhook_credentials_total{mode="token_exchange",outcome="failed"}`.

To roll back one tool, remove its entry (it becomes `static`). To roll back the build, roll the gateways back first; shared 0029 stays (older builds ignore the columns).

## Limits

- The Helm charts do not render `TOOLGW_WEBHOOK_BROKER` yet; set it on the tool-gw container yourself. The chart's `toolExecutor.credentialMint.mode` (`stub`) is stale.
- The configuration is read at start-up: a change needs a gateway restart. One invalid entry leaves every tenant without the webhook executor until it is fixed; an entry that never matches leaves its tool `static` silently (Rollout step 3 is the check).
- The subject assertion is HS256 with a key shared with the token service. A service that verifies only asymmetric assertions through a JWKS URL is not supported yet.
- The gateway cannot see inside the minted token: binding it to the capability and the arguments digest is the token service's and the downstream API's job.
- Token service failures feed no circuit breaker and have no timeout of their own (the executor timeout bounds each exchange); a failed mint is not retried and uses the call's idempotency key. There is no per-tool breaker and no retry.
- Only local fakes have been tested; no real security token service or identity provider has been exercised.
- `dynamic_secret` leases come from Vault only, by a GET of the entry's path (engines that need a POST body, such as PKI, are not supported); the cloud secret managers wait for a real cloud. The revocation adds one Vault round trip to every such call, and a lease is never renewed. Only a local fake Vault has been tested.
