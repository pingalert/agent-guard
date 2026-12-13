# Secret backends

The Tool Gateway (`tool-gw`) reads its secrets by name through one SecretProvider: the executor URL and signing key of each tenant's webhook tool, the token-exchange client secret and subject assertion key (see [The credential broker](credential-broker.md)), and the HITL token key. `TOOLGW_SECRET_BACKEND` picks where those names are read:

| `TOOLGW_SECRET_BACKEND` | Backend |
|---|---|
| unset or `file` | the files under `TOOLGW_SECRET_DIR`, one file per name (as before). Without a directory every secret is unavailable. |
| `vault` | HashiCorp Vault's KV version 2 engine, over Vault's HTTP API. `TOOLGW_SECRET_DIR` must be unset. |

Any other value, or an invalid Vault setting, stops the gateway at start-up when `agp.tools` is on. The same Vault settings also serve the `dynamic_secret` credential mode, which leases a secret for one call (see [The credential broker](credential-broker.md)); that mode needs them whatever `TOOLGW_SECRET_BACKEND` says.

AWS Secrets Manager, Google Secret Manager and Azure Key Vault are not supported yet: they wait until a real cloud account is available to test against.

## Configure Vault

| Variable | Value |
|---|---|
| `TOOLGW_VAULT_ADDR` | Vault's `https` address: scheme, host and port only (for example `https://vault.example.com:8200`). Point it at the active node or a load balancer: redirects are never followed. |
| `TOOLGW_VAULT_NAMESPACE` | the Vault Enterprise namespace, if any (`X-Vault-Namespace`) |
| `TOOLGW_VAULT_AUTH_METHOD` | `approle` or `kubernetes` |
| `TOOLGW_VAULT_AUTH_MOUNT` | the auth method's mount path (default `approle` or `kubernetes`) |
| `TOOLGW_VAULT_APPROLE_ROLE_ID` | AppRole only: the role id |
| `TOOLGW_VAULT_APPROLE_SECRET_ID_FILE` | AppRole only: the file holding the secret id. It is read at every login, so a rotated file is used at the next one. |
| `TOOLGW_VAULT_KUBERNETES_ROLE` | Kubernetes only: the Vault role bound to the gateway's service account |
| `TOOLGW_VAULT_KUBERNETES_TOKEN_FILE` | Kubernetes only: the service account token file (default `/var/run/secrets/kubernetes.io/serviceaccount/token`), read at every login |
| `TOOLGW_VAULT_KV_MOUNT` | the KV version 2 mount (default `secret`) |
| `TOOLGW_VAULT_KV_PREFIX` | an optional path put before every secret name |
| `TOOLGW_VAULT_CACHE_TTL_SECONDS` | how long a value, or its absence, is reused: 0 to 300 (default 30; 0 reads Vault for every use) |
| `TOOLGW_VAULT_TIMEOUT_SECONDS` | the bound on each request to Vault, a login included: 1 to 30 (default 5) |
| `TOOLGW_VAULT_CA_FILE` | a PEM bundle replacing the system roots, for a Vault certificate from a private CA |

The secret named `<name>` is the string field `value` of the latest version of `<KV_MOUNT>/data/<KV_PREFIX>/<name>`, with surrounding white space trimmed, 1 byte to 64 KiB. For example, with the defaults and `TOOLGW_VAULT_KV_PREFIX=agent-guard`:

    vault kv put secret/agent-guard/toolgw/webhook/<tenant>/<capability>/executor-url value=https://executor.example.com/agp/execute
    vault kv put secret/agent-guard/toolgw/webhook/<tenant>/<capability>/signing-key value=@signing-key
    vault kv put secret/agent-guard/hitl/capability-token-key value=@hitl-key

A secret name is letters, digits, `.`, `_` and `-` in up to 16 `/`-separated segments, none starting with `.`; anything else is "not found" without a request, so no name can reach another path. The tenant is part of every webhook secret's name and comes from the authenticated call, never from the caller's input, so one tenant's call never reads another tenant's path.

### Vault policy

Give the gateway's role read on its KV paths and nothing else it does not need. With the prefix above:

    path "secret/data/agent-guard/*" {
      capabilities = ["read"]
    }

For the `dynamic_secret` mode add read on each engine path an entry names, and the revocation of leases:

    path "database/creds/crm-read" {
      capabilities = ["read"]
    }
    path "sys/leases/revoke" {
      capabilities = ["update"]
      allowed_parameters = {
        "lease_id" = ["database/creds/crm-read/*"]
      }
    }

Without `allowed_parameters`, the gateway could revoke any lease in its namespace: list one lease-id prefix per entry's `secret_path`.

Set the Vault role's `default_ttl` **and** `max_ttl` to at most the mint TTL: that is the only bound on a lease whose answer was lost.

To keep tenants apart inside Vault as well, give each tenant's secrets their own path under the prefix (they already are: `toolgw/webhook/<tenant>/...`) and their own dynamic-secret roles; the gateway refuses a configuration in which two tenants name the same lease path. Name each tenant's dynamic-secret role with its tenant id (for example `database/creds/<tenant_id>-crm-read`), with its own policy line: the gateway refuses two tenants naming one path, but only that naming ties a role to its tenant.

### Login and tokens

The gateway logs in at its first secret (the HITL gate reads its key at start-up, so with HITL on a Vault that is down or refuses the login stops the start-up). It keeps the client token in memory only and logs in again when two thirds of the token's lease have passed, or once when Vault answers 403 to a token at least 10 seconds old (a revoked token); a path the policy refuses costs at most one extra login every 10 seconds. After a failed login it answers that failure for one second without logging in again. It never renews a token and never revokes its own. Vault revokes the leases a token created when that token expires, so give the gateway's role a token TTL of at least three times `TOOLGW_WEBHOOK_MINT_TTL_SECONDS` plus the executor timeout. For AppRole, the secret id must allow repeated logins (`secret_id_num_uses=0`, or enough uses for the token TTL you set): the gateway's call path and its HITL gate each log in, and the `dynamic_secret` leases log in a third time.

### Caching and rotation

A value, and the absence of one, is reused for `TOOLGW_VAULT_CACHE_TTL_SECONDS` (30 seconds by default): a rotated secret is used at most that long after the write. A refusal or a failure is never cached. With 0 every use reads Vault, at the cost of one round trip per secret per call (a webhook call reads two secrets, three with token exchange).

## When Vault fails

Every failure is one of three kinds, and nothing of Vault's answer, a secret, a token or a path is logged or put in an error:

| Kind | Cause | What the gateway does |
|---|---|---|
| not found | Vault answered 404, or the name is not a valid path | the call that needed it is refused (503) with the reason of that secret, for example `executor_url_unavailable` |
| denied | the login was refused (400, 401, 403), or Vault refused the path (403; sent once more after a new login when the token was at least 10 seconds old) | the same 503; for a `dynamic_secret` lease the reason is `secret_denied` |
| unavailable | no answer within the timeout, any other status, a redirect, or an answer that is not a usable KV version 2 secret or lease | the same 503; for a lease the reason is `secret_unavailable` |

`secrets_vault_requests_total{operation, outcome}` counts every request to Vault by operation (`login`, `read`, `issue`, `revoke`) and outcome (`ok`, `not_found`, `denied`, `unavailable`). A rising `denied` usually means a policy or role change; a rising `unavailable` a Vault outage or a sealed Vault. Reads answered from the cache are not counted.

## Recovering

- Refusals and failures are never cached, so the gateway recovers by itself once Vault does, and a cached absence clears within `TOOLGW_VAULT_CACHE_TTL_SECONDS`.
- A rising `toolgw_webhook_lease_revocations_total{outcome="failed"}` leaves leases to their TTL. To end them now, an operator with `sudo` on `sys/leases/revoke-prefix` runs `vault lease revoke -prefix <secret_path>`.
- With HITL on, the start-up reads the HITL key from Vault, so a Vault that is down stops the start-up: roll back to `TOOLGW_SECRET_BACKEND=file` (Rollout).

## Rollout

1. Write the secrets into Vault under the paths above and give the gateway's role its policy, before switching the backend (a name read as absent is cached for up to the cache TTL; set it to 0 for the first rollout if secrets may arrive late).
2. Set `TOOLGW_SECRET_BACKEND=vault` and the `TOOLGW_VAULT_*` variables, unset `TOOLGW_SECRET_DIR`, and restart the gateway. A start-up error names the variable at fault.
3. Make one live call of each tool and watch `secrets_vault_requests_total{operation="read"}`: every outcome should be `ok`.

To roll back, set `TOOLGW_SECRET_BACKEND=file` (or unset it), set `TOOLGW_SECRET_DIR` again and restart. No database change is involved.

## Limits

- Vault only: no cloud secret manager yet. Only local fakes have been tested; no real Vault server has been exercised.
- The Helm charts do not render these variables yet; set them on the tool-gw container yourself.
- No proxy is used to reach Vault, and a Vault Agent listener must serve `https`.
- The gateway's other processes (control-api, the workers) still read their secrets from files.
