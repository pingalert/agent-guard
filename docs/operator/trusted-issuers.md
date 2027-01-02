# Per-tenant trusted issuers

## What it is

A tenant whose agents already have an identity in its own IdP (Entra Agent ID, Okta, GitHub Actions OIDC, a cloud workload-identity OIDC token) can let those agents call the Tool Gateway without SPIRE. The tenant registers the IdP as a **trusted issuer**: an https OIDC issuer, the one audience its tokens carry, the https `jwks_uri` that signs them, a lifetime cap, and a map from the token's `sub` values to the tenant's agents. The gateway then accepts such a token as the mapped agent of that tenant.

This is a new trust boundary: customer IdP tokens become agent credentials. So registrations are admin-only and maker-checked, the tenant always comes from the registration (never from a claim), and the signature is checked by the same standard-library JWKS verifier the OIDC login uses (`internal/adapters/idp/oidc/jwks`).

## Turning it on

Set `TOOLGW_TRUSTED_ISSUERS=true` on the Tool Gateway. It requires `AGP_IDENTITY_ENABLED=true` and `AGP_TOOLS_ENABLED=true` (boot fails otherwise) and is read at boot only. Unset or `false` keeps the gateway SPIRE-only, exactly as before.

With the switch on and the hosted mTLS listener (`TOOLGW_TLS=spiffe`), the client certificate becomes **optional**:

- a certificate that is presented is still verified against the SPIRE bundle and the trust domain;
- a client without a certificate authenticates with a bearer token and reaches only the invoke route (`POST /v1/tool-gateway/invoke`), the identity route (`GET /v1/tool-gateway/identity`) and the MCP endpoint (`POST /v1/tool-gateway/mcp`, [tool-gateway-mcp.md](tool-gateway-mcp.md)); without a bearer it gets 401;
- `/metrics`, `/readyz` and `/healthz` answer a client without a certificate 404, so scrape and probe the gateway through `TOOLGW_HEALTH_ADDR` when the switch is on.

### Chart values

| Value (`values-fragments/agp-tools.yaml`, or your own values file) | Default | Meaning |
|---|---|---|
| `agp.tools.gateway.trustedIssuers.enabled` | `false` | Sets `TOOLGW_TRUSTED_ISSUERS=true` on the gateway. |
| `agp.tools.gateway.trustedIssuers.egressPorts` | `[443]` | The https ports of the tenants' `jwks_uri`, opened in the gateway's NetworkPolicy to public addresses. The gateway itself refuses private addresses. |

The render fails when the switch is on without `agp.tools.enabled` and `modules.governance.enabled` in `staging`,
`prod-saas` or `dedicated` (the chart renders no gateway elsewhere), or without `agp.identity.enabled`. The chart's
probes and metrics scrape already use `TOOLGW_HEALTH_ADDR`. The gateway's NetworkPolicy still admits callers only from
the release namespace and `agp.tools.gateway.ingressNamespaces`.

Turning this on makes the client certificate optional, and the chart does not set `TOOLGW_REPLAY_GUARD`
([token-replay.md](token-replay.md)), so in a chart install a stolen bearer token can be reused until it expires. Keep
`max_lifetime_seconds` short.

The chart cannot check registrations against `egressPorts`. When a `jwks_uri` uses a port that is not listed, the gateway
stays ready, its tokens get 401 `issuer_unavailable`, and `wim_trusted_issuer_jwks_fetch_total{result="failed"}` rises.

## Registering an issuer

A tenant admin files a `trusted_issuer` change request (`POST /v1/change-requests`) and a change-approver who is not the maker approves it. Only `admin` makes and only `change-approver` checks (an operator filing is 403 `conflicting_roles`; the maker approving is 403 `self_approval`). On approval the execute step writes the registration; governance 0041 refuses any other writer.

GitHub Actions OIDC:

```json
{"kind": "trusted_issuer", "payload": {"action": "put", "name": "github-ci",
  "issuer": "https://token.actions.githubusercontent.com", "audience": "tool-gw:<tenant id>",
  "jwks_uri": "https://token.actions.githubusercontent.com/.well-known/jwks", "agent_claim": "sub",
  "max_lifetime_seconds": 900,
  "subjects": {"repo:acme/payments:ref:refs/heads/main": "<agent id>"}}}
```

Entra Agent ID (the audience is the application id Entra fixes; the issuer and keys are per directory):

```json
{"kind": "trusted_issuer", "payload": {"action": "put", "name": "entra-agents",
  "issuer": "https://login.microsoftonline.com/<directory id>/v2.0", "audience": "<application id>",
  "jwks_uri": "https://login.microsoftonline.com/<directory id>/discovery/v2.0/keys", "agent_claim": "sub",
  "max_lifetime_seconds": 5400, "subjects": {"<agent object sub>": "<agent id>"}}}
```

Rules:

- `agent_claim` is `sub` only. `sub` is unique within its issuer; other claims of a shared issuer can be shaped by the caller.
- **Audience.** Where the workload chooses the audience (GitHub's `audience` input, most cloud OIDC tokens), use `tool-gw:<tenant id>`. That audience is reserved to your tenant: another tenant filing it is 400 and governance 0041 refuses it. An audience the IdP fixes (such as an Entra application id) can be registered first by another tenant, because an (issuer, audience) pair belongs to one registration across all tenants; the filing check then answers 412 without saying who holds it, and the platform operator resolves the dispute.
- **GitHub.** GitHub's issuer signs tokens for every GitHub customer, so only the mapped `sub` binds a token to you. Map only `sub` values that begin `repo:<owner>/<repo>:`, and never use an org or repo `sub` template that leaves out `repo` or `repository_owner`.
- `issuer` and `jwks_uri` are plain https URLs (no userinfo, query or fragment). A `jwks_uri` whose host is an IP literal or `localhost` is refused: the gateway's fetch would never reach it.
- Limits: at most 10 registrations per tenant, 32 subjects per registration, `max_lifetime_seconds` 60 to 7200, audience and subject values up to 256 bytes, each subject a live agent of the tenant.
- A malformed payload is 400 `invalid`. Filing or approving a change that could not apply now is 412 `trusted_issuer_not_applicable`: a mapped agent is deleted or of another tenant, the pair is taken, an eleventh name, a remove of an unknown name, or a `base_revision` that is not the current one. These checks are advisory: a change that can no longer apply when it executes (an agent deleted since approval, a pair another tenant executed first, an eleventh registration) is recorded `failed`, never retried or left waiting.

## Replacing and removing

A second `put` of the same name replaces the registration whole (its revision advances by one). `{"action": "remove", "name": "github-ci"}` deletes it. Both go through the same admin-and-change-approver request.

Name the registration a change was written against with `base_revision` in the payload of a `put` or a `remove`: the `revision` the registration had when you read it, or `0` for a `put` of a name that must not be registered yet. Filing and approving are then 412 `trusted_issuer_not_applicable` unless that is still the current revision, and the write itself checks it again: a change overtaken after its approval is recorded `failed` and changes nothing. Read the registration again and file a new request. A name that is removed and registered again starts at revision 1 again. A change filed before the new registration is refused in the same way, even when the number is the same. If the name was removed and registered again after you read it but before you filed, the change is accepted: the approver sees the registration it would replace in `review.current`. The comparison uses the clocks of control-api and worker-temporal, so a change filed within moments of the registration can be refused; file it again. Without `base_revision` a change replaces or removes whatever is registered when it executes, including a registration its approver never saw.

**Upgrading and rolling back.** worker-temporal makes the check at the write, and an older one ignores `base_revision`. One `helm upgrade` replaces control-api and worker-temporal together, so do not file or approve trusted issuer changes until both deployments have finished rolling out. If you roll them out separately, roll out worker-temporal first. Before a rollback, reject the pending requests that carry `base_revision` and let the approved ones execute; then roll back control-api first.

Admins read the registrations at `GET /v1/trusted-issuers` and `GET /v1/trusted-issuers/{name}` (`entitlement.manage`; 404 with the `agp.identity` pack off).

## Who else sees a registration

The registration is also in its change request's payload, which every sod read role (admin, operator, agent-owner, auditor, security-lead, change-approver) sees through `GET /v1/change-requests`, as for every kind. The single read (`GET /v1/change-requests/{id}`) also shows them the registration the change would replace or remove, with its revision, in `review.current` (`null` when there is none) and the names of the agents both map to in `names`. No secret is in it: the keys are public and fetched at verification, never stored. Redacting `subjects` is a follow-up.

## What the gateway checks

A token whose `iss` is the platform's JWT-SVID issuer never reaches the directory. Any other token must have:

- exactly one audience, and (iss, aud) registered by an **active** tenant (suspended, offboarding and offboarded tenants' registrations drop out);
- alg `RS256`, `RS384`, `RS512`, `ES256` or `ES384`, a `kid`, and `typ` absent or `JWT`, `JOSE`, `at+jwt`, `application/at+jwt`;
- `iat` and `exp`, with `exp - iat` at most the registration's cap; no skew on expiry, the gateway's skew on `nbf` and `iat`;
- a `sub` the registration maps to a live agent;
- a signature by a key of the registration's JWKS (RSA at least 2048 bits, P-256 for ES256, P-384 for ES384, the key's own `alg` and `use` respected), checked last.

Refusals are 401 with the reasons of `toolgw.workload_identity_rejected` (`wrong_issuer`, `audience`, `bad_signature`, `long_lived`, `expired`, `not_yet_valid`, `malformed`, plus `issuer_unavailable` and `unmapped_subject`). An envelope naming another tenant than the registration's is 404 at the gate.

## Timings

- The directory of registrations is re-read every **30 s**; a snapshot older than **5 min** answers nothing, so every federated token is refused while the database is unreachable for longer.
- A JWKS is fresh for **10 min**. An unknown `kid` refetches at most once per **30 s** per registration. A JWKS that cannot be refreshed is used for up to **1 h**, then the registration answers `issuer_unavailable`.
- A fetch takes at most **5 s** (https only, TLS 1.2 or later, certificate verified, no proxy, no redirect, 64 KiB, 32 keys, private and metadata addresses refused). One fetch runs per registration at a time, and it never delays a token whose `kid` is cached and fresh, or another registration.
- **IdP key rotation:** a token signed by a new key has an unknown `kid`, which triggers a refetch (within 30 s of the previous attempt it waits for the next window).
- **Removal:** an executed remove request stops the registration's tokens within one refresh (30 s).

## Revoking fast

- The IdP's own signal: with the SSF receiver on, a CAEP or RISC revocation for a mapped subject kills the agent within seconds ([ssf-receiver.md](ssf-receiver.md)).
- The tenant's own remove request: two humans, then effective within 30 s of execution.
- The tenant kill switch: the operator's per-tenant emergency stop, which the gateway already enforces (`internal/exec/toolgw/kill_*.go`). Suspending the tenant also drops its registrations within one refresh.
- Unsetting `TOOLGW_TRUSTED_ISSUERS` turns federation off for every tenant at the next boot.

A per-registration operator disable is not supported yet.

## Metrics, logs and the alert

| Series | Meaning |
|---|---|
| `wim_trusted_issuer_directory_refresh_total{result="ok"\|"failed"}` | Directory reads. |
| `wim_trusted_issuer_directory_age_seconds` | Seconds since the last read; -1 before the first. |
| `wim_trusted_issuer_directory_registrations` | Registrations in the current snapshot. |
| `wim_trusted_issuer_jwks_fetch_total{result="ok"\|"failed"\|"refused"}` | JWKS fetches; `refused` is a URL the egress guard refused. |

Alert when the age exceeds 300 (every federated token is then refused), or stays -1 for more than 5 min after start (the directory never loaded). `wim_trusted_issuer_directory_registrations` at zero while `GET /v1/trusted-issuers` lists some means the migration owner does not bypass RLS, so the directory function cannot read across tenants.

Logs carry fixed text and registration ids only, never a token, claim, URL, key or subject value: `wim.trusted_issuer_directory_failed`, `wim.trusted_issuer_skipped trusted_issuer_id=…`, `wim.trusted_issuer_jwks_failed trusted_issuer_id=…`.

worker-temporal logs `sod.trusted_issuer_apply_refused` at WARN with one attribute, `cause`, when an approved change is recorded `failed` because it can no longer apply: `not_current` (the registration is gone, or is not the one `base_revision` names), `duplicate` (the name or the issuer and audience pair is registered), `constraint` (a mapped agent was deleted, or an eleventh registration) or `guard` (the database refused the request). Read the registration again and file a new change.

## Not covered

- Bearer replay within a token's lifetime is covered when the gateway turns it on: DPoP-bound tokens and the single-use guard (`docs/operator/token-replay.md`, `TOOLGW_REPLAY_GUARD`).
- The agent version claim, SPIFFE federation bundles, OIDC discovery, Entra app-specific keys (`jwks_uri` with `?appid=`), IdPs on private addresses, a per-operator egress allow-list for issuers and domain-ownership checks.
- A UI for registrations.
