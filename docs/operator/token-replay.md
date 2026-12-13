# Token replay guard and DPoP

## What it is

An agent that calls the Tool Gateway with a JWT (a JWT-SVID, or a token of a tenant's trusted issuer, `docs/operator/trusted-issuers.md`) sends a bearer credential: anyone who captures it can replay it until it expires. The Tool Gateway now offers two defences, both in `internal/shared/wim/presented.go`:

- **DPoP** (RFC 9449): the token carries `cnf.jkt`, the thumbprint of a key the agent holds, and each request carries a fresh proof signed with that key (`Authorization: DPoP <token>` plus one `DPoP: <proof>` header). A captured request cannot be replayed (each proof is accepted once) and the token cannot be used without the key.
- **The single-use guard**: an unbound token living longer than 60 s (`exp - iat`) must carry a `jti` and is accepted once.

An X.509-SVID over mTLS already proves possession of its key and is unaffected.

## Turning it on

Set `TOOLGW_REPLAY_GUARD` on the Tool Gateway (read at boot only):

| Value | DPoP | Unbound JWT living more than 60 s |
|---|---|---|
| `off` or unset | refused (`dpop_unavailable`) | reusable until it expires (as before) |
| `dpop` | accepted, each proof once | reusable until it expires |
| `enforce` | accepted, each proof once | needs a `jti`, accepted once |

`dpop` and `enforce` need `AGP_IDENTITY_ENABLED=true` and the gateway's shared Valkey, `TOOLGW_VALKEY_ADDR` with `TOOLGW_VALKEY_PASSWORD` (or its `_FILE` form; the `TOOLGW_VALKEY_*` TLS settings apply, `docs/operator/valkey-tls.md`). Boot fails otherwise. A least-privilege ACL user must allow `wim:replay:*` with `SET` (PX NX) (the "One ACL user per release" table in `docs/operator/valkey-tls.md`); without it every claim is refused and so is every credential that needs one. The instance must also run `maxmemory-policy noeviction` (below).

From this release, whatever the setting, any `cnf` is refused at every gateway: a JWT whose `cnf.jkt` binds a key is never accepted as a bearer token (`dpop_required`; it is usable only as DPoP with `dpop` or `enforce` on), and a `cnf` naming anything else (an mTLS certificate thumbprint, a `jwk`) is refused (`binding_unsupported`). A tenant's trusted issuer that mints `cnf` (an Okta app with DPoP required, Entra PoP's `cnf.jwk`) therefore has its tokens refused. The chart does not render `TOOLGW_TRUSTED_ISSUERS`, so only local and compose deployments can be affected.

The Helm chart does not pass `TOOLGW_REPLAY_GUARD` yet; this covers local and compose deployments.

## What clients must do

- **Under `enforce`**: mint a fresh token for every call (a new `jti`), use a token living at most 60 s, or bind it with DPoP. A retry after a network failure needs a new token too. Clients that keep one token in a file and reuse it (the `agent-guard-hook` token file, a cached IdP access token, a SPIRE JWT-SVID with the chart's 300 s TTL) are refused from their second call. Hosted agents that use their X.509-SVID are unaffected.
- **For DPoP**: get a token whose `cnf.jkt` is the RFC 7638 SHA-256 thumbprint of the agent's public key (an IdP that supports DPoP issues one), then send each request with `Authorization: DPoP <token>` and one `DPoP` header holding a proof:
  - header: `typ` `dpop+jwt`, `alg` `ES256`, `ES384` or `RS256`, `jwk` the public key (EC P-256 or P-384, or RSA of at least 2048 bits), no `crit`;
  - claims: `jti` (16 to 256 bytes, unique), `htm` (the method, exactly), `htu` (the URI the agent called: scheme, host and path; the query and fragment are ignored, a default port may be given or not), `iat` (now; at most 60 s old and at most the gateway's clock skew, 30 s, ahead) and `ath` (the base64url SHA-256 of the access token).
  - Server nonces are not used.
- The gateway rebuilds the request URI from the connection (`https` over TLS, else `http`), the `Host` header and the path. A proxy that terminated TLS or rewrote `Host` in front of tool-gw would make every proof `dpop_invalid`; the hosted gateway terminates its own TLS.
- A token (under `enforce`) and a DPoP proof are spent when the request authenticates. Any later refusal or failure of that request (429, another 4xx, 5xx, a lost response, or a 401 `replay_unavailable` whose write reached Valkey) consumes it. A retry needs a new token or proof, and a 401 `replayed` on a retry means exactly that.

## What the gateway checks, and in which order

1. Every check of the token itself, exactly as before (issuer, audience, lifetime, signature; trusted-issuer registration).
2. Its binding: `cnf` absent is unbound; `cnf` `{"jkt": ...}` is DPoP-bound; anything else is refused.
3. A DPoP request: one proof, valid as above, for this token and this request; then its `jti` is spent.
4. An unbound token under `enforce` that lives longer than 60 s: its `jti` is spent.

The replay cache is asked last, so a forged token or proof never spends a `jti`. Spent values are kept in Valkey as `wim:replay:tok:<digest>` (a token's `jti` under its tenant and issuer, until `exp` plus 60 s) and `wim:replay:dpop:<digest>` (a proof's `jti` under its key, until `iat` plus 120 s). The digest is SHA-256 of the scope (the token's tenant and issuer, or the proof key's thumbprint) and the `jti`; no token, `jti`, thumbprint, tenant or issuer is stored in clear. Because the tenant is part of a token's key, a tenant that registers another tenant's issuer string spends only its own keys. Keys expire on their own; nothing needs cleaning.

## When Valkey is down

The guard fails closed: a DPoP request, and under `enforce` an unbound token living longer than 60 s, is refused (401, `replay_unavailable`) until Valkey answers again. Unbound bearer tokens under `dpop`, tokens of at most 60 s and X.509-SVIDs keep working. A client cannot tell this 401 from a bad credential; the log line and the metric below can.

To relax the guard during an outage, set `TOOLGW_REPLAY_GUARD=dpop` (bearer tokens become reusable again, DPoP still needs Valkey) or `off` (DPoP-bound tokens are then refused) and restart the gateways.

## What the guard needs from Valkey

Fail-closed covers errors only. A spent key that disappears before its TTL makes the next claim of that value fresh, and the replay is accepted. So:

- **`maxmemory-policy noeviction`** on the instance behind `TOOLGW_VALKEY_ADDR`. Every replay key has a TTL, so any `volatile-*` or `allkeys-*` policy can evict spent keys under memory pressure (managed Valkey and Redis services often default to `volatile-lru`). With `noeviction`, a full instance answers writes with an OOM error, which the guard refuses as `replay_unavailable`. The in-chart Valkey sets no `maxmemory` (it never evicts); for an external Valkey this is the operator's setting. tool-gw does not check it at boot yet.
- **Data loss is a residual risk.** A restart that loses writes since the last snapshot (the in-chart Valkey keeps default RDB snapshots), a failover before asynchronous replication, or `FLUSHALL` re-admits spent proofs for at most 150 s and spent single-use tokens until their `exp` plus 60 s (at most 2 h 1 min for a trusted issuer's token).
- **Sizing.** Each accepted DPoP request writes one key (about 100 bytes plus Valkey's per-key and expiry overhead) kept for at most 150 s, and each accepted single-use token one key kept until `exp` plus 60 s. Plan for the per-key size × the peak accepted requests per second × 150 s, plus the single-use tokens alive at once. No limit applies before the claim: the per-tenant gateway quota (`TOOLGW_GATEWAY_PER_MINUTE`) runs after authentication on invoke, and the identity route has none, so one agent with a bound token and its key can write keys as fast as it mints proofs, into the Valkey that every tenant's limiter, kill, HITL and taint checks share. A pre-claim per-tenant limit is a follow-up; watch `valkey_client_commands_total{result="pool_timeout"}` (the shared pool saturating) and the rate of `wim_replay_claims_total{kind="dpop",result="fresh"}` (keys being written).

Rendering `TOOLGW_REPLAY_GUARD` in the Helm chart waits for that limit (or a hosted Valkey sized for the accepted claim rate) and for `noeviction` in every hosted Valkey.

## Refusals, logs and metrics

Every refusal is a 401 logged as `toolgw.workload_identity_rejected reason=<reason>`:

| Reason | Meaning |
|---|---|
| `dpop_required` | a DPoP-bound token sent as `Bearer` |
| `binding_unsupported` | a `cnf` other than `{"jkt": ...}` |
| `dpop_unbound` | `Authorization: DPoP` with a token that has no `cnf.jkt` |
| `dpop_invalid` | no proof, more than one, or a proof that breaks a rule above (also a `DPoP` header beside `Bearer`) |
| `dpop_replayed` | a proof presented before |
| `dpop_unavailable` | DPoP while `TOOLGW_REPLAY_GUARD` is off |
| `jti_required` | under `enforce`, an unbound token living longer than 60 s without a usable `jti` |
| `replayed` | under `enforce`, an unbound token presented before |
| `replay_unavailable` | Valkey could not answer |

A `DPoP` header beside a client certificate is `ambiguous_credentials`.

`wim_replay_claims_total{kind="tok"|"dpop",result="fresh"|"replayed"|"unavailable"}` counts the cache's answers (registered only when the guard is on; every series starts at 0). Watch `result="unavailable"` (Valkey trouble) and `result="replayed"` (a client reusing tokens, or a replay attempt). The shared client's own series are `valkey_client_*`.

## Not covered

- Certificate-bound tokens (RFC 8705, `cnf.x5t#S256`), server nonces, a `WWW-Authenticate: DPoP` challenge and a per-registration (per-tenant) choice of the guard.
- A per-tenant limit before the claim, and a boot-time check of `maxmemory-policy`.
- control-api's local agent bearer refuses DPoP-bound tokens but applies no replay guard.
- Helm wiring of `TOOLGW_REPLAY_GUARD`, and clients (agent-guard-hook, the SDKs, `cmd/local-svid`) minting `jti`s or DPoP proofs.
