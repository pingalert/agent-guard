# SSF/CAEP receiver

## What it is

control-api can receive pushed Security Event Tokens (SETs, RFC 8417) from a tenant's IdP at `POST /v1/ssf/events` (push delivery, RFC 8935). When the IdP revokes a subject that one of the tenant's trusted-issuer registrations ([trusted-issuers.md](trusted-issuers.md)) maps to an agent, control-api engages an **agent kill** on that agent, so every kill enforcement point (Tool Gateway, model gateway, context firewall, PeerCalls, run start, approvals) refuses it within seconds.

- **The SET is the credential.** The route takes no session, pack or CSRF token. Only a SET signed by a key of the JWKS of the registration whose `issuer` and `audience` equal the SET's `iss` and its one `aud` acts on anything.
- **The tenant is always the registration's**, never a claim's.
- **Signals only take away.** A revoking event engages a kill; nothing a SET says re-enables one. `account-enabled` is accepted and ignored. Recovery is the usual kill recovery: an acknowledge, then the maker-checked re-enable.
- **One live receiver kill per agent.** While the agent holds a live kill the receiver engaged, further revoking events are recorded against it (`held`) and engage nothing, so one IdP disable (session revoked, account disabled, credential changed) needs one recovery.
- **Suspended tenants.** A suspended or offboarding tenant's registrations still answer SETs, so its IdP's revocations still kill (suspension refuses new work, never a signal that only restricts). An offboarded tenant's SETs answer 400 `invalid_key`. Federated access tokens still need an active tenant.

For tenant admins and the release notes: **with the receiver on, a trusted-issuer registration lets its IdP kill the agents it maps.**

## Turning it on

- Set `CONTROL_API_SSF_RECEIVER=enabled`. It requires the database and the kill composition (`CONTROL_API_KILL_*` with `agp.tools` or `agp.hybrid` enabled at install); otherwise the boot fails and names the variable. Any other value is a boot error. Unset, the route is the 404 of an unknown route and nothing is read.
- Governance 0046 (`agp_trusted_issuer_signal_directory()`) must be applied. Any release that carries the receiver applies it in its migrate step.
- control-api now reads the trusted-issuer directory itself (every 30 s) and fetches the registrations' JWKS under the same egress guard as the Tool Gateway: allow control-api's egress to those hosts.
- The Helm chart does not pass the variable yet.
- **Ingress.** The receiver sits on control-api's human listener, which also serves sessions, the admin routes and `/metrics`. The IdP-facing ingress must publish **only** `POST /v1/ssf/events`: restricted by path and method, limited to the IdPs' source ranges where the IdPs publish them, with a per-source rate limit. Never publish the whole listener. Volumetric floods are that ingress's job: nothing before the signature check is rate-limited in control-api, and nothing an unsigned caller sends delays a signed SET.

## Configuring the IdP's stream

| Stream setting | Value |
|---|---|
| Endpoint | `https://<control-api host>/v1/ssf/events` |
| Delivery | push (RFC 8935), media type `application/secevent+jwt` |
| Issuer (`iss`) | the registration's `issuer` |
| Audience (`aud`, exactly one) | the registration's `audience` |
| Signing keys | in the registration's `jwks_uri`: RS256, RS384, RS512, ES256 or ES384, each SET with a `kid` |
| Subject | `sub_id` (or the event's `subject` member) as `iss_sub` with the registration's issuer and a mapped `sub`, or `complex` whose `user` is such an `iss_sub` |

Each SET carries `typ` `secevent+jwt`, no `crit`, `iat` (not more than 60 s ahead, not older than 24 h), a `jti` of at most 256 bytes and exactly one event; the body is at most 16 KiB. A stream setup's SSF `verification` event shows as an `ssf.receive` audit row with result `verification`.

## What each event does

| Event type (short name) | Condition | Action | Kill reason |
|---|---|---|---|
| CAEP `session-revoked` (`caep.session-revoked`) | a mapped subject | agent kill | `ssf:caep.session-revoked` |
| CAEP `credential-change` (`caep.credential-change`) | `change_type` `revoke` or `delete` | agent kill | `ssf:caep.credential-change` |
| RISC `account-disabled`, `account-purged`, `credential-compromise`, `sessions-revoked` | a mapped subject | agent kill | `ssf:risc.<name>` |
| CAEP `credential-change` with `create` or `update` | a mapped subject | ignored, receipted | none |
| RISC `account-enabled` (`risc.account-enabled`) and every other type (`other`) | a mapped subject | ignored, receipted | none |
| SSF `verification` (`ssf.verification`) | none | receipted | none |
| any event | no subject this registration maps | counted (`unmapped`) | none |
| a revoking event | no subject at all | 400 `invalid_request` | none |
| a revoking event | the agent holds a live receiver kill | receipted `held` against that kill, no new kill | none |

The kill is engaged as the fixed principal `00000000-0000-7000-8000-000000004180` (role operator), which `audit-archive` refuses as `--principal`.

## Answers

| Status | Meaning | The transmitter |
|---|---|---|
| 202, no body | Verified and acted on (`engaged`, `replayed`, `held`, `ignored`, `unmapped`, `verification`). | done |
| 400 `{"err", "description"}` | Refused for good: `invalid_request` or `invalid_key`. | must not resend |
| 429, `Retry-After: 1` | The registration sent more than 20 verified SETs a second (burst 100). | retries |
| 503, `Retry-After: 5` | The receiver cannot decide now (see the stages below). | retries |

A retry is safe: the same SET finds the kill it engaged (`held` while it is live, `replayed` after a re-enable).

The 400 descriptions are fixed texts; the `ssf.set_refused` log line names a reason code that tells you what to check:

| Reason | `err` | What to check |
|---|---|---|
| `content_type` | `invalid_request` | The stream posts `application/secevent+jwt`. |
| `body` | `invalid_request` | The body is one SET of at most 16 KiB. |
| `malformed` | `invalid_request` | The body is a compact JWS (three base64url parts) with no `crit` header. |
| `typ` | `invalid_request` | The SET's `typ` is `secevent+jwt` (not an access token). |
| `claims` | `invalid_request` | `iss`, exactly one `aud`, a numeric `iat`, a `jti` (at most 256 bytes) and exactly one event are present. |
| `stale` | `invalid_request` | `iat` within 60 s ahead and 24 h behind: the IdP's clock, or a backlog after a long outage. |
| `no_subject` | `invalid_request` | A revoking event names its subject (`sub_id` or the event's `subject`). |
| `alg` | `invalid_key` | An accepted alg and a `kid` of at most 256 bytes. |
| `no_registration` | `invalid_key` | A registration with exactly this `issuer` and `audience` exists and its tenant is not offboarded. |
| `signature` | `invalid_key` | The SET is signed by a key of the registration's JWKS. |

`no_registration` and `signature` answer the same body, so a caller cannot tell whether a pair is registered from a 400.

The `ssf.receiver_unavailable` log line names the stage of a 503: `directory` (the directory has not loaded or is older than 5 min), `keys` (no JWKS under 1 h old), `kid` (the registration's keys do not hold the SET's `kid`), `busy` (16 SETs already in flight), `held_read`, `actor`, `engage`, `engaged_scope` or `receipt` (the database). A 503 of stage **`kid`** means the IdP signs with a key the registration's JWKS did not hold at the last fetch; the directory fetches at most once per 30 s per registration, so the retry succeeds once the key is published. **Publish a new signing key in the JWKS at least 30 s before signing with it.**

**Signals lost to a final 400.** An `iat` over 24 h old (after a long 503 outage), a clock fault beyond 60 s, or a SET sent before a new registration or subject mapping took effect (up to 30 s after its approval) is refused for good. The remedy: reconcile against the IdP's own delivery log and engage the kill by hand through the kill API.

## Timings ("within seconds")

- The kill is committed before the 202 and published (or, if that publish fails, republished by the heartbeat within TTL/3).
- control-api's own enforcement points read Postgres and refuse the agent at once.
- The Tool Gateway refuses it within TTL/2 of the 202: 15 s at the default `TOOLGW_KILL_TTL_SECONDS=30`, about TTL/4 typically (7.6 s measured); within TTL/3 + TTL/2 if the publish failed.
- Pending approvals and live runs are contained within about two containment intervals.
- A newly approved registration or subject mapping is accepted within 30 s (the directory refresh).

## Recovering an agent

Kill recovery, as for any kill: an operator acknowledges, then a maker-checked re-enable. One IdP disable leaves one kill, because further revoking events while it is live are receipted `held`. After its re-enable, a **new** SET from the IdP kills again; the same SET, re-encoded or re-signed, never does (`replayed`). A wrong kill (an IdP error, a mis-mapped subject) is re-enabled the same way; its reason (`ssf:<event>`), the `kill.engage` row and the `ssf.receive` receipt say where it came from.

## Metrics, logs and audit

| Series | Meaning |
|---|---|
| `ssf_receiver_sets_total{result}` | Requests by result: `engaged`, `replayed`, `held`, `ignored`, `unmapped`, `verification`, `invalid_request`, `invalid_key`, `rate_limited`, `unavailable`. |
| `wim_trusted_issuer_directory_*`, `wim_trusted_issuer_jwks_fetch_total` | The receiver's own directory, on control-api's registry when the receiver is on ([trusted-issuers.md](trusted-issuers.md)). |

Logs carry fixed text, the result, a reason code or stage, the registration id, the event's short name and the kill id's digest; never the SET, a claim, a subject, an agent id, the tenant id, the issuer, a URL, the idempotency key or a raw kill id:

- `ssf.kill_engaged` (INFO): `trusted_issuer_id`, `event`, `kill_id_sha256`, `replayed`.
- `ssf.set_refused` (WARN): `result`, `reason`.
- `ssf.receiver_unavailable` (ERROR): `stage`, `trusted_issuer_id`.

The refusal line and the `unavailable` lines of the stages before the signature (`directory`, `keys`, `kid`) share a log budget of 100 lines a second (burst 200); beyond it such a request is counted, not logged. Every other stage is always logged.

Audit: the kill service's `kill.engage` row and `platform.kill.engaged` event; the receiver's `ssf.receive` row (actor `service:ssf-receiver`, resource `trusted_issuer`) for every verified SET that names a mapped agent and for every verification event, with digests only (`event`, `result`, `trusted_issuer_id_sha256`, `jti_sha256`, `set_sha256`, and `kill_id_sha256` for a kill or a held one).

PromQL to watch (no alert rules ship yet):

- `increase(ssf_receiver_sets_total{result="unavailable"}[10m]) > 0`: signals are being retried. If the `kid` stage dominates while `wim_trusted_issuer_jwks_fetch_total{result="failed"}` stays flat, it is a probe or a key rotation, not lost signals.
- A steady `rate(ssf_receiver_sets_total{result="invalid_key"}[10m])`: a misconfigured stream or a probe; read the reasons in `ssf.set_refused`.
- `wim_trusted_issuer_directory_age_seconds > 300` on control-api: every SET answers 503.

## Not covered

- Poll delivery (RFC 8936), stream management, encrypted SETs.
- A real IdP verified end to end: every test SET is a fixture signed at test time.
- A per-registration opt-in or a separate stream audience; token-level revocation instead of a kill.
- Alert rules, Helm wiring of the variable and the ingress restriction.
