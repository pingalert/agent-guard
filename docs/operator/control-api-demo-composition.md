# Control API demo composition

This guide covers the ten control-api variables that complete the demo path:
- the packs default;
- the runtime registry;
- the model gateway;
- the local plain-HTTP object store;
- the marketplace verifier.

Each variable is boot-validated. A set but invalid value stops the process, and the error names the variable without printing file bytes. With every variable unset the composition is unchanged:
- the model-gateway route is 503 and ext_proc denies;
- started runs stay `running`;
- marketplace approvals are 412 (untrusted key);
- a plain-HTTP object-store endpoint refuses boot.

The data plane's control-api settings are no longer accepted: each one refuses start when set, naming itself (`dataPlaneSettings`, `cmd/control-api/config.go:398-416`).

Login and logout auditing needs no variable. With `CONTROL_API_DATABASE_URL_FILE` set, every login, logout and session expiry appends one audit row:
- action `identity.login`, `identity.logout` or `identity.session_expire`;
- resource `session`;
- the actor is the tenant/principal digest.

The session id is never stored. When a database is configured and the audit append fails, the login or logout fails closed with a 503.

The local compose file and the platform chart pass some of these variables (see `deploy/local/docker-compose.yml` and `deploy/helm/platform/templates/control-api.yaml`); set the others by hand.

## Variables

| Variable | Values | Where |
|---|---|---|
| `CONTROL_API_PACKS_DEFAULT` | `enabled` or unset | local; dedicated and hybrid-control demo installs pass it explicitly. Boot refuses it in `staging` and `prod-saas` |
| `CONTROL_API_RUNTIME` | `noop`, `script` or unset | needs `CONTROL_API_DATABASE_URL_FILE`. `noop` is local/ci only, because a noop run never ends |
| `CONTROL_API_RUNTIME_SCRIPT_FILE` | path to a script document | only with `CONTROL_API_RUNTIME=script` |
| `CONTROL_API_MODEL_GATEWAY_FILE` | path to a `control-api-model-gateway.v1` file | any environment. `http` upstreams are accepted in local/ci only |
| `CONTROL_API_MODEL_GATEWAY_MOCK` | `enabled` or unset | only when `CONTROL_API_ENVIRONMENT` is literally `local` |
| `CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS` | comma-separated single DNS labels, 1 to 8 | only when `CONTROL_API_ENVIRONMENT` is literally `local`, and with `OBJECT_STORE_ENDPOINT` set |
| `CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE` | path to one PEM `PUBLIC KEY` (ECDSA P-256) | any environment |
| `CONTROL_API_MARKETPLACE_VERIFIER_KEY_ID` | `^[a-z0-9][a-z0-9._-]{0,63}$` | optional; it needs the key file |
| `CONTROL_API_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE` | path to one PEM `PUBLIC KEY` (ECDSA P-256) | **local demo only**: only when `CONTROL_API_ENVIRONMENT` is literally `local`. See "Agent identity for approvals" |
| `CONTROL_API_SPIFFE_TRUST_DOMAIN` | a SPIFFE trust domain | only with the key file above |

A configured model gateway (the file, the mock or both) also requires:
- `CONTROL_API_DATABASE_URL_FILE`, which holds the spend ledger; without it control-api does not start;
- `CONTROL_API_VALKEY_ADDR`, which caches the tenant budget;
- all four `OBJECT_STORE_*` values, which hold the prompts;
- outside local, a non-empty `CONTROL_API_VALKEY_PASSWORD_FILE`.

At boot the process logs one line:

```
control-api completion packs_default=<on|off> runtime=<name|off> model_gateway=<file|mock|file+mock|off> marketplace_key_id=<id|off>
```

## Local demo values

```
CONTROL_API_ENVIRONMENT=local
CONTROL_API_PACKS_DEFAULT=enabled
CONTROL_API_RUNTIME=script
CONTROL_API_RUNTIME_SCRIPT_FILE=/etc/control-api/runtime-demo-script.json
CONTROL_API_MODEL_GATEWAY_MOCK=enabled
CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS=minio
OBJECT_STORE_ENDPOINT=http://minio:9000
CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE=/etc/control-api/marketplace/verifier.pem
```

The demo files are `cmd/control-api/testdata/runtime-demo-script.json` and `cmd/control-api/testdata/model-gateway.json`. The compose and chart tasks mount these.

## Agent identity for approvals (local demo only)

In the local demo an agent files the approval of its own held tool call. Compose runs no SPIRE, so the agent authenticates with a token of the local issuer, the same issuer the Tool Gateway trusts in `local` (`docs/operator/tool-gateway.md`, "Local demo").

```
CONTROL_API_ENVIRONMENT=local
CONTROL_API_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE=/run/secrets/local-issuer-public-key   # the public half only
CONTROL_API_SPIFFE_TRUST_DOMAIN=<the gateway's TOOLGW_SPIFFE_TRUST_DOMAIN>
CONTROL_API_SPIFFE_JWT_ISSUER=<the gateway's TOOLGW_SPIFFE_JWT_ISSUER>
```

**This relaxes a production rule and exists only in `local`.** control-api refuses to start when the key file is set and:
- `CONTROL_API_ENVIRONMENT` is not set to exactly `local`. Unset does not count, and neither does `ci` or any hosted environment;
- `CONTROL_API_SPIFFE_TRUST_DOMAIN` or `CONTROL_API_SPIFFE_JWT_ISSUER` is missing, or the issuer is the FakeIssuer URI;
- `CONTROL_API_SERVICE_ALLOWLIST_FILE`, `CONTROL_API_SPIFFE_SOCKET` or `CONTROL_API_SERVICE_ADDR` is also set (the SPIRE service identity and this one are mutually exclusive);
- the file is unreadable or does not hold exactly one such key.

`CONTROL_API_SPIFFE_TRUST_DOMAIN` without the key file is refused too. Do not set any of this in a chart or a hosted deployment. Enabling it logs `control-api.local_issuer_enabled` at WARN.

The token goes in `Authorization: Bearer <token>`. Its rules are the gateway's, with another audience:
- the subject is `spiffe://<trust domain>/tenant/<tenant>/agent/<agent>`;
- the audience is `control-api` (`local-svid --audience control-api`); a `tool-gw` token is refused;
- the issuer is `CONTROL_API_SPIFFE_JWT_ISSUER`, the lifetime at most 900 seconds, the algorithm ES256 only.

The request becomes an agent principal of the token's tenant. It holds no role. It may call exactly five routes:

| Route | Rule |
|---|---|
| `POST /v1/approvals` | the envelope's principal must be this agent, typed `PRINCIPAL_TYPE_V1_AGENT`; the run it names must exist (412 `run_not_found`, nothing written) and must not be another agent's; the filed `risk_score` must not be lower than the score control-api recomputes (400 `risk_score_understated`) |
| `GET /v1/approvals/{id}` | only an approval this agent filed |
| `GET /v1/approvals/{id}/result` | the same |
| `POST /v1/agents/{id}/runs` | the start of its own run (what `agent-guard-hook` uses): the path agent must be the token's agent (another agent's is 404); the run is always attached, whatever the body says; the version must be one of that agent's; every other rule of a run start applies (an `Idempotency-Key`, an active agent, the run-start guards, the run-taint start). The audit row and event carry `started_by=agent`; the answer carries `lease_until` when run taint is on |
| `POST /v1/agents/{id}/runs/{run}/end` | the end of an attached run of its own agent (another agent's run is 404; a run that is not attached is 412), also one a person started and also while the agent is suspended. The audit row and event carry `ended_by=agent` |

Every other route answers 403 to an agent, whatever its pack state (reading a run, `GET /v1/agents/{id}/runs/{run}`, included). Another agent's approval and another tenant's are 404, and so are another agent's runs. The bearer must be the request's only credential: together with a session cookie, an `X-Ent-Local-*` header or `X-Ent-Service-Tenant` it is 401. An agent sends no CSRF token.

Two rules of `POST /v1/approvals` follow from who the caller is:

- **The envelope's principal type is the caller's own.** This holds for every requester, not only for agents. An agent files an envelope typed `PRINCIPAL_TYPE_V1_AGENT`; a person (a session, or the `X-Ent-Local-*` headers) files one typed `PRINCIPAL_TYPE_V1_USER`; a service one typed `PRINCIPAL_TYPE_V1_SERVICE`. Any other combination is 403, also when the principal id is the caller's own. The worker resumes an approved call as an agent only for an envelope typed as an agent, so a person cannot obtain that by typing their own id as one.
- **An agent's approval stores control-api's own risk assessment.** control-api recomputes the score and its breakdown for the filed call. A filed score below it is refused. Otherwise the approval keeps the recomputed `risk_score` and `risk_breakdown`, whatever the agent filed, and that is what `GET /v1/approvals/{id}`, the inbox and the approver see. The `agp.approval.request` audit row has the filed score as `reported_score` and the recomputed one as `recomputed_score`. A person's filed score and breakdown are stored as filed and there is no `recomputed_score`.

A call the gateway would never hold recomputes to 100 with a single line: `unknown_capability` (the registry has no such tool version) or `environment_not_allowed` (the tool is not usable in the envelope's environment).

A refused agent bearer is 401. It adds one to `control_api_service_plaintext_refused_total{credential="agent"}` and writes one WARN line, `control-api.bearer_refused` with `credential=agent`. The line has no other field: no token, claim, header or route. The same counter with `credential="service"` counts a bearer refused because the environment is not `local` or `ci`; that refusal writes no line.

`GET /v1/approvals/{id}/result` returns the output of the resumed call (`docs/operator/worker-governance-workflows.md`, "The result of a resumed call"). Besides the requesting agent, holders of `agent.manage` may read it.

## Packs default

A tenant without an `entitlements` row for an installed pack reads that pack as the install state: `enabled`, or `licensed` for a licensed install. The pack gate, module checks, ext_proc and the data-plane guard all share one entitlement store, so they all follow this reading.

These cases keep their result:
- an explicit row, including an explicit `off`;
- a pack the install sets to off;
- an unknown pack.

The gauge `control_api_packs_default_enabled` is 1 while the flag is on. The worker reads the same flag name through its own pack reader.

## Runtime registry

When the agent registry creates a run, through the run route, the run and the verified actor go to a bounded in-process queue (256 runs, 4 workers). A worker adopts the run once its creating transaction commits:
1. It re-authorizes the actor: `agent.manage`, `agp.core`, same tenant.
2. It starts the adapter.
3. It supervises the run to `succeeded` or `failed`, writing the `agp.agent.run.end` audit row and the `agp.agent.run.<state>` event.

Failure handling:
- A full queue fails the start closed: 503, nothing commits.
- A start that rolls back after the hand-off is abandoned within 5 s and never reaches the adapter.

The script document is `{"script":{"steps":[...]}}`:
- the steps are `run.output` steps, then one final `run.succeeded` or `run.failed`;
- `run.awaiting_input` is refused, because there is no resume route;
- step data is redacted string metadata only.

Metrics:
- `control_api_runtime_handoffs_total{result}`, where result is one of `adopted`, `queue_full`, `abandoned`, `start_failed`, `ended` or `refused`;
- `control_api_runtime_queue_depth`;
- `control_api_runtime_events_total{result}`, where result is one of `recorded`, `replayed`, `withheld`, `conflict` or `failed`; `failed` means events were lost (the store was unavailable after three attempts, or refused the event) and `conflict` that a recorded seq was written again with other content;
- `control_api_runtime_end_watch_total{result}`, where result is `stopped` (a run ended on another replica, or no longer stored, was stopped here), `stop_failed` or `read_failed` (both retried every 5 s);
- `control_api_runtime_leases_total{result}`, where result is `claimed` (a run adopted or started here), `refused` (the run ended, is attached, or another replica holds it), `failed` (the claim could not be made; the run is reclaimed after its deadline), `lost` (a renewal found another epoch; the adapter run was stopped here) or `fenced` (renewals failed until the lease would run out; the adapter run was stopped here); steady `fenced` means the database is unreachable from this replica, and `lost` above 0 means another replica reclaimed one of this replica's live runs;
- `control_api_runtime_reclaims_total{result}`, where result is `ended_failed` (supervisor gone, nothing recorded), `ended_from_record` (supervisor died after recording the end), `taken` (adopted, renewed or ended meanwhile; nothing done) or `error` (a list, claim, read or end failed; tried again once the lease just taken expires); `ended_failed` growing without a deploy means replicas are dying or losing the database;
- `control_api_runtime_taint_total{result}` (with `CONTROL_API_RUN_TAINT=enabled`), where result is `marked` (a supervised run was marked `taint_lost` here because its run-taint key was missing or not started), `marked_tenant_mismatch` (marked `taint_lost` here because another tenant owns its key), `mark_failed` (the mark did not commit; retried every end-watch tick), `revived` (a resumed run's restored key was re-armed here) or `revive_failed` (the arm failed: with a definite answer the run is marked again, with any other error the arm is retried at the next tick). All five are exported from zero. `marked_tenant_mismatch` is operator-only and the only place the two causes are told apart: the audit row, the CloudEvent and every API answer show both as a plain loss. `mark_failed` rising means this replica cannot write the run store; `revive_failed` means Valkey refused or did not answer the arm.

Limitation: Supervision is durable: each supervised run holds a 30 s lease that its replica renews every 5 s. Runs of a replica that exits or loses the database are ended `failed` by any replica within about 40 s (reason `supervisor_lost` in the run's events), or with the end their supervisor recorded. Runs queued when their replica exits are ended within about 2 minutes. A run is never restarted on another replica. Runs from before governance migration 0037 are never reclaimed. Noop runs idle until they are cancelled or their replica stops. A run cancelled on another replica is stopped by its supervising replica within about 5 s.

Attached runs hold no lease and are never reclaimed.

Durable supervision:
- Rollout: Apply governance migration 0037, then roll every control-api replica; until the roll ends, a new replica ends an old replica's runs two minutes after their insert.
- Owner check: An install whose function owner does not bypass RLS reclaims nothing and looks like one with no orphans; check with `SELECT r.rolsuper OR r.rolbypassrls FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner WHERE p.proname = 'agent_run_leases_expired'`.
- Recovery: Runs ended by reclaim carry `run.failed` with reason `supervisor_lost`; find them, as the migration owner, with `SELECT agent_run_id FROM agent_run_events WHERE event_type = 'run.failed' AND data->>'reason' = 'supervisor_lost'` and start them again.

A run started with `"attached": true` is never handed to this queue: the caller's own process runs it, and it stays `running` until `POST /v1/agents/{id}/runs/{run}/end`. See [Agent runs and the run timeline](agent-runs-timeline.md).

## Model gateway

Gateway file (strict JSON, at most 64 KiB; unknown, case-variant or duplicate keys are refused):

```json
{"schema":"control-api-model-gateway.v1","tenant_budget_micros":50000000,
 "models":{"demo-chat":{"upstream":"https://llm.internal/v1/chat/completions","upstream_model":"demo-chat-model",
   "key_file":"/etc/control-api/model-keys/demo-chat","reserve_micros":5000,
   "input_micros_per_token":10,"output_micros_per_token":30}}}
```

File rules:
- 1 to 32 models;
- model names match `^[a-z][a-z0-9._-]{0,63}$`, and `mock-echo` is reserved;
- `upstream` is an absolute `https` URL with no userinfo, query or fragment;
- `key_file` is absolute and non-empty;
- `visibility` is optional: exactly `public` or `private`, `public` when absent.

Each upstream is an OpenAI-compatible chat-completions endpoint:
- request: `POST` with `{"model":<upstream_model>,"messages":[{"role":"user","content":<prompt>}]}`, the key only in `Authorization: Bearer`, plus `Idempotency-Key`;
- 20 s timeout; redirects are never followed; TLS 1.2 or later;
- only a 200 is accepted, with a body under 1 MiB carrying `choices[0].message.content` and `usage`.

Key files are re-read on every call, so a key rotates without a restart.

The local-only mock serves model `mock-echo`:
- reservation 1000 micros, prices 1 and 1;
- the tenant budget is 1 000 000 micros when no file is configured;
- it answers `mock-echo sha256=<16 hex> bytes=<n>` and never echoes the prompt.

Prompts are read from the tenant's object-store prefix: `prompt_ref` is a tenant-relative key. There is no prompt upload route yet, so seed demo prompts directly in the object store under `tenants/<tenant_id>/<prompt_ref>`.

The gateway serves `POST /api/v1/model-gateway/completions` (pack `exec.modelgw`) and ext_proc, when `CONTROL_API_EXTPROC_ENABLED=true`.

With a database configured, every completion attempt writes one `agp.model.complete` audit row. The request accepts the optional fields `agent_id`, `agent_run_id` and `trace_id`; a call that names a running run, made by the run's agent or by a caller with `agent.manage`, is linked to it and its cost is appended to the cost ledger (any other call that names a run is 404). See [Agent runs and the run timeline](agent-runs-timeline.md#model-gateway).

**Spend ledger.** Each tenant's model spend is durable in Postgres (shared migration 0022). `model_spend_ledger` holds one immutable entry per reservation, settlement or release; `model_spend_balances` holds the running total that decides every reservation, atomically across replicas.
- **Valkey is only a cache.** `modelgw:<tenant_id>:micros` and `modelgw:<tenant_id>:rev` are a write-through cache of that total. Losing or flushing Valkey loses no spend. While Valkey is down, completions that name no run still succeed and `modelgw_budget_cache_total{op="write",result="failed"}` counts the missed writes; a completion that names a run still needs Valkey's run taint and fails closed.
- **With Postgres down**, every completion is 503 `budget_unavailable` before the provider is called.
- **No period.** The spend never resets, so a tenant that reaches `tenant_budget_micros` is refused (429) until the limit is raised or its spend is corrected. Budget periods are not supported yet.
- **Corrections.** A correction is one ledger entry, written under change control by the migration owner (the role that runs shared migrations), in one transaction that first binds the tenant:
  ```sql
  BEGIN;
  SELECT set_config('app.tenant_id', '<tenant_id>', true);
  INSERT INTO model_spend_ledger (tenant_id, id, kind, micros) VALUES ('<tenant_id>', '<new UUIDv7>', 'correction', <signed micros>);
  COMMIT;
  ```
  - The owner check, `SELECT r.rolsuper OR r.rolbypassrls FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner WHERE p.proname = 'model_spend_apply'`, shows whether the owner bypasses row-level security; when it does not, the `set_config` line is what lets the correction and the trigger's balance update through.
  - A negative amount lowers the spend. Never update `model_spend_balances` directly. A correction that would take the spend below zero is refused.
  - Leave the spend of in-flight reservations: a correction below it makes their releases fail (`modelgw.budget_release_failed`).
  - The cache shows the old total until the tenant's next completion or `Spent`; no decision reads it.
- **Before this release.** Spend recorded in Valkey before this release is not carried into the ledger: each tenant starts at zero.
- **Retention.** Entries are kept; there is no pruning yet.
- **After a database restore**, delete every tenant's `modelgw:<tenant_id>:micros` and `modelgw:<tenant_id>:rev`: cached revisions above the restored ones are otherwise kept until passed (no decision reads them).
- **The drift check**, run as a role that bypasses row-level security, returns no row:
  `SELECT b.tenant_id FROM model_spend_balances b LEFT JOIN (SELECT tenant_id, sum(micros) s, count(*) n FROM model_spend_ledger GROUP BY tenant_id) l USING (tenant_id) WHERE b.spent_micros <> coalesce(l.s, 0) OR b.revision <> coalesce(l.n, 0)`
- **Metrics.** `modelgw_budget_ledger_writes_total{kind,result}` and `modelgw_budget_cache_total{op,result}`; the log `modelgw.budget_ledger_failed` names the failed operation and its SQLSTATE.
- **Rollout.** Apply shared migration 0022 before rolling control-api. A new control-api on the old schema answers every completion 503 `budget_unavailable`.

**Model visibility.** A completion's classification is the request's `classification` joined with the taint of the run it names (`agent_run_id`). A public model receives no completion whose classification holds `secret` or `pii`: it is refused with 403, reason `secret_to_public` or `pii_to_public` on the audit row, before anything is spent. Mark tenant-controlled models `"visibility": "private"`; a model without the field is public. `mock-echo` is private. Only the exact tokens `secret` and `pii` are refused: other tokens, for example `pii_redacted`, pass. A completion that names a run needs `CONTROL_API_RUN_TAINT=enabled` (it is 503 otherwise); the platform chart sets it wherever it composes the model gateway outside the hybrid planes. Rolling back to a release that predates model visibility needs `visibility` removed from the file first, because the older parser refuses the field. Use a private (tenant-controlled) model for `CONTROL_API_INJECTION_MODEL`: the injection classify route names no run, so the run's taint does not reach its completions.

## Plain-HTTP object store (local)

`CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS=minio` lets `OBJECT_STORE_ENDPOINT=http://minio:9000` boot.

What is refused:
- dotted names, IP literals and names containing `metadata`;
- duplicate entries, or more than 8;
- any environment other than a literal `local`.

The object store validates the allowlist again when it is built.

## Marketplace verifier

`CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE` holds one ECDSA P-256 `PUBLIC KEY` (a `cosign generate-key-pair` public key). Approvals signed by the matching private key over the listing statement are accepted.

The key id is set in one of two ways:
- `CONTROL_API_MARKETPLACE_VERIFIER_KEY_ID`, when set;
- otherwise derived as `sha256-` plus the first 32 hex characters of the SHA-256 of the key's SPKI DER.

The boot line prints the id (`marketplace_key_id=`). Approvers send that id as `signing_key_id`.

Approval outcomes:
- another key under the same id: 412 (signature verification failed);
- an unknown id, or no key file: 412 (untrusted key).

## Cost roll-up

`GET /v1/sre/cost-rollups/{run_id}` (pack `agp.sre`) returns `{org_id, agent_id, run_id, micros}`, summed from the run's cost ledger.

The ledger is written by the model gateway: one entry for each successful completion attributed to its agent run. A retry with the same idempotency key is a second completion and a second entry.

| Case | Status |
|---|---|
| Caller holds `agent.manage` or `audit.read` | 200 |
| No session | 401 |
| Any other role | 403 |
| Pack off, or an unknown, foreign or malformed run | 404, indistinguishable |
| A query string | 400 |
| Ledger unavailable, or the run is attributed to two agents | 503 |
