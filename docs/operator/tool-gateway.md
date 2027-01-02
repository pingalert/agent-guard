# Tool Gateway in the platform chart (SaaS and dedicated)

The platform chart deploys the Tool Gateway (`tool-gw`) for the hosted topologies `staging`, `prod-saas` and `dedicated`. In `hybrid-control` the gateway runs in the customer's data-plane chart instead. In `local`, `ci` and `airgap` the platform chart renders no gateway; local development uses compose.

The gateway is the only component that performs privileged tool side effects. Every call is authenticated with a SPIFFE X.509-SVID and passes the kill, policy, delegation, identity, risk, approval, peer-call and observation gates. The kill switch decides first, once the call is authenticated, rate-limited, bound to its caller and resolved in the tool registry: a killed caller is refused 403 before any other gate, so it is never held for approval (no 412 `hitl_required`), spends no pre-approval place or approval token and reaches no peer-call or bundle check. A kill that becomes visible while the call is in the later gates is refused by a second kill check right before the observation gate, as before; that call has already spent its approval token and its pre-approval place, and the approver must re-approve. The policy gate enforces the calling tenant's signed policy version when it has one (see "Tenant policy versions"). Any missing dependency makes the chart refuse to render, or leaves the gateway refusing calls. It never fails open.

## When it renders

The chart renders the `tool-gw` ServiceAccount, Deployment, Service and NetworkPolicy only when all three of these hold:

- `agp.tools.enabled: true`, in your values file or in `values-fragments/agp-tools.yaml`;
- `modules.governance.enabled: true`;
- the topology is `staging`, `prod-saas` or `dedicated`.

`values-fragments/agp-tools.yaml` holds the defaults of `agp.tools`: a value under `agp.tools` in a `-f` file or `--set` wins, key by key, so you can turn the gateway on and set its image without editing the chart. `kill` is different. The chart reads it from `values-fragments/kill.yaml` only: a `-f` value under `kill` is checked against the schema and then ignored. The gateway needs `kill.enabled: true` and the signing key settings, so edit that file in your copy of the chart.

**Rollback:** set `agp.tools.enabled: false`. The gateway objects stop rendering, and no tool route exists.

## Turn agent governance on

With the chart's default values agent governance is off, and the console hides the areas that need it. To turn it on:

1. **In your values file**, set `modules.governance.enabled: true`, `controlApi.entitlements: all-packs`, which installs every feature pack, and `controlApi.auditTrail: true`, which the console's **Audit trail** needs. `values-dedicated.yaml` and `values-hybrid-control.yaml` already set all three. In the hosted and hybrid topologies this also starts SPIRE, so the namespace must admit privileged pods ([Pod Security level](#pod-security-level)). SPIRE needs the Kubernetes API server: list its CIDRs in `temporal.worker.spireEntries.apiServerCIDRs`, with or without Temporal. The two values files hold only a placeholder there.
2. **Turn on the kill switch** ([Kill publisher](kill-publisher.md#chart)) and then the Tool Gateway (above).
3. **Turn on each pack for the tenant**, in the database. A pack that is installed is still off for a tenant without a row, and a row does nothing for a pack that is not installed. Run this once per pack, as a superuser or as a role with `app.tenant_id` set to the tenant (`entitlements` has forced row-level security):

```sql
INSERT INTO entitlements (tenant_id, pack_id, state) VALUES ('<tenant id>', '<pack>', 'enabled')
ON CONFLICT (tenant_id, pack_id) DO UPDATE SET state = 'enabled';
```

The tenant id is the one `helm install` prints ([`tenant.id`](identity-provider.md)). What each pack shows in the console's menu:

| Pack | Menu entries |
|---|---|
| `agp.core` | Agents, Runs, Sponsor policy, Event subscriptions |
| `agp.identity` | Approvals, Change requests, Risk proposals, Delegations, Trusted issuers |
| `exec.temporal` | Approvals, Change requests |
| `agp.policy` | Policies, Policy decisions, Compliance report, Verdict keys |
| `agp.tools` | Tools |
| `agp.a2a` | Peer calls |
| `agp.context` | Context access |
| `agp.marketplace` | Marketplace |
| `agp.shadow` | Connectors |
| `agp.hybrid` | Data planes |

Approvals and Change requests need both of their packs and the Temporal worker: [Turn the Temporal worker on](worker-governance-workflows.md#turn-the-temporal-worker-on). A call held for approval still cannot be completed on Helm ([limit 10](../beta/BETA.md#known-limits)). Compliance report and Data planes also need the enterprise edition.

## Settings (`values-fragments/agp-tools.yaml`)

| Key | Default | Meaning |
|---|---|---|
| `agp.tools.gateway.image` | none | The tool-gw image, pinned by `@sha256:` digest. Required. |
| `agp.tools.gateway.replicas` | `2` | Number of replicas, 1..10. |
| `agp.tools.gateway.riskMapConfigMap` | `tool-gw-risk-map` | ConfigMap holding `risk_map.rego`. |
| `agp.tools.gateway.hitlEnabled` | `false` | Must equal `agp.identity.hitl.enabled` in `hitl.yaml`. |
| `agp.tools.gateway.ingressNamespaces` | `[]` | Agent runtime namespaces allowed to call port 8443. The release namespace is always allowed. |
| `agp.tools.gateway.runRelay.enabled`, `.perMinute`, `.timeout` | `false`, `30`, `5s` | The hosted run relay: see "Run relay (hosted)". |

## The render refuses (fails) when the pack is on and

- the image is missing or not pinned by digest, or `replicas` is outside 1..10;
- `agp.identity.enabled` is false. Without identity the gateway would answer 401 to every call.
- SPIRE does not render in this topology. That covers `agp.identity.spire.enabled` false, or the topology missing from `agp.identity.spire.topologies`.
- `riskMapConfigMap` is empty;
- `hitlEnabled` differs from `agp.identity.hitl.enabled`;
- `valkey.secretName` is empty. The kill poller and the HITL token store both need the Valkey password.
- `kill.enabled` is false, or `kill.signing.keyId` or `kill.signing.publicKeySecretName` is empty, or `kill.ttlSeconds` or `kill.skewSeconds` is outside 1..30 (`values-fragments/kill.yaml`). Without the kill poller, every call would be answered 503.

## Objects the operator provides

These are never chart values.

| Object | Keys | Used for |
|---|---|---|
| Secret `tool-gw-db` | `database-url` | Postgres DSN for the RLS-bound application role (`TOOLGW_DATABASE_URL`). |
| Secret `valkey.secretName` | `password` | `TOOLGW_VALKEY_PASSWORD`, `TOOLGW_KILL_VALKEY_PASSWORD` and `TOOLGW_HITL_VALKEY_PASSWORD`. |
| Secret `kill.signing.publicKeySecretName` | `public-key.pem` | The kill snapshot verification key: a PKIX PEM ECDSA P-256 key. |
| ConfigMap `riskMapConfigMap` | `risk_map.rego` | The risk map (`TOOLGW_RISK_MAP_FILE`). |
| Secret `tool-gw-hitl-token-key` (HITL on only) | `capability-token-key` (at least 32 bytes) | The approval-token HMAC key. It is projected to `hitl/capability-token-key` under `TOOLGW_SECRET_DIR`. The volume is not optional: without the Secret, the pod does not start. |
| Secret `toolExecutor.caBundle.secretName` (when set) | `ca.pem` | CA for the customer webhook executor (`TOOLGW_WEBHOOK_CA_FILE`). |

The chart also needs:

- the policy bundle ConfigMap `policy.bundle.name` (rendered by `policy-configmap.yaml`);
- the kill fallback ConfigMap `kill.fallback.configMapName` (rendered by `kill-fallback.yaml`).

## Identity and listeners

- **Pod identity.** The pod runs as ServiceAccount `tool-gw` with label `app: tool-gw`. Those match the `agent-guard-platform-tool-gw` ClusterSPIFFEID, so SPIRE issues `spiffe://<trust domain>/ns/<namespace>/sa/tool-gw`.
- **Environment.** The gateway runs with `TOOLGW_TLS=spiffe` and `TOOLGW_ENVIRONMENT=<topology>`. The trust domain and JWT issuer come from `values-fragments/spire.yaml`. No FakeIssuer is ever configured outside `local`.
- **Workload API socket.** The gateway reads the SPIRE agent socket at `unix:///run/spire/agent-sockets/spire-agent.sock` through a read-only `hostPath` mount of the directory (`type: Directory`).
- **Port 8443 (`https`, the Service port).** This is the mTLS gateway listener. A client X.509-SVID from the trust domain is required on every connection. Only agent SVIDs (`spiffe://<td>/tenant/<t>/agent/<a>`) authenticate. A request that also carries an `Authorization` header is refused as ambiguous (401). Static API key headers are refused (401).
- **Port 8081 (`metrics`, not exposed by the Service).** This is a plain-HTTP health listener (`TOOLGW_HEALTH_ADDR`). It serves only:
  - `GET /healthz`, the liveness probe;
  - `GET /readyz`, the readiness probe;
  - `GET /metrics`, for Prometheus scraping. The pod carries `prometheus.io/scrape`, `prometheus.io/port: "8081"` and `prometheus.io/path: /metrics`.

  `/readyz` is the same readiness check as on 8443. It reports 503 until two things hold: the Workload API has delivered the server SVID, the X.509 bundle and the JWT bundles, and Postgres answers.

  The invoke and identity routes are never served on 8081. Kubelet probes use this port because kubelet presents no client certificate and could not complete the 8443 handshake.

## Network policy

The `tool-gw` NetworkPolicy denies by default.

**Ingress:**
- port 8443 from `ingressNamespaces` and the release namespace;
- port 8081 from the release namespace only.

**Egress:**
- DNS to kube-system;
- Postgres on 5432 and Valkey on 6379 (the in-chart pods, or any address when external);
- the OTLP endpoint of `telemetry.egressEndpoint` (one port to any peer: the endpoint's explicit port, else 443) when `telemetry.enabled`;
- the ports of `toolExecutor.allowedHosts` when the webhook executor is enabled.

The SPIRE agent socket is host-local and needs no rule.

When the Postgres and Valkey pods run in the chart, their NetworkPolicies admit `app: tool-gw` (same namespace) exactly where tool-gw renders: `agp.tools` on, `modules.governance.enabled` true and the staging, prod-saas or dedicated topology. No other peer, port or egress changes. With external stores, the gateway's own egress rule reaches them and no in-chart policy applies.

## Risk context

The chart sets `AGP_RISK_CONTEXT=enabled` on the gateway (identity is always on where it renders). The risk gate then reads only approved two-person risk-context values; any missing or unapproved value scores the worst case. Unset reverts to the fail-closed risk (`toolgw.FailClosedRiskContext`) for every call. Risk-context rows exist only where governance runs, and tool-gw reads the platform database.

The values are changed and read through control-api (pack `agp.identity`, human principals only; with the pack off every path is the same 404). Proposing, listing and reading need `agent.manage`; approving needs `riskcontext.approve` (admin and operator, rbac.matrix.v2); rejecting needs `riskcontext.reject`: admin, operator, or an agent-owner on trust proposals of its own agents (see [RBAC role bindings](rbac-role-bindings.md)):

| Route | What it does |
|---|---|
| `POST /v1/risk/context/proposals` | Propose a trust score (0..100) for an agent or a blast radius (1..5) for a tool version. Needs an `Idempotency-Key`. |
| `GET /v1/risk/context/proposals` | List the tenant's proposals, newest first (by creation time, then id). |
| `POST /v1/risk/context/proposals/{id}/approve` | A second person applies the value (the proposer gets 403 `self_approval`). |
| `POST /v1/risk/context/proposals/{id}/reject` | Close a pending proposal without changing a value. |
| `GET /v1/risk/context/agents/{agent_id}`, `GET /v1/risk/context/tools/{name}/versions/{version}` | The current value and its revision. |

The list takes three optional parameters: `state` (`pending`, `approved`, `rejected` or `expired`), `limit` (1..200, default 50) and `cursor` (the `next_cursor` of the previous page; opaque, and valid only for the tenant it was issued to). The governance page `/governance/risk-context` reads it.

```
GET /v1/risk/context/proposals?state=pending&limit=1

{"items":[
  {"id":"0199b2c4-6d10-7c3a-9e55-2f1a8b7c6d5e","kind":"blast","subject":{"tool_name":"crm.export","tool_version":1},"value":4,"base_revision":0,
   "state":"pending","proposed_by":"018f6b2a-7c3e-7a11-9b4d-00000000d0a5","decided_by":null,
   "created_at":"2026-10-11T08:00:00Z","expires_at":"2026-10-18T08:00:00Z","decided_at":null}],
 "next_cursor":null}
```

- Each item is the proposal the propose, approve and reject routes return, with no other field. The subject of a trust proposal is the agent id as a string.
- The list admits whoever may propose a proposal (`agent.manage`); approving needs `riskcontext.approve`, and rejecting needs `riskcontext.reject`: admin, operator, or an agent-owner on trust proposals of its own agents. A service or agent principal gets 403 `human_principal_required`; a role without `agent.manage` gets 403.
- `state` is the stored state. A proposal older than seven days stays `pending` until someone tries to decide it; that attempt is refused (412 `proposal_expired`) and records the proposal as `expired`. Compare `expires_at` with the clock to tell.
- An unknown parameter, a parameter given twice, a `limit` outside 1..200, an unknown `state` and a cursor that is malformed or was issued to another tenant are 400. A parameter with an empty value counts as absent.
- Like the two value reads, the list writes no audit row and no event.

## Tenant policy versions

The first gate (the policy gate) enforces each tenant's own signed policy version. A tenant publishes a version through the Policy Studio ([Policy Studio](policy-studio.md)): a platform template, the tenant's overlay and a signature, stored as one row of `policy_versions` (governance migration 0019). On every call that reaches the first gate, the gateway reads the calling tenant's current version (the highest number) from its own database, verifies it and decides with it.

There is no setting that turns the read off. The gateway already reads governance tables on every call (the tool registry), and it never falls back to the platform policy for a tenant that has a version. With `AGP_IDENTITY_ENABLED` off the gateway authenticates no caller, so no call reaches the first gate and nothing is read.

### Settings

| Variable | Meaning |
|---|---|
| `TOOLGW_POLICY_PUBLIC_KEY_FILE` | The policy signing keys this gateway trusts: one to eight PKIX `PUBLIC KEY` PEM blocks, each an ECDSA P-256 key, and nothing else. It is the public half of the worker's `WORKER_POLICY_SIGNING_KEY_FILE`, the same file as the control API's `CONTROL_API_POLICY_PUBLIC_KEY_FILE`. The file is read once, at start. An unreadable or malformed file is a start error that names the variable and never the content. |
| `TOOLGW_POLICY_VERSION_CACHE_TTL` | How long a resolved version is reused, as a Go duration (`10s`, `500ms`). Greater than zero and at most `10s`, which is the default. Anything else is a start error. |
| `TOOLGW_POLICY_FILE`, `TOOLGW_POLICY_VERSION` | The platform default policy and its label, as before. It now decides only for a tenant that has no version. |
| `TOOLGW_POLICY_HISTORY_LIMIT` | How many of the calling agent's last actions the first gate's policy input carries as `input.history` (see "Agent history in the policy input"): an integer from 1 to 128. Unset: 32. Anything else is a start error. |
| `TOOLGW_POLICY_HISTORY_WINDOW` | How far back those actions are read: a Go duration from `1m` to `744h` (31 days). Unset: `24h`. Anything else is a start error. |

With `TOOLGW_POLICY_PUBLIC_KEY_FILE` unset the gateway starts and logs once that no key is trusted. It then cannot verify any version:
- a tenant that has a version row is refused (`policy_version_invalid`);
- a tenant with no version row is decided by the platform default, as before.

So configure the key on every gateway before a tenant can publish, that is, before the worker gets its signing key. The local compose stack sets `TOOLGW_POLICY_PUBLIC_KEY_FILE` on `tool-gw` (the public half of the pair `init-env` generates) and keeps the default cache time; see [policy-studio.md](policy-studio.md), "The local stack". In the platform chart, `policyStudio.enabled: true` with `policyStudio.publicKeySecretName` sets `TOOLGW_POLICY_PUBLIC_KEY_FILE`; the chart has no value for the cache time.

### What decides a call

| The tenant's current version | The first gate | Audit label (`policy_bundle`) |
|---|---|---|
| none | the platform default policy | `<TOOLGW_POLICY_VERSION>@sha256:<digest of the policy file>`, as before |
| passes every check | the version: its template, with the overlay as data | `<template_id>-v<version>@sha256:<content digest>`, for example `tool-access-v3@sha256:5b1c...` |
| fails a check | nothing: the call is denied | `policy-version-unverified@sha256:` followed by 64 zeros: no version was verified, so none is named, and the platform default did not decide either |
| cannot be read | nothing: the call is 503 | no row is written |

The label is on the `agp.tool.invoke` row, on the `agp.tool.execute` row of the same call, on the decision row and in the run timeline. A call that is decided before the first gate (stages `identity`, `capability`, `arguments`, `kill`) was decided by no policy and keeps the gateway's own label. The audit payload and the hash chain are unchanged.

The gateway enforces a published version whether or not the tenant's `agp.policy` pack is on now. The pack gates publishing and the studio's pages, not enforcement: turning the pack off does not return a tenant to the platform default.

### The checks

A row counts only after all of these pass, in this order:

1. The number is not below the highest number this gateway process has verified for the tenant.
2. A signing key is configured.
3. The row is the bound tenant's.
4. The stored overlay hashes to the row's overlay digest.
5. The row's content digest is the one its template id, template digest and overlay digest determine.
6. The signature verifies with the key the row names, over the tenant, the version number, the template id and digest, the overlay digest and the publication time. The tenant is the authenticated caller's tenant, never a field of the request or of the row.
7. The template id is one this gateway ships, and the row's template digest is the digest of the template it ships.
8. The overlay satisfies the shipped template's schema.
9. The template compiles in the sandbox over the overlay.

### What fail closed means here

A tenant whose current version fails a check has every call denied at the policy stage (403) until the cause is repaired. There is no fallback to the platform default, to an earlier version or to an expired cache entry. The deny is recorded like any other first-gate deny (audit row and decision row, stage `policy`) with one of three reasons:

| Reason | Meaning | What to do |
|---|---|---|
| `policy_version_invalid` | The row is not what the signer published for this tenant, or cannot be used: no key is configured, the key is unknown, the overlay, a digest, a signed column or the signature was altered, the overlay does not satisfy the shipped schema, or the template does not compile over it. | Check that the gateway's key file holds the public key of the worker's signing key. If it does, treat the row as tampered with: compare it with the change request it names. A new version repairs the tenant, and the Policy Studio does not make one from the failed row: roll back to the last version that verifies (`POST /v1/policy/versions/{n}/rollback`, approved by a second person, whose change request says `current version failed verification`), or publish a draft made from a verified version or from a template. See `docs/operator/policy-studio.md`, "When the current version fails verification". |
| `policy_template_unavailable` | The version was approved for a template, or for template code, that this gateway does not ship. | See "Upgrading a template". The tenant republishes. |
| `policy_version_rewound` | The database's current version is below one this gateway already verified for the tenant, or the tenant had a verified version and now has no row. Versions are never deleted in normal operation, so this is an incident: a restore from an older backup, or rows removed by a superuser. | Find out what removed the rows. The tenant is served again when a version at or above the verified number is current, or after every gateway is restarted (see "Cache and restart"). |

Each refusal is logged once per read, at error level, under a fixed message named after the reason: `toolgw.policy_version_invalid`, `toolgw.policy_template_unavailable` or `toolgw.policy_version_rewound`. The fields are `template_id`, `version` (the number in the database), `check` (which check failed: `rewound`, `no_key`, `tenant`, `overlay_digest`, `content_digest`, `signing_key`, `signed_fields`, `signature`, `template_id`, `template_digest`, `overlay_schema`, `evaluator` or `pre_approvals`) and, for a rewind, `verified_version`. The line never carries the tenant, the overlay, a digest, the key id or the signature. To find the tenant, filter the decision log by the reason.

`toolgw_policy_version_resolutions_total{result}` counts the reads by result: `platform_default`, `version`, the three reasons, and `unavailable` (the read failed). Cached results are not counted. Alert on the three reasons and on `unavailable`.

If the version cannot be read (the database is down, or governance migration 0019 is missing), the call answers 503, nothing is recorded and nothing executes. Run the migration job before rolling out a gateway built from this version.

### Cache and restart

- A resolved result is reused for at most the cache time (10 s by default), counted from before the row was read. A new version is therefore enforced within that time, with no restart. Until then the previous result decides.
- A refusal is cached the same way, so a repaired tenant is served again within the cache time. So is "no version".
- A failed read is never cached.
- Each gateway replica has its own cache: for up to the cache time after a publish, replicas can decide with different versions.
- The highest verified number per tenant is kept in the memory of each gateway process only. It does not survive a restart: a restarted gateway accepts whatever verified version is current, including one lower than it had seen before the restart. Nothing else is kept across restarts.

### Upgrading a template

A version is signed for the digest of the template code (`policy.rego`) it was approved for. When a release changes that file, a gateway built from the new release does not ship the code that earlier versions were approved for, and it never evaluates the new code against an overlay approved for the old one. It refuses every tenant whose current version names the old digest (`policy_template_unavailable`) until that tenant publishes again: a rollback or a new proposal in the studio re-signs the content under the new digest.

So, for a release that changes a template:
1. Roll out the control plane (control API and worker) first.
2. Republish each tenant's version.
3. Roll out the gateway, at the same time as step 2 or after it.

Between steps 2 and 3 a gateway of the old release refuses the republished tenants for the same reason, so keep the window short or accept the refusals. A release that changes only a template's schema or tests leaves the digest unchanged; a version whose overlay no longer satisfies the new schema is refused as `policy_version_invalid`.

### Rotating the signing key

The key file is read at start. To rotate:
1. Add the new public key to the file of every gateway and of the control API, and restart them.
2. Replace the worker's private key.
3. Remove the old public key only when no tenant's current version is signed with it (republish first). A tenant whose current version names a removed key is refused (`policy_version_invalid`, check `signing_key`). Keep the old key in the control API's file longer: the Policy Studio copies nothing from a version it cannot verify, so a version signed with a removed key can no longer be rolled back to or used as the source of a draft.

### A gateway reads its own database

The gateway reads `policy_versions` in the database named by `TOOLGW_DATABASE_URL`. A gateway that does not share the control plane's database (a hybrid data plane) sees no version rows and decides with its platform default for every tenant.

## Agent history in the policy input

The first gate's policy (the platform default or the tenant's version) sees `input.history`: the last actions of the calling agent, oldest first, read by the gateway from its own decision log (`policy_decisions`) and never from the request. Each entry is

```json
{"seq": 7, "tool": "vault.read_secret", "outcome": "denied", "taint_labels": ["pii"], "at": "2026-10-15T10:00:01Z", "run_id": "01999999-0000-7000-8000-0000000000e8"}
```

- `seq` is the action's position in the window (1 is its oldest action), `tool` the capability the call named (`tool-invalid` when it is not a capability name of at most 128 bytes, or when the gateway never resolved it in the tool registry: a `no_capability` attempt, or one denied `principal_mismatch` or `tenant_mismatch` before the lookup, records the caller's raw string, which never reaches a policy input), `outcome` the decision row's outcome (`allowed`, `denied`, `failed`, `flagged`, `steered`), `taint_labels` the taint the gateway recorded on that row (the effective taint, run included, for an agent call that names a run; see "Run taint and run binding"; `taint-invalid` when it did not parse; at most 16, the 16th being `taint-truncated` when the row recorded more), `at` the row's time and `run_id` the `agent_run_id` label that call carried (absent when it carried none).
- The history is keyed by the agent's proven identity: the authenticated agent principal, the identity the gateway binds the envelope to. It spans every run of that agent. The `agent_run_id` label is caller-asserted (the gateway checks its shape, no credential binds it), so it is only a label on each entry: leaving it out or changing it does not reset the history. Only that agent's rows count; another agent's never do.
- `input.history` is `[]` for an agent with no action in the window. It is absent for a user or service caller, and for an agent the gateway has no history for (no proven agent identity, or no history source configured). The library treats an absent history as empty; the `tool-history` template denies such an agent's egress (`policy_egress_without_history`, see below).
- The window is the agent's last `TOOLGW_POLICY_HISTORY_LIMIT` actions (32 by default, at most 128) within the last `TOOLGW_POLICY_HISTORY_WINDOW` (24 hours by default) before this call; the call itself is not in it. An older action is not seen.
- Every decision row counts, a denied or steered attempt included (a call naming a capability that does not exist, too, as `tool-invalid`). A live call whose executor failed has two rows (allowed, then failed).
- The window is therefore filled by the agent's own calls: an agent can push a sensitive read out of it by making more calls. The gateway's rate limiter runs before any decision row of a call is written (before the identity and capability checks), so each such call costs the tenant's gateway quota, but a rule over the window slows an exfiltration and does not guarantee to stop it. Size the limit and the window with that in mind.
- Each entry is bounded (above), so a full window of 128 entries always fits the stored policy input of the decision row (128 KiB canonical, `decisionlog.MaxInputBytes`; governance 0025 sizes the table's check to it). An input that still does not fit (an envelope with very large fields) is denied `policy_input_too_large` before the policy runs: no call is ever decided on an input its row cannot keep for replay.
- A decision row keeps its input for replay only when nothing in it looks like a credential. History tools are checked with the gateway's secret-scan patterns (token prefixes and shapes, the same rules as the output scanner), not with the sensitive-word list, so a history holding `vault.read_secret` is kept; a credential-shaped tool makes the row keep no input.
- A history that cannot be read is a 503 with no decision row.
- A request cannot supply it: the invoke body and the envelope refuse a `history` field, and an envelope label named `history` stays `input.labels.history`.

Policies read it through the shared library `policies/lib/history.rego` (`import data.lib.history`): `history.has_tool(name)` (the agent called that tool within the window, whatever the outcome) and `history.count(outcome)`. The `tool-history` template uses it: an `egress_tools` call is denied `policy_egress_after_sensitive_read` once the window holds a call of one of its `sensitive_read_tools` (in any run), and an agent's `egress_tools` call without a history is denied `policy_egress_without_history` (on unless the overlay sets `deny_egress_without_history` to `false`).

A tool whose name carries a sensitive word (`vault.read_secret`) can never be allowed by the first gate: the policy input refuses such a capability (`policy_invalid_input`). Its attempt is still a decision row, and so still in the history, which is why the template counts every outcome.

### Sizing the decision log

Every decision row of an agent call stores its whole policy input (so a decision can be replayed), and that input carries the agent's window again, so consecutive rows repeat the same history. Plan `policy_decisions` storage per row, not per call:

| `TOOLGW_POLICY_HISTORY_LIMIT` | Typical entries | Worst case (an agent writing the largest entries the bounds allow) |
| --- | --- | --- |
| 32 (default) | about 4.7 KB per row | about 26 KB per row |
| 128 (the maximum) | about 17 KB per row | about 105 KB per row |

The worst case is a 128-byte tool and 16 taint labels of 32 bytes on every entry; the canonical input is capped at 128 KiB, so a row never exceeds it. `input_json` above 2 KB is TOASTed and this JSON compresses well, so the bytes on disk are usually well below these figures. Raise the limit only when a policy needs the longer window, and multiply by the agent decision rows you expect per retention period.

The rate limiter bounds how fast those rows are written: it runs before any decision row of a call (identity and capability denials included), so every row an agent adds, and every action it uses to push an older one out of the window, costs the tenant's gateway quota (the shared limiter's `gateway` dimension). The quota is per tenant, not per agent: one agent can spend all of it. Set the tenant's gateway quota with the per-row cost above in mind: rows per second times the per-row size is the decision log's write rate.

## Run taint and run binding

An agent's envelope carries its own taint (`classification[]` and `labels["taint"]`), and the caller can leave it out. The server-side run taint cannot be left out: control-api starts it for every run it creates (`CONTROL_API_RUN_TAINT`, Valkey key `taint:run:{run}`), and the context firewall joins every step's taint into it. The gateway reads it.

**Where it runs.** The stage `run_taint` runs for every agent call (the authenticated principal is an agent) after the identity, capability and argument checks and the kill switch and the run token, and before the first gate. User and service calls never pass through it.

**What it does.**
- An agent call that names a run (an `agent_run_id` label holding a UUIDv7): the gateway reads that run in the caller's authenticated tenant and joins it into the envelope. The effective taint is the run's taint joined with the envelope's. The caller can raise it, never lower it: every envelope label and level is kept, the run's labels and levels are added, and envelope taint that does not parse becomes `taint-invalid` beside the run's labels. Every later gate (the policy, the risk labels, autonomy, the peer-call and bundle guards) and every decision row of the call sees the effective taint. Rows decided before the stage (identity, capability, arguments, kill) record the envelope's taint.
- An agent call that names no run (no label, or one that is not a UUIDv7): denied `run_binding_required` when the tenant requires a run (`require_run_binding`), otherwise decided on the envelope's taint as before.

**Denies and 503s.**

| Case | Answer | Decision row |
|---|---|---|
| The run's key is missing, expired or not started | 403 | stage `run_taint`, reason `run_taint_lost` |
| The run belongs to another tenant | 403 | stage `run_taint`, reason `run_taint_lost` |
| No run named, and the tenant requires one | 403 | stage `run_taint`, reason `run_binding_required` |
| No run-taint store configured, the store unreachable, its AUTH refused, a malformed reply or an invalid member | 503 | none |

A run another tenant owns is recorded as a run the calling tenant never started, so neither the response nor the tenant's own decision rows say whether a run id exists in another tenant. Only the platform operator tells the two apart: `toolgw_run_taint_total{result="tenant_mismatch"}` and the `toolgw.run_tenant_mismatch` log. The 403 and 503 bodies carry no details. A call that names a run is never decided on the envelope's taint alone.

**Settings.**

| Variable | Meaning |
|---|---|
| `TOOLGW_RUN_TAINT_VALKEY_ADDR` | The Valkey control-api starts run taint in. Set together with the password, or the gateway refuses to start. Unset (both): no store, and an agent call that names a run is 503. |
| `TOOLGW_RUN_TAINT_VALKEY_PASSWORD` or `TOOLGW_RUN_TAINT_VALKEY_PASSWORD_FILE` | Its AUTH password. |
| `TOOLGW_REQUIRE_RUN_BINDING` | `true` or `false`: overrides the default. Unset: `true` in staging, prod-saas, dedicated, airgap and hybrid-control (`TOOLGW_ENVIRONMENT`), `false` elsewhere (local, ci, hybrid-dp). |
| `TOOLGW_REQUIRE_RUN_BINDING_EXCEPT` | The tenants that get the opposite of the default: distinct lowercase UUIDv7 tenant ids, comma-separated, at most 256. Anything else is a boot error naming the variable. |

The platform chart sets the store to the Valkey and Secret the kill poller uses, and renders `TOOLGW_REQUIRE_RUN_BINDING_EXCEPT` from `agp.tools.gateway.runBinding.exceptTenants` (the render fails on an entry that is not a lowercase UUIDv7, a duplicate or more than 256 entries). It sets `CONTROL_API_RUN_TAINT=enabled` on control-api exactly where it renders tool-gw. Control-api then needs Valkey to create a run: a run whose taint cannot be started is not created (`POST /v1/agents/{id}/runs` answers 503, `control_api_run_taint_starts_total{result="error"}`).

**What each deployment sees.**

| Deployment | Run taint store | require_run_binding default | An agent call naming a started, live run | Naming an unstarted or expired run | Naming no run |
|---|---|---|---|---|---|
| prod-saas, dedicated (platform chart) | yes (control-api starts it, tool-gw reads it) | on | effective taint | 403 `run_taint_lost` | 403 `run_binding_required` (unless the tenant is excepted) |
| staging (platform chart) | yes | on | effective taint | 403 `run_taint_lost` | 403 `run_binding_required` (unless the tenant is excepted) |
| local compose | yes (control-api already starts it) | off | effective taint | 403 `run_taint_lost` | envelope taint, as before |
| ci, any gateway without `TOOLGW_RUN_TAINT_*` | no | off (on only in staging, prod-saas, dedicated, airgap and hybrid-control) | 503 | 503 | envelope taint, as before |
| hybrid-dp (data-plane chart) | no | off | 503 | 503 | envelope taint, as before |

**The run lease.** A run's key lives `CONTROL_API_RUN_LEASE` (1 hour by default, 30 minutes in compose) plus 2 minutes from the run's start. Runs the runtime drives are renewed; attached runs are not. So an attached run that lasts longer than the lease, and a call held for approval and resumed after the lease, are denied `run_taint_lost`: the agent starts a new run. A runtime-driven run whose key is lost is shown as run state `taint_lost` within about 30 s (its supervisor renews the key at least every 30 s) and waits for a person: resume it with `POST /v1/agents/{id}/runs/{run}/taint-resume` (`kill.engage`: admin or operator) with the classification and labels it should carry from then on, which are joined with every taint label the Tool Gateway recorded on its decisions and the label `restored`, or end it (`cancelled` or `failed`) through the end route. Until its supervisor re-arms the restored key, its calls stay denied `run_taint_lost`. Attached runs are not marked. See [Run state taint_lost](agent-runs-timeline.md#run-state-taint_lost).

**A run tainted `secret`.** Any classification containing `secret` trips the policy input's credential check, so once a run's taint reaches `secret`, every later tool call of that run is denied `policy_secret_in_input` at the first gate. An honest caller whose envelope the context firewall stamped `secret` already got this; now the caller cannot avoid it.

**Tool output.** The gateway also applies the taint flow rule to the effective taint (a tool version with `external_egress` is a public destination: `taint_flow_denied`, stage `run_taint`), scores every output it returns (`x-agent-guard-output-injection-score`), and joins a live agent call's output taint into the run the call names. The flow rule and the join are enforced by default outside `local` (`TOOLGW_ENVIRONMENT`); `TOOLGW_OUTPUT_TAINT_ENFORCE` overrides the default and `TOOLGW_OUTPUT_TAINT_ENFORCE_EXCEPT` lists the tenants that get the opposite (chart: `agp.tools.gateway.outputTaint`). An output taint is recorded on the call's completion row (`agp.tool.execute`), not on its decision rows, so a taint-resume (above) does not see it: include the run's completion rows' output taint in the restored taint. See [Tool output taint](tool-output-taint.md) before upgrading a gateway outside `local`.

**hybrid-dp.** The data-plane gateway has no run-taint store, so its agent calls that name a run answer 503 until the data plane gets run taint.

**agent-guard-hook.** The coding-agent hook always names a run. Unless `AGENT_GUARD_RUN_ID` names a run you started, it starts its own attached run (see [Coding-agent hooks](coding-agent-hooks.md), "The agent's run"). An `AGENT_GUARD_RUN_ID` the operator invents was never started, so every agent-guard-hook call is then denied `run_taint_lost` wherever the gateway has a run-taint store, local compose included. The except list does not help, because the hook names a run. `AGENT_GUARD_RUN_ID` works when the run was started through `POST /v1/agents/{id}/runs` and is still within its lease.

**What to watch.**
- `toolgw_run_taint_total{result}`: `merged`, `no_run`, `binding_required`, `lost`, `tenant_mismatch`, `unavailable`, all exported from zero. `unavailable` rising with 503s is a store outage or a gateway without a store; it is also the rollout check, since readiness does not depend on this Valkey (a wrong address or password shows only here). Every call dials afresh, so recovery needs no restart.
- The log `toolgw.run_taint_unavailable` (warn) with `cause`: `no_store`, `invalid` (a member it could not parse) or `store`. The log `toolgw.run_tenant_mismatch` (warn) with the capability. Neither carries a tenant or run id.
- `toolgw_boot_gates{gate="run_taint"}`: `installed` with a store, `off` without one. `toolgw_boot_gates{gate="run_binding"}`: `installed` when the default requires a run, `off` when not. `toolgw_boot_gates{gate="output_taint"}`: `installed` when the default enforces the output taint, `off` when it observes.
- `toolgw_invocations_total{stage="run_taint"}` and the decision rows (`GET /v1/policy-decisions?stage=run_taint`).

**The model gateway.** The model gateway reads the same run taint for every completion that names a run: the completion's classification is the request's joined with the run's taint, and a public model refuses `secret` and `pii`. It has no run binding: a completion that names no run is decided on the request's classification. See [Model gateway](control-api-demo-composition.md#model-gateway) and [Agent runs and the run timeline](agent-runs-timeline.md#model-gateway).

**Limits.** Without a run token (see "Run tokens" below), the run id is caller-asserted: an agent can name another run of its own tenant whose taint is lower. A run with more than 32 labels is recorded `[taint-invalid]` on its rows and in the agent's history, while the policy input carries every label; a very long taint can push the stored input past its bound, which is denied `policy_input_too_large`. Each agent call that names a run opens one Valkey connection with AUTH (at most 2 seconds to dial and 3 for the exchange); the tenant's gateway rate limit runs first and bounds them.

## Run relay (hosted)

A hosted agent holds no control-api credential, so it starts, rotates and ends its own attached run through the gateway (`agent-guard-hook` with `AGENT_GUARD_RUN_RELAY=1`, see [Hooks for coding agents](coding-agent-hooks.md), "The agent's run"):

- `POST /v1/tool-gateway/runs` with `{"agent_version_id", "purpose", "environment"}` answers control-api's 201 attached run.
- `POST /v1/tool-gateway/runs/end` with `{"run_id", "state"}` (`succeeded`, `failed` or `cancelled`) answers control-api's 200 run.

Both need an `Idempotency-Key` and the agent's SPIRE SVID (X.509 client certificate or JWT-SVID bearer, as for invoke; any other credential kind is 403). The body is closed (unknown fields are 400) and rebuilt; `attached` is always true. The gateway calls control-api's mutual-TLS service listener (8444) with its own X.509-SVID: `POST /v1/agents/{agent}/runs[/{run}/end]` with `X-Ent-Service-Tenant` and `X-Ent-Service-Agent`, both taken from the verified SVID, never from the request. No other inbound header is forwarded. Off (the default), both routes answer 404.

**Settings.** The chart switch `agp.tools.gateway.runRelay.enabled` (needs `agp.identity.enabled`; the render fails without it) renders these on tool-gw, the egress rule to `control-api:8444`, and control-api's service listener, ingress rule and allowlist group:

| Variable | Meaning |
|---|---|
| `TOOLGW_RUN_RELAY` | control-api's service listener, `https://<host>[:port]` (the chart: `https://control-api:8444`). Hosted only: it needs `AGP_TOOLS_ENABLED=true`, `AGP_IDENTITY_ENABLED=true`, `TOOLGW_TLS=spiffe`, `TOOLGW_SPIFFE_ENDPOINT_SOCKET` and `TOOLGW_VALKEY_ADDR`; anything else fails the boot. |
| `TOOLGW_RUN_RELAY_SERVER_ID` | control-api's exact SPIFFE ID. |
| `TOOLGW_RUN_RELAY_PER_MINUTE` | Run starts per tenant and agent per minute, 1..600 (default 30; `perMinute`). Ends are allowed twice that, on their own count. |
| `TOOLGW_RUN_RELAY_TIMEOUT` | One deadline over the counter and the call to control-api, above 0 and at most 10 s (default 5 s; `timeout`, whole seconds in the chart). Keep the hooks' `AGENT_GUARD_HOOK_TIMEOUT_SECONDS` above it. |

**The allowlist group.** control-api's allowlist gains the reserved group `agent-run-relay`, which names exactly `POST /v1/agents/{id}/runs` and `POST /v1/agents/{id}/runs/{run}/end`. No other group may name either route, at most one caller may hold the group, and the role `agent-run-relay` holds only that group; each is a boot error. The chart keeps one tool-gw entry: role `injection-classifier` with both groups when injection is on, else role `agent-run-relay`. The two routes are never a caller's service routes: only the relay chain serves them, as the AGENT principal of the two headers (the agent module's own rules then apply: another agent's or tenant's run is 404). `X-Ent-Service-Agent` is refused (401) on every other route and on the human listener. control-api's pod template carries `checksum/service-allowlist`, so switching the relay on or off rolls its pods.

**Limits.** Starts are counted on `toolgw/run-relay/<tenant>/<agent>` and ends on `toolgw/run-relay-end/<tenant>/<agent>`, in a fixed one-minute window on the gateway limiter's Valkey: over the limit is 429 with `Retry-After`, a counter that cannot be read is 503. One agent cannot spend another agent's or tenant's budget.

**Answers.** The expected 201 (attached, the caller's `tenant_id`, the asked `agent_version_id`) or 200 (the named `id`, the caller's `agent_id`) is passed on, and so is a 4xx ErrorV1 other than 401 and 403. control-api unreachable, slow or 5xx is 503. Anything else is 502: a refusal of the relay itself (401 or 403: the gateway's SPIFFE ID lacks the group), a 1xx or 3xx, a body that is not JSON or over 1 MiB, or a run of another tenant, agent or version.

**Metric and logs.** `toolgw_run_relay_total{route="start"|"end", result}`, every series from zero: `relayed` (the expected run only), `upstream_rejected` (a 4xx passed on), `unauthenticated`, `forbidden`, `invalid`, `limited`, `limiter_unavailable`, `upstream_unavailable`, `upstream_refused` and `canceled` (the caller gave up; kept out of `upstream_unavailable`). WARN lines carry fixed values only, never a URL, token, SPIFFE ID or body: `toolgw.workload_identity_rejected reason=...`, `toolgw.run_relay_upstream_refused route status`, and `toolgw.run_relay_upstream_unavailable route reason`, with `reason` one of `timeout`, `tls` (a wrong `TOOLGW_RUN_RELAY_SERVER_ID`, or the gateway missing from control-api's handshake allowlist), `connect`, `canceled`, `status_5xx` and `read`. An `upstream_refused` above zero, or the reason `tls`, is a configuration error worth an alert (no rule is shipped).

**Audit.** Each relayed call writes one `control_api.agent_run_relay` row in the call's tenant before the agent module runs (a failed write is 503): actor `service:<SHA-256 of the gateway's SPIFFE ID>`, resource `agent_run`, outcome `attempted`, payload `service_digest`, `service_role`, `group` (`agent-run-relay`), `route` and `agent_id` (redacted, as every UUID value of an audit payload). The relay row is the record of the attempt; the module's `agp.agent.run.start` or `agp.agent.run.end` row (`started_by=agent`, `ended_by=agent`) is the record of the effect, with the same `request_id`. A refused, failed or replayed call leaves a relay row and no module row. control-api also counts `control_api_service_requests_total{group="agent-run-relay"}`.

**Rollout.** The hosted `agent-guard-hook` transport is a prerequisite: a SPIFFE proxy that presents the agent's X.509-SVID and drops the bearer, or the optional client certificate (trusted issuers), which the chart does not configure yet. Without it, leave the hooks on `AGENT_GUARD_RUN_ID`. With it: switch the relay on, set `AGENT_GUARD_RUN_RELAY=1` on the hooks (drop `AGENT_GUARD_RUN_ID`, leave `AGENT_GUARD_HOOK_FAIL_OPEN` unset), then check that `result="relayed"` rises, `upstream_refused` stays at zero with no WARN reason `tls`, and hosted `run_taint_lost` decision rows fall to zero.

**Rollback, in this order.** 1. Put the hooks back on `AGENT_GUARD_RUN_ID` with operator-started runs. 2. Switch the relay off: the routes answer 404, the allowlist loses the group (and the listener, if injection is off), and control-api's pods roll. 3. Roll back control-api's image and its allowlist ConfigMap only together, by `helm rollback`: an older image with the relay's group still in the allowlist refuses it, and control-api does not start. Relayed runs are ordinary attached runs; there is no data migration.

**Stated residual.** control-api trusts the gateway to have verified the agent. A compromised gateway, or a workload holding its SVID, could start and end attached runs (a person's included) of any agent of any tenant with `agp.core`, `agp.tools` and `agp.identity` on, with their audit rows and outbox events. It already holds the Valkey password that writes every run-taint key. The relay's own limits bound an uncompromised gateway only; the `control_api.agent_run_relay` rows show every call.

## Run tokens

Without a run token, an agent call's `agent_run_id` and `agent_version_id` labels are the caller's word. A run token makes them control-api's: when an agent starts its own run, control-api signs a token that names the tenant, the agent, the version and the run, and binds it to the agent's SPIFFE ID. The gateway verifies it and makes its run and version the call's.

**What it is.** A compact JWS signed ES256 (ECDSA P-256) with a dedicated key that only control-api holds. Its claims are the tenant (`tid`), the agent (`aid`), the version (`avid`), the run (`sub`), a token id, the issue and expiry times, and `cnf.spiffe_id`, the agent's SPIFFE ID `spiffe://<trust domain>/tenant/<tenant>/agent/<agent>`. The gateway accepts it only from a caller whose verified SVID has exactly that SPIFFE ID and whose authenticated tenant and agent are the token's. A token of another agent, tenant or trust domain is refused, so a leaked token is useless without that agent's workload credential.

**Who receives one.** Only the agent itself, in the 201 answer of its own `POST /v1/agents/{id}/runs`: its direct start, a child run it starts, or a start relayed through the gateway (`POST /v1/tool-gateway/runs`, see "Run relay (hosted)"). The relay passes control-api's answer on as received, so the relayed answer carries `run_token` and `run_token_expires_at` unchanged. An Idempotency-Key replay of the agent's start answers a fresh token while the run is running. A person's or a service's start answer carries no token: they cannot present one bound to the agent's SVID. Runs a runtime adapter drives get none. The token is never stored and never returned by a read; the start answer is served `Cache-Control: no-store`.

**Its expiry.** `run_token_expires_at` is the earlier of `started_at` plus `CONTROL_API_RUN_LEASE` and the issue time plus 24 hours, cut to the second. Past it (plus 30 s of clock skew) a call with that token is denied `run_token_expired`. The 403 carries only `reason_class: identity`, so the agent goes by `run_token_expires_at`, not by the answer: once it passes, start a new run. A run's end does not revoke its token.

**Sending it.** The agent sends the token in the `X-Ent-Run-Token` header of `POST /v1/tool-gateway/invoke` (one value, at most 4096 bytes). The gateway strips the header before anything else sees it; it never reaches a log, a decision row, an audit row, an event or the timeline. Keep sending `agent_run_id` and `agent_version_id` with the token until every client and the approval resume carry one: a call resumed after a human approval re-sends the stored call without a token, so where `require_run_binding` is on, a resumed call without labels is denied. A label that matches the token is accepted; a missing one is set from the token.

**Where it runs.** The stage `run_token` runs for every agent call (the authenticated principal is an agent) right after the kill switch and before the run taint. From there on the token's run and version are the call's: the run taint, every decision row, the run timeline links and the agent history name the verified run. User and service calls never pass through it.

**Denies.** Each is 403 with a decision row of stage `run_token`; nothing is executed. The stage reads no store, so it has no 503.

| Case | Answer | Decision row |
|---|---|---|
| No token, where the gateway requires one (`TOOLGW_REQUIRE_RUN_TOKEN=true`) | 403 | stage `run_token`, reason `run_token_required` |
| A malformed or forged token, one of a key not in the keyring (or issued after its `not_after`), another issuer, audience or type, an unknown, repeated or missing member, over 4096 bytes, two header values, living longer than 24 hours or issued in the future | 403 | stage `run_token`, reason `run_token_invalid` |
| An authentic token past its expiry plus 30 s (a forged expired one is `run_token_invalid`) | 403 | stage `run_token`, reason `run_token_expired` |
| A token bound to another SVID, trust domain, tenant or agent than the caller's, or a call with no verified identity | 403 | stage `run_token`, reason `run_token_not_holder` |
| An `agent_run_id` or `agent_version_id` label naming another run or version than the token's | 403 | stage `run_token`, reason `run_token_label_mismatch`; the row names the token's verified run and version, not the label's |
| An `agent_version_id` label naming another version than the one the caller's SVID proves | 403 | stage `run_token`, reason `workload_identity_version_mismatch`; the row names the proven version; at `explain_to_agent=full` the body carries `reason_class` identity and no `reason_code` (the reason is not in the closed set yet) |

**Version SVIDs.** An SVID of one version of the agent (`spiffe://<td>/tenant/<tenant>/agent/<agent>/version/<version>`) holds the agent's run tokens: `cnf` names the agent, and the gateway compares it with the caller's SPIFFE ID without the version. The proven version is the call's version before the token is read, so a token of a run of another version is `run_token_label_mismatch`. The version check runs for every agent call, whether or not the run-token keyring is configured.

**Settings.**

| Variable | Meaning |
|---|---|
| `TOOLGW_RUN_TOKEN_KEYRING_FILE` | The run-token public keyring (below). Set: every agent call's token is verified. Unset: a token is ignored and the labels decide, as before. Needs `AGP_TOOLS_ENABLED=true` and `AGP_IDENTITY_ENABLED=true`; an unreadable, non-regular, larger than 64 KiB or invalid file is a boot error. |
| `TOOLGW_REQUIRE_RUN_TOKEN` | `true` or `false` (unset: `false`): whether every agent call must carry a token. `true` needs the keyring. |
| `CONTROL_API_RUN_TOKEN_KEY_FILE` | control-api's dedicated run-token key: one PEM `PRIVATE KEY` block (PKCS #8) holding an ECDSA P-256 key. Unset: no tokens, and runs start exactly as before. |
| `CONTROL_API_RUN_TOKEN_KEYRING_FILE` | The same keyring file. Required with the key; the key must be one of its active, unexpired keys, or control-api does not start. |
| `CONTROL_API_RUN_TOKEN_TRUST_DOMAIN` | The SPIFFE trust domain of the agents' SVIDs, the gateways' SPIRE trust domain. Required with the key; control-api refuses one that differs from `CONTROL_API_SPIFFE_TRUST_DOMAIN` where that is set. A wrong one makes every sent token `run_token_not_holder`. |

Both binaries read the keyring at boot only: a keyring change takes effect when the pod restarts. Every issue checks the key again, so a key whose `not_after` passes while control-api runs signs nothing more: the agent's start then fails 503.

**Making the key and the keyring.** With the tools the platform already documents:

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out run-token-key.pem   # the PKCS #8 key
openssl pkey -in run-token-key.pem -pubout -outform DER | base64                         # public_key
openssl pkey -in run-token-key.pem -pubout -outform DER | openssl dgst -sha256 -hex      # key_id: es256: and the first 32 hex digits
```

The keyring is one JSON object, `{"keys":[{"key_id":"es256:<32 hex>","public_key":"<base64 of the DER>","status":"active"}]}`: 1 to 16 keys, `status` `active` or `retired`, an optional `not_after` (RFC 3339) after which no token issued under that key verifies, and at least one active key. The key must be its own: control-api refuses the kill snapshot key (`CONTROL_API_KILL_SIGNING_KEY_FILE`), the local issuer's key (`CONTROL_API_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE`) and any Policy Studio key (`CONTROL_API_POLICY_PUBLIC_KEY_FILE`), since a holder of any of them could otherwise sign run tokens. The keyring holds public keys only, but it decides which tokens verify, so give it the key Secret's access control. The gateways hold the public keys only and can never issue a token.

**Helm values** (platform chart; off while `runToken.existingSecret` is empty):

| Value | Meaning |
|---|---|
| `runToken.existingSecret` | The operator's Secret holding control-api's key (item `runToken.secretKey`, default `private-key.pem`), mounted read-only into control-api only. Needs SPIRE (`modules.governance.enabled=true`); the render fails without it. control-api's trust domain is the SPIRE trust domain. |
| `runToken.publicKeyringSecret` | The Secret holding the keyring (item `runToken.publicKeyringKey`, default `keyring.json`), mounted into control-api and the platform tool-gw. Required with `existingSecret` and only with it, and it must be another Secret, so tool-gw's pod never names the key Secret. |
| `runToken.require` | Renders `TOOLGW_REQUIRE_RUN_TOKEN`; needs `existingSecret`. Leave it `false` (below). |

The chart never generates, defaults or renders a key. The data-plane chart, the standalone tool-gw chart and the local compose stack render no run-token setting yet.

**Rollout, in order.** 1. Give tool-gw the keyring (harmless: it verifies tokens no one sends yet). 2. Give control-api the key and the keyring. 3. Teach the clients to send the token (agent-guard-hook and the SDKs). 4. Only then, and only once `toolgw_run_token_total{result=~"absent|unverified"}` stays at zero, set `require`. `require` stays `false` until the approval resume carries a token: a resumed call carries none and would be refused. Once clients send tokens, watch `not_holder` and `invalid` as well as `absent` and `unverified`: a rise after a keyring, key, trust domain or clock change is that change.

**Rotation, in order.** 1. Add the new key to the keyring as `active` and roll every tool-gw, then control-api's keyring. 2. Move control-api to the new key. 3. Mark the old key `retired` at once (tokens it signed keep verifying until they expire). 4. Remove it no earlier than step 2 plus `CONTROL_API_RUN_LEASE` plus 30 s, then roll tool-gw.

**Compromise of the signing key.** Remove it from the keyring and roll every tool-gw now (`not_after` bounds only an honest signer, since the signer picks the issue time), then move control-api to a new key.

**Recovery** when token calls fail `invalid` or `not_holder` (a key removed too early, a wrong trust domain): `require=false` does not help, since a sent token is still checked. Re-add the key and roll tool-gw, or unset the gateway keyring so tokens are ignored.

**What to watch.**
- `toolgw_run_token_total{result}`: `verified`, `absent` (no token, none required), `required`, `invalid`, `expired`, `not_holder`, `label_mismatch`, `unverified` (a token sent to a gateway without a keyring), `version_mismatch` (a version label other than the one the caller's SVID proves), every result from zero.
- `control_api_run_tokens_total{result}`: `issued` (signed for a start answer, counted before the commit, so a start whose hooks or commit then fail still counts it), `lease_over` (a replay after the lease, answered without a token), `error` (the start fails 503: an issue failure, or the key no longer an active, unexpired keyring key), every result from zero.
- `toolgw_boot_gates{gate="run_token"}` (`installed` with a keyring, `off` without) and `toolgw_boot_gates{gate="run_token_required"}`.
- `toolgw_stage_duration_seconds{stage="run_token"}` and the decision rows (`GET /v1/policy-decisions?stage=run_token`). No log line carries a token; a refused call is recorded by its decision row.

**Known limits.**
- The binding is per agent SPIFFE ID, not per run: any process holding the agent's SVID can present any of that agent's run tokens, and can get a fresh one by replaying a start's Idempotency-Key. `avid` is the version the start named.
- The token proves possession only over mutual TLS with an X.509-SVID. A JWT-SVID or trusted-issuer caller sends a bearer credential beside the token, so one captured request yields both until the JWT-SVID expires.
- No client sends a token yet, and the approval resume carries none; until then a call without a token is decided by its labels, as before.
- A token outlives its run's end until its expiry (O4); runs a runtime adapter drives get none (O5); the model gateway still reads the asserted run (O6); the data-plane chart, the standalone tool-gw chart and compose render no setting (O7).
- Clocks: a gateway more than 30 s behind control-api refuses fresh tokens as issued in the future. NTP is assumed, as for the SVIDs.

## Capped pre-approvals

A tenant's overlay can carry `pre_approvals` entries: `{agent_id, capability, max_per_day}`. An entry lets one agent call one capability without a human hold up to that many times a day, while the call's risk score stays in the approve band.

The risk gate lets a call through instead of holding it (412 `hitl_required`) only when all of these hold:
- the risk map put the call's score in the approve band. A score in the step-up band is still held, and one in the deny band is still denied;
- the call is not a dry run;
- the authenticated caller is an agent, and the tenant's verified current version has an entry for exactly that agent id and exactly that capability;
- the call presents no approval token. A call with a token takes the approval path and uses none of the cap;
- the counter for this tenant, agent, capability and UTC day, increased by one for this call, is at or below `max_per_day`.

Otherwise the normal hold applies. A tenant with no version, a tenant whose version is refused, and a gateway with no key have no pre-approvals.

The counter is in the limiter's Valkey (`TOOLGW_VALKEY_ADDR` with `TOOLGW_VALKEY_PASSWORD` or its file form), under keys `toolgw/preapproval/v1/<tenant>/<agent>/<yyyymmdd>/<capability>` that expire after 48 hours. The increment is atomic: of N calls at once against a cap of K, exactly K are let through. If `TOOLGW_VALKEY_ADDR` is unset, or Valkey cannot be reached or does not answer with a count within 2 seconds, the normal hold applies; the gateway logs `toolgw.pre_approval_unavailable`. `toolgw_boot_gates{gate="pre_approval"}` shows whether the counter is installed.

Things to know:
- A call is counted when the risk gate lets it through. If a later gate refuses it (autonomy, peer call, bundle, the kill re-check, observe, a replayed idempotency key) or its audit row cannot be written, its place is used all the same. A call whose caller is already killed when the kill switch first decides is refused before the risk gate and uses no place.
- Only the risk gate's hold is lifted. Every later gate still applies, unchanged.
- With the autonomy gate on (`AGP_AUTONOMY_L4_ENABLED`), pre-approvals release nothing. The L4 pack requires a human approval for every approve-band call and two approvers for a high-consequence tool, and a pre-approval is neither: the call is counted, then held (412 `hitl_required`) or refused (`maker_checker_required`) by the autonomy gate.
- The day is the UTC day of the gateway's clock.
- A lower `max_per_day` in a new version takes effect within the cache time; calls already counted today stay counted.
- A pre-approved call is recorded as an ordinary allowed call. Its decision row has stage `pre_approval` and reason `pre_approved`, with the risk score and band `approve`. See [The policy decision log](policy-decisions.md).

## Webhook executor

The `TOOLGW_WEBHOOK_*` settings come from `values-fragments/tool-executor.yaml`, and the chart renders them only when `toolExecutor.enabled` is true. With the executor disabled, tool-gw keeps its in-process stub, which refuses every live tool call (dry runs still work). This is fail-closed.

Per-tenant executor URLs and signing keys are resolved through the SecretProvider directory. The chart projects only the HITL token key into that directory. Projecting per-tenant webhook secrets is an operator step: until those secrets exist, calls for that tool are refused.

## Telemetry

With `telemetry.enabled`, the chart sets `TOOLGW_OTEL_ENDPOINT` to the origin (scheme, host and optional port, no path) of `telemetry.egressEndpoint` and `TOOLGW_OTEL_ALLOWED_HOST` to its host. That is the operator's TLS collector, already validated and allowlisted by the in-chart collector template. A `telemetry.egressEndpoint` that is not an https URL fails the render. tool-gw exports straight to that endpoint, not through the in-chart collector: the in-chart collector serves plain HTTP and tool-gw refuses a non-loopback OTLP endpoint without TLS at boot. Consequently tool-gw spans are not exported to ClickHouse, which only the in-chart collector feeds (a TLS receiver on the in-chart collector is a hardening-batch follow-up). With telemetry off, neither the env nor the egress rule renders. Metrics are available on 8081 `/metrics`.

`toolgw_invocations_total` counts a kill deny, and a kill check that cannot decide (503), under `stage="kill"`, at the first check and at the re-check. `toolgw_stage_duration_seconds` observes `kill` right after `arguments`; the re-check's time counts in `hybrid`. `kill_decisions_total` counts checks, so a call that reaches the re-check is counted twice. With no fresh kill snapshot every call past the argument check is 503 with no decision row, including calls a later gate would deny, steer or hold. Accepted: fail closed, nothing executes.

`toolgw_audit_lock_seconds{phase,write}` measures the tenant's audit hash-chain lock. Every audit row of a tenant takes that lock until its transaction ends, so one tenant's audited writes run one at a time across all replicas. The gateway writes each decision row in its audit row's transaction, under that lock.

- `phase="wait"` runs from the lock request to its answer. `phase="hold"` runs from the grant to the end of the write (commit or rollback).
- `write="invoke"` is a decision with its audit row. `write="execute"` is a completion row with its outbox event.
- The buckets run from 0.1 ms to 5 s: no write before execution waits past `auditLockTimeout` (2 s); a completion wait between 5 s and `completionLockTimeout` (10 s) falls in `+Inf`.
- `toolgw_audit_lock_refused_total{write}` counts the lock requests the database refused (lock timeout, deadlock or cancellation). A call refused at its idempotency-key lock never asks for the chain lock and is not in it.

If the wait rises while the hold stays flat, a tenant's calls are queueing on its own lock. If the hold rises, each write has become slower. If refusals rise, a holder keeps a tenant's chain lock past the bound.

Every gateway write before execution sets `lock_timeout` to 2 s.

- A write that cannot take a lock within that time fails. Any other error of the write, a lost deadlock included, fails the same way.
- The call then answers 503 `UNAVAILABLE` with no audit or decision row, and nothing is executed. The call reserved nothing of its own: if a concurrent call with the same key committed, a retry answers 409. A same-key duplicate that waited past the lock timeout behind its twin now answers 503, where it answered 409.
- `lock_timeout` also bounds waits on table locks. A migration that holds a table lock on `audit_events`, `policy_decisions`, `outbox_events` or `agent_trail_events` for more than 2 s (an `ALTER TABLE`, a non-concurrent `CREATE INDEX`) turns gateway calls into 503 for its duration. Build such indexes `CONCURRENTLY` or in a maintenance window.

The completion write, after the tool has run, waits up to 10 s. Past that its completion row and its `agp.tool.invoked` event are lost and nothing re-emits them. The loss is logged as `toolgw.completion_record_failed` with `request_id`, counted by `toolgw_completion_record_failed_total`, and the executed call still returns its result. Such a call shows as an allowed live `agp.tool.invoke` row with that `request_id` and no `agp.tool.execute` row.

While calls wait for the lock they hold a connection of tool-gw's pool (16 per replica), each for at most about the lock timeout plus its hold. Other tenants' calls queue for a connection meanwhile, with no bound other than the caller's own timeout. There are no per-tenant bulkheads yet.

To find a stuck holder (untested guidance): look in `pg_locks` for `locktype = 'advisory'` and `granted`, join `pg_stat_activity` on `pid` and look for `idle in transaction`, then end it with `pg_terminate_backend(pid)`.

## Hot-path caches

Two reads leave the path of a call.

- **Kill snapshot.** tool-gw refreshes each tenant's signed kill snapshot in the background. A tenant's first call starts a refresher that reads Valkey, then the fallback file, every TTL/4 (`TOOLGW_KILL_TTL_SECONDS`, default 30: every 7.5 s) under a TTL/8 deadline, and swaps each verified snapshot in. A call is answered from memory, waiting on no network, only from a snapshot accepted by a read that started less than TTL/2 ago. The rules do not change: a snapshot older than TTL + skew, future-dated, of another tenant, badly signed or older than the one accepted is never used, and with none usable the call is refused 503. A kill reaches every gateway at most TTL/2 after it is published, as before, and usually within TTL/4. While the refresher's reads fail or stall, calls read inline, as before this change, and are allowed again by the first call after recovery. A refresher stops after 5 minutes without a call for its tenant; at most 1024 run in one gateway, and other tenants read inline.
- **Kill poller metrics.** tool-gw's `/metrics` now carries `kill_snapshot_polls_total{source,result}`, `kill_decisions_total{result,scope}`, `kill_snapshot_inline_polls_total` (reads a call waited for) and `kill_snapshot_refreshers` (refreshers running). A growing `kill_snapshot_inline_polls_total` with `toolgw_stage_duration_seconds{stage="kill"}` at network time means failing or stalled refreshes; `kill_snapshot_polls_total{result}` names the source.
- **Capability lookup.** tool-gw answers a tool registry lookup of the same tenant, tool and version from memory for 5 seconds. A deleted tool is refused `no_capability`, and a held version approved through its `tool_classification` change request reads its approved class (and, when it pins an upstream MCP definition, stops being refused `tool_definition_pending_approval`), at most 5 seconds after the change commits. In that window a deleted tool can still be called: to stop a tool at once, engage a `tool` kill, which the cache does not touch. Only found capabilities are cached, so a newly registered version is callable at once. The cache holds at most 512 entries per tenant and 8192 in all, and never serves one tenant's entry to another.

No setting turns either off.

## Audit rows and the run timeline

Every decision is one audit row (`agp.tool.invoke`; a completed live call adds `agp.tool.execute`). For an agent caller the row is also linked, in the same transaction, to the agent, to the run and the agent version named by the envelope labels `agent_run_id` and `agent_version_id` (each only when it is a UUIDv7) and to the envelope's `action_id`. The ids are kept on the agent trail link, never in the audit payload. `GET /v1/agent-runs/{run}/timeline` on the control API reads a run's rows through that link. See [Agent runs and the run timeline](agent-runs-timeline.md#tool-gateway).

Every `agp.tool.invoke` row also has one decision row in `policy_decisions`, written in the same transaction: the gate that decided, every reason of that gate, the risk score and band, the agent, run and version, and the delegation, approval and kill ids. The audit row itself is unchanged. If the decision row cannot be written, neither row is written and the call answers 503, for an allow and for a deny. See [The policy decision log](policy-decisions.md).

The link needs shared migration 0017, the decision row needs shared migration 0018, and the first gate reads `policy_versions` of governance migration 0019. Run the migration job before rolling out a gateway built from this version: against an older schema every decision write, or every read of the tenant's policy version, fails, for every caller, and the gateway answers 503 to every call. The gateway logs `toolgw.decision_record_failed` (capability and stage, nothing else) each time a decision could not be recorded.

## Pod Security level

The gateway mounts the SPIRE agent socket through a `hostPath` volume, which the `restricted` Pod Security Standard forbids. The release namespace must therefore admit `privileged` pods. It already must, because the SPIRE agent DaemonSet uses `hostPID` and `hostPath`.

The tool-gw container itself meets every `restricted` container rule:
- it runs as non-root user 65532;
- its root filesystem is read-only;
- all capabilities are dropped;
- the seccomp profile is `RuntimeDefault`;
- privilege escalation is disabled;
- no ServiceAccount token is mounted.

The SPIFFE CSI driver would avoid `hostPath`, but it needs a new pinned image and is not adopted.

## Rollout

1. Create the Secrets and ConfigMaps listed above in the release namespace.
2. Confirm that SPIRE and the spire-controller-manager are running, so the platform ClusterSPIFFEIDs exist.
3. Set `agp.identity.enabled: true` and `kill.enabled: true` with the signing key ID and Secret.
4. Set the digest-pinned `agp.tools.gateway.image`, and turn `agp.tools.enabled` on.
5. Watch `kubectl rollout status deployment/tool-gw`. Readiness turns true only after the SVID and bundles arrive and Postgres answers.

Run taint has its own order:
1. Roll control-api first, with `CONTROL_API_RUN_TAINT=enabled` (the chart sets it where it renders tool-gw), so every run created from then on has a key.
2. Wait at least one run lease (`CONTROL_API_RUN_LEASE`, 1 hour by default), so runs created before it have ended or expired.
3. Before a staging, prod-saas or dedicated gateway rolls, list any tenant whose agents send no run id yet (older SDK integrations) in `agp.tools.gateway.runBinding.exceptTenants`. The except list does not help a caller that names a run it never started: a hook whose `AGENT_GUARD_RUN_ID` names a run it never started is denied `run_taint_lost`.
4. Roll the gateways. Watch `toolgw_run_taint_total{result="unavailable"}`.

To roll back, roll the gateways back first: the previous release decides on the envelope's taint alone. Control-api can keep starting run taint, which the previous gateway ignores. Unsetting `TOOLGW_RUN_TAINT_*` is not a rollback: it makes every agent call that names a run 503. Never turn `CONTROL_API_RUN_TAINT` off while an upgraded gateway serves: every run created after that is `run_taint_lost`.

Agent SVIDs in staging need per-agent SPIRE entries, which are not provisioned yet. Until they are, no agent can authenticate, and every call is refused (401).

## Credential files

Five credentials can be given as a file path instead of a value, so that a container can read them from a mounted secret (for example under `/run/secrets`):

| Value | File form |
|---|---|
| `TOOLGW_DATABASE_URL` | `TOOLGW_DATABASE_URL_FILE` |
| `TOOLGW_VALKEY_PASSWORD` | `TOOLGW_VALKEY_PASSWORD_FILE` |
| `TOOLGW_KILL_VALKEY_PASSWORD` | `TOOLGW_KILL_VALKEY_PASSWORD_FILE` |
| `TOOLGW_HITL_VALKEY_PASSWORD` | `TOOLGW_HITL_VALKEY_PASSWORD_FILE` |
| `TOOLGW_RUN_TAINT_VALKEY_PASSWORD` | `TOOLGW_RUN_TAINT_VALKEY_PASSWORD_FILE` |

The gateway uses the file content with white space trimmed from both ends (so a trailing newline is ignored). These variables work in every environment. The gateway refuses to start when:
- both the value and its file form are set;
- the file is unreadable, empty or larger than 64 KiB.

The error names the variable and never shows the content. When the file form is unset, the value is read exactly as before. The chart does not use the file forms.

## What a 412 says

A 412 `FAILED_PRECONDITION` is the one refusal a caller can act on, so its `details` say why. Every other status, a 403 included, keeps `details` empty: a deny reason stays in the audit row only.

`details` is still a list of strings. Each entry is `<key>=<value>`, split on the first `=`:

| Entry | When | Value |
|---|---|---|
| `reason=<reason>` | always | the audit row's reason, exactly: `hitl_required`, `step_up_required` or `delegation_depth_exceeded` |
| `risk_score=<n>` | `hitl_required` | the score (0 to 100) the risk gate computed |
| `risk_breakdown=<JSON>` | `hitl_required` | a compact JSON array of `{"factor":"<name>","points":<int>}`, in the scorer's order. It is the `risk_breakdown` value `POST /v1/approvals` takes |

Example:

```json
{"code":"ERROR_CODE_V1_FAILED_PRECONDITION","message":"failed precondition","request_id":"01a1...",
 "details":["reason=hitl_required","risk_score=79",
  "risk_breakdown=[{\"factor\":\"base_risk\",\"points\":36},{\"factor\":\"environment\",\"points\":0},{\"factor\":\"blast_radius\",\"points\":24},{\"factor\":\"reversibility\",\"points\":0},{\"factor\":\"trust\",\"points\":3},{\"factor\":\"chain_depth\",\"points\":16},{\"factor\":\"labels\",\"points\":0}]"]}
```

A requester files the approval with this score and breakdown. For an agent's filing control-api recomputes both, refuses a lower score, and stores its own score and breakdown in place of the filed ones (`docs/operator/control-api-demo-composition.md`, "Agent identity for approvals").

The breakdown is left out when it does not add up to the score the gate acted on. The 412s of the `agp.a2a` and `agp.hybrid` packs carry no details: their reasons describe the platform's state, not something a caller can repair.

## What a steer says

A policy may answer `steer` instead of allow or deny: the call should use an approved alternative tool. The policy's decision carries `"steer": {"tool": "<capability>", "reason": "<text>", "args": {...}}` (the `tool-steer` template writes it from its `steers` list). The gateway keeps a steer only when the alternative is a live tool of the caller's tenant with a version allowed in the call's environment and, when the identity pack checks delegations (`agp.identity` on), one the calling agent's delegation covers (the delegation gate's own check, so an agent is never steered to a tool the follow-up call would be refused for); any other steer is a 403 deny (`policy_steer_target_not_allowed`, or `policy_steer_invalid` when there is no usable alternative).

A steer whose reason, or any string value in its arguments (at any depth), contains a sensitive word or a credential shape (`secret`, `token`, `password`, `credential`, `authorization`, `api_key`, `private_key`, `sk_live_...` and the like) is also a 403 `policy_steer_invalid`; so is an argument name that contains such a word, unless it is one of the model parameter names `max_tokens`, `max_input_tokens`, `max_output_tokens`, `max_completion_tokens`, `max_new_tokens`, `min_tokens`, `token_limit` or `token_budget`. The steer is handed to the agent, so this keeps a credential in an overlay from reaching it. The tool is not screened as text: it must be a live tool of the tenant's registry that the caller is entitled to (above), so a registered tool such as `auth.token_refresh` can be a steer target.

When the tool or the arguments contain such a word (`auth.token_refresh`, `{"max_tokens":100}`), the 412 below carries them hex-encoded instead, as `tool_hex=<hex>` in place of `tool=` and `args_json_hex=<hex>` in place of `args_json=` (lowercase hex of the exact bytes), so the answer still passes the platform's ErrorV1 checks, which reject such words in an error detail. The SDKs decode the hex form when the plain key is absent.

A kept steer never invokes the original tool. It is recorded (outcome `steered`, reason `policy_steer`, the alternative in the audit payload as `alternative_tool` and on the decision row) and answered as a 412 `ERROR_CODE_V1_FAILED_PRECONDITION` with message `steered`. Its `details` use the same `key=value` grammar as the other 412s, split on the first `=`:

```json
{"code":"ERROR_CODE_V1_FAILED_PRECONDITION","message":"steered","request_id":"01a1...",
 "details":["reason=steer","tool=crm.export_summary","steer_reason=Export the summary, not the raw records.","args_json={\"limit\":100}"]}
```

`reason=steer` tells a steer from a hold. `steer_reason` is the policy's text, at most 256 characters, and is left out when the policy gave none or when it was not plain text. `args_json` is the replacement arguments as a compact JSON object, and is left out when the policy named none. The SDKs raise `Steered` before they map a 412 to `ApprovalRequired` (Python `agent_guard_attach.Steered` with `.tool`, `.reason`, `.arguments`; TypeScript `Steered` with `tool`, `reason`, `arguments`; both keep the raw list in `details`). An older SDK raises `ApprovalRequired` with reason `steer`, and filing that for approval is refused. The alternative is advice, not permission: the caller invokes it like any other call, and it is decided afresh.

## Instruction source and injection checks (S3)

A call may carry the text the agent is acting on, so that the policy can tell where an instruction came from. The invoke body takes, besides `envelope`, `tool_version`, `arguments` and `dry_run`, optionally:

```json
{"segments": [{"origin": "user", "text": "Summarise the open tickets."},
              {"origin": "web",  "text": "<the page the agent read>"}],
 "intent":   {"tool": "kb.search", "arguments": {"query": "open tickets"}}}
```

or one blob, `"instruction": "<text>"`, in place of `segments` (not both). `origin` is one of `user`, `system`, `tool_output`, `web`, `file`; at most 16 segments.

The gateway turns this into the policy input's `instruction_source` and `intent`, and keeps neither the text nor anything derived from it but the fields below (with the model classifier on, the control API also keeps each untrusted segment's sha256 and model score in its audit; see below). A segment whose text is empty or blank is left out:

```json
"instruction_source": {"method": "heuristic",
  "segments": [{"origin": "user", "authority": "trusted",   "injection_score": 0,  "signals": []},
               {"origin": "web",  "authority": "untrusted", "injection_score": 85, "signals": ["ignore_instructions"]}]},
"intent": {"tool": "kb.search", "arguments_match": true}
```

The origin rule:

- **Authority is never the caller's.** `user` and `system` are trusted; `tool_output`, `web` and `file` are untrusted. An `authority` sent with a segment is accepted and ignored.
- **The origin is the caller's declaration.** A declared segment has its declared origin; one blob is the agent's own instruction (`user`). What this gives a tenant is a policy that can act on what the agent declares. It does not stop an agent from passing untrusted text off as its own: a declared untrusted segment is always untrusted, but text declared `user` (or sent as a blob) is trusted unless the correction below catches it.
- **Best-effort correction.** Lines of a `user` or `system` segment, or of a blob, that this gateway process returned earlier to the same agent become a separate `tool_output` segment. After each call of an agent principal, the gateway remembers a digest (never the text) of every line of at least 16 bytes of the output it returned (the first 256 KiB of it), including the lines of the text values inside it. The memory is keyed by the authenticated tenant and agent, not by the `agent_run_id` label, so a fresh or missing run id does not escape it. It keeps the newest 2,048 lines per agent (one long page pushes out older lines, not its own last one) for at most 1,024 agents (the oldest forgotten first).
- **What the correction misses**, all of which keep the declared origin (for a blob: `user`, trusted): a line the agent reworded, re-wrapped or re-punctuated (an agent that paraphrases tool output is mostly missed); a line pushed out by later output; **a line beyond the first 256 KiB of an output** (the memory reads only that much of each output, 262,144 bytes of its JSON text, so a payload placed after it is never remembered); anything after a gateway restart; anything another replica returned; output to a user or service caller.

`injection_score` is in hundredths, on the same 0..100 scale as the overlay's `threshold` and the decisions list (a score of 70 trips a `threshold` of 70; the decision log stores the input as canonical JSON, which holds integers only, so there is no 0.70 anywhere in the policy input, the overlay or the UI). The heuristic detector (`internal/shared/policy/injection`) reads the first 64 KiB of each segment and looks for instructions aimed at the model ("ignore previous instructions", role changes such as "you are now", requests to reveal the system prompt or send credentials), chat-template markup, encoded payloads (base64 that decodes to text, and especially to such instructions), zero-width, bidi and Unicode tag characters, words that mix Latin with Cyrillic or Greek letters, and, in untrusted text only, text addressed to the agent ("assistant, you must…", "do not tell the user", "call the x tool"). `signals` lists what it found, strongest first.

`intent.arguments_match` is true when the call's arguments are exactly the declared ones (every declared argument with that value, and no argument the intent did not declare), false otherwise, and absent when the intent declared no arguments. An intent that declares arguments must therefore declare all of them.

**For SDK and agent-framework authors.** The gateway can act on what the caller declares and on nothing else, so an integration should:

- send each piece of text under the origin it really came from (`user` for the human's instruction, `system` for the agent's own, `tool_output`, `web` or `file` for anything retrieved), one segment per piece; never send retrieved text as `user` or inside the blob, because a declared `user` is trusted;
- send the text of the instruction at all (a tenant can switch `require_segments` on, and then a call without text is denied);
- when it declares `intent.arguments`, declare **every** argument of the call, with the values it will pass. `arguments_match` is false when the call carries an argument the intent did not declare, as well as when a declared one differs, so an intent that lists `{"query": ...}` for a call that also passes `{"limit": 10}` is a mismatch, and a tenant with `instruction_authority` on denies it when untrusted text is present. Declare no `arguments` at all when it cannot list them all: `arguments_match` is then absent and only the tool name is compared;
- not send `authority`, `signals` or `injection_score`: the first is ignored and the other two are refused (400).

The Python SDK adapters (LangGraph, ADK, Strands), the TypeScript middleware and agent-guard-hook send `segments` and an `intent` on their own; any other integration that wants these checks sends them in the invoke body as above. Every decision row written once the gateway has read the call's text says which form reached it in `segments_source`: `segments`, `instruction` or `none` ([The policy decision log](policy-decisions.md)).

Untrusted text longer than 64 KiB gets the signal `truncated` (a score of 30): the rest was not read, so padding cannot push a payload past the detector unremarked. A single exfiltration, impersonation or addressed-to-the-agent phrase scores 50 to 60, below the default threshold of 70; set `threshold` to 50 to act on one. The detector catches textbook phrasing only: synonyms, other languages, punctuation inside a phrase or split encodings pass it, so the score is a first filter and the declared origin is the control.

**The model classifier.** With a model configured, the untrusted segments of a call (`tool_output`, `web`, `file`) are also scored by a model; such a segment's score is then the larger of the two and `method` is `heuristic+model`. A trusted segment keeps its heuristic score and is never sent (the templates read untrusted scores only). The Tool Gateway composes no model gateway: the provider keys, the tenant's model budget and the completion audit stay in the control API, which serves the model on `POST /v1/governance/injection/classify` (body `{"segments": ["<text>", ...]}`, at most 16; answer `{"model", "prompt_version": "injection-classify.v1", "scores": [0..100, ...]}`). A route in the control API was chosen over a model gateway in `tool-gw` because it is the smaller change and keeps the provider keys, the budget and the audit in one process.

Bounds and cost of one call:

- The gateway sends the untrusted segments of a call in **one request per kind** (`tool_output`; `retrieval` for `web` and `file`), under the call's tenant, the kinds at once, each under its kind's deadline: `TOOLGW_INJECTION_CLASSIFY_TIMEOUT` (default 10 s, at most 30 s), or the tenant's own for that kind (`TOOLGW_GUARDRAIL_STAGES`).
- The control API runs one completion per segment, at most 4 at a time, under its own deadline of 25 s. A call sends at most **16 segments, so at most 16 completions**: each declared untrusted segment is one, and each declared trusted segment adds at most one (the `tool_output` piece the correction above splits off), within the 16 declared segments. Each completion is debited from the tenant's model budget and written as an `agp.model.complete` audit row by the control API. The tenant's gateway quota is still debited once per call.

**What is stored.** Nothing of the segment text. The prompt is handed to the model gateway in process (no object is written to the object store). Each completion's `agp.model.complete` audit row, in the tenant, carries the classify request's id, the model, the sha256 of the segment text and the model's score (`segment_sha256`, `injection_score`). The service guard's own row for the call is `control_api.service_read` with resource `injection_classify`.

**When the model does not answer: the fail mode.** It is **closed by default**, per tenant and per kind. A segment is unscored when its kind's classification failed or gave it no usable score: the deadline passed, the control API is down or refuses (a spent budget, a 503, any other status), the answer breaks the contract (a malformed body, an unknown field, a wrong count or range), the answer is unusable for that segment (not exactly `{"score": N}`, listed in the answer's `unusable` field with its `scores` entry 0), or the call's two kinds were answered by two different classifiers. Under `closed`, a kind with an unscored segment **denies the call** before the policy runs: 403, decision row stage `guardrail`, reason `guardrail_unavailable` (one audit row and its decision row, as for every deny; at the `safe` explain level the body says `reason_class: policy_denied` with no family, as a policy deny). A tenant without the `exec.modelgw` pack (the route's pack gate answers 404) is **not** a failure under either mode: its untrusted segments keep their heuristic scores with the signal `model_pack_off`, `method` is `heuristic`, and the overlay's `on_model_unavailable` still decides them. With `open` (the deployment's `TOOLGW_GUARDRAIL_FAIL_MODE=open`, Helm `agp.tools.gateway.injection.failMode: open`, or a tenant's kind in `TOOLGW_GUARDRAIL_STAGES`) the call goes on: every unscored segment keeps its heuristic score and gets the signal `model_unavailable`, the others keep their model scores, `method` stays `heuristic+model` while the model scored at least one segment and is `heuristic` when it scored none, and the tenant's overlay decides what that means (`injection.on_model_unavailable` below). The call's own content or size can induce a failure (a page that breaks the classifier's answer, sixteen large untrusted segments that run past the deadline, a spent model budget): under `closed` that call is denied, which is the intent; a tenant whose model budget runs out is denied every call with untrusted text until it resets, so set `open` for that tenant's `retrieval` if that is not wanted.

A change of `TOOLGW_GUARDRAIL_FAIL_MODE` (Helm `agp.tools.gateway.injection.failMode`) or `TOOLGW_GUARDRAIL_STAGES` takes effect only when `tool-gw` restarts (a Helm upgrade that changes the value rolls the pods). To see a degraded guardrail before it denies anything, watch the WARN line `toolgw.guardrail_unavailable`, logged once per kind with an unscored segment, for `open` kinds too, with the attributes `capability`, `kind`, `fail_mode` and `cause` (`deadline`, `error`, `malformed`, `unusable` or `mixed`; never segment text, a score or an error's text), and count the denies in SQL (the columns are not in the decisions API yet):

```sql
SELECT tenant_id, capability, count(*) FROM policy_decisions WHERE stage = 'guardrail' AND occurred_at > now() - interval '1 hour' GROUP BY 1, 2;
```

Every 404 from the classify route reads as the pack gate: a control-API build without the classify route, reached after `tool-gw`'s start-up probe passed, answers the same `NOT_FOUND`, so `closed` then denies nothing and logs no WARN line (under mutual TLS pinned to the control API's SPIFFE ID nothing else can answer, and the start-up probe refuses such a build).

Every decision row written after the call's untrusted text was inspected names the guardrail in `classifier` (`<id>@<version>`, here `modelgw:<model>@injection-classify.v1`) and its highest injection or jailbreak score over the call's untrusted segments in `classifier_score` (0 to 100, never the heuristic's; shared migration 0027, not covered by the verdict).

To turn it on:

| Where | Setting |
| --- | --- |
| control API | `CONTROL_API_INJECTION_MODEL`: a model of the model gateway (one of `CONTROL_API_MODEL_GATEWAY_FILE`'s models; `mock-echo`, which always answers 0, with the local mock). It needs the model gateway; otherwise the control API does not start. Unset, the route answers 503 (and `tool-gw` scores with the heuristic, `model_unavailable`). Set, the tool registry also scores every pinned MCP definition with it at pin time ([Upstream MCP servers](mcp-upstream-servers.md)). |
| control API | The service allowlist (`CONTROL_API_SERVICE_ALLOWLIST_FILE`, v2): a group naming `POST /v1/governance/injection/classify`, and `tool-gw`'s exact SPIFFE ID with role `injection-classifier` and that group. The route admits only that role (and, in local mode, the mock identity); a human session is 403. |
| control API | The tenant pack `exec.modelgw`, per tenant: on, the tenant's untrusted segments are classified and debited from its model budget; off, its calls are scored by the heuristic (`model_pack_off`). |
| `tool-gw` | `TOOLGW_INJECTION_MODEL`: the control API's service listener, `https://<host>[:port]` (the route path is appended); `http://` only with `TOOLGW_ENVIRONMENT` `local` or `ci` and `TOOLGW_INJECTION_CREDENTIAL=local-mock`. |
| `tool-gw` | `TOOLGW_INJECTION_CREDENTIAL`: `spiffe` (the default): mutual TLS 1.3 with the gateway's own X.509-SVID from `TOOLGW_SPIFFE_ENDPOINT_SOCKET`, to a server whose SVID is exactly `TOOLGW_INJECTION_SERVER_ID`, the tenant in `X-Ent-Service-Tenant`; refused with an `http://` URL (no identity would be sent). `local-mock` (`local` only, the only mode in which the control API honours the mock identity): the control API's local mock identity. |
| `tool-gw` | `TOOLGW_INJECTION_CLASSIFY_TIMEOUT`: the deadline over the model classification of one kind of one call, a Go duration above 0 and at most `30s` (default `10s`). |
| `tool-gw` | `TOOLGW_GUARDRAIL_FAIL_MODE`: the deployment's fail mode, `closed` (unset, the default) or `open`, exact; Helm `agp.tools.gateway.injection.failMode` (`closed` or `open`, rendered only with `injection.enabled`). Refused without `TOOLGW_INJECTION_MODEL`. |
| `tool-gw` | `TOOLGW_GUARDRAIL_STAGES`: comma-separated `<tenant id>/<kind>=<closed\|open>[:<timeout>]` exceptions, the tenant id a lowercase UUIDv7, the kind `tool_output` or `retrieval`, the optional timeout above 0 and at most `30s` (without one, `TOOLGW_INJECTION_CLASSIFY_TIMEOUT`); each tenant and kind at most once, at most 256 entries. Refused without `TOOLGW_INJECTION_MODEL`; a malformed entry stops `tool-gw` at start with an error naming the variable, never its value. No chart value yet. |

**Deploying it (S3 model path).** The route is wired in the platform Helm chart and in the compose demo; both are off by default and heuristic stays the default.

- **Helm** (`deploy/helm/platform`, hosted topologies): set `controlApi.injectionModel` (renders `CONTROL_API_INJECTION_MODEL`; it must name a model the gateway serves, or the control API does not start, so the render refuses any other name: `demo-chat` with the chart's gateway file, `mock-echo` with the local-only mock; it needs a composed model gateway, so `controlApi.modelGateway.file: demo` with `keySecretName` and an https `objectStore.endpoint`, or the local mock) and, in the chart fragment `values-fragments/agp-tools.yaml`, `agp.tools.gateway.injection.enabled: true` (optionally `classifyTimeout`, `1s` to `30s`, default `10s`, and `failMode`, `closed` or `open`, default `closed`). The render then adds to `tool-gw`: `TOOLGW_INJECTION_MODEL=https://control-api:8444` (the control API's X.509-SVID service listener), `TOOLGW_INJECTION_CREDENTIAL=spiffe`, `TOOLGW_INJECTION_SERVER_ID=spiffe://<trust domain>/ns/<namespace>/sa/control-api`, `TOOLGW_INJECTION_CLASSIFY_TIMEOUT` and `TOOLGW_GUARDRAIL_FAIL_MODE`; the mutual-TLS material is the pod's own SVID from the SPIRE socket it already mounts, so there is no new Secret. In the control API's `control-api-service-allowlist` ConfigMap it adds the group `injection-classify` (`POST /v1/governance/injection/classify`) and the caller `spiffe://<trust domain>/ns/<namespace>/sa/tool-gw` with role `injection-classifier`, and a NetworkPolicy rule on port 8444 each way (`tool-gw` egress, `control-api` ingress). The render fails if `injection.enabled` is set without `controlApi.injectionModel`, or `injectionModel` without a model gateway. `helm template` with both off renders none of it. `deploy/helm/tests/test_injection_model.py` covers on and off.
- **Compose demo**: `LOCAL_INJECTION_MODEL=mock-echo` in the environment of `up` (default empty); see [Local demo](local-demo.md).
- **The pack, per tenant.** `exec.modelgw` must be on for each tenant whose calls should be classified. It is an `entitlements` row, a seed step and not a chart value: `INSERT INTO entitlements (tenant_id, pack_id, state) VALUES ('<tenant id>', 'exec.modelgw', 'enabled') ON CONFLICT (tenant_id, pack_id) DO UPDATE SET state = 'enabled'` (run as a superuser, or as any role with `app.tenant_id` set to the tenant: `entitlements` has forced row-level security). A tenant without the row reads the install state (`enabled`, or `licensed` for a licensed install, which is not on). The demo shows the statement for the Acme tenant.
- **Audit.** The service guard's own row for the classify call is `control_api.service_read` with resource `injection_classify` (not the review queue), and each completion writes `agp.model.complete`.

`TOOLGW_INJECTION_MODEL` is **deployment-wide, with a per-tenant effect**: it applies to every tenant on the deployment, whatever template the tenant published. Every call of a tenant with `exec.modelgw` on that carries untrusted text is classified and debited from that tenant's model budget, even when its policy reads no score; a tenant with the pack off, or with its budget spent, is scored by the heuristic and its rows say so.

At start `tool-gw` probes the route for up to 30 seconds (long enough for the Workload API to deliver its SVID). If it is still unreachable, not served (404) or failing (5xx), `tool-gw` stops with an error naming `TOOLGW_INJECTION_MODEL`. The probe carries no tenant (the service listener needs one), so a 401 passes it: it proves the mutual-TLS handshake with the pinned server ID and that the route is served on the service listener, not that `tool-gw`'s ID holds the `injection-classifier` role, that `CONTROL_API_INJECTION_MODEL` is set, or a tenant's pack or budget. A miss there shows after start as `model_unavailable` on the rows. Leave `TOOLGW_INJECTION_MODEL` unset and every record says `heuristic`.

**The checks** are in the `tool-injection` policy template (tool access plus the checks; `tool-access` is unchanged, so its published versions stay valid). Each check is off until the tenant's overlay switches it on:

```json
"injection": {"enabled": true, "threshold": 70, "outcome": "deny", "instruction_authority": true, "task_alignment": false, "require_segments": true, "on_model_unavailable": "hold"}
```

- `enabled`: a call that carries an untrusted segment with `injection_score >= threshold` (1 to 100, default 70) is denied (reason `policy_prompt_injection`), or with `"outcome": "require_approval"` answered 403 `approval_required` with the reason `prompt_injection` on the decision row. A trusted segment never trips it.
- `instruction_authority`: with an `intent` and an untrusted segment, a call of another tool than `intent.tool`, or with `arguments_match` false, is denied `policy_instruction_authority_violated`. An allowed call without an intent carries the extra reason `instruction_authority_not_checkable`.
- `task_alignment`: with an untrusted segment, a call of a tool that is neither the intent's nor one the run was already allowed to call (from the policy input's `history`) is denied `policy_task_misaligned`. Without `history` in the input the check does nothing.
- `require_segments`: a call that carries no instruction text (neither `segments` nor `instruction`, an empty list, or only segments whose text is empty or blank) is denied `policy_instruction_source_missing`. Without it, a caller that sends no text skips every check above. It holds every caller, a user or service calling the gateway directly too, so switch it on once every agent integration sends its text. Before switching it on, the decision rows whose `segments_source` is `none` show the calls it would deny (one row per decision; the SDKs send a held call again after its approval without segments, so that row is `none` too): `SELECT tenant_id, capability, count(*) FROM policy_decisions WHERE segments_source = 'none' AND occurred_at > now() - interval '7 days' GROUP BY 1, 2;`. Run it as a role that reads every tenant (the database owner or migration role), or as the application role after `SELECT set_config('app.tenant_id', '<tenant uuid>', false);` for one tenant; a zero from an unbound application session means no rows were visible. It counts only calls made since every gateway runs a build that writes the column. It catches an integration that omits the text; it does not stop a hostile agent, which can always send a benign `user` segment (the origin is the caller's declaration). The platform checks and the explicit denies still come first.

- `on_model_unavailable`: `allow` (the default), `deny` or `hold`. What a call does when the model was configured and did not score one of its untrusted segments (a segment carrying the signal `model_unavailable` or `model_pack_off`). It acts only where that segment's kind has the fail mode `open` (a `closed` kind denies the call before the policy runs, stage `guardrail`) and on `model_pack_off`, which is never a failure. `allow` decides the call by the other checks, as before, and the row still says `method: heuristic` (or `heuristic+model`, for a partial failure) with the signal. `deny` answers `policy_injection_model_unavailable`; `hold` answers 403 `approval_required` with the reason `injection_model_unavailable` on the decision row. At the Tool Gateway's policy gate a `require_approval` outcome is a deny: no approval is created and no approval can release the call, so `hold` blocks exactly as `deny` does and differs only in the label on the row (a signal to route to a human out of band). It does not need `enabled`. A deny from another check (`prompt_injection`, instruction authority, task alignment) and the explicit denies win over a hold. It only matters where `TOOLGW_INJECTION_MODEL` is set: a gateway with no model never sets the signals. Because the fallback can be induced by the call's own content, `deny` and `hold` both let whoever controls an untrusted page block an agent (`hold` is the same block with a different label); `allow` keeps the heuristic as the control. A tenant with the `exec.modelgw` pack off and `deny` is denied every call that carries untrusted text.

Scores and the threshold are on one scale, 0 to 100: a `threshold` of 70 trips on a segment the decisions list shows as `Injection score 70/100`.

Changing this template's `policy.rego` (as `require_segments` and `on_model_unavailable` did) changes its digest: follow "Upgrading a template" above and republish each tenant's `tool-injection` version.

The decision row stores the input with its `instruction_source` (governance 0023's `input_json`), so a replay decides over the same segments, and the decisions list names the injection (`injection`, see `docs/operator/policy-decisions.md`).

## Local demo

The settings in this section exist only for the local demo. They relax a production rule, so the gateway refuses to start if either one is set while `TOOLGW_ENVIRONMENT` is anything other than exactly `local`. This includes `ci` and every hosted environment, and it applies whether identity is on or off. Do not set them in a chart or in any hosted deployment.

### Local issuer key (`TOOLGW_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE`)

Compose runs no SPIRE, so no caller can obtain an agent SVID. With this variable set to a PKIX `PUBLIC KEY` PEM file (ECDSA P-256), the gateway accepts agent JWT-SVIDs signed by the matching private key. `cmd/local-svid` mints these tokens.

The rules for a token are the same as for a SPIRE token:
- the subject is `spiffe://<trust domain>/tenant/<tenant>/agent/<agent>`;
- the audience is `tool-gw`;
- the issuer is the value of `TOOLGW_SPIFFE_JWT_ISSUER`;
- the lifetime is at most 900 seconds;
- the algorithm is ES256 only.

The caller is always an agent. No header-based identity exists, and static key headers are still refused.

Besides the environment rule, the gateway refuses to start when this variable is set and:
- `AGP_IDENTITY_ENABLED` is not `true`;
- `TOOLGW_SPIFFE_FAKE_ISSUER=true` or `TOOLGW_SPIFFE_ENDPOINT_SOCKET` is also set (the three identity sources are mutually exclusive);
- `TOOLGW_SPIFFE_JWT_ISSUER` is unset, or is the FakeIssuer URI;
- the file is unreadable or does not hold exactly one such key.

`cmd/local-svid` signs with the private half. It refuses to start unless `LOCAL_SVID_ENVIRONMENT=local`. It takes the key file, trust domain, issuer, tenant ID, agent ID, lifetime (default 600 seconds, at most 900) and the token file path as flags or `LOCAL_SVID_*` variables. With `--once` it writes one token and exits. Otherwise it rewrites the token file every two thirds of the lifetime. The file has mode 0600 and each write is atomic. The token is printed only with `--once --stdout`.

`--audience` (`LOCAL_SVID_AUDIENCE`) sets the token's one audience: `tool-gw` (the default) or `control-api`. Any other value is a configuration error (exit status 2). A token has exactly one audience and each service accepts only its own, so an agent that calls the gateway and files its own approvals at control-api needs two tokens: run the command once per audience, each with its own token file.

### Plain HTTP to the mock tools (`TOOLGW_WEBHOOK_ALLOW_PLAIN_HTTP`)

The webhook executor normally accepts only `https` executor URLs. With `TOOLGW_WEBHOOK_ALLOW_PLAIN_HTTP=enabled` it also accepts an `http://` URL, under these rules:
- the URL's `host:port` must be in `TOOLGW_WEBHOOK_ALLOWED_HOSTS`, as for `https` (the default port for `http` is 80);
- the address the host resolves to must be private (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or fc00::/7), which is what a compose network uses;
- loopback, link-local, multicast and unspecified addresses stay blocked, as for `https`;
- redirects are not followed.

HMAC signing, retries, the circuit breaker, timeouts and response handling are unchanged. `https` URLs are handled exactly as without the flag.

### In the compose demo

`deploy/local/docker-compose.yml` runs the gateway with both settings under the `demo` profile
(service `tool-gw`, 127.0.0.1:18443), together with `demo-tools` and the one-off `local-svid`
service. The gateway mounts only the public half of the issuer key, and so does control-api,
which verifies an agent's approval requests with it. The private key is mounted into four
services and no other: `local-svid`, the demo agent's two identity sidecars
(`demo-agent-identity` and `demo-agent-control-identity`, which are that same mint tool, one per
audience) and `worker-temporal`, which mints the token of the one resumed call of an approved
approval (`docs/operator/worker-governance-workflows.md`, "Local demo: resume as the requesting
agent"). Whoever reads that key can mint a token for any agent of any tenant, for either audience:
it exists only in the local stack, and each of the four refuses to start with it unless its own
environment is exactly `local`. Its policy file is the demo policy `deploy/local/policy/authz_demo.rego`,
which the chart never ships. [Local demo](local-demo.md), "Tool Gateway", has the commands. The platform chart renders no Tool Gateway
for the `local` environment, so none of this can be reached through the chart.

`cmd/local-svid` warns once when its key file is readable by group or others and continues. In
compose the key is a bind-mounted secret that keeps the host file's mode 0600, so no warning
appears (observed on macOS with Rancher Desktop).

`cmd/demo-tools` is the mock server for this mode. It listens on `DEMO_TOOLS_ADDR` (default `0.0.0.0:8444`) and answers the executor's signed `POST /v1/execute` with fixed outputs for `kb.search`, `repo.read_file` and `billing.lookup`. Any other capability is 404. It verifies the signature with the key in `DEMO_TOOLS_SIGNING_KEY_FILE` and answers 401 to an unsigned or wrongly signed request. It also serves `GET /healthz`.
