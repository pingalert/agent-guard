# Worker governance workflows

control-api starts two governance waits on the Temporal task queue `TEMPORAL_TASK_QUEUE`
(default `platform-workflows`):

- `agp.identity.HITLApprovalWorkflow` (tool-call approvals, `/v1/approvals`);
- `agp.identity.MakerCheckerWorkflow` (change requests, `/v1/change-requests`).

`worker-temporal` executes them when they are listed in `TEMPORAL_WORKFLOWS`. Both workflows
need the `agp.identity` and `exec.temporal` packs. Without a worker the waits stay in Temporal:
approvals and change requests are never approved, expired or executed implicitly.

The worker uses the same task queue as control-api. Both default to `platform-workflows` and
both read `TEMPORAL_TASK_QUEUE`.

## Variables

Every file variable is read at start, bounded to 64 KiB and trimmed. A missing or malformed
setting stops the start with an error that names the variable. The error never contains file
contents.

A governance variable that is set while its workflow is not requested is also a start error,
so no credential is silently ignored. `WORKER_VALKEY_ADDR` and `WORKER_VALKEY_PASSWORD_FILE`
are refused unless `HITLApprovalWorkflow` or the kill recovery executor uses them, including
when no workflow is requested at all.

### HITLApprovalWorkflow

| Variable | Meaning |
|---|---|
| `WORKER_DATABASE_URL_FILE` | the `tenancy_app` DSN (RLS-bound), as for every plugin |
| `WORKER_S3_ENDPOINT`, `WORKER_S3_BUCKET`, `WORKER_S3_REGION`, `WORKER_S3_PLAIN_HTTP_HOST`, `WORKER_S3_ACCESS_KEY_FILE`, `WORKER_S3_SECRET_KEY_FILE` | the tenant ObjectStore holding the stored invocation (`args_ref`) |
| `WORKER_HITL_TOKEN_KEY_FILE` | the one-shot capability token HMAC key, at least 32 bytes. Re-read on every mint, so it rotates without a restart. **It is the key tool-gw redeems with.** |
| `WORKER_VALKEY_ADDR` | `host:port` of the token store. **It is the Valkey tool-gw uses.** |
| `WORKER_VALKEY_PASSWORD_FILE` | its AUTH password (non-empty) |
| `WORKER_HITL_TOOLGW_URL` | the Tool Gateway invoke URL: absolute, path ending `/v1/tool-gateway/invoke`, no user info, query or fragment. `http` is accepted only in `local` and `ci`. |
| `WORKER_HITL_LOCAL_ISSUER_KEY_FILE` | **local demo only.** The local issuer's private key file. See "Local demo: resume as the requesting agent" |
| `WORKER_HITL_SPIFFE_TRUST_DOMAIN`, `WORKER_HITL_SPIFFE_JWT_ISSUER` | only with the key file above |

**Resume is limited to local and ci.** tool-gw admits agent SVIDs only, and the worker has
none. In `ci`, and in `local` without the local issuer key, the request is sent without an agent
credential, so a gateway with identity on answers 401. Outside `local` and `ci` an approved call
is handled like this:

1. The token is minted.
2. The Tool Gateway request is refused before it is sent (`errNoToolGatewayIdentity`).
3. The token is revoked.
4. The request ends `resume_failed`, with its `agp.approval.resume` audit row.

Approve, deny and expiry take effect in every topology.

#### Local demo: resume as the requesting agent

**This exists only in `local`.** With these three settings the worker mints, for each resumed
call of an approval that an agent filed, a token for that agent, and sends it as
`Authorization: Bearer` next to the one-shot capability token:

```
TEMPORAL_ENVIRONMENT=local
WORKER_HITL_LOCAL_ISSUER_KEY_FILE=/run/secrets/local-issuer-private-key   # the key local-svid signs with
WORKER_HITL_SPIFFE_TRUST_DOMAIN=<the gateway's TOOLGW_SPIFFE_TRUST_DOMAIN>
WORKER_HITL_SPIFFE_JWT_ISSUER=<the gateway's TOOLGW_SPIFFE_JWT_ISSUER>
```

- The key is given as a file only; there is no literal form. It is one SEC1 or PKCS#8 PEM block
  with an ECDSA P-256 key.
- Any of the three settings outside `TEMPORAL_ENVIRONMENT=local` is a start error. It is checked
  before every other plugin setting, also when no workflow is requested. So are a companion
  without the key file, and the key file without `agp.identity.HITLApprovalWorkflow`.
- The token's subject is the approval's tenant and the principal of the stored invocation's
  envelope, which the worker checks to be the approval's recorded requester before every resume.
  Its audience is `tool-gw` and its lifetime 60 seconds. Nothing in a request or a workflow input
  can name another subject.
- A token is minted only when the stored envelope's principal type is `PRINCIPAL_TYPE_V1_AGENT`
  and that principal is the approval's recorded requester. Every other approval is resumed
  without a bearer, exactly as without the key, and the gateway answers 401.
- The type is the stored envelope's: the approval row records the requester's id, not its type.
  It is the requester's own type because control-api accepts an envelope only when its principal
  type is the one the caller was authenticated as. A person (session or `X-Ent-Local-*` headers)
  files `PRINCIPAL_TYPE_V1_USER` only, an agent `PRINCIPAL_TYPE_V1_AGENT` only; anything else is
  403 at `POST /v1/approvals`. So an approval a person filed is never resumed with a token.
- With the key the worker does not follow a redirect of the resumed call.
- Neither the key nor a token is logged. The worker logs `worker.hitl_local_issuer_enabled` at
  WARN, and `worker.hitl_local_issuer_key_mode` when the key file is readable by group or others.

Without the key file the resumed call is exactly what it was. The production credential for
resume is still open (blocked_by item 4).

#### The result of a resumed call

When the gateway answers 200, the worker stores the output of the call. The gateway has already
sanitized and secret-scanned it.

- Object: `tenants/<tenant>/hitl/approvals/<approval id>/result.json`, next to the stored
  invocation, with the same server-side encryption (AES256). It is one `approval-result.v1`
  document.
- Size: the response body is read up to 1 MiB and an output is stored up to 256 KiB. Above either
  limit the document is stored without the output (`withheld`, reason `too_large`).
- Audit: the `agp.approval.resume` row gains `result_state`, `result_sha256` (the document) and
  `output_sha256` (the output; the same digest as the gateway's `agp.tool.execute` row).
- The state transitions are unchanged. A resume that got a 200 ends `resumed` even when the
  object could not be written (`result_state=store_failed`).

`GET /v1/approvals/{id}/result` on control-api returns it:

| Answer | When |
|---|---|
| 200, `state: available` and `output` | the call was resumed and the reader is the requester, or holds `agent.manage` |
| 200, `state: withheld`, `output: null` and `withheld_reason` | the output was too large or not the gateway's response shape; or, for a reader who is not the requester, the call's classification is confidential or above or carries PII (the rule of the arguments view) |
| 404 | not resumed yet, no such approval, another tenant's, or (for an agent) another agent's |
| 409 with `message` and `details: ["reason=<reason>"]` | there will never be a result; see the reasons below |

The 409 carries `code: ERROR_CODE_V1_ALREADY_EXISTS`, because the error contract has one code for
409. It does not mean that something exists. Read `reason`: it is the `message`, and the one
entry of `details` as `reason=<value>`. A client stops polling on any of them.

| `reason` | Meaning |
|---|---|
| `approval_denied` | a person denied the approval; the call was not made |
| `approval_expired` | nobody decided before the approval expired; the call was not made |
| `resume_failed` | the approval was approved but the resumed call did not succeed (the gateway refused it or could not be reached); its one-shot token is revoked and it is not retried |
| `result_unavailable` | the call was resumed, but there is no usable result: none was stored, or the stored document does not belong to this approval or does not match its own digest |

### MakerCheckerWorkflow

| Variable | Meaning |
|---|---|
| `WORKER_DATABASE_URL_FILE` | the `tenancy_app` DSN |
| `WORKER_MAKER_CHECKER_FILE` | optional: the break-glass cap fragment (`values-fragments/maker-checker.yaml`). Unset is the invalid cap, which fails closed: every grant on an active chain needs security-lead. |

Approved changes execute in process. Their actor is the operator service principal
`00000000-0000-7000-8000-000000004173`, which is distinct from every checker. Each change uses
the target service's own Go API, with its RBAC, RLS and audit:

- **`policy_change`** is applied by the sod service in the change transaction. It has two
  targets. `tool_high_consequence` writes the flag of one tool version. `policy_overlay`
  (the Policy Studio, see [policy-studio.md](policy-studio.md)) publishes a tenant's next
  signed policy version from the draft the request names. It needs:
  - `WORKER_POLICY_SIGNING_KEY_FILE`: optional, one P-256 private key PEM (PKCS#8 or SEC 1).
    This worker is the only process that holds it. Unset, the worker starts and every such
    change is refused: it ends `execution_state = failed`, the draft returns to editing with
    `publish_failure: signing_unavailable`, and no version is written. The tenant also needs
    pack `agp.policy`. The worker logs `worker.policy_signing_key_mode` at WARN once at start
    when the key file is readable by group or others.
- **`qualification_override`**: its executor left with the data plane; its `WORKER_QUALIFICATION_ATTESTATION_*` settings refuse start (`cmd/worker-temporal/config.go:85-93`).
- **`kill_recovery`** calls `kill.Service` `Acknowledge` with key `sod-exec:<id>:ack`, then
  `Reenable` with the payload's scope and key `sod-exec:<id>:reenable`. A failed acknowledge
  skips the re-enable. This executor needs:
  - `WORKER_KILL_SIGNING_KEY_FILE`: a P-256 private key PEM. **It is control-api's kill signing key.**
  - `WORKER_KILL_KEY_ID`: 1..64 of `A-Za-z0-9._-`.
  - `WORKER_KILL_FALLBACK_DIR`: an absolute, existing directory.
  - `WORKER_KILL_TTL_SECONDS`: 1..30, default 30.
  - `WORKER_VALKEY_ADDR` and `WORKER_VALKEY_PASSWORD_FILE`: the Valkey holding `kill:{tenant}`.

  The worker publishes the snapshot after re-enable with its own publisher. It runs no
  heartbeat, because control-api does. The per-tenant advisory lock keeps versions monotonic
  across both publishers.

An executor is composed only when its settings are present. Without them, changes of that kind
end `execution_state = failed`, with their `agp.change.execute` audit row.

**Upgrade step.** From this release only a `change-approver` decides change requests
(approves or rejects them); a `security-lead` decides only a `break_glass` grant beyond the
renewal cap. An auditor reads change requests and never decides them. Before the upgrade, map an
IdP group to `change-approver` in the `control-api-role-map` Secret and add it to `precedence`.
Otherwise every pending change request, `kill_recovery` and within-cap `break_glass` included,
waits and expires at its window. If that was missed, do not change the Secret: control-api copies it
into the database once, at its first start, and takes no role from it after that. While setup is
open, a member of the bootstrap admin group maps the group in the console, under
**Set up > Groups and roles** (the mapping also needs a group for `admin` besides the bootstrap admin
group); then the maker files again any request that expired. Once setup is finished, a change to the
mapping needs a change approver itself.

### Packs default

`CONTROL_API_PACKS_DEFAULT` is the control-api variable. The worker reads it too, so one demo
setting drives both processes. The values are:

- **`""`**: a missing tenant `entitlements` row stays off.
- **`enabled`**: a missing row for an installed pack reads as on, for every per-tenant pack
  check of every plugin. An explicit `off` or `licensed` row stays off. This value is refused
  at start in `staging` and `prod-saas`.

Any other value is a start error.

## Turn the Temporal worker on

Change requests and the [deprovision cascade](#deprovision-cascade) run in `worker-temporal`, which is off in the Helm
chart. Change requests also need the steps of [Turn agent governance on](tool-gateway.md#turn-agent-governance-on). This is what a Helm installation needs, in order. Topology `airgap` has no worker. The chart refuses
`agp.identity.HITLApprovalWorkflow`, so a call held for approval still cannot be completed on a Helm installation.

**1. Run a Temporal server.** Outside `local` and `ci` the chart runs none. The worker needs exactly version 1.32.0 and is
never ready on another one. control-api and the worker connect to it without TLS and without a login. The chart's job
`temporal-bootstrap` registers the Temporal namespace `platform-<topology>` and the search attribute `TenantID` in it.

**2. Set the values.**

| Value | When | What |
|---|---|---|
| `temporal.enabled` | always | `true` |
| `temporal.external.host`, `temporal.external.port` | always | your Temporal server's full DNS name, and its port if it is not 7233 |
| `temporal.worker.image` | always | the digest of the image [you built](identity-provider.md#build-the-images) |
| `temporal.worker.workflows` | always | for change requests `agp.identity.MakerCheckerWorkflow`; for SCIM `agp.identity.DeprovisionCascadeWorkflow` and `agp.identity.DeprovisionSweepWorkflow`, always both. Where SCIM has deactivated people before, first do [section 9 of the SCIM runbook](../runbooks/scim-provisioning.md#9-keep-what-a-colleague-holds-before-the-workflows-run): the first run settles every deactivation that waited. SCIM alone does not need the governance module |
| `temporal.entitledPacks` | always | `[agp.identity]`; to publish policies `[agp.identity, agp.policy]`. Without `agp.identity` the release installs, but no workflow runs. Without `agp.policy` an approved policy is not published |
| `temporal.worker.spireEntries.apiServerCIDRs` | with `modules.governance.enabled: true` | the CIDRs of your Kubernetes API server, for example `["203.0.113.10/32"]`; a `/0` is refused. SPIRE uses the same list |
| `policyStudio.enabled`, `policyStudio.signingKeySecretName`, `policyStudio.publicKeySecretName` | to publish policies | `true`, and the names of the two Secrets with the [policy keys](policy-studio.md). Without the signing key an approved policy is not published |

Deciding a change request also needs the object store: `objectStore.endpoint`, an `https` address, with its Secret.

**3. Create the objects** in the release namespace, before you install or upgrade. The worker's pod does not start while one
that it needs is missing.

| Object | Key | When |
|---|---|---|
| Secret `worker-temporal-db` | `database-url`: the connection string of the application role `tenancy_app`, never the owner's | always |
| ConfigMap `agent-spire-entries-tenant-namespaces` | `tenant-namespaces.json`, see below | with `modules.governance.enabled: true` |
| Secret `deprovision-evidence-key` | `seed`, see [The evidence key](#the-evidence-key) | with the two deprovision workflows, outside `local` |
| Secret `deprovision-evidence-keyring` | `keyring.json`, from the same steps | with the two deprovision workflows, outside `local` |
| the Secret that `policyStudio.signingKeySecretName` names | `private-key.pem` | to publish policies |
| the Secret that `policyStudio.publicKeySecretName` names | `public-keys.pem` | to publish policies |
| the Secret that `kill.signingKeySecretName` names | `private-key.pem`, the one control-api uses | with `kill.enabled` in `values-fragments/kill.yaml` |
| the Secret that `valkey.secretName` names | `password` | with `kill.enabled` |
| the Secret that `valkey.tls.caSecretName` names | `ca.crt` | with `kill.enabled` and Valkey over TLS with your own CA |

The ConfigMap says in which namespace each tenant's agents run:

```bash
kubectl -n <release namespace> create configmap agent-spire-entries-tenant-namespaces \
  --from-literal=tenant-namespaces.json='{"<tenant id>": "<agents namespace>"}'
```

On a first install, choose the tenant id and set it as `tenant.id` in your values file, because the ConfigMap needs it before
`helm install` prints it. The value is one JSON object. Each namespace belongs to one tenant, and it cannot be `kube-system`, `kube-public` or the release
namespace: with such a map the worker stops at its start.

**4. Install or upgrade, this first time without `--wait`.** The job of step 1 runs after the wait, and the worker is not
ready before the job is done. Then `kubectl -n <release namespace> get deployment worker-temporal` shows `1/1`.

## Deprovision cascade

A SCIM deprovision of a user records a pending row in `principal_deprovision_cascades`
(governance 0033) in its own audit transaction, and control-api then starts
`agp.identity.DeprovisionCascadeWorkflow` for it on `TEMPORAL_TASK_QUEUE`. The row names every login
principal of the user that is proven to be theirs, at most 100 (governance 0056,
[which logins a deactivation covers](../runbooks/scim-provisioning.md#which-logins-a-deactivation-covers)).
A login that is proven later, while the user stays inactive, gets a further row (`part` 2 and up). The
cascade:

1. reads the row and the SCIM principal. A principal that is active again, or gone, supersedes
   the cascade: nothing is revoked;
2. revokes, login by login and page by page (500 rows per transaction), every active delegation the
   user's logins granted and every active descendant of one, also under a root someone else revoked
   (audit `agp.delegation.revoke`, reason `grantor_deprovisioned`);
3. expires the user's pending approvals and fails the resume of their approved, not yet resumed
   calls (audit `agp.approval.expire` and `agp.approval.resume`, reason
   `requester_deprovisioned`). A resume that already holds a token finishes (`in_flight`);
4. suspends, page by page, every live agent the user sponsors, by the SCIM principal or by one of
   the row's logins, also when no login was recorded (see Sponsorless agents below);
5. completes the row once with an evidence document (ids and result words only) signed with
   the dedicated evidence key, and one `identity.principal.deprovision_cascade` audit row (with
   `logins_returned`, a number, when logins were left alone because their person was back). The
   document's `steps.agents` lists every agent the cascade suspended, result
   `suspended_pending_sponsor`. Logins that nothing proves to be the user's are named in the
   document and not touched ([finish them](../runbooks/scim-provisioning.md#7-finish-a-deactivation-that-left-sign-ins-to-you)).

Before each page the cascade looks whether the login belongs to an active user by now: the subject of the
sign-in is that user's external id, and its latest sign-in belonged to them. Then it ends nothing more of
that login's, and the document names it. A match by user name alone is no proof
([who keeps what they hold](../runbooks/scim-provisioning.md#deprovision-semantics), and
[how to see it before the first run](../runbooks/scim-provisioning.md#9-keep-what-a-colleague-holds-before-the-workflows-run)).
If that user is deactivated in turn, their own cascade settles the login, if the external id is still the
subject. A person who comes back while a page runs can lose what that page holds; the document lists it.
A worker of an earlier release does not look: it ends what such a login holds. So let every worker run
this release before you switch the workflows on.

A row with several logins is completed only when each step is done for all of them that were not left
alone (`steps_done`). A worker of an earlier release settles the first login only and cannot complete
such a row, nor one with an unclear login, which its evidence would not name; the row stays pending
until a worker of this release takes it.

A cascade whose user was reactivated before it ended completes as `superseded`, with empty steps. That
does not mean that nothing was revoked: an earlier attempt may have settled a part, which the audit
trail shows.

Every step is idempotent, so a re-run is safe. The cascade runs whatever the tenant's
`agp.identity` state (revocation is fail-safe). A cascade recorded before sponsorless-agent handling replays with
the two steps it ran (`workflow.GetVersion`, change `ar-001b-sponsorless-agents`).

`agp.identity.DeprovisionSweepWorkflow` runs every 15 minutes from one Temporal Schedule per
tenant. control-api ensures it on every SCIM deprovision in that tenant. Each run takes up to 50
pending cascades created at least 5 minutes before, least recently attempted first, and runs each
like the workflow above. One failure does not stop the others. A cascade whose start failed, or
whose tenant is not entitled, therefore runs within about 20 minutes. The sweep then engages the
tenant's sponsor kills (see Sponsorless agents below).

### Sponsorless agents

**Suspension.** The cascade's third step suspends every live, active agent whose
`sponsor_principal_id` is the departed user's SCIM principal or login principal: `state`
`suspended_pending_sponsor`, with `sponsor_grace_until` the suspension time plus the tenant's grace
period (168 hours unless set). Audit `agp.agent.suspend` (event `agp.agent.suspended`, reason
`sponsor_deprovisioned`), by the service actor `service:deprovision-cascade`. A suspended agent:

- starts no run: `POST /v1/agents/{id}/runs` is 412 with the message `agent is suspended pending a
  sponsor`. Runs already running continue;
- has no SPIRE registration entry: the agent ClusterSPIFFEID writer drops it at its next reconcile
  (60 s by default). An SVID already issued lives out its TTL (at most 600 s);
- keeps every other record, and is listed by `GET /v1/agents` with its `state`.

**Re-sponsoring.** Only an admin updates a suspended agent, or an agent whose current sponsor is a
departed user: `PATCH /v1/agents/{id}` with `If-Match` and a current sponsor. Any other role gets
403 before any write. The update makes the agent `active` again (`sponsor_grace_until` cleared); its
`agp.agent.update` audit row and event carry `reinstated` `true` and `previous_state`
`suspended_pending_sponsor`. A departed user is never accepted as a sponsor, by SCIM id or by login
id: `POST` and `PATCH /v1/agents` are 412 `sponsor is a deprovisioned user`. A user reactivated
during the grace period does not reinstate their agents; an admin re-sponsors them. Deleting a
suspended agent stays open to `agent.manage`.

**The grace period.** `GET /v1/agent-sponsor-policy` (`agent.manage`) reads the tenant's grace
period (`source` `default` and 168 hours without a policy); `PUT /v1/agent-sponsor-policy` with
`{"grace_period_hours": N}` (admin only, whole hours 1..720, `Idempotency-Key` required) sets it,
audited as `agp.agent.sponsor_policy.update` (event `agp.agent.sponsor-policy.updated`). A new grace
period applies to later suspensions: a suspended agent keeps the grace it was given.

**The sponsor kills.** After its cascades, every sweep (behind the same version gate) claims the
tenant's suspended, live agents whose grace has ended (at most 50, oldest grace first), then
engages, for at most 50 claimed kills not yet recorded (never attempted first, then the least
recently attempted), an agent-scope kill through the kill service, as the cascade's service
principal with role `operator`, reason starting `agent sponsor deprovisioned; grace period ended`
and the idempotency key `sponsor-kill:<sha256 of cascade:agent>`. Each engage first stamps
`sponsor_kill_attempted_at`, and afterwards records `sponsor_killed_at`. A retry replays the same
kill. Each kill has 2 attempts of 1 minute (3 minutes in all); one failure does not stop the
others, but a sweep stops engaging after 5 failures and the rest wait for the next sweep. A kill is
therefore engaged up to 15 minutes after the grace ends. It stays until a maker-checker kill
recovery re-enables the agent; re-sponsoring does not remove a kill, and an agent re-sponsored
after its kill was claimed is still killed.

**Kill settings.** The sponsor kills engage through the worker's own kill publisher, built from the
same settings as the maker-checker kill recovery executor (`WORKER_KILL_SIGNING_KEY_FILE`,
`WORKER_KILL_KEY_ID`, `WORKER_KILL_FALLBACK_DIR`, `WORKER_KILL_TTL_SECONDS`, `WORKER_VALKEY_ADDR`,
`WORKER_VALKEY_PASSWORD_FILE`), now accepted with the deprovision workflows as well. They are
optional: without them the worker logs `worker.deprovision_sponsor_kills_off` (WARN) at start,
nothing is claimed, and sponsorless agents stay suspended (no runs, no SVID) and are never killed.
With them the worker holds control-api's kill signing key, under the same mount rules as the kill
recovery executor.

**Stale suspensions and stuck claims.** Run as `tenancy_app`:

```sql
BEGIN; SET LOCAL app.tenant_id = '<tenant>';
SELECT id, state, sponsor_grace_until, sponsor_kill_attempted_at FROM agents
WHERE (sponsor_kill_cascade_id IS NOT NULL AND sponsor_killed_at IS NULL)
   OR (state = 'suspended_pending_sponsor' AND deleted_at IS NULL AND sponsor_grace_until < now() - interval '1 hour'
       AND sponsor_kill_cascade_id IS DISTINCT FROM suspension_cascade_id);
COMMIT;
```

A row with a claimed kill not recorded is a kill still pending or failing; a suspended row past its
grace and not claimed means no worker with the kill settings runs the sweep.

**Repairing a stuck claim.** A claim whose engage keeps failing is not cleared by a re-sponsor and
blocks every later claim for that agent. A permanent cause is reachable, for example a kill engaged
but not recorded whose reason changed in a later release (the kill service then answers
`conflict`). Detect it through `worker_deprovision_cascade_errors_total{activity="kill"}`, the
class of `worker.deprovision_sponsor_kill_failed`, and the query above. If the cause is permanent,
engage the agent-scope kill by hand (`POST /v1/kill`, scope `agent`, scope id the agent), then
record it under the tenant, as `tenancy_app`:

```sql
BEGIN; SET LOCAL app.tenant_id = '<tenant>';
UPDATE agents SET sponsor_killed_at = now()
WHERE id = '<agent>' AND sponsor_kill_cascade_id IS NOT NULL AND sponsor_killed_at IS NULL;
COMMIT;
```

The manual kill's `kill.engage` audit row is the record.

**Agents still active with a departed sponsor.** No cascade suspends the agents of users whose
cascade completed before this release, of cascades in flight at rollout (they replay with two
steps), or of an agent created or re-sponsored just as its sponsor was deprovisioned. Nor does one
suspend the agents of a login that it left alone because its person came back: they are in the list too,
and may stay as they are. List them per tenant, as `tenancy_app`:

```sql
BEGIN; SET LOCAL app.tenant_id = '<tenant>';
SELECT a.id, a.sponsor_principal_id FROM agents a
WHERE a.deleted_at IS NULL AND a.state = 'active'
  AND (EXISTS (SELECT 1 FROM principals p WHERE p.id = a.sponsor_principal_id AND p.kind = 'user' AND NOT p.active)
    OR EXISTS (SELECT 1 FROM principal_deprovision_cascades c
       JOIN principals p ON p.id = c.scim_principal_id AND p.tenant_id = c.tenant_id
       WHERE (c.login_principal_id = a.sponsor_principal_id OR a.sponsor_principal_id = ANY(c.login_principal_ids)) AND NOT p.active));
COMMIT;
```

Remedy each: an admin `PATCH /v1/agents/{id}` to a current sponsor, or a delete. Only an admin can
change such an agent's sponsor.

### Variables

Both workflows must be requested together in `TEMPORAL_WORKFLOWS` (one alone is a start error),
with `WORKER_DATABASE_URL_FILE`.

| Variable | Meaning |
|---|---|
| `WORKER_DEPROVISION_EVIDENCE_KEY_FILE` | the dedicated deprovision evidence key: an Ed25519 seed, 64 lowercase hex digits (one trailing newline allowed) or 32 raw bytes |
| `WORKER_DEPROVISION_EVIDENCE_KEYRING_FILE` | the evidence public keyring, in the verdict keyring's JSON format; the key must be an active, platform-wide key of it |

Both are required outside `local`. In `local` set both or neither: with neither the evidence is
unsigned (`key_id` `unsigned` in the audit row). Either one is a stray start error when the
workflows are not requested.

### The evidence key

The evidence key is a key of its own, **never the platform verdict seed**
(`verdictSigning.existingSecret`): a compromise of the worker can then forge deprovision evidence
only. Generate a fresh key, its public key and its key id:

```bash
openssl genpkey -algorithm ed25519 -out evidence.pem
openssl pkey -in evidence.pem -outform DER | tail -c 32 | xxd -p -c 64 > seed
PUB=$(openssl pkey -in evidence.pem -pubout -outform DER | tail -c 32 | xxd -p -c 64)
KID=ed25519:$(printf '%s' "$PUB" | xxd -r -p | openssl dgst -sha256 -binary | head -c 16 | xxd -p -c 64)
printf '{"keys":[{"key_id":"%s","public_key":"%s","status":"active"}]}\n' "$KID" "$PUB" > keyring.json
kubectl -n platform create secret generic deprovision-evidence-key --from-file=seed=./seed
kubectl -n platform create secret generic deprovision-evidence-keyring --from-file=keyring.json=./keyring.json
shred -u evidence.pem seed
```

**Rotation.** Add the new key to the keyring as `active` beside the old one and roll the keyring
Secret. Then replace the `deprovision-evidence-key` seed with the new one and restart the worker.
Afterwards mark the old key `retired`. A retired key still verifies the evidence it signed; never
remove a key while its evidence must verify.

**Verifying evidence.** For a completed row, take `evidence`, put it in canonical JSON (sorted
keys, no white space; `policyversion.CanonicalJSON`). Check that its SHA-256 is
`evidence_sha256`, and that `signature` is the Ed25519 signature, under the keyring key
`key_id`, of `ent-harness/deprovision-evidence/v1`, one NUL byte and those bytes. In Go this is
`VerdictKeyring.VerifyBytes(deprovision.EvidenceDomain, canonical, key_id, signature,
completed_at)` over the evidence keyring.

The document has three versions, and this procedure is the same for all, so a verifier that follows it
needs no change:

- `version` `"1"`: `login_principal_id` is the one login the cascade covered, or null. Every record
  written before governance 0056 has it, and so does each later one with at most one login and none left
  alone, byte for byte in the same form.
- `version` `"2"`: the same fields, and two lists more. `login_principal_ids` are all logins the cascade
  covered, with `login_principal_id` the first of them. `unclear_login_principal_ids` are logins the
  cascade left alone, because nothing proved them to be the user's. Read these two fields before you
  conclude that everything of a user was settled.
- `version` `"3"`: the same fields as `"2"`, and `returned_login_principal_ids`. These are covered logins
  that the cascade did **not** settle, because they belonged to an active user again when it came to them.
  They are also in `login_principal_ids`, which says what the deactivation covered. In a `completed`
  document, what the cascade had ended of theirs before it found that is listed in `steps`; a
  `superseded` one has empty steps. A call of such a login that was already running is not listed.

No document names a login that the deactivation did not find, for example one that nobody has signed in
with since shared 0036. [Find what it still holds](../runbooks/scim-provisioning.md#8-find-what-people-who-left-still-hold).

### Stale cascades

Run as the tenant (`app.tenant_id` bound):

```sql
SELECT id, created_at, last_attempt_at FROM principal_deprovision_cascades
WHERE state = 'pending' AND created_at < now() - interval '1 hour';
```

A row stays pending while its cascade fails (`worker_deprovision_cascade_errors_total`), while no
worker runs the two workflows, or when its tenant has no sweep schedule and the start was lost.

Three cases need more than a retry:

- **A worker of an earlier release** leaves rows with several logins, or with an unclear one, pending.
  They end when a worker of this release runs. Before you roll the worker back, let them finish. Run
  this for every tenant that uses SCIM, with the tenant bound; it must list nothing for each. Without a
  bound tenant it lists nothing even when rows are waiting:

  ```sql
  SELECT id, created_at FROM principal_deprovision_cascades WHERE state = 'pending'
    AND (cardinality(login_principal_ids) > 1 OR cardinality(unclear_login_ids) > 0);
  ```

- **The worker cannot read `login_principals`:** shared migration 0036 is missing, or `tenancy_app` has no
  right to read the table. Then every row with a login waits, nothing is settled, and
  `worker_deprovision_cascade_errors_total{activity="step"}` rises.
  `SELECT has_table_privilege('tenancy_app', 'login_principals', 'SELECT');` must answer `t`. An error that
  the table does not exist means that the migration is missing.
- **An evidence document over 8 MiB** (about 100,000 settled rows) is never stored:
  `worker_deprovision_cascade_errors_total{activity="complete"}` rises with each sweep. Everything was
  revoked; only the record is missing, and the audit trail has each step.

**Re-running one cascade** (safe at any time; a completed cascade returns `completed`):

```bash
temporal workflow start --namespace platform-<environment> --task-queue platform-workflows \
  --type agp.identity.DeprovisionCascadeWorkflow \
  --workflow-id '<tenant>/deprovision-cascade-<id>' \
  --search-attribute 'TenantID="<tenant>"' \
  --input '{"tenant_id":"<tenant>","cascade_id":"<id>"}'
```

**Restoring a tenant's sweep schedule** (the values of `ScheduleOptions`):

```bash
temporal schedule create --namespace platform-<environment> \
  --schedule-id 'agp-identity.deprovision-sweep.<tenant>' --interval 15m --overlap-policy Skip \
  --task-queue platform-workflows --type agp.identity.DeprovisionSweepWorkflow \
  --workflow-id 'deprovision-sweep.<tenant>' \
  --search-attribute 'TenantID="<tenant>"' \
  --input '{"tenant_id":"<tenant>"}'
```

A replayed SCIM DELETE of any deprovisioned user in the tenant also ensures the schedule (and
starts that user's pending cascades).

### Metrics

| Metric | Meaning |
|---|---|
| `worker_deprovision_cascades_total{outcome="completed\|superseded"}` | cascade completions |
| `worker_deprovision_cascade_errors_total{activity="begin\|step\|complete\|pending\|claim\|kill"}` | failed activity attempts; a signer error or an evidence document over the 8 MiB limit counts as `complete` and leaves the row pending; the agents step counts as `step`, a failed sponsor kill claim as `claim` and a failed sponsor kill as `kill` |
| `worker_deprovision_sponsor_kills_total` | sponsor kills engaged and recorded |

A failed sponsor kill also logs `worker.deprovision_sponsor_kill_failed` (WARN) with an error class
only, never an id: `conflict`, `invalid`, `forbidden`, `unavailable` or `other`.

### Chart

`agp.identity.DeprovisionCascadeWorkflow` and `agp.identity.DeprovisionSweepWorkflow` are in
`$production` under `agp.identity`; requesting one without the other fails the render.
`temporal.entitledPacks` must contain `agp.identity`, and the worker needs the Secret `worker-temporal-db` (item `database-url`).
[Turn the Temporal worker on](#turn-the-temporal-worker-on) has every value to set and every object to create. The worker never
gets the verdict signing Secret. With `kill.enabled` in `values-fragments/kill.yaml` the worker's kill
executors cover the deprovision sponsor kills too: a worker running the deprovision workflows gets
the kill settings, the kill signing key mount, the fallback volume and Valkey exactly as the
maker-checker kill recovery executor does. No values key is added.

## Metrics

| Metric | Meaning |
|---|---|
| `worker_hitl_resume_total{outcome="resumed\|failed\|error"}` | resume outcomes |
| `worker_sod_execute_total{outcome="executed\|recorded\|failed\|error"}` | execute outcomes |
| `worker_sod_executor_composed{kind="kill_recovery"}` | 1 when that executor is composed |
| `worker_packs_default_enabled` | 1 under `CONTROL_API_PACKS_DEFAULT=enabled` |

## Chart

`deploy/helm/platform/templates/worker-temporal.yaml` lists both workflows in `$production`
under `agp.identity`.

**`agp.identity.MakerCheckerWorkflow`** renders:

- the worker database Secret `worker-temporal-db`, plus Postgres egress;
- `WORKER_MAKER_CHECKER_FILE=/etc/platform/p4-values/maker-checker.yaml`, from ConfigMap `platform-p4-values` (item `maker-checker.yaml`).

`attestation.enabled` adds nothing to the worker: the qualification override executor left with the data plane (`deploy/helm/platform/templates/worker-temporal.yaml:45`).

With `kill.enabled` in `values-fragments/kill.yaml`, the kill recovery executor is added:

- Secret `kill.signingKeySecretName` (item `private-key.pem`). This is the Secret control-api
  mounts.
- `kill.signing.keyId` and `kill.ttlSeconds` (1..30; 0 is refused).
- A 16Mi `emptyDir` fallback directory.
- Valkey: `valkey:6379`, or `valkey.externalHost:6379`.
- Secret `valkey.secretName` (key `password`).
- Egress to Valkey on 6379.

The render fails when either of these is true:

- `kill.signingKeySecretName` is empty or is not a DNS name;
- `kill.signing.keyId` is malformed.

On the Valkey side, the in-chart Valkey's ingress for `app: worker-temporal` admits
the worker on 6379 when `kill.enabled` is true in
`values-fragments/kill.yaml`, the same condition that renders the kill executor here.

**`agp.identity.HITLApprovalWorkflow` is refused by the chart.** The worker has no agent SVID
for tool-gw, so a chart worker could never resume an approved call. Run HITL with an
operator-run worker in local and ci (recipe below).

If neither workflow is requested, the chart renders the worker exactly as before.

## Local recipe

This is the environment of `TestWorkerRunsGovernanceWorkflows`
(`cmd/worker-temporal/governance_integration_test.go`). It is an operator-run worker; the local compose stack has its own `worker-temporal` service.

```bash
TEMPORAL_ENVIRONMENT=local
TEMPORAL_FRONTEND_ADDRESS=127.0.0.1:7233
PLATFORM_ENTITLEMENTS_FILE=/path/entitlements.json        # {"exec.temporal":"enabled","agp.identity":"enabled"}
TEMPORAL_WORKFLOWS=agp.identity.HITLApprovalWorkflow,agp.identity.MakerCheckerWorkflow
WORKER_DATABASE_URL_FILE=/path/database-url               # tenancy_app DSN
WORKER_S3_ENDPOINT=... WORKER_S3_BUCKET=... WORKER_S3_ACCESS_KEY_FILE=... WORKER_S3_SECRET_KEY_FILE=...
WORKER_HITL_TOKEN_KEY_FILE=/path/token-key                # the file tool-gw reads
WORKER_HITL_TOOLGW_URL=http://127.0.0.1:8090/v1/tool-gateway/invoke
WORKER_VALKEY_ADDR=127.0.0.1:6379
WORKER_VALKEY_PASSWORD_FILE=/path/valkey-password
WORKER_KILL_SIGNING_KEY_FILE=/path/private-key.pem        # control-api's kill key
WORKER_KILL_KEY_ID=<control-api's key id>
WORKER_KILL_FALLBACK_DIR=/var/lib/worker-temporal/kill-fallback
WORKER_QUALIFICATION_ATTESTATION_SEED_FILE=/path/seed
WORKER_QUALIFICATION_ATTESTATION_KEYRING_FILE=/path/keyring.json
WORKER_MAKER_CHECKER_FILE=deploy/helm/platform/values-fragments/maker-checker.yaml
CONTROL_API_PACKS_DEFAULT=enabled                         # demo only, with control-api's
worker-temporal bootstrap && worker-temporal
```

## Rollout and rollback

**Rollout.** Do one of the following:

- operator-run worker: list the workflow(s) in `TEMPORAL_WORKFLOWS` with their variables;
- chart: add `agp.identity.MakerCheckerWorkflow` to `temporal.worker.workflows`.

Waits started before rollout are picked up when the worker polls.

**Rollback.** Remove the names and their variables. Running waits stay in Temporal until a
worker returns, and nothing is executed implicitly.

## Known limits

- The resumed call reaches a real tool-gw only once the worker has an agent SVID (`cmd/tool-gw/identity.go:45-46`). The chart does not render the human-in-the-loop (HITL) wiring yet.
- Beyond-cap override deadlock: `ExecuteChange` holds `FOR UPDATE` on the change row while `BeyondCapApprovals.Consume` may select that same row, so the override waits for the 2-minute local-activity timeout and ends `execute_failed`.
