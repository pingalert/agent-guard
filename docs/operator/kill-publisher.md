# Kill snapshot publisher (control-api)

control-api composes the existing kill snapshot publisher (`internal/shared/kill`, unchanged). It does four things:

- serves the kill API (`POST /v1/kill`, `GET /v1/kill`, `GET /v1/kill/{id}`, `POST /v1/kill/{id}/ack`, `POST /v1/kill/{id}/reenable`);
- republishes every tenant's signed `KillSnapshotV1` to Valkey (`kill:{tenant_id}`) and to the file fallback every TTL/3, from the one replica that holds the heartbeat lease (at once when it takes the lease; see Several replicas);
- serves the data-plane `GET /v1/kill/snapshot` from the same Valkey store;
- stops the heartbeat on shutdown, before the database pool closes.

Gateways deny every call for a tenant whose snapshot is older than TTL + skew. The publisher must therefore run wherever kill is on.

## Listing a tenant's kills

`GET /v1/kill` returns the caller's tenant's kills, newest first (by engage time, then id). The operator console (`/operator/kill`) opens with it.

| Parameter | Meaning |
|---|---|
| `status` | Optional: `engaged`, `acknowledged`, `reenabled` or `expired`, the same value as the `status` field of an item. `expired` is decided at the time of the read. |
| `limit` | Optional page size, 1..200. The default is 50. |
| `cursor` | Optional: the `next_cursor` of the previous page. Opaque, and valid only for the tenant it was issued to. |

```
GET /v1/kill?status=engaged&limit=2

{"items":[
  {"id":"5b883fa1-79e5-7e75-a438-0357c95c231f","scope":"purpose","scope_id":"billing.agent","reason":"billing incident","expires_at":null,"ack_at":null,"mttk_ms":null,"status":"engaged","created_at":"2026-10-12T08:14:02.118204Z","actor_principal_id":"01999999-0000-7000-8000-0000000000c1","ack_principal_id":null},
  {"id":"de23dfd2-2bdb-7ab5-b4c5-573df63f577f","scope":"tool","scope_id":"github.pr.merge","reason":"bad merges","expires_at":"2026-10-12T09:00:00Z","ack_at":null,"mttk_ms":null,"status":"engaged","created_at":"2026-10-12T08:01:40.500000Z","actor_principal_id":"01999999-0000-7000-8000-0000000000c2","ack_principal_id":null}],
 "next_cursor":"djEuMTc..."}
```

- Each item is the object `GET /v1/kill/{id}` returns, without `enforced_at`. It says when the kill was engaged and by whom (`created_at`, `actor_principal_id`), who acknowledged it (`ack_principal_id`, null until then) and who re-enabled it (`reenable_principal_id`, only once re-enabled); an `agent_version` kill also names its version's agent (`agent_id`). A recovery approved through a `kill_recovery` change request acknowledges and re-enables as the approval executor principal `00000000-0000-7000-8000-000000004173`, so those fields name it; the change request records the maker and checker. An item never carries the tenant, the idempotency key, a digest or the re-enable evidence.
- `next_cursor` is `null` on the last page. A tenant with no kill gets `{"items":[],"next_cursor":null}`.
- The route admits whoever `GET /v1/kill/{id}` admits: an authenticated `operator` or `admin` of the tenant. A read needs no `Idempotency-Key`; one sent, well formed or not, is ignored and never stored, logged or echoed. Anyone else gets 403; no session is 401.
- An unknown parameter, a parameter given twice, a `limit` outside 1..200, an unknown `status` and a cursor that is malformed or was issued to another tenant are 400. A parameter with an empty value counts as absent.
- Like `GET /v1/kill/{id}`, each successful read appends one `audit.read` row (the item count, whether another page follows and the status filter; the single read, a digest of the id) and writes no event. A read that cannot be audited is 503 and returns nothing.
- With kill off the route answers 503, like the other kill routes.

## Where a kill is enforced

- **The Tool Gateway** (tool-gw and the hybrid data-plane gateways) reads the signed snapshot within its TTL. It checks first, after the argument check, and again before the observe gate.
- **control-api** reads `kill_records` in Postgres, so a kill applies as soon as its engage commits and stops as soon as its re-enable commits. It checks at:
  - model gateway completions, HTTP and ext_proc (403, reason on the `agp.model.complete` audit row): a tenant or purpose kill refuses every completion; an agent or version kill refuses completions attributed to that agent (HTTP `agent_id`/`agent_run_id`), and an unattributed completion, every ext_proc completion included, sees only tenant and purpose kills;
  - `POST /v1/a2a/peer-calls` (the tenant, the calling agent, the called agent, the capability);
  - every run start (the tenant, the purpose, the agent or its version), an agent's own attached run included;
  - the runtime, before an adapter starts a handed-over run (which then ends `cancelled`) and before a run takes input;
  - `POST /v1/approvals`: a killed requester's approval request is refused 403 before anything is stored, judged as the Tool Gateway judges the held call (the tenant, the requesting agent and its version label, the capability, the purpose and the delegation chain).

  A tool kill does not stop completions or runs, and a purpose kill does not stop PeerCalls. An idempotent replay of a run start returns the run already started, unchecked, and starts nothing; a replayed PeerCall create is refused.
- **The worker's approval resume** reads `kill_records` too: an approved call a live kill covers is never given its one-shot token, and its resume ends `failed` with the kill's `reason` and `kill_id_sha256` on `agp.approval.resumed`. When the kills cannot be read nothing is minted either: the resume ends `failed` with reason `kill_unavailable`, and the requester files the request again.
- **Containment on engage**: while control-api runs with kill configured, every 10 s the control-api replica that holds the pass lock (at most one pass at a time) reads each tenant's live kills, each tenant within a 3 s budget and starting after the tenant where its previous pass stopped, and, for the approval requests and runs they cover, expires pending requests, fails approved requests still waiting for their resume, and ends live runs `cancelled` (the replica supervising a run stops its adapter run within 5 s). A request whose resume already holds its token is left to the Tool Gateway's re-check; a request that cannot be settled, or that another transaction holds, stays open and is tried again at the next pass. One `kill.contain` audit row is written per kill and pass that settled anything (counts, `kill_id_sha256`); the settlements' own events (`reason`, `kill_id_sha256`) are the full record. A kill engaged by the worker is contained the same way, within about two intervals of its commit (longer while one tenant's backlog exceeds its budget). A killed agent's outbound PeerCalls are suspended by the engage itself. A run or request that passed a check while the kill was being engaged is contained at a later pass. Nothing is restored on re-enable. Watch `control_api_kill_containment_total{kind,result}`, `control-api.kill_contain_failed` (attribute `stage`) and the `p0-kill-containment` alerts (`kill_containment_stalled`, `kill_containment_failed`; `docs/runbooks/paging.md`).
- **Unavailable kills:** when control-api cannot read the kills (Postgres down, or no answer within 2 s), these points answer 503, and every completion stops while Postgres is unreadable. When the injection classify completion (`governance.injection_classify`) is refused (an outage, or a purpose kill on that purpose), tool-gw scores tool calls with the injection heuristic alone, as on any classifier failure; watch `modelgw_requests_total{result}` for that purpose.
- **Runs an adoption ended:** a run the runtime refused stays ended, `cancelled` for a kill and `failed` when the kill could not be read; it is never requeued. Find them by their `agp.agent.run.cancelled` and `agp.agent.run.failed` events and `control_api_runtime_handoffs_total{result="refused"|"start_failed"}`, and start them again once the kill is re-enabled or Postgres is back. A run whose end could not be written is ended `failed` (`supervisor_lost`) by reclaim at the adoption deadline.
- **The context firewall's mediator** checks Retrieve and Deliver through the guard its composer supplies.
- **Logs:** `control-api.kill_denied` and `control-api.kill_unavailable` (attribute `point`; `point=hitl` for `POST /v1/approvals`), `control-api.kill_contained` and `control-api.kill_contain_failed` (attribute `stage`), `modelgw.kill_denied` (each deny names the kill by `kill_id_sha256`, the hex SHA-256 of its id), and `modelgw_requests_total{result}`.

## Enforcement coverage

`GET /v1/kill/{id}` carries `enforced_at`: one entry per enforcement point, always in this order: `toolgw`, `modelgw`, `contextfw`, `a2a`, `run_start`, `runtime`, `hitl`. Each entry has `point`, `applies`, `status` and `last_poll_at`. `GET /v1/kill` (the list) is unchanged: coverage is per tenant, not per kill.

After every decision a point makes (an allow or a deny, never a read that failed) it notes the time for the tenant it decided. A point reports at most once every 10 s per tenant, off the decision path, to Valkey key `killcov:{tenant_id}:{point}` (Unix milliseconds, 24 h expiry). The Tool Gateway reports from its kill poller; control-api reports `modelgw`, `a2a`, `run_start`, `runtime` and `hitl` (approval create). The kill view reads the tenant's seven keys with one `MGET`, bounded to 1 s.

- `current`: the point read the kills while deciding for this tenant within the last 60 s.
- `stale`: it did, but longer ago.
- `never_reported`: no usable report (no key, a malformed value, or a time more than 5 s ahead of control-api's clock).
- `unknown`: the reports could not be read, or control-api has no coverage source (kill not composed).

Coverage is an unsigned hint. It never feeds a kill decision, a failed report never delays or changes one, and anyone who can write `killcov:*` can make a point look current. Read it beside the signed deny list, never instead of it.

The entries are the tenant's per-point coverage, whatever the kill's scope. `applies` is false where the point never enforces a kill of the viewed kill's scope; such an entry keeps its `status` and `last_poll_at`. What each point does not enforce:

- `modelgw`: no tool kills; agent and version kills only for completions attributed to an agent.
- `run_start` and `runtime`: no tool kills.
- `a2a`: no purpose kills (an owned version kill still refuses all the agent's PeerCalls).
- `toolgw`, `contextfw` and `hitl`: every scope.

`last_poll_at` is the time of the point's last decision for the tenant, as reported at most every 10 s. A failed report is tried again no sooner than 10 s later (at the next decision after the interval). With several replicas of a binary the last writer wins, so a time can go back by about 11 s.

Reading it:

- An idle tenant reads `stale`, then `never_reported` once the key expires (24 h). Coverage follows decisions; it is not a heartbeat.
- A Valkey ACL user without the `killcov:*` grant (`docs/operator/valkey-tls.md`): without `SET` the point reads `never_reported`; without `MGET` every point reads `unknown`.
- Valkey down: every point reads `unknown`.
- A writer whose clock runs more than 5 s ahead of control-api's reads `never_reported`; a reader whose clock runs ahead reads `stale` early by the difference.
- Coverage follows the report store: a tool-gw deciding from its file fallback while Valkey is down ages to `stale`, and control-api's failed read shows `unknown`.

Gaps, by design:

- Hybrid data-plane gateways write `killcov:{own tenant}:toolgw` to the data plane's Valkey, which nothing reads; where the data-plane ACL user is not granted `killcov:*` they log `kill.coverage_report_failed` once a minute, and nothing else changes.
- The worker's approval resume (`hitl`) and the context firewall (`contextfw`, which no process composes today) do not report.

Logs: `kill.coverage_report_failed` (warn, attribute `point` only, at most once a minute), `kill.coverage_report_skipped` (warn, when a binary tracks 4096 tenant and point keys and none has aged out), `kill.coverage_read_failed` (warn, in the kill view), `kill.poller_coverage_off` (info, a gateway poller whose primary store takes no reports) and, at boot, `control-api kill coverage reporting on`.

## Variables

| Variable | Meaning |
|---|---|
| `CONTROL_API_KILL_SIGNING_KEY_FILE` | One PEM block holding the ECDSA P-256 private key: PKCS#8 `PRIVATE KEY` or SEC1 `EC PRIVATE KEY`. Read once at boot, at most 64 KiB. |
| `CONTROL_API_KILL_KEY_ID` | Key ID written into every snapshot, `^[A-Za-z0-9._-]{1,64}$`. Gateways look the public key up by this ID. |
| `CONTROL_API_KILL_FALLBACK_DIR` | Absolute, clean path of an existing directory. The publisher writes `{tenant_id}.json` there. |
| `CONTROL_API_KILL_TTL_SECONDS` | Snapshot TTL in whole seconds, 1..30. The default is 30. `0`, `31`, `+5`, `30s`, `1.5`, ` 30` and `05` are refused. |

It also reuses `CONTROL_API_DATABASE_URL_FILE` (the record store: `kill_records` under tenant RLS), `CONTROL_API_VALKEY_ADDR` and `CONTROL_API_VALKEY_PASSWORD_FILE`.

## Boot behaviour

- **All four kill variables unset:** kill is off. Nothing else is read, the kill routes answer 503 to an authenticated request (401 without a session), no heartbeat runs, and boot continues.
- **Any kill variable set:** the whole configuration is validated, and every defect below refuses boot. The process exits non-zero with a message that names the variable and never contains key bytes.
  - `_SIGNING_KEY_FILE`, `_KEY_ID` or `_FALLBACK_DIR` is empty.
  - The key file is unreadable, over 64 KiB, not PEM, holds two blocks, or holds an RSA or P-384 key.
  - The key ID does not match the pattern.
  - The fallback directory is relative, not clean, missing, or a file.
  - The TTL is out of range or malformed.
  - `CONTROL_API_VALKEY_ADDR` is empty, `CONTROL_API_VALKEY_PASSWORD_FILE` is unset or empty, or `CONTROL_API_DATABASE_URL_FILE` is empty.
- **Install-pack condition:** the publisher is composed only when `agp.tools` or `agp.hybrid` is enabled at install (`PLATFORM_ENTITLEMENTS_FILE`).
  - Otherwise control-api logs `control-api kill publisher not composed: agp.tools and agp.hybrid are off at install`, and the routes stay 503.
  - When composed it logs `control-api kill publisher composed key_id=<id> ttl_seconds=<n>`. No key material is logged.

## Several replicas

Every replica serves the kill API and publishes at once. Only the holder of the heartbeat lease runs the heartbeat.

- **The lease.** It is a session-level Postgres advisory lock, named `control-api:kill:heartbeat`. The holder publishes every tenant as soon as it takes the lease and then every TTL/3, and renews the lease after each round that reached Valkey. Standbys try to take it every TTL/6.
- **The dead-man.** The lease's session has `idle_session_timeout` set to TTL/2, before the lock is taken. A hung or partitioned holder, or one on a lost node, is replaced within about 2/3 TTL of its last renewal. A holder that stops, or whose process exits on a live node, is replaced at once. While a round takes under TTL/6, no gateway sees a stale snapshot during a takeover.
- **A holder cut off from Valkey.** A holder whose round reaches no Valkey (only its pod's fallback file) gives the lease up (`unhealthy`) and waits one interval. A standby that reaches Valkey takes over within one interval plus one take.
- **Takes that only fail.** A replica whose takes only fail for longer than TTL/2 publishes without the lease every TTL/3 until a take answers, and logs `control-api kill heartbeat publishing unleased` once. A refused setting or a proxy never stops the heartbeat.
- **Requirements.** control-api reaches Postgres directly or through a session-level proxy; a transaction-mode pooler breaks the lease. Replica clocks are NTP-synced, because a snapshot's `issued_at` is its publisher's clock. The per-tenant advisory lock and `kill_snapshot_version_seq` keep versions monotonic when two replicas publish at once. The holder uses one connection of the 32-connection pool for as long as it holds the lease.

**Metrics and logs:**

| Signal | Meaning |
|---|---|
| `control_api_kill_heartbeat_leader` | 1 on the holder. The sum over the replicas is 1. |
| `control_api_kill_heartbeat_lease_changes_total{change}` | `acquired`, `lost` (a renewal failed), `released` (shutdown), `unhealthy` (a round reached no Valkey), `acquire_failed` (a take failed). |
| `control-api kill heartbeat lease acquired`, `lost`, `released`, `unhealthy` | One log line per change. |
| `control-api kill heartbeat lease acquire failed` | A failed take, with a `stage` of `connect`, `setting` or `lock`; at most once per interval. |
| `control-api kill heartbeat publishing unleased` | This replica publishes without the lease. |

**Reading them:**

- A sum of 0 for longer than TTL/2 means no replica holds the lease. Look at `acquire_failed` and its `stage`, and at `unhealthy`.
- During a hang, the hung holder's gauge stays 1 until its renewal fails, so a sum of 2 for up to the hang's length is expected. Only a sum of 2 that persists after `lost` was counted means two holders.
- Growth of `lost` means round durations vary by more than TTL/6. A round more than TTL/6 longer than the previous one loses the lease, and every round does once rounds take longer than TTL/2.

**Recovery:**

1. Read `control_api_kill_heartbeat_leader` on every replica.
2. Find the holder's session: `SELECT pid, state FROM pg_locks l JOIN pg_stat_activity USING (pid) WHERE l.locktype = 'advisory'`.
3. End a stale holder with `SELECT pg_terminate_backend(<pid>)`, or restart its replica.

## Chart

Kill settings live in `deploy/helm/platform/values-fragments/kill.yaml`. Templates read that fragment with `.Files.Get`, so it is authoritative.

With `kill.enabled: true`, `templates/control-api.yaml` renders the following.

**Environment:**

| Variable | Value |
|---|---|
| `CONTROL_API_KILL_SIGNING_KEY_FILE` | `/etc/control-api/kill-signing/private-key.pem` |
| `CONTROL_API_KILL_KEY_ID` | `kill.signing.keyId` |
| `CONTROL_API_KILL_FALLBACK_DIR` | `/var/lib/control-api/kill-fallback` |
| `CONTROL_API_KILL_TTL_SECONDS` | `kill.ttlSeconds` (default 30) |

**Volumes:**

- the Secret named by `kill.signingKeySecretName`, item `private-key.pem`, mounted read-only;
- an `emptyDir` named `kill-fallback` (`sizeLimit: 16Mi`), writable. The root filesystem stays read-only.

**Render refusals:**

- `kill.signingKeySecretName` is not a DNS label;
- `kill.signing.keyId` does not match the key ID pattern;
- `kill.ttlSeconds` is present and outside 1..30 (`0` is refused).

The operator creates the Secret before the release:

```
kubectl -n <namespace> create secret generic <kill.signingKeySecretName> --from-file=private-key.pem=<path to the P-256 key>
```

worker-temporal's maker-checker kill recovery executor reads the same Secret, key ID and TTL (`WORKER_KILL_*`).

The chart renders control-api's database, Valkey and entitlement inputs. Without `agp.tools` or `agp.hybrid` in the install entitlements, the publisher is not composed.

The fallback directory is pod-local. tool-gw keeps its own `kill-fallback` ConfigMap fallback; a shared fallback volume has no owner yet.

## Tenant suspension

A tenant whose lifecycle state is not `active` (suspended, offboarding or offboarded; `POST
/api/v1/tenants/{id}/suspend` and the offboard steps) is refused everywhere a kill is enforced, through one entry the
kill path computes from the tenant's state:

- The publisher adds a `tenant`-scope entry to the tenant's signed snapshot while the state is not `active`: reason
  `tenant_suspended`, actor `00000000-0000-7000-8000-000000004179` (the tenant lifecycle), created at the state change,
  no expiry, and an id derived from the tenant alone (the same id every time). The Tool Gateway and hybrid gateways
  refuse the tenant's calls 403 with `reason_class` `tenant_suspended`; the decision row has reason `tenant_suspended`
  and the entry's id as `kill_id`.
- control-api's points read the state with the kills on every decision, so completions, PeerCall creates, run starts,
  the runtime and approval requests are refused as soon as the suspend commits, and an approval resume during the
  suspension ends `failed` with reason `tenant_suspended`. A run start and a PeerCall create read the state with a share
  lock, so none commits after the suspend.
- A transition republishes the tenant's snapshot before the route answers; if that fails
  (`control-api.tenant_lifecycle_publish_failed`), the heartbeat publishes it within TTL/3. Gateways follow at their
  next refresh (TTL/4).
- Nothing is cancelled: runs, approval requests and PeerCalls stay as they are and are refused while the tenant is not
  active, except a run started just before the suspend and adopted by the runtime after it: the adopt refuses and the
  run ends `cancelled`, as under a tenant kill. Approval resumes during the suspension end `failed`. `POST
  /api/v1/tenants/{id}/resume` removes the entry at the next read and republishes; there is no kill to acknowledge or
  re-enable, and the kill API neither lists nor shows the entry (its id answers 404). A resume needs one admin with
  `entitlement.manage`, not the kill-recovery maker-checker. A tenant kill engaged through `POST
  /v1/kill` is separate: it is reported before the suspension and keeps its own recovery.
- Today only a holder of `entitlement.manage` in the tenant itself can suspend (no vendor, billing or operator path
  writes `tenants.state`), so the same tenant's admin can resume it. A suspension is not a vendor control. A containment the tenant's admin must not undo alone is a tenant kill (`POST /v1/kill` scope `tenant`,
  maker-checker recovery), which is reported before the suspension.
- Suspension refuses new work only. Control-plane routes that are not kill points (agents, delegations, policy, the
  kill API, the lifecycle routes) stay available to a suspended tenant, and a signal that only restricts, such as a
  kill (and, once the SSF receiver is in place, a revocation from the tenant's registered identity
  provider), is never refused because of the suspension.
- The entry's id is derived from the tenant alone, so for a `tenant_suspended` deny the `kill_id_sha256` in
  `control-api.kill_denied` and in the approval resume events identifies the tenant to anyone holding its id; those
  lines already belong to that tenant's requests.
- A tenant with no `tenants` row has no entry. A gateway built before this entry existed verifies the entry and denies with
  `kill_switch`.
- control-api and worker-temporal must run the same release: an older worker resumes a suspended tenant's approvals
  and, when it publishes a snapshot (kill recovery, sponsor kills), leaves the entry out until control-api's next
  heartbeat (at most TTL/3).

## Version kills and the upgrade order

An `agent_version` kill records the agent its version belongs to (`agent_id`). `POST /v1/kill` answers 404
for a version the tenant does not have. While the kill is active, its snapshot entry carries `agent_id`, and a
gateway denies every call of that agent whose version is not proven by workload identity: reason `version_unproven`,
or `kill_switch` when the call names the killed version itself. A version is proven only by an SVID that names it
(`.../agent/<agent>/version/<version>`), which only a verifier in environment `local` accepts
(the local issuer mints such SVIDs): elsewhere a versioned SVID is refused (401, `wrong_path`), so there an active
version kill stops the whole agent, and every call delegated through it (`killed_upstream`). A Tool Gateway call
whose SVID proves another version of the agent is not stopped by it. The proof is the Tool Gateway's only: the model
gateway, the runtime, PeerCalls and approval resumes still treat the version as unproven, so there a version kill
stops the whole agent.

Upgrade control-api and worker-temporal (with the migration job) first, then the gateways, hybrid data planes
included. Both control-api and worker-temporal publish snapshots:

- A gateway older than this release refuses a snapshot that carries `agent_id`; it counts `bad_signature` (the data
  plane's fetcher counts it in `toolgw_kill_fetch_total`) and, once its last good snapshot is older than TTL + skew,
  answers 503 to every call of that tenant. Only tenants with an active `agent_version` kill publish such a snapshot;
  every other snapshot is unchanged, and an older gateway accepts it.
- Upgrade every gateway before you engage an `agent_version` kill, or engage an `agent` kill instead while older
  gateways remain.
- The migration fills `agent_id` for existing kills only when its owner bypasses row-level security; otherwise it logs
  the warning `kill_records agent_id backfill skipped: the migration role does not bypass row-level security` and
  fills none. A kill engaged by an older control-api during the rollout has none either. Such kills are enforced as
  before (exact version only).
- After the migration job, and again once every control-api and worker-temporal replica runs the new release, run
  `SELECT id FROM kill_records WHERE scope = 'agent_version' AND agent_id IS NULL`. Engage each listed kill again from
  the new release with a new Idempotency-Key (a replay of the original key returns the stored record without
  `agent_id`).

## Rotation

Gateways verify with exactly one key (`TOOLGW_KILL_KEY_ID`, `TOOLGW_KILL_PUBLIC_KEY_FILE`). Rotate everything in one release:

1. Create a new Secret with the new key.
2. Set `kill.signingKeySecretName` to the new Secret.
3. Set `kill.signing.keyId` to a new key ID.
4. Set `kill.signing.publicKeySecretName` to the new public key (`openssl pkey -in private-key.pem -pubout`).

While pods roll, a gateway that still holds the old key rejects snapshots signed with the new one. That gateway denies calls (fail closed) for at most TTL + skew after its own rollout. Delete the old Secret once every pod runs the new release.

## Local enablement

`deploy/local/docker-compose.yml` leaves kill off. To run the publisher locally, generate files outside the repository; never commit a key:

```
dir=$(mktemp -d)
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/private-key.pem"
openssl pkey -in "$dir/private-key.pem" -pubout -out "$dir/public-key.pem"
mkdir "$dir/kill-fallback"
printf '{"agp.tools":"enabled"}' > "$dir/entitlements.json"
```

Then start control-api with these variables, alongside the existing database and Valkey variables:

- `CONTROL_API_KILL_SIGNING_KEY_FILE=$dir/private-key.pem`
- `CONTROL_API_KILL_KEY_ID=local-kill-1`
- `CONTROL_API_KILL_FALLBACK_DIR=$dir/kill-fallback`
- `PLATFORM_ENTITLEMENTS_FILE=$dir/entitlements.json`

A local tool-gw verifies with `TOOLGW_KILL_KEY_ID=local-kill-1` and `TOOLGW_KILL_PUBLIC_KEY_FILE=$dir/public-key.pem`.

## Rollback

Set `kill.enabled: false`, or unset the variables. The routes return to 503, and the rows in `kill_records` stay. Gateways deny after TTL + skew, which is the visible, fail-closed state from before the publisher was composed.
