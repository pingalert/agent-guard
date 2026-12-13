# Hybrid Split: Attach, Rotate, Disconnect

**Scope:** v1 shipped meaning: a control chart (SaaS, `deploy/helm/control`)
and a data-plane chart (customer-operated, `deploy/helm/dataplane`), same binaries as
`deploy/helm/platform`/`deploy/helm/tool-gw`, connected only by mutual TLS. **Hybrid is not
air-gap.** SPIRE `1.15.3` is required in staging, dedicated and hybrid; `FakeIssuer` is
local-only. Hybrid does not unlock the air-gap SKU, pooled-SaaS
default-on SPIRE, or Envoy.

## Components

| Plane | Chart | Workloads |
|---|---|---|
| Control (SaaS) | `deploy/helm/control` | `control-api` (terminates the hybrid mTLS port, 8443), `ui` |
| Data plane (customer) | `deploy/helm/dataplane` | `tool-gw`, `context-fw`, `hybrid-workers` (work-pull/heartbeat/payload-local, `internal/exec/hybrid`; renders only with `executor.enabled: true`), optional `hybrid-temporal`, optional `hybrid-spire-agent` |

Control and data plane never share a cluster in a real hybrid install. There is no
plaintext fallback between them: every data-plane call to control requires a valid mTLS
client certificate (`internal/exec/hybrid.requireMTLSClient` refuses to build or use a
client without one, and the Tool Gateway's `agp.hybrid` `BundleGuard` denies closed, without
one).

**Identity binding.** The client certificate's
`Subject.CommonName` is the SPIFFE-style identity string
`spiffe://hybrid.agent-guard.invalid/tenant/<tenant_id>/dataplane/<dataplane_id>` (a CN, not
a URI SAN: Helm's built-in `genSignedCert` has no URI-SAN primitive). **The CA's private key
must never reach a data plane.** It stays with the control/vendor PKI. The data-plane chart
never generates or accepts a CA key for a real install: `deploy/helm/dataplane/values.yaml`'s
`mtls.cert`/`mtls.key`/`mtls.caCert` are a pre-issued certificate, its key, and the CA's
public certificate only — the chart renders them into Secrets verbatim and signs nothing.
Every data plane's client certificate is minted by the SAME control-owned CA from a
DIFFERENT `tenant_id`/`dataplane_id` pair, so control's handler can parse the verified peer
certificate's CN and refuse (404) any request whose body doesn't match it — that is what
stops one tenant's data plane from impersonating another's; trusting every data plane's own
self-issued CA (the earlier, rejected design) could not do this, because nothing distinct
was ever encoded per data plane. `mtls.localInsecureSelfSigned: true` is the only exception
and is for a local/kind smoke only: it makes the chart mint its own throwaway CA and sign
its own leaf inside the render, with no external identity assertion behind it, and must
never be set for a real customer.

## Attach cluster

Bringing a new customer cluster into the hybrid topology, from nothing to a working
data-plane installation pulling work and pushing heartbeats.

1. **Issue this data plane's client certificate from the control/vendor PKI** (outside this
   chart — a CSR flow or an internal issuance tool against the CA control also trusts).
   Request it with `CN = spiffe://hybrid.agent-guard.invalid/tenant/<tenant_uuid>/dataplane/<stable-id>`
   for the exact `tenant_id`/`dataplane_id` this installation will use. You need the leaf
   certificate, its private key, and the CA's public certificate (never the CA's private
   key) as three PEM files.
2. **Install the data-plane chart** into the customer cluster's `hybrid-dp` namespace:
   ```
   helm install dataplane deploy/helm/dataplane \
     -f deploy/helm/platform/values-hybrid-dp.yaml \
     --namespace hybrid-dp --create-namespace \
     --set hybrid.dataplaneID=<stable-id> \
     --set hybrid.tenantID=<tenant-uuid> \
     --set hybrid.controlEndpoint=https://<control-host>:8443 \
     --set-file mtls.cert=./dp-client.pem \
     --set-file mtls.key=./dp-client-key.pem \
     --set-file mtls.caCert=./ca.pem
   ```
   (Local/kind smoke only, no external PKI available: replace the three `--set-file` flags
   with `--set mtls.localInsecureSelfSigned=true`.) This renders `hybrid-mtls-ca` (key
   `ca.crt` only, no private key, ever) and `hybrid-dp-client-cert` (the leaf certificate and
   key you supplied, or the smoke self-signed one) as Secrets in the data-plane namespace.
   The render fails closed if `hybrid.tenantID`/`hybrid.dataplaneID` are empty, or if none of
   `mtls.cert`/`mtls.key`/`mtls.caCert`/`mtls.localInsecureSelfSigned` are set.
3. **Ensure the control cluster trusts the CA.** If this is the first data plane onboarded
   under this CA, copy the CA's public certificate into the control cluster's
   `hybrid-control` namespace under the name `control.values.yaml`'s `mtls.caSecretName`
   expects (default `hybrid-mtls-ca`):
   `kubectl -n hybrid-control create secret generic hybrid-mtls-ca --from-file=ca.crt=ca.pem`.
   Every data plane onboarded under the SAME control-owned CA reuses this one trust
   relationship; you do not repeat this step per data plane, and you never merge a
   second, independently generated CA into it (that would break the rule of one CA
   per trust domain, many leaf certificates under it, never many CAs). Provision
   `control-api`'s own server certificate (`mtls.serverCertSecretName`, default
   `hybrid-control-server-cert`) signed by the same CA the same way, once.
4. **Install the control chart** into the SaaS control cluster's `hybrid-control` namespace:
   ```
   helm install control deploy/helm/control \
     -f deploy/helm/platform/values-hybrid-control.yaml \
     --namespace hybrid-control --create-namespace
   ```
5. **Register the data plane with control** (tenant onboarding, out of this chart's scope):
   ensure control's work-pull/heartbeat handler (`api/openapi/fragments/p5-hybrid.yaml`,
   `POST /v1/hybrid/work-pull`, `POST /v1/hybrid/heartbeat`) (a) parses
   `tenant_id`/`dataplane_id` out of the verified peer certificate's CN on every request and
   (b) rejects (404, indistinguishable from an unknown data plane) any request whose body
   `tenant_id`/`dataplane_id` (work-pull) or peer-certificate identity (heartbeat) does not
   match what the certificate asserts — the body is context, never the authorization
   boundary by itself.
6. **Verify.** With `executor.enabled: true` (the worker does not render otherwise),
   `kubectl -n hybrid-dp logs deploy/hybrid-workers` shows successful work-pull
   and heartbeat calls (no `ErrMTLSRequired`, `ErrWorkPullFailed` or `ErrHeartbeatFailed`);
   `kubectl -n hybrid-control get pods` shows `control-api` Ready. If `agp.hybrid` is
   enabled for the tenant, a privileged tool call through `tool-gw` in the data plane must
   reach a registered `BundleGuard` — confirm no `bundle guard not configured` denials in
   `tool-gw`'s audit stream. Confirm a request presenting a DIFFERENT tenant's
   `tenant_id`/`dataplane_id` in the body than this data plane's certificate CN is refused
   (404) by control, not merely by client-side validation.

## Rotate bundle

Rotating the signed workload bundle the data plane runs, and/or the mTLS certificate
bundle it presents. Do both together on a schedule (recommended: certificate lifetime /
2) or immediately on suspected compromise.

1. **Certificate rotation.** Issue a new leaf certificate for this data plane from the
   control/vendor PKI (same CN, same CA, a fresh key and expiry — see "Attach cluster" step
   1) and re-run `helm upgrade dataplane deploy/helm/dataplane -f
   deploy/helm/platform/values-hybrid-dp.yaml ...` with the new `--set-file
   mtls.cert=./dp-client.pem --set-file mtls.key=./dp-client-key.pem` (and `mtls.caCert`
   again, even if unchanged): `templates/mtls.yaml` renders whatever you pass, verbatim,
   into `hybrid-dp-client-cert`. If the CA itself is being rotated (rare — the CA is shared
   across every data plane under this trust domain, so rotating it is a control-side change,
   not a per-data-plane one), push the new CA public certificate to the control cluster
   first (repeat "Attach cluster" step 3) and keep both the old and new CA public
   certificates in `mtls.caSecretName` on the control side during the rollover window (merge,
   don't replace, `ca.crt`) so certificates issued under either are still accepted until
   every data plane has the new leaf.
2. **Workload bundle rotation.** Publish the new signed bundle version through the control
   chart's bundle-publisher Job (cosign `3.1.3` is the only signing CLI; the version must be
   strictly newer). Each data plane's `tool-gw` fetches its tenant's current version over mTLS
   within `bundles.refresh` (default 60s) and loads it only after the full verification
   described in "Bundle loader, kill delivery and network policy" below; the rollback floor
   then refuses every older version on that pod. To rotate the *signing key*, add the new
   `cosign.pub` to `bundles.publicKeySecretName` and list it in `bundles.publicKeyItems`
   (1..4 keys) before publishing with it, and remove the old one after every data plane has
   loaded a bundle signed with the new key.
3. **Roll the workload.** `kubectl -n hybrid-dp rollout restart deployment/tool-gw
   deployment/context-fw` (add `deployment/hybrid-workers` when `executor.enabled: true`) (or `helm upgrade` with the new
   `workers.image`/`toolGw.image`/`contextFw.image` digests) so every pod presents the new
   bundle on its next heartbeat.
4. **Verify.** The next heartbeat carries the new `bundle_digest`; a privileged tool call
   succeeds once the new digest is accepted, and a call presenting the *old* digest (a pod
   that has not rolled yet) is denied if the guard enforces monotonic rotation — confirm
   against the guard's own acceptance criteria before assuming a stale pod is safe to leave
   running.

## Disconnect

Cleanly detaching a data plane from control (decommission, incident containment, or a
planned pause), and reconnecting afterward.

1. **Stop new work.** With `executor.enabled: true` (the worker is the only caller of
   work-pull and renders only then), scale `hybrid-workers` to zero (`kubectl -n hybrid-dp scale
   deployment/hybrid-workers --replicas=0`) so no further work-pull calls are made; in
   flight work already pulled continues to completion under `tool-gw`'s existing pipeline
   (kill/observe/execute), which does not depend on control being reachable.
2. **Revoke trust (incident only).** The CA is shared across every data plane under this
   trust domain (one CA, many leaf certificates, each bound to its own `tenant_id`/
   `dataplane_id` by CN — see "Components" above), so removing it from control's
   `mtls.caSecretName` disconnects every data plane, not just the compromised one; use that
   only as a last resort. The targeted response is control-side leaf revocation: reject
   requests whose peer-certificate CN names this specific `tenant_id`/`dataplane_id` even
   though the TLS handshake itself still succeeds (a revocation list keyed by that pair,
   checked by control's work-pull/heartbeat handler after certificate verification — this
   chart does not implement or wire that list; it is part of the control handler contract
   named in "Attach cluster" step 5, not a boundary of this chart). Rotating this data
   plane's own leaf certificate (issue a new one under a *different* `dataplane_id`, or
   simply stop presenting the old one) does not by itself revoke the old one's trust — the
   old certificate remains valid until its expiry or until control's revocation list (or,
   as a last resort, full CA rotation) blocks it.
3. **Uninstall or leave dormant.** `helm uninstall dataplane --namespace hybrid-dp` removes
   the workloads and the chart-managed mTLS secrets; a merely paused (not decommissioned)
   data plane can instead stay scaled to zero indefinitely with its certificate intact.
4. **Fail-closed guarantee while disconnected.** With no reachable control endpoint, the
   data plane's `internal/exec/hybrid.HTTPWorkPuller`/`HTTPHeartbeatPusher` return
   `ErrWorkPullFailed`/`ErrHeartbeatFailed` after their bounded retries — they never fall
   back to unscoped or plaintext work; `tool-gw`'s `BundleGuard` continues to deny closed
   (or keep enforcing its last-known decision) rather than fail open, so privileged tool
   calls do not silently become unauthorized just because heartbeats stopped.
5. **Reconnect.** Repeat "Attach cluster" step 2 with the same `mtls.cert`/`mtls.key`/
   `mtls.caCert` (the Secrets render identically) if trust was not revoked, or step 1 (issue
   a new leaf) plus step 2 if it was; skip step 3 (the shared CA is already trusted by
   control) unless the CA itself changed; scale `hybrid-workers` back up (executor on) once heartbeats
   succeed.

## Control-side handlers: registry, work-pull, heartbeat

`control-api` serves the data plane's two routes, `POST /v1/hybrid/work-pull` and
`POST /v1/hybrid/heartbeat`, only on its data-plane mTLS listener. It also serves an admin
registry on the human listener: `POST`/`GET /v1/hybrid/dataplanes` and
`POST /v1/hybrid/dataplanes/{id}/retire`. The registry needs `entitlement.manage`, human
principals only.

- **Register before attaching.** A data plane whose `dataplane_id` is not registered as
  `active` in its tenant gets `404` on both routes, as does a retired one. Registering also
  ensures that data plane's own retention schedule
  (`agp-hybrid.retention.<tenant>.<dataplane>`, default every 1h). If Temporal is
  unavailable, the registration still succeeds, `hybrid_retention_ensure_failures_total`
  increments, and the data plane's next accepted heartbeat retries the ensure. Retiring keeps
  the schedule so the retired data plane's rows still age out (work items after
  `HYBRID_WORK_RETENTION`, default 7d; request records after 24h).
- **Cursor key.** Work-pull cursors are HMAC-bound to (tenant, data plane) with the
  SecretProvider value `agp/hybrid/cursor-key`. `control-api` reads it from the file named by
  `CONTROL_API_HYBRID_CURSOR_KEY_FILE`, which must hold at least 32 bytes. Without it,
  work-pull answers `503` (fail closed). Rotating the key invalidates outstanding cursors:
  data planes get `400` and must restart from an empty cursor, and items are re-delivered
  (at-least-once; the data plane deduplicates by item id). The chart wires the Secret and the
  `HYBRID_*` settings for hybrid-control through the values node `hybridControl`.
- **Settings** (control-api process environment; an unset value takes its default, an
  invalid one is a start error):
  - `HYBRID_HEARTBEAT_MIN_INTERVAL` (10s): a faster new heartbeat gets `429`.
  - `HYBRID_STALE_AFTER` (60s).
  - `HYBRID_WORK_RETENTION` (7d).
  - `HYBRID_RETENTION_INTERVAL` (1h, 5m..24h).
  - `HYBRID_RETENTION_TASK_QUEUE` (defaults to `TEMPORAL_TASK_QUEUE`).

  The worker that runs `agp.hybrid.HybridRetentionWorkflow` reads `HYBRID_WORK_RETENTION`
  too, so set it to the same value on both.
- **Staleness is per replica.** `hybrid_dataplanes_stale` (no tenant label) counts the active
  data planes **this control-api replica** has seen whose last heartbeat is older than
  `HYBRID_STALE_AFTER`, or that have never sent one. A replica sees a data plane through a
  registration, a registry listing, or that data plane's own pull or heartbeat. A database-wide
  count would need cross-tenant access, which the platform does not allow. This has
  three consequences:
  - replicas can report different values;
  - a freshly started replica reports 0 until data planes reach it;
  - a data plane that went silent before a restart is not counted by the new replica.

  Alert on the maximum across replicas, and use the registry's per-data-plane `stale` field
  (`GET /v1/hybrid/dataplanes`, computed from the stored `last_heartbeat_at`) as the
  authoritative view for one tenant.
- **No producer yet.** Nothing enqueues work items until the control-side producer (NT4)
  lands, so work-pull returns empty batches.

## Bundle loader, kill delivery and network policy

With `agp.hybrid.enabled`, the data-plane chart wires three things into `tool-gw` and the
namespace. Each is fail-closed: a missing setting fails the render, an invalid one makes
`tool-gw` deny privileged calls (503), and nothing falls back to an unverified or open path.

**Signed bundle loader.** For every privileged tool call `tool-gw` uses its tenant's current
bundle version. It fetches the version from control's data-plane mTLS listener
(`GET /v1/policy-bundles/{bundle_id}/current/{manifest|signature|archive}`) with the
same client certificate the hybrid workers use. Each fetched copy is checked in this order:

1. the Cosign signature verifies under one of the configured public keys;
2. the bundle is this tenant's, grants `agp.hybrid` and names `bundles.bundleId`;
3. it is inside its signed window;
4. `expires_at - not_before` is at most `bundles.maxValidity` (default 72h);
5. its version is not below the rollback floor;
6. the archive's SHA-256 equals the signed digest;
7. the archive extracts in memory within hard limits;
8. every listed `policy_paths` entry exists and compiles;
9. `data.entharness.bundle.allow` is `true` for the call. This is ANDed with every other
   check, so it can only deny.

The floor and the verified copy live in a 64Mi `emptyDir` (`/var/lib/agent-guard/bundles`),
so the floor lasts as long as the pod. While control is unreachable, the last verified copy
is served until its own `expires_at`, then calls are 412 `bundle_stale`.

Required values (example defaults ship in `values.yaml`; replace them):

| Value | Meaning |
|---|---|
| `bundles.bundleId` | The UUIDv7 of the bundle this data plane loads (the control chart's `bundlePublisher.bundleId`) |
| `bundles.publicKeySecretName`, `bundles.publicKeyItems` | Secret and 1..4 key names holding the Cosign `cosign.pub` keys |
| `bundles.maxValidity`, `bundles.refresh` | 1h..720h (default 72h); 10s..10m (default 60s) |

**Kill switch on the data plane.** `tool-gw` polls `GET /v1/kill/snapshot` on control's
data-plane listener every `kill.ttlSeconds / 3`. It verifies each snapshot with
`kill.publicKeySecretName`/`kill.publicKeyItem` under `kill.keyId` for its own tenant
before writing it to `/var/lib/agent-guard/kill`, which the kill poller reads as its signed
fallback. `TOOLGW_KILL_VALKEY_*` point at this plane's own Valkey (`kill.valkeyAddr`, default
`valkey.externalHost:6379`, and `kill.valkeySecretName` key `password`). Nothing publishes
snapshots there, so the delivered file is what is enforced. If control is unreachable for
longer than `kill.ttlSeconds + kill.skewSeconds`, every tool call is 503. While kill is off in
control-api (all four `CONTROL_API_KILL_*` variables unset, see [kill-publisher.md](kill-publisher.md)), control answers
503 for every tenant and the data plane therefore denies every call.

Upgrade the control plane before the data planes, and every data plane before engaging an `agent_version` kill: an
older data plane refuses a snapshot that carries a version kill's `agent_id` and then denies every call of the tenant
(see [the upgrade order](kill-publisher.md#version-kills-and-the-upgrade-order)).

**Workload identity.** Only with `spire.enabled`, `tool-gw` gets `AGP_IDENTITY_ENABLED=true`,
`TOOLGW_ENVIRONMENT=hybrid-dp`, `TOOLGW_TLS=spiffe`, `spire.trustDomain`, `spire.jwtIssuer`
(required), `AGP_RISK_CONTEXT=enabled` and the agent socket `unix:///run/spire/sockets/agent.sock`,
mounted read-only from the node's `/run/spire/sockets`. `AGP_RISK_CONTEXT` makes the risk gate read the
trusted risk context. The data-plane database holds no governance risk-context rows yet, so it resolves
the worst case, which equals the fail-closed scoring used when the variable is unset.
Replacing these database reads with a signed per-tenant governance snapshot, and returning
decision rows and audit to control, is a design only; none of
it is built yet.

- **The ConfigMap named by `toolGw.policy.configMapName` must then carry a `risk_map.rego`
  key** next to `authz.rego`. Without it the pod fails to start with a
  `CreateContainerConfigError` naming the key.
- With SPIRE off none of this is set, and `tool-gw` rejects every caller (RejectAll).
- The optional SPIRE agent in this chart writes its socket (`agent.sock`) to the node's
  `/run/spire/sockets` (`hostPath`, `DirectoryOrCreate`), the directory `tool-gw` alone mounts
  read-only (`deploy/helm/dataplane/templates/tool-gw.yaml`). The kubelet creates that directory as `root:root 0755`,
  so the agent container runs as UID 0 with every capability dropped, no privilege escalation and a
  read-only root filesystem; `hostPID` and `hostNetwork` stay off. The namespace's Pod Security
  profile must admit a `hostPath` volume and UID 0 (as it must for the `tool-gw` `hostPath`).

**NetworkPolicy.** `hybrid-dp-default-deny` selects every data-plane workload: `tool-gw`,
`context-fw`, `hybrid-workers`, `hybrid-temporal` and `hybrid-spire-agent`. It denies ingress
and egress except for:

- DNS (kube-dns, port 53 UDP/TCP);
- same-namespace pods;
- the four matrix destinations under `networkPolicy.egress`: `postgres`, `valkey`,
  `object-store` and `control-plane`, each as `cidrs` plus `ports`.

All four are required. Any other key, an empty list, an invalid CIDR, `0.0.0.0/0` or `::/0`
fails the render.

`hybrid-dp-tool-gw-ingress` admits agents from `networkPolicy.toolGwIngress.namespaceSelectors`
on the `tool-gw` port. **With `spire.enabled`, `spire.serverAddress` must be an IPv4 or IPv6 literal
inside the `control-plane` CIDRs of its family, and `spire.serverPort` (default 8081) one of its ports.**
Helm cannot resolve a hostname at render time, so a hostname fails the render instead of going
unchecked. An IPv6 literal is written without brackets or a zone and without a dotted IPv4 tail; an IPv6
`control-plane` CIDR the render cannot parse also fails it.

## Data-plane executor

The `hybrid-workers` Deployment (rendered only with `executor.enabled: true`) runs the control-api binary with `--mode=hybrid-worker`
(`cmd/control-api/hybrid_worker.go:3-11`). It serves no control API route: only `/healthz`,
`/readyz` and `/metrics` on `:8080`. It pulls the tenant's leased items, executes nothing and
reports each one as failed `invalid_item` to `POST /v1/hybrid/work-results`. The kinds it
used to execute left with the data plane: it has no sandbox client, SVID source or
object store. Control's result route stays mounted and refuses every kind
(`cmd/control-api/mount_dataplane.go:33-37`, `cmd/control-api/mount_dataplane.go:62`), so every
report ends rejected.

**Enable.** Set `executor.enabled: true` together with `agp.hybrid.enabled: true`; the worker Deployment exists only then (default off: nothing renders for the workers). The executor
keys are exactly `enabled`, `concurrency` (1 to 32, default 4), `stateSizeLimit` (the journal
`emptyDir`, a quantity in `Mi` or `Gi`) and `heartbeat` (`bundleDigest` and `killSnapshotDigest`,
both or neither). Any other executor key, an invalid value, or any `sandbox` value fails the
render (`deploy/helm/dataplane/templates/workers.yaml:16-40`,
`deploy/helm/dataplane/values.yaml:136-150`).

**What renders.**
- `hybrid-workers` with an `emptyDir` journal at `/var/lib/hybrid-executor/journal` (a 0700
  subdirectory the executor creates; the mount point itself is world-writable) and the `/readyz`
  probe. It mounts no SPIRE socket, object-store Secret or sandbox.
- The platform chart is unchanged.

**Behaviour.**
- Journal: the executor journals each item before it reports it and keeps the exact result body
  (`internal/exec/hybrid/executor/journal.go`). A re-delivered item the journal already settled
  (acknowledged or rejected) is a duplicate and is not reported again; an item whose report did
  not get an answer is re-sent byte for byte on its next delivery. Losing the journal (pod
  rescheduled) only re-reports items; the work-results route's `Idempotency-Key` (the item ID) is the authoritative
  guard.
- Reporting: at most 5 retries with jittered exponential backoff on 5xx, 408, 429 and transport
  errors; every other status is terminal and the item is journaled `rejected`
  (`internal/exec/hybrid/executor/report.go`). Control answers 404 for every result in this build.
- Heartbeats are pushed only when `executor.heartbeat.bundleDigest` and `killSnapshotDigest`
  are both set; the worker never invents them.

**Metrics.** `hybrid_executor_items_total{capability,outcome}`, `hybrid_executor_inflight`,
`hybrid_executor_report_retries_total` (`internal/exec/hybrid/executor/executor.go`). No tenant,
item or record label; logs carry item IDs only.

**Rollback.** Set `executor.enabled: false`; the `hybrid-workers` Deployment is removed. Leased items expire and their runs fail visibly
through control's sweep.
