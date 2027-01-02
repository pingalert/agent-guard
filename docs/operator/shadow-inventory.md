# Shadow-agent inventory: the connector registry

Shadow-agent discovery (`agp.shadow`) pulls a vendor's agent inventory feed and records
each agent it finds as an observe-only, `origin=discovered` agent and a shadow item; discovered agents can never
qualify. A **connector** says where one feed is and which credential reads it. Connectors live in the tenant's
registry, managed through control-api, and `POST /v1/shadow/connectors/{id}/sync` pulls one on demand
(`api/openapi/fragments/p6-shadow.yaml`). Scheduled discovery (below) syncs the same registry on a
schedule.

## The routes

| Route | Role action | What it does |
|---|---|---|
| `POST /v1/shadow/connector-configs` | `entitlement.manage` | Records a connector (201). Disabled unless the body sets `"enabled": true`. |
| `GET /v1/shadow/connector-configs?limit=&cursor=` | `agent.manage` | Lists live connectors by id, 20 a page by default, at most 100; `next_cursor` is the last id of this page when more rows exist, `null` otherwise. |
| `GET /v1/shadow/connector-configs/{id}` | `agent.manage` | Reads one connector, live or deleted. |
| `PATCH /v1/shadow/connector-configs/{id}` | `entitlement.manage` | Renames, enables or disables a live connector: `{"name": ...}`, `{"enabled": ...}` or both. |
| `DELETE /v1/shadow/connector-configs/{id}` | `entitlement.manage` | Deletes a live connector (204). It is disabled and kept as the record. |

With the `agp.shadow` pack off every route is 404. Writes need the `Idempotency-Key` header; a replay of the key
answers the first call's connector, and the same key with another request is 409. Only the tenant administrator
(`admin`) holds `entitlement.manage`, as for event subscriptions and the hybrid registry; `admin`, `operator` and
`agent-owner` read. A change needs no second person: like an event subscription, a connector is an integration the
administrator owns, and it only reads.

A tenant holds at most **50 live connectors**; the 51st create is `429 RESOURCE_EXHAUSTED` ("connector limit
reached"), as for event subscriptions. Deleting one frees its place.

## What a connector holds

```json
{"kind": "http_inventory", "name": "Sales copilots", "enabled": false,
 "config": {"endpoint": "https://saas-inventory.example.com/v1/inventory/saas_agents"},
 "auth_ref": "inventory-feed"}
```

- `kind` is `http_inventory`, `aws_agent_registry` or `google_agent_registry`. `http_inventory` is the generic SaaS
  inventory feed (`InventoryFeedV1`), pulled by the SaaS inventory adapter, whose every connection passes the egress
  guard at dial time. The other two read a vendor's own agent registry, have their own settings and are available only
  when the installation provides them ([Vendor registries](#vendor-registries)). The other kinds the code knows
  (`cloud_agent`, `unusual_sa`, `mcp_list`) are refused until their transport has the same guard.
- `config.endpoint` is the feed of an `http_inventory` connector. It must start `https://`, have a host and no user, query, fragment or `%` (no
  percent-encoding, which could hide the next two checks), carry no credential word (`token`, `secret`, `password`,
  `bearer` and the like) and no capability token in its path (a run of 16 or more letters and digits that mixes both,
  as for event subscriptions; this also refuses a vendor id of that shape in the path), be at most 2048 bytes, and
  pass the allow-list below. Nothing else may be in its `config`. Every role that reads connectors (`admin`, `operator`,
  `agent-owner`) sees the endpoint, so it must never carry a secret.
- `auth_ref` is the **name** of the credential, one lowercase name (`[a-z0-9][a-z0-9._-]{0,62}`, no `..`, no credential
  word). The connector stores `tenants/<tenant id>/shadow-connectors/<name>`, so it can never name another tenant's
  credential or a platform secret. The credential itself is never sent to, stored in or returned by the API.

### When a request is refused

Every error body has a `details` list. It holds fixed words only, never an endpoint, a name or a credential, and it is
empty when there is nothing to add to the status.

| Answer | `details` | What to do |
|---|---|---|
| 400 on a create or an update | One `field:` entry for each refused field: `field:kind`, `field:name`, `field:auth_ref`, `field:config`, `field:config.endpoint`, `field:config.region`, `field:config.project`, `field:config.location` | Correct those fields. |
| 400 on a create | `endpoint_not_allowed`, then `field:config.endpoint` | The endpoint is well formed but the allow-list does not admit it. If the host is public, ask the operator to add its host and port to the allow-list, or use another feed. A private, loopback, link-local or metadata address can never be allowed, and listing one stops control-api at boot. |
| 412 on a sync | `connector_authentication_required` | The credential is missing, malformed or refused, or the feed's certificate does not verify. |
| 412 on a sync | `connector_feed_invalid` | The feed answered with a redirect, another unexpected status, a content type other than JSON or too much data, or its body is not an inventory. No agent was recorded. Only a refused body leaves an `agp.shadow.item.quarantine` row; otherwise check the endpoint. |
| 412 on a sync | `connector_observe_only` | The connector tried to do more than read, and was stopped. |

Kind, `config` and `auth_ref` never change. To read another feed or use another credential name, create another
connector and delete the old one. A credential's value is rotated in its Secret, under the same name.

Rows live in the governance table `shadow_connectors` (migration 0050) under FORCE row-level security on the tenant.
They are never removed: a deleted connector keeps its record (`deleted_at` set, disabled) and changes no more.

## The allow-list and the credentials

| Setting | Meaning |
|---|---|
| `CONTROL_API_SHADOW_EGRESS_ALLOWED_HOSTS` | Comma-separated exact lowercase `host:port` entries, for example `saas-inventory.example.com:443`. Unset or empty: every create is refused (400) and no connector resolves. A malformed, private, loopback, link-local or metadata entry stops control-api at boot. |
| `CONTROL_API_SHADOW_AUTH_DIR` | The absolute path of a mounted Secret. The credential `tenants/<tenant id>/shadow-connectors/<name>` is its key `<tenant id>.<name>`. Unset, or a missing or empty key: the sync is `412` "connector authentication required" and nothing is pulled. |

The credential is a bearer token of 16 to 4096 printable characters; it is read at each pull and sent only in the
`Authorization` header to the connector's endpoint. Redirects are never followed.

The allow-list is one setting for the whole installation. `endpoint_not_allowed` lets a tenant administrator test
whether a host and port is on it without recording a connector. It never says which tenant uses the host, and no name is
looked up and no connection is made.

**In the Helm chart** both come from the SaaS inventory pack's values: with `modules.governance.enabled`,
`agp.shadow.enabled` and `agp.shadow.saas_inventory.enabled` on, control-api gets
`CONTROL_API_SHADOW_EGRESS_ALLOWED_HOSTS` from `agp.shadow.saas_inventory.egress_allowed_hosts`, https egress to port
443, and, when `agp.shadow.saas_inventory.auth_secret_name` names a Secret, that Secret mounted read-only at
`/var/run/secrets/shadow-connectors` as `CONTROL_API_SHADOW_AUTH_DIR`. Every allow-list entry must then name port 443
(the render refuses another). The scheduled job mounts the same Secret. Narrowing the allow-list leaves stored connectors as they are, but a connector whose endpoint
the list no longer admits stops resolving: its sync is 404, as for a connector that does not exist.

## The on-demand sync

`POST /v1/shadow/connectors/{id}/sync` (`agent.manage`) resolves the tenant's **enabled, live** connectors from the
registry, each as a SaaS inventory adapter, and syncs the one named, exactly as before: discovered agents and shadow
items keyed by connector and external id, so a re-sync adds only what is new. `GET /v1/shadow/connectors` and
`GET /v1/shadow/saas-inventory/adapters` list the same resolved connectors. Because an `http_inventory` connector is a
SaaS inventory adapter, it resolves only while the tenant's `agp.shadow.saas_inventory` pack is on too.

A disabled, deleted or foreign connector, one whose endpoint left the allow-list, and one while
`agp.shadow.saas_inventory` is off all answer the sync `404`.

## Audit and events

Each change writes an audit row and a CloudEvent in its own transaction:

| Change | Audit action | CloudEvent |
|---|---|---|
| create | `agp.shadow.connector.create` | `agp.shadow.connector.created` |
| rename, enable, disable | `agp.shadow.connector.update` | `agp.shadow.connector.updated` |
| delete | `agp.shadow.connector.delete` | `agp.shadow.connector.deleted` |

The payload holds the kind, `enabled`, `deleted` and digests of the endpoint, the credential name and the request
(`endpoint_sha256`, `auth_ref_sha256`, `request_sha256`, `envelope_sha256`): never the name, the endpoint, the
credential name or the credential. Syncs write the existing `agp.shadow.item.discover` and
`agp.shadow.item.quarantine` rows.

## Scheduled discovery

The CronJob `platform-shadow-sync` runs `cmd/shadow-sync`, which syncs every **enabled, live** connector of
every tenant, one at a time, through the same sync as the route above: a scheduled and an on-demand sync write the
same rows, for `http_inventory` connectors and for the vendor kinds the installation provides.

Each run:

1. checks its database login (next section) and lists the active tenants that have at least one enabled, live connector
   through `shadow_connector_tenants()` (governance migration 0051): tenant ids only, nothing else about them;
2. reads each tenant's enabled, live connectors in a transaction bound to that tenant, under row-level security, and
   builds each connector once for the whole run;
3. syncs each one under its own tenant. A tenant whose `agp.shadow` is off is counted `not_entitled` and left alone,
   and so is a tenant whose `agp.shadow.saas_inventory` is off. A tenant without an entitlement row reads as off.

A run with no enabled connector anywhere does nothing and succeeds. Disabling or deleting a connector takes it out
of the next run. Narrowing the allow-list, or removing a credential key, makes that connector fail in the next run.

### The database login

The job's login is a member of two roles and is subject to row-level security:

    CREATE ROLE shadow_sync_job LOGIN PASSWORD '<generated>' IN ROLE tenancy_app, shadow_sync_app;
    GRANT CONNECT ON DATABASE <database> TO shadow_sync_job;

- `tenancy_app` holds the sync's own rights (agents, shadow items, audit rows, events), as control-api's login does.
- `shadow_sync_app` (created by governance migration 0051, `NOLOGIN`) may only execute `shadow_connector_tenants()`.
  Nothing else holds that right: control-api's login (in `tenancy_app` alone) cannot list which tenants have
  connectors.
- At start the job refuses a login that is a superuser or has `BYPASSRLS`, and one that is not in both roles (exit 1,
  `database login refused`).

Put its DSN in a Secret under the key `database-url`.

### Enabling and disabling

The job is off in every committed values file. It renders only when `modules.governance.enabled`, `agp.shadow.enabled`
and `agp.shadow.cron.enabled` are all true (`agp.shadow` comes from `values-fragments/shadow.yaml`; an operator `-f`
value overrides it), only in topologies `staging`, `prod-saas`, `dedicated` and `hybrid-control`, and never with the
in-chart Postgres.

    modules:
      governance:
        enabled: true
    agp:
      shadow:
        enabled: true
        cron:
          enabled: true
          schedule: "17 */6 * * *"      # minute; hour as *, */N (N 1 to 12) or one fixed hour; then * * *
        saas_inventory:
          enabled: true
          egress_allowed_hosts: ["saas-inventory.example.com:443"]
          auth_secret_name: shadow-connectors   # keys <tenant id>.<name>
    opsJobs:
      shadowSync:
        image: registry.example/shadow-sync@sha256:<digest>   # a digest whose entrypoint is /shadow-sync
        databaseSecretName: shadow-sync-db
        principalId: <service principal UUIDv7>

The job acts as the principal `principalId`, role `operator`; agents it discovers are sponsored by it. Confirm
kube-state-metrics is scraped before relying on the alerts, and after the first scheduled runs run each alert
expression once in Prometheus. **Disabling** (`agp.shadow.cron.enabled: false`) removes the CronJob, its
ServiceAccount, NetworkPolicy, entitlements ConfigMap and rule; everything already discovered stays.

### Concurrency

- Runs never overlap (`concurrencyPolicy: Forbid`): a run still going when the next is due makes the next skipped.
- A scheduled run and an on-demand sync of the same connector may overlap: each observation is written under a
  per-observation lock and a derived idempotency key, so every call succeeds and each external id has one agent and
  one item.
- Inside a run a transient failure (`UNAVAILABLE`) is not retried: the next scheduled run is the retry. The adapter's
  own bounded retry of a transport error, 429 or 5xx still applies.

### Failures, exit status and alerts

The job prints one JSON object: `jobs`, `syncs`, `created`, `not_entitled`, `entitlements_unread`, `failures` (a count per ErrorV1 code) and
`failed` (tenant id, connector id and code of each connector that did not sync). It never prints an endpoint, a
credential name, a credential or feed content. One connector's failure, a connector that cannot be built, even one
that panics, never stops the others. A missing or empty credential key is `ERROR_CODE_V1_FAILED_PRECONDITION`.

| Exit | Meaning |
|---|---|
| `0` | every connector synced (tenants not entitled are counted, not failures), or there was none |
| `4` | at least one connector failed or could not be built; the others ran. Read `failed` in the Job's log |
| `1` | anything else: configuration, the database or its login, the registry unreadable, an entitlement read that failed during the pass, the pack off for the installation, or the run budget ended the pass (50 minutes; the Job's deadline is one hour) |

With the Prometheus Operator CRD, kube-state-metrics' CronJob series raise `OpsJobFailure` (`service: shadow-sync`,
severity `warning`, the default receiver, not paging):

| `signal` | Fires when |
|---|---|
| `shadow_sync_success_age` | no successful run for two schedule intervals |
| `shadow_sync_success_missing` | no `kube_cronjob_status_last_successful_time` series for two intervals (the job never succeeded, or kube-state-metrics is not scraped) |
| `shadow_sync_last_run_failed` | the last scheduled run has not succeeded 30 minutes after its deadline (exit 4 included) |

The interval is the schedule's: every N hours, or a day for a fixed hour. A failed Job is retried by the next
schedule, or now with `kubectl create job --from=cronjob/platform-shadow-sync <name>`; every sync is idempotent.

### Not claimed

Development evidence only: the job against Postgres 18.6 with a live HTTPS stub and the chart's render. Not run: a
real cluster, a real vendor endpoint, kube-state-metrics series or a firing alert.

## Vendor registries

The registry also records connectors to a vendor's own agent registry, so agents registered there appear in the agent
inventory as discovered, observe-only agents that never qualify, with the vendor's region and account.

| Kind | Settings (`config`, exactly these keys) | Endpoint |
|---|---|---|
| `aws_agent_registry` | `endpoint`, `region` (`^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$`) | exactly `https://agent-registry-control.{region}.api.aws` |
| `google_agent_registry` | `endpoint`, `project`, `location` | exactly `https://agentregistry.googleapis.com` |

The endpoint is derived from the other settings and a create whose endpoint differs is refused, as is a key of the
other kind (the table's CHECK holds the same rule).

A vendor kind is available only when the installation provides it (the build's registration point and its edition);
a kind that is not is refused at create with 400 `invalid request` and the detail `field:kind`, and is never built. Vendor kinds need the
`agp.shadow` pack only: `agp.shadow.saas_inventory` gates the SaaS inventory adapter (`http_inventory`) and does not
affect them.

### AWS Agent Registry

The connector lists every registry of the region (Agent Registry Control `ListRegistries`, `POST /registries-list`),
then each registry's records filtered on `recordType` `AGENT` (`ListRegistryRecords`,
`POST /registries/{registryId}/records-list`), 100 per page. Both are POST with a JSON body and are reads: AWS
classifies them as access level List. The connector's client sends those two routes and nothing else, refuses any
redirect, and signs each request with AWS Signature Version 4 (signing name `agent-registry`, the region of the
settings). A pull is bounded: 100 pages, 50 registries and 1000 agents per connector (the 1001st fails the pull: split
the registries over connectors), 1 MiB per page; a page that does not parse fails the whole pull with nothing recorded.

Egress: list the region's host on the allow-list, for example
`CONTROL_API_SHADOW_EGRESS_ALLOWED_HOSTS=agent-registry-control.us-east-1.api.aws:443` (and the job's
`SHADOW_SYNC_EGRESS_ALLOWED_HOSTS`, or the chart's `agp.shadow.saas_inventory.egress_allowed_hosts`).

The credential is the file `<tenant_id>.<auth_ref name>` of the mounted Secret, read at each pull and never cached,
logged or stored: one JSON object, at most 8 KiB, no other key.

```json
{"access_key_id": "AKIA...", "secret_access_key": "...", "session_token": "..."}
```

`access_key_id` matches `^(AKIA|ASIA)[A-Z0-9]{16}$`, `secret_access_key` is 40 characters of `A-Za-z0-9/+=`, and
`session_token` is required for a temporary (`ASIA`) key. Grant the key only what the two calls need:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": ["agent-registry:ListRegistries", "agent-registry:ListRegistryRecords"],
    "Resource": "*"
  }]
}
```

A sync answers 412 `connector authentication required` for a missing or malformed credential, a 401 or 403, or a
certificate that does not verify. A 403 `SignatureDoesNotMatch` on every request with a valid key means the service's
signing name is not `agent-registry` (the API reference does not state it; report it). The agent list
(`GET /v1/agents`) shows each discovered agent's `connector_kind` and, for a vendor registry, its `region` and
`account`; every pull also advances the agent's last-seen time (`shadow_vendor_sightings`, governance 0053), which
writes no audit row or event.

### Google Agent Registry

A `google_agent_registry` connector has `config` keys `endpoint` (exactly `https://agentregistry.googleapis.com`),
`project` and `location`. It lists the agents of that project and location with one read route,
`GET /v1/projects/{project}/locations/{location}/agents` on `agentregistry.googleapis.com`, and nothing else; anything beyond that route and the token request
is refused before it leaves the process, and no redirect is followed. The `account` shown for each agent is the
project number.

Egress: two hosts must be on the allow-list, for example
`CONTROL_API_SHADOW_EGRESS_ALLOWED_HOSTS=agentregistry.googleapis.com:443,oauth2.googleapis.com:443` (and the job's
`SHADOW_SYNC_EGRESS_ALLOWED_HOSTS`, or the chart's `agp.shadow.saas_inventory.egress_allowed_hosts`). A row can be
created while `oauth2.googleapis.com:443` is not allow-listed; its sync is then refused with 400
(`ErrEgressNotAllowed`).

The credential is the file `<tenant_id>.<auth_ref name>` of the mounted Secret: the JSON key of a dedicated service
account, parsed strictly (an unknown field in the key file is refused). Give that service account only
`agentregistry.agents.list` (for example through a custom role). The connector posts a signed assertion to
`oauth2.googleapis.com/token` for an access token with the scope `agentregistry.read-only` and sends it as the bearer
on the list route. The token is held in process memory only (cached until shortly before it expires), never stored,
logged or audited; the key is read at each pull.

A sync answers 412 `connector authentication required` for a missing or malformed key file, an unknown field in it, a
401 or 403, or a token request answered `invalid_grant` (check the clock of the host and that the key is not
disabled). A `displayName` or id holding a credential-like word (`token`, `secret`, `password`, ...) quarantines that
agent with the reason `credential_like_content`.

Recorded mode (below) replays Google rows as well, with no credential, no signature and no network.

### Recorded mode (local only)

`CONTROL_API_SHADOW_VENDOR_FEEDS` and `SHADOW_SYNC_VENDOR_FEEDS` are `live` (the default when unset) or `recorded`;
any other value stops the boot. `recorded` replays pages embedded in the build (three registries, five agents, one of
them quarantined for credential-like text) through the same paging, route check and normaliser, with no credential,
no signature and no network. control-api accepts it only when `CONTROL_API_ENVIRONMENT=local` is set explicitly and
`CONTROL_API_MODE=local`; the job only with `SHADOW_SYNC_ENVIRONMENT=local`. The local compose stack sets it, so a
tenant administrator records an `aws_agent_registry` connector for `us-east-1` and syncs it to see four AWS agents
appear; a `google_agent_registry` connector for any project and location likewise shows the recorded Google agents.

Not claimed: no request has been made to AWS or Google; that AWS accepts the requests and the signing name are not evidenced.
