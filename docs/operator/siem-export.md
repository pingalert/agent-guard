# SIEM export operations (Splunk HEC)

A tenant administrator exports the tenant's audit chain in a time window to a Splunk HTTP Event Collector
through control-api: `POST /v1/audit/exports` starts an operation, and `GET /v1/audit/exports` and
`GET /v1/audit/exports/{id}` show it (`api/openapi/fragments/cx-audit-exports.yaml`). The code is
`internal/shared/audit/archive` (`exports.go`, `exports_worker.go`, `exports_http.go`), which drives the existing
signed exporter (`siem.go`).

The export is off unless the install turns it on. While it is off, the routes answer as absent routes (404).

## Turning it on

Chart values (`deploy/helm/platform/values.yaml`, `controlApi.siemExport`):

| Value | Meaning |
|---|---|
| `enabled` | `true` renders the four variables below, the Secret mount and the egress rule. It needs `controlApi.auditTrail: true`; the render fails otherwise. |
| `allowedHosts` | The SIEM hosts an export may name: exact lowercase DNS names, any port. At least one is required. |
| `secretName` | The operator Secret holding the tenants' HEC tokens and signing secrets (below). Required. |
| `egressPorts` | The TCP ports the control-api NetworkPolicy opens to any address for delivery (default `[443]`; Splunk HEC often listens on 8088). |

The delivery attempts per batch come from the chart fragment `values-fragments/audit-archive.yaml`
(`auditArchive.siemExport.maxAttempts`, 1 to 5). Fragments are authoritative over `-f` values, so the fragment's own
`allowedHosts` is not the install's list.

control-api variables (rendered by the chart; a missing or malformed one stops the boot with an error naming it):

| Variable | Meaning |
|---|---|
| `CONTROL_API_SIEM_EXPORT` | `enabled`, or unset (off). Requires `CONTROL_API_AUDIT_TRAIL=enabled`. |
| `CONTROL_API_SIEM_EXPORT_ALLOWED_HOSTS` | Comma-separated lowercase DNS names. Required when on. |
| `CONTROL_API_SIEM_EXPORT_SECRET_DIR` | The absolute path of the mounted Secret. Required when on. |
| `CONTROL_API_SIEM_EXPORT_MAX_ATTEMPTS` | 1 to 5; default 3. |

The host list is the operator's. Private addresses are not refused, because an on-premises Splunk is the common
dedicated case. Delivery never follows a redirect.

## Secrets

An export names two secrets by plain name: lowercase letters, digits, `.`, `_` and `-`, up to 63 characters, no `..`,
and none of the words `password`, `secret`, `token`, `authorization`, `credential`, `bearer`, `sk_live_`, `ghp_` or
`AKIA` in any case (a name like that is refused with a bare 400, so `hec-token` and `hmac-secret` are refused while
`splunk-prod` and `splunk-hmac` pass). They are the HEC token (`hec_token_secret`) and the HMAC-SHA256 signing secret
(`signing_secret`, sent as `X-Ent-Signature`). The
operation stores the references `tenants/<tenant-id>/siem-export/<name>`, never a value. control-api resolves a
reference to the key `<tenant-id>.<name>` of the Secret named by `secretName`. For example, tenant
`0199...0001` naming `splunk-prod` needs the key `0199...0001.splunk-prod`. The operator creates these keys; a
missing or empty one fails the operation `secret_unavailable`.

## Starting and following an export

`POST /v1/audit/exports` needs `entitlement.manage` and `audit.read` (admin) and an `Idempotency-Key`. The body:

    {"kind": "splunk_hec", "endpoint": "https://splunk.example.com:8088/services/collector/event", "index": "ent_audit",
     "hec_token_secret": "splunk-prod", "signing_secret": "splunk-hmac",
     "from": "2026-11-01T00:00:00Z", "to": "2026-11-29T00:00:00Z"}

- The window is at most 30 days, starts no earlier than the 365-day audit retention, and does not end in the future.
- The endpoint's path is exactly `/services/collector/event`; a proxy prefix is refused, because a path segment could
  carry a HEC token that every auditor would then read.
- Only an `active` tenant starts an export (`412` otherwise).
- The answer is `202` with the operation and `Location: /v1/audit/exports/{id}`. The same key and body replay the
  operation in its current state; the same key with another body is `409`.
- A tenant has at most 3 queued or running operations whose deadline is ahead (`429` above it).
- `GET` needs `audit.read` or `entitlement.manage` (admin, auditor).

What is exported: the tenant's audit events whose `occurred_at` lies in the window and whose sequence is at most the
chain head recorded at the start, in chain order, in batches of 500, each with its `sequence`, `previous_hash`,
`event_hash` and `hash_verified`. Events written after the start are not exported. An operation exports at most
100000 events; a window with more ends `succeeded` with `truncated: true`, and the caller starts another export with a
later `from`.

A worker reads the chain in ranges of 50000 sequences from the cursor, so a recent window on a long chain is
reached by moving the cursor past ranges with no event of the window, without one long scan.

States: `queued`, then `running` once a control-api replica claims it (every 5 seconds each replica claims what is
waiting), then `succeeded` or `failed`. A replica runs one slice of an operation per claim (10 batches or 60
seconds), then lets it go, and the claim list serves every tenant's oldest operation before any tenant's second, so
one tenant's long exports do not hold the replicas. The deadline is on the database's clock: an operation must be
claimed within 4 hours of its creation, and its first claim gives it one more hour at most. `failure_reason` is one
of:

| Reason | Meaning |
|---|---|
| `endpoint_not_allowed` | The host is no longer on the install's list. |
| `secret_unavailable` | A secret did not resolve, at the start of a run or when a batch was sent. |
| `delivery_rejected` | The HEC answered a 3xx or a 4xx other than 408, 425 and 429 (for example a bad token). |
| `deadline_exceeded` | The operation was not claimed within 4 hours of its creation, or did not finish within one hour of its first claim. A SIEM that keeps failing (network errors, 5xx, 408, 425, 429) leaves the operation retrying every 30 seconds until then, so this is also how an outage longer than the deadline ends. |
| `tenant_not_active` | The tenant was suspended, offboarding or offboarded when a replica claimed the operation; nothing more was sent. |

A failed operation is final. A new operation starts again from its window's start, under new ledger keys and new
`export_id`s, so the SIEM may receive an event twice across two operations. Deduplicate on the event's `id` (or its
`sequence` with `event_hash`), which every HEC event carries.

## Resilience

Each claim takes a two-minute lease with a new epoch, and every batch advances the cursor under that epoch. If a
replica stops, another claims the operation after the lease lapses and continues from the cursor. A batch delivered
just before the stop is not sent again: the export ledger replays its key `aex:<operation>:<cursor>`.

- A SIEM outage does not fail the operation. When every attempt of a batch fails, the operation stays `running` and
  the batch is retried about 30 seconds later under the same key, so nothing is sent twice. Only the deadline ends it.
- A replica that stops during a delivery leaves that batch's ledger key pending for up to 10 minutes. Until then the
  operation shows `busy` and sends nothing; the deadline bounds the stall.
- If a replica fails while it records a rejection, the next claim sends the rejected batch once more, and it is
  rejected again.
- Suspending a tenant stops its exports at their next claim (`tenant_not_active`), within one slice.
- Turning the switch off with operations queued or running leaves them as they are; no replica claims them. To clear
  them, turn the switch back on: the replicas claim them and fail the expired ones `deadline_exceeded`. An expired
  operation no longer counts against the tenant's cap of 3, even before a replica finalises it.

## Observability

- Audit: `platform.audit.siem_export_start` and `platform.audit.siem_export_finish` (events
  `platform.audit.siem-export-started` and `platform.audit.siem-export-finished`), plus `platform.audit.trail_export`
  for every delivery attempt.
- Metric: `control_api_siem_export_runs_total{result}`, with `succeeded`, `failed`, `busy` (a batch's ledger key is
  held by a crashed attempt; retried later), `retrying` (every attempt of a batch failed; retried after 30 seconds),
  `lease_lost` and `error` (a transient error, retried later, or a claim list that failed; a steady `error` with
  nothing else means no operation can be claimed).
