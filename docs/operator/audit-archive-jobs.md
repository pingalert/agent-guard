# Scheduled audit-archive jobs

The platform chart can run the audit archive on a schedule: three daily CronJobs run `cmd/audit-archive` in its `--all-tenants` form, one tenant at a time, as the archive service principal.

| CronJob | Schedule (UTC) | Job deadline | Run budget | What it does |
|---|---|---|---|---|
| `platform-audit-archive-export` | `17 2 * * *` | 3 h (10800 s) | 10200 s | copies every tenant's new audit events into WORM segments (`export --all-tenants`) |
| `platform-audit-archive-sweep` | `47 2 * * *` | 1 h (3600 s) | 3000 s | expires agent trail links past 30 days, unless the tenant is on legal hold (`sweep --all-tenants`) |
| `platform-audit-archive-verify` | `17 4 * * *` | 2 h (7200 s) | 6600 s | re-derives the hash chain of every segment created since the last verified run (`verify --all-tenants --lookback 72h`) |

With `opsJobs.objectStoreSweepSecretName` a fourth CronJob runs: `platform-audit-archive-segment-sweep`, `17 3 * * *`, deadline 1 h, run budget 3000 s, `segment-sweep --all-tenants`: deletes archive segment objects past their 365 days, warning severity. Export and the segment sweep check the bucket's Object Lock at start (Object store key); the Job fails with `object lock check failed (<reason>)` and the critical (export) or warning (segment sweep) `OpsJobFailure` alert fires.

The schedules, the segment size (500), the verify lookback (`verifyLookbackDays: 3`), the DSN file path and the bucket come from `deploy/helm/platform/values-fragments/audit-archive.yaml`, which is authoritative: an operator `-f` value under `auditArchive` does not change them. Each schedule must be daily (`M H * * *`); the chart refuses any other.

Each tenant has a 15-minute budget (`--tenant-budget 15m`); the run ends ten minutes before the Job's deadline so it always prints its summary. Each CronJob has `concurrencyPolicy: Forbid`, `startingDeadlineSeconds: 3600`, `backoffLimit: 0` (no retry inside a Job: the next scheduled run is the retry) and a pod failure policy that fails the Job at once on exit 3. Every job is idempotent: the recovery for any failed run is the next scheduled run, or a manual `kubectl create job --from=cronjob/<name> <name>-manual`.

## Enabling and disabling

The jobs are off in every committed values file. They render only in topologies `staging`, `prod-saas`, `dedicated` and `hybrid-control`, never with the in-chart Postgres (`postgres.enabled`), and only with an `https://` `objectStore.endpoint`. To enable them on an install:

1. Run the migrations to shared version 24 (`0024_audit_archive_role` creates the `audit_archive_app` role).
2. Create the database login and its Secret (next section).
3. Create the object-store key and its Secret (Object store key).
4. Confirm kube-state-metrics is scraped (Alerts).
5. Set the values:

```yaml
opsJobs:
  enabled: true
  image: registry.example/audit-archive@sha256:<digest>   # a digest whose entrypoint is /audit-archive
  databaseSecretName: audit-archive-db                   # key database-url
  objectStoreSecretName: audit-archive-objects           # keys access-key, secret-key
  objectStoreRegion: ""                                  # optional; empty is us-east-1
```

6. After the first scheduled runs, run each alert expression once in Prometheus (Alerts).

The first export of a long chain may take several runs: each run that ends with its budget spent reports the tenant `partial` (exit 1) and the next run continues from the last committed segment.

**Before disabling** (`opsJobs.enabled: false`), wait for running Jobs to finish (`kubectl get jobs -l app=platform-audit-archive` shows none active). Disabling deletes the CronJobs, their Jobs and a running export's pod; the next export after re-enabling resumes, and adopts a segment object the killed pod left without its index row (Orphaned segments). Segments and audit rows stay, as WORM data must.

## The database login

The jobs log in as a user whose **only** role is `audit_archive_app` (shared migration 0024). Never use tenancy_app, the table owner or any other role:

```sql
CREATE ROLE audit_archive_job LOGIN PASSWORD '<generated>' IN ROLE audit_archive_app;
GRANT CONNECT ON DATABASE <database> TO audit_archive_job;
ALTER ROLE audit_archive_job SET idle_in_transaction_session_timeout = '15min';
```

Give the login no attribute (no SUPERUSER, BYPASSRLS, CREATEROLE, CREATEDB or REPLICATION), no other role and no owned object. The binary checks this before anything else (`archive.CheckFleetBinding`) and exits 1 with `database binding refused` otherwise, including for a login that sets another role through `ALTER ROLE ... SET role` or the DSN's options, and when `kill.tenant_ids()` is not owned by a role that bypasses row-level security.

The Secret's `database-url` key holds the DSN, for example:

```
postgres://audit_archive_job:<password>@db.example:5432/<database>?sslmode=verify-full&sslrootcert=/etc/ssl/certs/ca-certificates.crt&connect_timeout=10&keepalives_idle=60
```

`sslmode=verify-full` is required by this guide (no component enforces it in code). `connect_timeout=10` bounds the connection handshake, which the in-code 30-second setup bound cannot interrupt; TCP keepalives (`keepalives_idle`) and the idle-in-transaction timeout bound a lost node's advisory lock and a silent server.

What `audit_archive_app` holds, exactly:

| Object | Privilege |
|---|---|
| schema `public` | USAGE |
| schema `kill`, function `kill.tenant_ids()` | USAGE, EXECUTE (tenant ids only) |
| `audit_events` | SELECT, INSERT (insert restricted) |
| `audit_archive_segments` | SELECT, INSERT |
| `agent_trail_events` | DELETE; SELECT on `tenant_id`, `occurred_at` |
| `tenants` | SELECT on `id`, `legal_hold` |
| `outbox_events` | INSERT (insert restricted) |

Two restrictive policies narrow its inserts: `audit_events_archive_app_insert` admits only the actions `platform.audit.archive_export`, `platform.audit.retention_sweep` and `platform.audit.archive_verify` with resource `audit_archive` or `agent_trail`; `outbox_events_archive_app_insert` admits only the event types `platform.audit.archive-export` and `platform.audit.archive-verify` with an idempotency key starting `archive:` or `verify:`. Forced row-level security still binds every statement to one tenant. A stolen DSN can read every tenant's audit chain early, append forged archive rows and segment index rows, delete trail links already past 30 days of tenants not on hold, and append a forged newer `verified` archive-verify row that suppresses verify's outage widening (never the plain lookback). Keep the Secret's custody tight.

## Object store key

Create one key for the archive bucket whose policy allows only `GetObject` and `PutObject` on `tenants/*/audit-archive/*` of that bucket: no delete, no list, no other bucket. The bucket must have S3 Object Lock in compliance mode with a default retention of at least 365 days; export and the segment sweep refuse to run otherwise while `opsJobs.objectLockRequired` is `true`, and add `s3:GetBucketObjectLockConfiguration` on the bucket to this key's policy. The setting is per environment: a boolean, `true` by default and stated `true` in each committed values file that may enable the jobs (staging, prod-saas, dedicated, hybrid-control); the schema refuses a string such as `"false"`. `opsJobs.objectLockRequired: false` (a store without Object Lock) makes them warn and go on. Store the key in the Secret named by `opsJobs.objectStoreSecretName` under `access-key` and `secret-key`.

The segment sweep needs a different key, in the Secret named by `opsJobs.objectStoreSweepSecretName` (keys `access-key`, `secret-key`): `s3:GetBucketObjectLockConfiguration`, `s3:ListBucketVersions` on the bucket and `s3:DeleteObjectVersion` on `tenants/*/audit-archive/*`; no put, no get, no other prefix. Only the segment-sweep pods mount it; leave the value empty to run no sweep.

Export and verify mount the same Secret: a verify pod therefore holds a key that can put under every tenant's archive prefix. Under Object Lock a put over an existing key only adds a version; the original stays. The sweep pods get no object-store key.

## Alerts

The alerts need kube-state-metrics (its `kube_cronjob_status_last_successful_time` and `kube_cronjob_status_last_schedule_time` series). With the Prometheus Operator CRD installed, the chart renders PrometheusRule `platform-ops-jobs`: one alert name, `OpsJobFailure`, labels `severity` (critical for export and verify, warning for sweep), `service: audit-archive` and `signal`, three rules per job:

| `signal` | Expression (per CronJob, release namespace) | For |
|---|---|---|
| `<job>_success_age` | `time() - max(kube_cronjob_status_last_successful_time{...}) > 172800` | 10m |
| `<job>_success_missing` | `absent(kube_cronjob_status_last_successful_time{...})` | 48h |
| `<job>_last_run_failed` | `max(kube_cronjob_status_last_schedule_time{...}) > (max(kube_cronjob_status_last_successful_time{...}) or vector(0))` | deadline + 30 min: export 210m, sweep 90m, verify 150m |

After enabling, run each expression once in Prometheus without its comparison (for example `kube_cronjob_status_last_successful_time{namespace="<ns>",cronjob="platform-audit-archive-export"}`) and confirm it returns a series. If your scrape config renames the series' `namespace` label to `exported_namespace`, the selectors match nothing and only `_success_missing` fires, after 48 hours: fix the relabelling.

**Alertmanager.** With the jobs on, the chart's Alertmanager config (staging, prod-saas) routes `OpsJobFailure` with `severity: critical` to the `p0-golden-signal-paging` receiver. Dedicated and hybrid-control operators add the same route to their own Alertmanager:

```yaml
- match:
    alertname: OpsJobFailure
    severity: critical
  receiver: <your paging receiver>
  continue: false
```

The sweep's warning goes to the operator's ticket receiver (on the chart's config it stays on `default-null`).

## Reading a summary

Each run prints one JSON summary on stdout (`kubectl logs job/<name>`):

```json
{"mode": "verify", "tenants": 3, "failed": 0, "broken": 1,
 "counts": {"broken": 1, "ok": 2},
 "action": [{"tenant_id": "...", "outcome": "broken", "segments": 4, "events": 1200, "broken_at": "segment:3", "reason": "segment digest mismatch"}]}
```

`counts` holds a count per outcome word; `action` lists only the tenants to act on (`failed`, `partial`, `not_reached`, `broken`, or any outcome with `audit_failed`). A routine run prints no tenant id.

| Outcome | Meaning |
|---|---|
| `ok` | export or sweep done, or verify found the archive intact |
| `held` | sweep and segment-sweep: the tenant is on legal hold; nothing deleted |
| `locked` | segment-sweep: the object store refused a delete (Object Lock still holds the version, or the key may not delete versions); routine, exit 0, retried next run |
| `empty` | verify: the tenant has no archived segment yet |
| `skipped` | sweep: the id has no tenants row (it only holds kills); nothing deleted |
| `partial` | export: the tenant budget ran out; committed segments stay (`reason: budget`) |
| `failed` | the tenant's part failed; `reason` is `budget`, `unavailable`, `not_found`, `forbidden`, `invalid`, `invalid_tenant_id` or `internal` (a recovered panic) |
| `broken` | verify found tampering or a missing segment, or export found a fork (`reason: conflict`) |
| `not_reached` | the run ended (run budget or signal) before this tenant |

Exit status: 0 all ok; 3 an archive failed verification or an export found a fork (whatever else failed); 1 anything else failed, or the binding, database or tenant list was unavailable before any tenant ran. Exit 2 is the Go runtime's crash status, never a finding.

**Confirming a recovery.** The next run's summary has `failed: 0` and `broken: 0`. A manual `kubectl create job --from=cronjob/...` proves the fix but may not move the CronJob's `lastSuccessfulTime`, so the alerts clear at the next scheduled success.

## What to do per signal

**Exit 1** (`failed`, `partial`, `not_reached`, `audit_failed`): read `action`.
- A first export of a long chain is `partial` for several runs; it catches up on its own.
- `failed` with `unavailable`: check the database and object store; the next run retries.
- A verify with `audit_failed` checked the archive but could not write its `platform.audit.archive_verify` row; check the database.
- A first sweep of a large trail backlog that ends `budget` every day needs one manual per-tenant run, which has no tenant budget: `audit-archive sweep --tenant <id> --principal <your service principal>` with the tenancy_app DSN (the per-tenant form refuses the fixed service principals).
- `database binding refused`: fix the login (The database login). `database unavailable` with no summary: the database is down or the DSN is wrong.

- `object lock check failed (not_configured | not_enabled | no_default_retention | mode_not_compliance | retention_too_short)`: the bucket is not a compliant archive. Create a bucket in COMPLIANCE mode with a default retention of at least 365 days and point `objectStore.bucket` at it (Object Lock is chosen at bucket creation on most stores); do not set `opsJobs.objectLockRequired: false` on an install whose archive must be tamper-evident. `(unavailable)`: the configuration could not be read; check the key policy and the endpoint.
- A tenant `locked` on every segment-sweep run for days after its oldest segment passed 365 days: the key may not delete versions (check the sweep key policy), or the bucket default retention is longer than 365 days. One `locked` a day is normal around the day the retention elapses.

**Exit 3** (`broken`): a security incident until proven otherwise.
1. Read the verify summary's `broken_at` (`segment:N` or `segment:N/event:SEQ`) and `reason`.
2. List the object's versions in the bucket and compare the oldest locked version's SHA-256 with the index row's `segment_sha256` before calling it tampering (a put over the key only adds a version).
3. Run the per-tenant `audit-archive verify --tenant <id> --principal <...> --from <first event> --to <now>` over the whole archive.
4. Never re-export over a broken segment. Escalate as a security incident.

A `conflict` from export means other bytes under the next segment's key that are not a valid prefix of the re-derived segment (Orphaned segments): a fork of the live chain or a foreign object. Escalate it the same way.

**A missing Secret.** The pod stays in `CreateContainerConfigError` until the Job's deadline, no summary is printed, and the alerts fire as for a failed run. On a first run, check the pod's events (`kubectl describe pod -l app=platform-audit-archive`).

## Orphaned segments

An export cut between its object put and its index commit (budget, signal, database error, pod kill) leaves an object with no index row. The next run re-derives the same segment with possibly more events and adopts the stored object when its bytes are exactly the canonical encoding of the re-derived segment cut to its first events (same format, tenant, index, first sequence and previous hash, each event equal); the index row then records the stored object's own digest, count and last sequence, and the export continues after it. Anything else under that key is a `conflict`.

## Verify window

For each tenant, verify checks the segments whose events overlap a window: from `now - lookback` (72 hours), or from the `to` of the tenant's last `platform.audit.archive_verify` row with outcome `verified` when that is earlier, widened back to the first event of every segment created since then and of the newest segment; to now (or the newest event, if later) plus one second. So every segment is re-derived by the first verify that succeeds after its creation, however long verify failed or the jobs were off. Older segments are verified on demand with the per-tenant `verify --from --to`. Each verify writes one `platform.audit.archive_verify` row (outcome `verified`, `broken`, `empty` or `failed`) and its CloudEvent `platform.audit.archive-verify` per tenant, failures included.

## Growth

Every run appends one audit row per tenant (export: one per segment written or adopted; sweep: one `platform.audit.retention_sweep`; verify: one `platform.audit.archive_verify`), so the archive gains about one small segment per tenant per day.
