# Recovery: Backup, Restore and Degraded Mode

**Runbook ID:** `recovery`
**Owner:** the platform operator (the SRE lead decides the recovery targets)
**Trigger:** Loss or corruption of the control Postgres database or of tenant object payloads, loss of the instance/zone hosting them, or a scheduled restore drill.
**Status:** executable for the local Docker restore drill; staging and prod-saas restore have not been run: they need a provisioned staging environment and cloud account (see Known Gaps). The first production tenant stays blocked until a staging drill meets the approved targets below.

This runbook, `scripts/dr/backup_restore.sh` and `scripts/dr/restore_staging.sh` are the recovery baseline.
The Postgres PITR drill, object-store replication and GDPR delete/export reuse them and must not
rewrite them. The object store and the OpenTofu modules are consumed, never modified, by this runbook.

## Approved RPO/RTO Targets

Approved targets. They are engineering targets, not commercial
SLOs, and are the only values `scripts/dr/validate_manifest.py` accepts (a manifest may
declare a tighter value, never a looser one; a missing RPO or RTO is rejected).

| Topology | RPO | RTO | Scope |
|---|---|---|---|
| `staging` | 24h | 4h | Control Postgres plus tenant object payloads |
| `prod-saas` | 1h | 4h | Control Postgres plus tenant object payloads |
| `dedicated` | 1h | 2h | Single-customer control plane and payloads |
| `hybrid-control` | 1h | 4h | Vendor-hosted control plane |
| `hybrid-dp` | 15m | 4h | RPO applies to local data-plane payloads |

Legacy `prod` canonicalizes to `prod-saas`. Air-gap has no target here.

How the targets are met once an environment exists: the OpenTofu Postgres module enables
automated backups (`backup_retention_period` of at least 1 day, 03:00-04:00 window, deletion
protection), which provides point-in-time recovery well inside every RPO above; the
object-store module enforces bucket versioning and SSE. `backup_restore.sh backup` produces
the portable, hash-sealed logical snapshot used for restore drills and must run at least
once per RPO interval of the topology (daily for `staging`, hourly for `prod-saas`). The
platform chart's `platform-postgres-backup` CronJob takes a Postgres-only logical backup at that
interval (Scheduled Logical Backup, below); no environment runs it yet (Known Gaps).

## Degraded Mode

A restored instance always starts degraded and stays degraded until the Verification
section passes and an operator promotes it. The same mode is used when a dependency is
lost and only reads can be served safely.

| Surface | Degraded behaviour | Enforcement today |
|---|---|---|
| Control API | read-only control API: reads served, every write fails closed as 503 `ErrUnavailable` | `backup_restore.sh degrade` snapshots the database ACLs (`pg_dump --schema-only` inside the server container), then revokes INSERT/UPDATE/DELETE/TRUNCATE on tables and sequence use from `tenancy_app`; proven by the drill (lifecycle and entitlement writes refused, reads served, no audit rows written) |
| Evaluations and runs | no new evals, agent runs or ingest | `tenancy.Lifecycle.Admit` fails closed (its row lock cannot be taken in a read-only transaction); proven by the drill |
| Tool Gateway | deny-by-default for privileged tools | The Tool Gateway is a separate process (`cmd/tool-gw`); the drill does not exercise its privileged-tool deny in degraded mode |
| Outbox publisher | publishes nothing new; unpublished rows are retained | Rows cannot be marked published while read-only; consumers deduplicate by `(tenantid, idempotencykey)` after promotion |

Exit degraded mode only with `backup_restore.sh promote` after every Verification check passes.
Promote revokes whatever degraded mode left and re-applies exactly the ACL entries of the
snapshot with `pg_restore -L`, so privileges are never widened; promote without a snapshot
fails closed. A role- or database-level `default_transaction_read_only` is deliberately not
used: lib/pq opens every transaction with `BEGIN READ WRITE`, which overrides it (the first
drill run proved a lifecycle write still succeeded under that setting).

## RecoveryManifestV1

Every backup writes `manifest.json` beside its artifacts. The JSON block below is the
machine-readable schema that `scripts/dr/validate_manifest.py --schema-doc` loads; the
target table above must agree with it or validation fails. `digest` is `sha256:` plus the
SHA-256 of the canonical JSON (sorted keys, compact separators, UTF-8) of all other fields.
Paths are relative to the manifest directory; credentials, passwords and KMS key material
are never stored in a manifest (`kms_key_ref` names the secret, it is not the secret).

<!-- recovery-manifest-schema:v1 -->
```json
{
  "schema": "RecoveryManifestV1",
  "required": ["topology", "rpo_s", "rto_s", "postgres_backup", "object_backup", "taken_at", "digest"],
  "topologies": {
    "staging": {"rpo_s": 86400, "rto_s": 14400},
    "prod-saas": {"rpo_s": 3600, "rto_s": 14400},
    "dedicated": {"rpo_s": 3600, "rto_s": 7200},
    "hybrid-control": {"rpo_s": 3600, "rto_s": 14400},
    "hybrid-dp": {"rpo_s": 900, "rto_s": 14400}
  },
  "postgres_backup": {
    "required": ["format", "server_version", "database", "dump_path", "dump_sha256", "globals_path", "globals_sha256", "migration_ledger"],
    "const": {"format": "pg_dump-custom", "server_version": "18.6"}
  },
  "object_backup": {
    "required": ["format", "bucket", "tenant_prefix", "tree_path", "tree_sha256", "object_count", "kms_key_ref"],
    "const": {"tenant_prefix": "tenants/"},
    "enum": {"format": ["minio-data-dir"]}
  },
  "digest_algorithm": "sha256 over canonical JSON of every field except digest"
}
```

`taken_at` is the UTC RFC 3339 instant the Postgres snapshot started: it is the restore
point. The Postgres snapshot is taken before the object snapshot, so every object pointer
in the dump refers to an object already present in the later object snapshot (payload
objects are written before the rows that point at them and are not deleted inside the
backup retention window).

## Scheduled Logical Backup

`opsJobs.backup.enabled` in the platform chart (`templates/ops-jobs.yaml`) renders CronJob
`platform-postgres-backup`. It runs `pg_dumpall --globals-only --no-role-passwords` and `pg_dump --format=custom`
from the chart's pinned `postgres.image` (PostgreSQL 18.6) once per RPO interval of the topology in the table above,
in UTC: `7 * * * *` for `prod-saas`, `dedicated` and `hybrid-control`, and `7 1 * * *` for `staging`. The chart
refuses it in `hybrid-dp` (its RPO covers data-plane payloads, not a control-plane Postgres), in `airgap` (no target)
and with the in-chart Postgres (`local`, `ci`). It is off in every committed values file, and it must not be enabled
where tenant data exists: the data-placement and threat-model entries for its runs and its login are not written yet
(Known Gaps).

- Output: each run takes the lock `/var/lib/platform-backup/.lock`, writes `.partial-<stamp>` on the
  PersistentVolumeClaim `opsJobs.backup.claimName` (mounted at `/var/lib/platform-backup`), flushes it to disk and
  renames it to `<stamp>` (`YYYYMMDDTHHMMSSZ`, UTC) only when the dump is non-empty and its table of contents holds
  the `platform_migration_ledger` data. A run holds `globals.sql`, `platform.dump`, `toc.list` (the dump's
  `pg_restore --list`) and `SHA256SUMS`. The run then deletes all but the newest `opsJobs.backup.keep` runs (default
  48), and the next run deletes any `.partial-` directory a failed run left. A second run while one holds the lock
  (a manual run during a scheduled one, for example) fails with `postgres-backup: another run holds the lock`.
- Sizing: a run is written beside the kept ones before retention deletes any, so size the claim at (keep + 1) times
  the largest run, plus a margin. A full claim fails every run, and raises `backup_last_run_failed`, until
  `opsJobs.backup.keep` is lowered or the claim is grown; the earlier runs stay.
- Who can read the runs: the runs hold every tenant's rows in plaintext, so the claim's storage class must encrypt
  at rest. Anyone who can create pods or jobs, read the login's Secret or create VolumeSnapshots in the release
  namespace, or who is root on the node that holds the volume, can read every tenant's rows: grant those rights in
  the release namespace only to the operators who hold the backup login.
- Retention and erasure: rows of a deleted or offboarded tenant stay in the runs for keep times the interval (48
  hours hourly with the default keep, 48 days on `staging`), and a restore brings back rows deleted after the run's
  stamp: re-apply those deletions after a restore (tenant erasure, Known Gaps). The
  provider's automated backups (7 days on RDS) are the primary point-in-time source; these runs are a second copy.
- Integrity: `SHA256SUMS` sits on the same claim as the data, so it detects corruption, not tampering. `globals.sql`
  and the dump run as the target's administrator at restore, so anyone who can write the claim can plant SQL that
  runs then. The restore's fifth command stops any line of `globals.restore.sql` that does not start with a role
  statement; role attributes and the dump are not checked, so keep write access to the claim with the operators
  above. Before the sixth restore command, review the file: `grep -nE ' (SUPERUSER|BYPASS.LS|REPLICATION|CREATEROLE)( |;)|;.' globals.restore.sql`
  lists the lines to check; only the expected administrator and `platform_backup` lines should appear.
- Login: the database administrator creates a dedicated login with the LOGIN and BYPASSRLS attributes and the
  `pg_read_all_data` role, and nothing else, then sets its password with `\password platform_backup` in psql:

```sql
CREATE ROLE platform_backup LOGIN BYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
GRANT pg_read_all_data TO platform_backup;
```

  Every tenant table forces row-level security and `pg_dump` refuses a table whose rows a policy would hide, so the
  login needs that attribute. Whether the managed server's administrator can create it is not verified yet (Known
  Gaps). The Secret named by `opsJobs.backup.databaseSecretName` holds key `database-url`, the DSN without password
  or sslmode (`postgresql://platform_backup@<host>:5432/<database>?connect_timeout=10&keepalives_idle=60`), key
  `password`, the login's password, and optionally key `ca.crt`, the server's CA bundle (on RDS, the region's
  certificate bundle). The chart mounts only those three keys. The job always connects with `sslmode=verify-full`,
  against `ca.crt` when the Secret holds one and the image's system CAs otherwise; make the server require TLS for
  the login too (a `hostssl` rule, or `rds.force_ssl=1`).
- What the job refuses (exit 1, before any dump): a `database-url` that holds a password, sets `sslmode` or
  `sslrootcert`, or percent-encodes a parameter (libpq decodes `?sslm%6fde=`), with or without whitespace around
  `=` (libpq reads `sslmode = require` and `?sslmode =require` too); a second run while one holds the lock; and any
  login other than the one above. That last refusal
  prints `postgres-backup: login refused: <clause>` with the first clause that fails: `session_user` (the DSN or
  the role's settings switch to another role), `superuser`, `createrole`, `createdb`, `replication`, `bypass_rls` (the
  attribute is missing), `roles` (the roles it is granted, followed through, are not exactly `pg_read_all_data`, or
  it holds a role with the admin option), `write` (it may insert, update, delete or truncate a table or view, or
  insert into or update one of its columns), `owner` (it owns a schema, a relation, a
  function or the database) and `ssl` (the session is not encrypted).
- Custody: the login reads every tenant's rows. Keep its Secret in the release namespace and never give it to an
  application. The chart never creates the login, its password or the Secret, and the job never prints the DSN or
  the password: it prints `postgres-backup: OK <stamp>` or `postgres-backup: FAILED exit <code>`, its own refusal
  lines and the tools' own errors. Rotate the password right after a scheduled success, on every change of the
  operators who hold it, and on any suspected exposure: as the administrator, run `\password platform_backup` in
  psql, update the Secret's key `password`, then run a manual Job (First run) and check its OK line.
- First run: after enabling, run one Job by hand and read its log for the line `postgres-backup: OK <stamp>`:

```sh
kubectl create job --from=cronjob/platform-postgres-backup platform-postgres-backup-manual
kubectl logs job/platform-postgres-backup-manual
```

  A missing or unbound claim leaves the pod Pending until the Job's deadline, then raises `backup_last_run_failed`;
  a claim the pod's group (gid 999) cannot write fails the run.
- Upgrades: a run holds a shared lock on every table for its whole duration (up to 45 minutes hourly). A
  migration's `ALTER TABLE` queues behind it, every later query on that table queues behind the `ALTER TABLE`, and
  the pre-upgrade migration hook's deadline then fails the upgrade. Before a `helm upgrade` that runs migrations,
  suspend the CronJob (first line), repeat the second line until it lists no pod, upgrade, then resume it (third
  line):

```sh
kubectl patch cronjob platform-postgres-backup -p '{"spec":{"suspend":true}}'
kubectl get pods -l app=platform-postgres-backup --field-selector=status.phase=Running
kubectl patch cronjob platform-postgres-backup -p '{"spec":{"suspend":false}}'
```

- Signal: a failed run, or one that writes no platform dump, fails its Job. With the Prometheus Operator CRD,
  PrometheusRule `platform-postgres-backup` raises `OpsJobFailure` (`service: postgres-backup`, severity critical)
  from kube-state-metrics' CronJob series: `backup_last_run_failed` when the last scheduled run has not
  succeeded within its deadline plus a margin (60 minutes hourly, 210 minutes daily), `backup_success_age` when the
  last success is older than two RPO intervals, and `backup_success_missing` when no success series exists for two
  intervals (the backup never succeeded, or kube-state-metrics is not scraped). In `staging` and `prod-saas` the
  chart's Alertmanager config routes them to `p0-golden-signal-paging`. Dedicated and hybrid-control operators add
  the same route to their own Alertmanager, as for the archive jobs (`docs/operator/audit-archive-jobs.md`, Alerts):

```yaml
- match:
    alertname: OpsJobFailure
    severity: critical
  receiver: <your paging receiver>
  continue: false
```

  Without the Prometheus Operator CRD no rule renders, and a failed run shows only as a failed Job: add the three
  rules to your own Prometheus.
- Scope: it is not a RecoveryManifestV1 backup. It holds no object snapshot and no manifest, so
  `backup_restore.sh restore` does not take it; object payloads rely on bucket versioning (above) and their own
  replication (`docs/runbooks/object-store-replication.md`).

### Restore From A Scheduled Backup

Restore from a one-off pod in the release namespace, never from an operator workstation: built from
`postgres.image`, running as uid and gid 999, mounting the claim read-only, scheduled on the node that holds the
claim (it is ReadWriteOnce), with the CronJob suspended (Upgrades, first line). The pod's connection to the target
comes from `PGHOST`, `PGPORT`, `PGUSER` (the target's administrative login), `PGSSLMODE` (`verify-full`) and
`PGSSLROOTCERT`, and the password from a password file named by `PGPASSFILE`, never from a command line. libpq ignores a password file
with group or world access, and a Secret mount is not mode 0600: the pod copies the file (pgpass format,
`host:port:database:user:password`) from its Secret mount into its `emptyDir` with `install -m 0600`, and `PGPASSFILE` names that copy.
The target is a fresh instance (Preconditions). Copy one complete run directory (`<stamp>`, never a `.partial-`
one) into the pod's writable scratch volume (an `emptyDir`) and run these commands in that copy (the database is
named as in the backed-up DSN; `platform` here). The third and fourth commands leave out every role the target
already has (its administrator, a managed provider's roles); the fifth stops the restore at any line of
`globals.restore.sql` that does not start with a role statement (the Integrity bullet in Custody adds a review step). A copy of a run off the cluster goes only to a host in the
same plane with an encrypted disk, is deleted after the restore and is recorded in the incident.

```sh
sha256sum -c SHA256SUMS
pg_restore --list platform.dump > toc.check && cmp toc.list toc.check
psql -d postgres -AtX -c "SELECT rolname FROM pg_roles" > target.roles
awk 'NR == FNR { have[$0] = 1; next } { name = "" } /^(CREATE|ALTER) ROLE / { name = $3 } /^COMMENT ON ROLE / { name = $4 } /^GRANT / { sub(/ GRANTED BY .*;$/, ";") } { sub(/;$/, "", name); gsub(/"/, "", name) } !(name in have)' target.roles globals.sql > globals.restore.sql
! grep -Ev '^(CREATE ROLE |ALTER ROLE |COMMENT ON ROLE |GRANT |SET |--|\\restrict |\\unrestrict |$)' globals.restore.sql
psql -v ON_ERROR_STOP=1 -d postgres -f globals.restore.sql
createdb platform
pg_restore -d platform --single-transaction --exit-on-error platform.dump
```

A failing command stops the restore: take the previous run and record the longer data-loss window. Globals carry no
passwords, so every role the restore creates with LOGIN needs its password set (list them with
`grep -E '^ALTER ROLE .* LOGIN( |;)' globals.restore.sql`): the application login `tenancy_app` from the
SecretProvider over stdin, as `backup_restore.sh restore` does; the migration login; the archive jobs' login
(`docs/operator/audit-archive-jobs.md`); and `platform_backup` (Custody). Then enter degraded mode
(`backup_restore.sh degrade` on a local drill container; a managed target has no helper yet, Known Gaps) and
continue at Recovery Steps step 5. `TestPostgresBackupJobRestores`
(`internal/shared/testkit/postgres_backup_integration_test.go`, integration tag) runs the chart's rendered backup
script and these eight commands against PostgreSQL 18.6 with every shared migration applied, into a target whose
bootstrap superuser is not `postgres` and which already has a role of the source.

## Preconditions

- An incident ID, the operator role, and the approved topology are recorded; deploys are frozen.
- A manifest whose digest and artifact hashes validate:
  `python3 scripts/dr/validate_manifest.py --schema-doc docs/runbooks/recovery.md --fixture <backup>/manifest.json --artifact-root <backup>`.
- A **fresh** PostgreSQL 18.6 instance (the target database must not exist) and a **fresh, stopped**
  object store. Restore never writes into the damaged source.
- The object-store KMS key and a new `tenancy_app` login password are available from the
  SecretProvider. Neither is ever read from a backup: `pg_dumpall` runs with `--no-role-passwords`.
- Migration plan checked with `scripts/dr/backup_restore.sh migration-plan`: restore never runs
  `cmd/migrate`; the schema comes from the dump and the restored `platform_migration_ledger`
  must equal the manifest's `migration_ledger`. The plan is keyed on migration names, not numbers
  (shared migration numbers are the next free number at merge time, not a fixed
  literal): the `outbox_quarantine` migration may be applied only when both the `tenant_lifecycle`
  and `audit_archive` shared migrations are found on disk by name; otherwise `outbox_quarantine`
  is skipped. On the current tree both prerequisites are matched by name
  (`0006_tenant_lifecycle.up.sql` and `0007_audit_archive.up.sql`), but no `outbox_quarantine`
  migration file exists, so the plan is `absent` and restore proceeds without applying it.

## Recovery Steps

1. Declare the incident, freeze rollout, and start the RTO clock. Record incident ID, operator role, topology, and the chosen manifest path and digest.
2. Choose the newest manifest that validates with `--artifact-root` (step in Preconditions). A manifest that fails validation is never restored; pick the previous one and record the data-loss window.
3. Provision the fresh Postgres 18.6 instance and the stopped object store with credentials from the SecretProvider. For the local drill, `scripts/dr/restore_staging.sh` does this with the pinned `postgres:18.6` image and the source-built MinIO fixture.
4. Run `scripts/dr/backup_restore.sh restore --manifest <backup>/manifest.json --runbook docs/runbooks/recovery.md --pg-container <pg> --pg-database <db> --object-container <store> --app-role-password-file <file>`. It re-validates the manifest and artifact hashes before touching anything, restores roles (without the `postgres` superuser and without passwords), restores the dump with `pg_restore --single-transaction --exit-on-error`, provisions the app-role password over stdin, puts the database into degraded mode (ACL snapshot, then write privileges withdrawn), copies the object snapshot into the stopped store, starts it, and checks the migration ledger.
5. Run every Verification check below against the restored copy while it is still degraded. If any check fails, stop: keep the target degraded, do not promote, and escalate to the database owner.
6. Promote with `scripts/dr/backup_restore.sh promote --pg-container <pg> --pg-database <db>` and run the post-promotion checks (legal hold refuses offboard with an audited denial; new audit rows chain to the restored head; evaluations are admitted again).
7. Point the control API and outbox publisher at the restored instance, stop the RTO clock, and record RTO and the data-loss window (incident time minus `taken_at`) against the approved target for the topology.

## Verification

The drill (`scripts/dr/restore_staging.sh`) automates every check; production restores run the same checks.

- Tenant rows: each tenant's public lifecycle view (id, organization, slug, state, revision, state timestamp) equals the pre-backup view; an offboarded tenant stays offboarded and cannot be resumed.
- Legal hold: the hold, reason, timestamp and placing principal survive restore, and the real `Lifecycle.Offboard` refuses a held tenant with FAILED_PRECONDITION and an audited denial.
- Audit continuity: every tenant hash chain recomputes from the zero hash with both `audit_crypto.audit_hash` and the Go `audit.HashEvent`; the head equals the pre-backup head; the first post-promotion row chains to it.
- Object pointers: every `dataset_versions.manifest_ref` and `dataset_records.payload_ref` resolves through the P0 ObjectStore with a matching SHA-256; cross-tenant reads are indistinguishable 404s.
- Entitlements: rows and `entitlement.Store.State` equal the pre-backup values.
- Restore point: writes made after `taken_at` are absent.
- Degraded mode: control-API writes and new evaluations fail closed until promotion.
- Qualification references: left with the data plane; this build holds none to verify (see Known Gaps).

## Rollback

Restore always targets a fresh instance, so rollback means abandoning the target: leave it
degraded, never promote it, and keep serving from the source if it is still healthy. Keep the
backup artifacts and manifest unchanged for investigation. Do not edit restored audit rows
(they are immutable by trigger), do not relax RLS, and never relabel a failed check or drill
as passing. If a promoted restore must be abandoned, return to degraded mode with
`scripts/dr/backup_restore.sh degrade` before switching traffic back.

## Evidence

Drill results, measured RTO and data-loss window, artifact hashes and check results are
written to the `--evidence` file of `scripts/dr/restore_staging.sh` (commit-bound). Backup artifacts themselves are never committed.

## Known Gaps

- Staging restore and "RPO/RTO met before the first production tenant": `blocked_by` a staging environment and cloud account. The OpenTofu modules exist but have never been applied; only the local Docker drill has run.
- The scheduled logical backup (`platform-postgres-backup`, Scheduled Logical Backup) runs in no environment yet: `blocked_by` the same environment. It must not be enabled where tenant data exists until the data-placement and threat-model entries for its runs and its login are written (the claim and who can read it, the restore copy rule, the retention and erasure lag, restore integrity, and the runs' plaintext at rest).
- The scheduled logical backup's other gaps: its runs stay on the operator's claim with no off-site copy and no object snapshot; its alerts need kube-state-metrics (a heartbeat-row fallback is not built); creating its login with the BYPASSRLS attribute on the managed server is not verified until the first environment; and a managed restore target has no degraded-mode helper (`backup_restore.sh degrade` takes a container).
- Qualification references: left with the data plane; this build stores none, so restore has none to verify.
- The staging drill's dataset object-pointer check (Verification, "Object pointers") and its evaluation-admission step (Degraded Mode, "Evaluations and runs"; Verification, "Degraded mode") still name data-plane tables and evaluations (`internal/shared/tenancy/recovery_hold_test.go`; staging only).
- Tenant export/delete (GDPR erasure honoring legal hold), Postgres PITR drill and object-store replication: not exercised by this drill.
- Identities: SCIM principals live in the shared `principals` table (migration `0016_principals`), which the database backup carries; the drill proves the principal IDs referenced by legal holds and audit rows survive restore.
- Tool Gateway privileged-tool deny in degraded mode is not exercised by the drill.
