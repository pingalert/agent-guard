# Failed Control Migration

<!-- RunbookV1 frontmatter. It is placed after the H1 (not before it) because
     scripts/runbooks/validate.py requires the H1 to be the file's first non-blank line; see the
     module docstring in scripts/runbooks/validate_runbooks.py. -->
---
schema: "RunbookV1"
id: "failed-migration"
title: "Failed Control Migration"
owner: "database owner (on-call platform/backend engineer)"
trigger: "the platform-migrate Helm pre-install/pre-upgrade Job (deploy/helm/platform/templates/migrate-job.yaml) exits nonzero, or /migrate version reports a dirty or unknown per-module ledger row"
preconditions: "the migration Job runs before Helm install/upgrade; a nonzero exit stops the release; only an operator with database-owner or on-call platform authorization runs these steps; break-glass steps require a recorded reason and are audited"
recovery_steps:
  - "freeze rollout and record release revision, image digest, environment, database snapshot ID, module/version/checksum, and sanitized Job result"
  - "inspect Job status and sanitized logs; for lock timeout retry the unchanged hook; for checksum drift or a dirty/unknown ledger row, stop and escalate to the database owner"
  - "read current per-module versions with /migrate version using the short-lived DDL credential; do not force a version"
  - "restore application availability using a compatible binary against the existing expanded schema; apply a reviewed forward repair only after old binaries retire"
  - "only for a new empty local/CI install at version 1, with documented approval, run /migrate down with MIGRATION_DOWN_APPROVED=true and MIGRATION_EMPTY_DB_EVIDENCE=true"
  - "after repair, re-run the pinned migration tests, confirm expected module versions, retain evidence, and request an independent review"
verification: "the pinned unit and integration migration tests pass, /migrate version reports the expected (module, version) pairs with no dirty rows, and the application role is confirmed denied DDL and the BYPASSRLS attribute"
rollback: "0003 down is a no-op; 0002, 0004, 0005, 0006, 0007, 0017, 0018, 0019 and 0022 downs are data-destructive and must not run against populated data; module migrations have no down path and are forward-repaired only; the only permitted down is the empty-database case gated by MIGRATION_DOWN_APPROVED=true and MIGRATION_EMPTY_DB_EVIDENCE=true"
alertname: "P0MigrationJobFailed"
url: "https://github.com/pingalert/agent-guard/blob/main/docs/runbooks/failed-migration.md"
severity: "critical"
---

**Runbook ID:** `failed-migration`
**Owner:** database owner (on-call platform/backend engineer)
**Trigger:** the `platform-migrate` Helm pre-install/pre-upgrade Job (`deploy/helm/platform/templates/migrate-job.yaml`) exits nonzero, or `/migrate version` reports a dirty or unknown per-module ledger row.
**Status:** executable — verified against the local/CI per-module migration runner; see `## Evidence` below.

## Preconditions

The migration Job runs before Helm install/upgrade. A nonzero exit stops the release. It applies migrations in a fixed order — all `shared` control migrations, then `governance` — regardless of pack entitlement. A database whose ledger holds a `dataeval` row was migrated by a build that still carried the data plane: every action refuses it before any DDL with exactly `migration ledger holds dataeval migrations: the data plane left this build; migrate a fresh database` (`internal/shared/migrate/runner.go:104-120`). The fix is a fresh database, never an in-place upgrade. Each module is versioned independently from 1 and recorded in the ledger as `(module, version, checksum)`; expand/contract ordering is enforced within each module's manifest. Do not force the version, delete the install-scoped `platform_migration_ledger`, run raw SQL from a shell, disable RLS, or start binaries requiring an unapplied schema. Only an operator with database-owner or on-call platform authorization runs the steps below; break-glass steps require a recorded reason and are audited.

## Recovery Steps

1. Freeze rollout and record release revision, image digest, environment, database snapshot ID, module/version/checksum, duration and sanitized Job result. Job logs deliberately omit SQL values, credentials and tenant IDs. Retrieve secrets only through the approved secret provider; never paste connection strings into tickets or shell history.
2. Inspect the Job status and sanitized logs (`kubectl describe job platform-migrate`, `kubectl logs job/platform-migrate` in the release namespace). For lock timeout, verify the other migration Job completed, then retry the unchanged hook. For checksum drift, unknown/dirty ledger version, or unexpected migration failure, stop and escalate to the database owner. Compare the released embedded SQL SHA-256 against the canonical SQL for the failing module (`migrations/0001` through `0007` for `shared`, `migrations/modules/<module>/NNNN_<name>.up.sql` for a module) and the ledger row for that module/version; do not `force` a version. A ledger row for an unknown module or version, a version gap, a dirty row, or a checksum mismatch in any module stops every module.
3. Read the current per-module versions with the same short-lived DDL credential using `/migrate version` (one `module=<module> version=<n>` line per module); its credential is mounted from a secret file, not an argument or log. Determine whether the attempted migration committed by inspecting the version/ledger and actual schema under change control. Each migration executes atomically with its ledger insert, and a failure stops all later migrations (including later modules); retry `up` only against the unchanged digest after confirming the version and failed transaction were rolled back.
4. Restore application availability using a compatible binary against the existing expanded schema. Apply a reviewed forward repair for a failed contract change only after all old binaries retire. Audit events are retained; 0003 down is a no-op, while 0002, 0004, 0005, 0006, 0007, 0017, 0018, 0019 and 0022 downs can delete or invalidate tenant data. Do not roll those back. Do not relax tenant RLS or pack-off 404 behavior.
5. Only for a new **empty** local/CI installation at version 1, obtain documented approval and verify zero rows in both `organizations` and `tenants`, confirm no module (`governance`) has an applied version, then run `/migrate down` with `MIGRATION_ENVIRONMENT=local` (or `ci`), `MIGRATION_DOWN_APPROVED=true`, and `MIGRATION_EMPTY_DB_EVIDENCE=true`. The runner rechecks empty tables under the migration lock and refuses all later versions and any applied module migration; module migrations have no down path and are forward-repaired. Production/staging/dedicated/hybrid/air-gap down is prohibited; restore a tested snapshot or forward-repair with an approved retention and change plan.
6. After repair, re-run the pinned unit and Postgres 18.6 integration migration tests, confirm `module=shared version=24` (the last entry of `migrations/shared/manifest.yaml`; `migrations/0007_audit_archive` added the additive `audit_archive_segments`, `agent_trail_events` and `audit_trail_exports` tables and the `audit_archive` schema/functions, `0017_agent_trail_run_link` the run, version and action ids of the agent trail, `0018_policy_decisions` the `policy_decisions` decision log and `0019_policy_decision_taint` its `taint_labels` column, `0020_role_change_approver` the `change-approver` and `security-lead` roles and `0021_kill_record_agent` the `agent_id` owner of an `agent_version` kill and `0022_model_spend_ledger` the model gateway's spend ledger (`model_spend_ledger`, `model_spend_balances`) and `0024_audit_archive_role` the `audit_archive_app` role of the scheduled archive jobs) plus the expected module versions and application-role DDL/BYPASSRLS denial, retain the sanitized evidence (see `## Evidence`), and request an independent review. A local test or Job configuration does not prove chart conformance.

## Verification

Step 6 above is the verification step: the pinned unit and integration migration tests pass, `/migrate version` reports the expected `(module, version)` pairs with no dirty rows, and the application role is confirmed denied DDL and the BYPASSRLS attribute. Do not consider the incident closed until that re-run is green and reviewed.

## Rollback

`shared` migration 0003's down is a no-op; 0002, 0004, 0005, 0006, 0007, 0017, 0018, 0019 and 0022 downs can delete or invalidate tenant data and must not be run against populated data (step 4). `0006`'s down additionally drops the `legal_hold`, `legal_hold_reason`, `legal_hold_at`, `legal_hold_actor_id`, `state_changed_at` and `lifecycle_revision` columns and the `tenants_lifecycle_guard` trigger — a held legal hold and lifecycle state are lost with it, same destructive class as 0002/0004/0005. `0007`'s down drops the `audit_archive_segments`, `agent_trail_events` and `audit_trail_exports` tables and the `audit_archive` schema/functions — archive segment history, the agent trail index and the SIEM export idempotency ledger are lost with it (the underlying P0 `audit_events` table and its hash chain from migration 0003 are untouched), same destructive class as 0002/0004/0005/0006. `0017`'s down drops the `agent_run_id`, `agent_version_id` and `action_id` columns of `agent_trail_events` and the `agent_trail_events_run` index — a run's audit rows can no longer be found by run id (the run timeline loses its tool and model events). `0018`'s down drops the `policy_decisions` table (the policy decision log) and its `audit_archive.validate_policy_decision()` function — the deciding stage, every reason, the risk score and band, and the delegation, approval and kill of past gateway decisions are lost, and the run timeline shows no risk score on tool events; the audit rows, their hash chain and the trail links are kept. `0019`'s down drops the `taint_labels` column of `policy_decisions`. These are the same destructive class. The decision log is written in the transaction of every tool call's audit row, so a fault in `policy_decisions` (or a down applied to it under a binary that still writes it) makes the Tool Gateway answer 503 for every call of the tenant: repair forward and keep the table; do not drop it to restore service. Module migrations have no down path and are forward-repaired only (step 3). The only permitted `down` is the empty-database case in step 5, gated by `MIGRATION_DOWN_APPROVED=true` and `MIGRATION_EMPTY_DB_EVIDENCE=true` after documented approval; production, staging, dedicated, hybrid, and air-gapped environments never run `down` — restore a tested snapshot or forward-repair instead. A rollback never relaxes tenant RLS or pack-off 404 behavior.

## Evidence

Keep the sanitized results of step 6 (the migration tests under `internal/shared/migrate/` and the `/migrate version` output) and the toolchain versions with the incident record.
