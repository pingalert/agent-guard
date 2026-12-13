# Object-Store Replication

This runbook adds object-store replication on top of the recovery baseline
(`docs/runbooks/recovery.md`, `scripts/dr/backup_restore.sh`). It does not replace or
rewrite that baseline: backups, restores, degraded mode and promotion stay there.

## What Replication Does

`ObjectStoreReplicator.Replicate(ctx, tenant_id)` (`internal/shared/storage/object/replicate.go`)
mirrors one tenant prefix `tenants/<tenant_id>/` from the primary store to a replica store
through the `ObjectStore` interface (plus the additive `ListTenant`/`Delete` methods). It:

1. lists the source prefix and copies every object that is missing or different on the replica;
2. prunes replica objects that no longer exist at the source, so GDPR erasures propagate;
3. re-reads the replica and computes its digest; if it differs from the source digest the pass
   fails with `ErrReplicaDigestMismatch` and writes no manifest;
4. writes `ReplicaManifest{src,dst,digest,rpo_s,...}` to `tenants/<tenant_id>/_replication/manifest.json`
   on the replica. `rpo_s` is the measured window between the source listing and verified completion.

Only idempotent operations are retried, three attempts at most. Other tenants are never read or
written, and objects at or over the 8 MiB read limit fail closed instead of being truncated.
Disabled replication (`objectStoreReplication.enabled: false`, the default) is a no-op.

No third-party replicator (mc, rclone, cloud CLIs) is used or pinned.

## Preconditions

- Advanced DR is entitled for the tenant and `objectStoreReplication.enabled` is set by the
  configuration owner. The fragment `deploy/helm/platform/values-fragments/object-store-replication.yaml`
  is not composed yet because the closed `values.schema.json` does not accept the key.
- The replica credentials come from SecretProvider (`object-store-replica-credentials`) and are
  never placed in values, logs, manifests or evidence.
- The replica endpoint is https (plain http only for loopback or allowlisted local/CI service names).

## Procedure

1. Confirm the tenant is not mid-restore. Restores follow [recovery.md](recovery.md) first.
2. Run a replication pass for the tenant (scheduled job, `objectStoreReplication.schedule`).
3. Fetch `tenants/<tenant_id>/_replication/manifest.json` from the replica and verify it:
   `scripts/dr/object_store_replicate.sh verify --manifest manifest.json --max-rpo-s 3600`
   (use the topology RPO from [recovery.md](recovery.md); a staging environment allows 86400).
4. A verify failure (digest mismatch, rpo over target, disabled pass, malformed manifest) is an
   incident: do not promote the replica; re-run the pass and page if it fails again.

## Verification (Local Drill)

`scripts/dr/object_store_replicate.sh drill --mode local --result <file> [--objects N]` runs
`TestObjectStoreReplicaMatchesSourceDigest` between two independent source-built MinIO fixtures
and verifies the manifest it produced. `--mode staging` exits 3: a staging replication is blocked and is never simulated.

## Erasure And Legal Hold

GDPR erasure and tenant export of data-plane payloads (the published-gold legal hold and the
tenant-gold export route) left with the data plane. This build deletes no tenant object at
the source, so a replication pass prunes nothing from the replica. Never delete replica objects by
hand.

The tenant legal hold still blocks offboarding.

## Rollback

Set `objectStoreReplication.enabled: false`. The replica keeps what it has; nothing at the
source is deleted by disabling replication. Re-enabling performs a full verified pass.
