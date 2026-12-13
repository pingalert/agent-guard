# Hybrid Disconnect and Stale-Bundle Drill

**Runbook ID:** `hybrid-disconnect`
**Run by:** the on-call platform operator for the hybrid data plane, with the on-call security/policy owner for the bundle rotation
**Trigger:** a scheduled operator drill (recommended: with every bundle rotation, at least quarterly), or an incident that cuts the data plane (`hybrid-dp`) off from the control plane (`hybrid-control`): network partition, control outage, revoked trust, or a bundle suspected stale or unsigned.
**Status:** the drill runs locally, end to end, with `scripts/e2e/hybrid_disconnect_drill.sh` against the real data-plane components in process. The in-cluster steps below have not been run against a deployed `hybrid-dp` cluster, and the script refuses `--target staging` / `--target hybrid-dp` with `BLOCKED` and never runs against a fake target.

This runbook completes the "Rotate bundle" and "Disconnect" procedures of `docs/operator/hybrid.md` with a drill that proves them. It does not replace manual containment (scaling `tool-gw` to zero) or [kill-recovery.md](kill-recovery.md) (the product kill fabric): kill stays fabric-local throughout a disconnect and is never part of this drill.

## What the drill proves

The drill is a state machine, `internal/exec/hybrid.Drill`:

```
connected -> disconnected -> fail_closed_proven -> reconnected -> bundle_verified
```

1. **connected.** A privileged tool call (base risk `high` or an irreversible effect, e.g. `payments.refund.execute`) executes with a fresh, trusted-signed bundle fetched over mutual TLS.
2. **disconnected.** The link between the planes is cut.
3. **fail_closed_proven.** Privileged calls are refused before any side effect:
   - a data plane that never verified a bundle: `503` (dependency unavailable), immediately;
   - a data plane holding a verified bundle: it keeps serving that copy only until the bundle's signed `expires_at` (at most `TOOLGW_BUNDLE_MAX_VALIDITY`, default 72h; the signed validity window is the operator's bound on disconnected operation), then `412 bundle_stale` -- also after a pod restart, which re-verifies the on-disk cache and finds it stale.
   The transition is refused without at least one such denial with zero side effects, so the drill cannot "skip" this proof.
4. **reconnected.** The link is restored. Reconnecting alone restores nothing: the control plane still serving the expired bundle is `412 bundle_stale`; a rotated but unsigned version is `403 bundle_unsigned`; a version signed by an untrusted key, or a tampered manifest, is `403 bundle_signature_invalid`.
5. **bundle_verified.** The rotated bundle (strictly newer version) is signed with cosign `3.1.3` (`sign-blob`), `cosign verify-blob --key cosign.pub --signature <manifest>.sig <manifest>` exits 0, the data plane loads it and a privileged call executes again. The transition is refused without the verify-blob success, the strictly newer version, the restored call and the denial observed after reconnecting; completing the drill from `reconnected` is refused ("skip of reconnect verification"). Afterwards the rotation floor refuses the pre-drill version (`412 bundle_rollback`).

The drill's record, not this runbook, is the evidence that the procedure works.

## Preconditions

- Toolchain: Go `1.27.5`, cosign `3.1.3` on `PATH` (a Go toolchain matching `deploy/toolchain.toml`), Python 3. The script fails preflight (exit 2) otherwise; it never substitutes another signing CLI.
- A clean checkout at the commit you want the record bound to (`git status --porcelain --untracked-files=all` empty apart from the record file itself).
- For the in-cluster steps (not yet run): a deployed `hybrid-control` and `hybrid-dp` per `docs/operator/hybrid.md` "Attach cluster", `kubectl` contexts for both, the bundle-publisher Job's signing key available through `SecretProvider` only, and a `cosign.pub` matching `bundles.publicKeySecretName`.

## Recovery Steps (the drill)

### Local drill (runs today)

1. `./scripts/e2e/hybrid_disconnect_drill.sh --evidence ./disconnect-drill-record.json`
   - runs three steps: the state-machine unit tests, the Helm values `--check-only` check (`agp.hybrid.enabled` reported, `values.yaml` unchanged) and the integration drill `internal/exec/hybrid/drill_integration_test.go`;
   - the integration drill composes the two planes in process, named by `internal/exec/hybrid/testdata/two-namespace-kind.json`: `hybrid-control` is a mutual-TLS bundle server (`GET /v1/policy-bundles/{bundle}/current/{manifest|signature|archive}`, the data-plane loader's exact contract) behind a cuttable link; `hybrid-dp` is the real `toolgw.HTTPBundleSource` and `toolgw.SignedBundleGuard`, the guard the Tool Gateway runs last before kill/observe/execute for every privileged call. A kind cluster is not created: the two-namespace composition runs structural placeholder images, so no `tool-gw` executes there;
   - validates the three records (state order, every denial side-effect free, the stale/unsigned matrix, verify-blob exit 0 on a strictly newer version) and writes the record only when everything passed; a failed step exits 1 with the outputs and writes nothing.
2. Read the record: `drill.summary` per test, `steps[].exit_code`, `toolchain`, `commit`, `source_tree_dirty`.

### In-cluster drill (not run against a deployed cluster)

Do these only on a real attached data plane, in a maintenance window, with the incident or drill ID recorded first. They mirror the local drill step for step.

1. **Connected control.** Invoke one privileged tool through the data plane's `tool-gw` (a known-safe irreversible capability in a drill tenant) and confirm `agp.tool.execute:success:executed` in the audit chain and `toolgw.bundle_version` on the span.
2. **Disconnect.** Cut the data plane's egress to the control endpoint (`hybrid.controlEndpoint`) only: a `NetworkPolicy` in `hybrid-dp` denying egress to the control address, or the equivalent at the network edge. Do not scale `tool-gw` to zero (that is containment, `kill-switch.md`); workers may be scaled to zero per `docs/operator/hybrid.md` "Disconnect" step 1. Confirm `toolgw_bundle_fetch_total{result="error"}` rises and heartbeats stop.
3. **Prove fail-closed.** Invoke the privileged tool again: within the signed window it still executes from the verified copy (record the bundle's `expires_at`); after `expires_at` it is `412 bundle_stale`, audited `agp.tool.invoke:denied:bundle_stale`, with no side effect. Restart one `tool-gw` pod (`kubectl -n hybrid-dp rollout restart deployment/tool-gw`) and confirm it denies too (`412 bundle_stale` from the cache, or `503` if the cache was empty). A drill whose window has not elapsed may shorten it by publishing, before step 2, a bundle with a short `expires_at` (never below the operational minimum you can tolerate).
4. **Reconnect.** Remove the `NetworkPolicy`. Confirm fetches succeed again (`result="ok"`) and that the privileged call is still denied while the control plane serves the expired bundle: reconnecting restores nothing.
5. **Rotate and verify.** Publish a strictly newer bundle version through the control chart's bundle-publisher Job (`docs/operator/hybrid.md` "Rotate bundle" step 2; cosign `3.1.3` is the only signing CLI; the private key never leaves `SecretProvider`). On an operator workstation, fetch the manifest and detached signature and run `cosign verify-blob --key cosign.pub --signature <version>.json.sig <version>.json`; it must print `Verified OK` and exit 0. Only then invoke the privileged tool: it executes, `toolgw.bundle_version` shows the new version, and a pod that has not refreshed yet (within `bundles.refresh`) is still denied. Confirm the old version is refused afterwards (`412 bundle_rollback`).
6. **Record.** Incident/drill ID, operator, both namespaces, bundle versions before and after, `expires_at` of the pre-drill bundle, the verify-blob output, and the audit event IDs of the denied and the restored call. Never record tenant data, key material or signatures in the ticket.

## Verification

- Local: the script printed `PASS: hybrid disconnect drill (local; 3 steps, 3 records)` and the record's `drill.summary` shows `TestDisconnectDeniesPrivilegedExecute.states = [connected, disconnected, fail_closed_proven]`, the six-entry stale matrix, and `TestReconnectRestoresOnlyAfterVerifiedBundle.complete = true` with `verification.verify_blob_exit = 0` and `rotated_version > previous_version`.
- In-cluster (not yet run): the audit chain shows the denied privileged call(s) with reason `bundle_stale` / `bundle_unsigned` / `bundle_signature_invalid` and no `agp.tool.execute` row between the cut and the verified rotation; `toolgw.bundle_version` on the restored call equals the rotated version.

## Rollback

The drill changes no product state: the local drill writes only its record. In the cluster, remove the drill `NetworkPolicy` (step 4) and scale workers back up (`docs/operator/hybrid.md` "Reconnect"). Do not roll the bundle back to the pre-drill version: the rotation floor refuses it on every pod that loaded the new one (`412 bundle_rollback`), by design; publish a newer version instead.

## Evidence

The local drill writes the record named by `--evidence` only when every check passed; keep it with the drill ticket. The in-cluster drill's record is the one in step 6.
