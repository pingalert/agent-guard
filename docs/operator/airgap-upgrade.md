# Air-gap install and disconnected upgrade

Checked by
`internal/shared/airgap` `TestDisconnectedUpgradeRunbookPresent`.

## Scope and claim boundary

This runbook covers the air-gap SKU only: a site with no network path to the vendor, to
registries or to the internet. Hybrid is not air-gap: a hybrid data plane keeps a control-plane
channel and is never sold, documented or installed as air-gap. The same chart and binaries
serve every topology; air-gap differs only in `values-airgap.yaml`, in how artifacts arrive
(a signed offline bundle) and in the `airgap-default-deny-egress` NetworkPolicy.

A technical pass of `scripts/e2e/airgap_gate.sh` in a local kind cluster with node egress cut
is development evidence. It does not by itself establish a customer air-gapped installation.

## Prerequisites

Carried to the site on approved media, all from the vendor release:

| Item | Source |
|---|---|
| `airgap-bundle-v<N>.tar` and its sha256 | `scripts/airgap/build_bundle.sh` on the connected build host |
| `license.json` and `license.json.sig` | vendor licensing; the license `digest` is the sha256 of exactly that bundle's `bundle-manifest.json` |
| `bundle.pub` (release key), `license.pub` (licensing key), `pack.pub` (P5 policy-pack key) | delivered once at onboarding, out of band; never inside the bundle they verify |
| Cosign 3.1.3, Helm 4.3.0, kubectl, a Kubernetes 1.35-1.37 cluster | site tooling (`deploy/toolchain.toml`) |

Never carry private keys to the site. The site needs only public keys.

The bundle holds `bundle-manifest.json` (+ `.sig`), `images/` (one OCI archive per
`deploy/images.lock` pin), `sboms/` (Syft 1.52.0 SPDX SBOM per archive), `packs/` (P5 signed
`PolicyBundleV1` packs), `chart/platform.tgz` (includes `values-airgap.yaml`), `contract/`
(the `images.lock` and the toolchain pin file `toolchain.toml` it was built from) and `licenses/third-party.json`.
It never contains MinIO (AGPL, local/CI only). A bundle carries at least one signed P5 policy
pack; a bundle without one is refused.

## 1. Transfer the bundle

1. On the media host, check the tarball sha256 against the value published with the release:
   `sha256sum airgap-bundle-v<N>.tar`.
2. Copy the tarball, `license.json` and `license.json.sig` to the site install host.
3. Extract into a new directory: `mkdir bundle-v<N> && tar -xf airgap-bundle-v<N>.tar -C bundle-v<N>`.
   Never extract over a previous bundle; the previous one is needed for rollback.

## 2. Verify offline

Nothing is loaded or installed until every check passes. Each check is a deny on failure.

```sh
cosign verify-blob --key bundle.pub --signature bundle-v<N>/bundle-manifest.json.sig \
  --insecure-ignore-tlog=true bundle-v<N>/bundle-manifest.json        # Verified OK
cosign verify-blob --key license.pub --signature license.json.sig \
  --insecure-ignore-tlog=true license.json                             # Verified OK
scripts/airgap/kind_offline_install.sh verify --bundle bundle-v<N> --license license.json \
  --license-sig license.json.sig --bundle-key bundle.pub --license-key license.pub --pack-key pack.pub
```

`load`, `install` and `upgrade` take the same verification arguments and re-run this verification
themselves before touching a node or Helm. They then use only private, sha256-checked copies of the
manifest, archives and chart, and never evaluate bundle data in the shell (the version must be an
integer 1..1000000000).

`--insecure-ignore-tlog=true` is required because a disconnected site cannot reach a
transparency log; trust comes from the out-of-band public keys. The verify step checks: the
license SKU is `airgap`, the current time is inside `[not_before, expires_at)` (no grace
period), and the license `digest` equals the sha256 of `bundle-manifest.json`; all timestamps
are whole-second UTC `Z` values compared as instants; every file matches its signed sha256 and is
a regular file with no symlinked path component; every image is pinned in the bundled
`images.lock` and its archive targets exactly that digest; every policy pack verifies with
`cosign verify-blob` against `pack.pub`, is inside its validity window and matches its archive
digest. An expired, unsigned, tampered or foreign license, or a stale or unsigned pack, stops
the procedure. Ask the vendor for a renewed license bound to the same bundle; never edit one.

## 3. Load images

Import every archive into each node's containerd. No registry is contacted:

```sh
ctr -n k8s.io images import --platform linux/<arch> bundle-v<N>/images/<image>.tar
```

Each archive names its image twice (`repo:tag` and `repo@sha256:<pinned digest>`), so pods
that reference the pinned `tag@digest` start with `imagePullPolicy: IfNotPresent` and never
pull. For kind, `kind_offline_install.sh load --name <cluster> --bundle bundle-v<N>` does this
inside the node. For a site mirror registry, push the archives to the mirror with site tooling
instead; the digests do not change. Do not remove the previous version's images yet.

## 4. Upgrade the release

First install (once per site):

```sh
tar -xzf bundle-v<N>/chart/platform.tgz platform/values-airgap.yaml
helm install platform bundle-v<N>/chart/platform.tgz -n <namespace> --create-namespace \
  -f platform/values-airgap.yaml --wait
```

Upgrade from an installed version `<M>` to `<N>` (`<N>` must be greater than `<M>`; an equal or
lower version is refused -- going back is a rollback, below):

```sh
kubectl -n <namespace> get configmap airgap-installed-bundle -o jsonpath='{.data.version}'   # <M>
helm upgrade platform bundle-v<N>/chart/platform.tgz -n <namespace> \
  -f platform/values-airgap.yaml --wait
kubectl -n <namespace> create configmap airgap-installed-bundle --from-literal=version=<N> \
  --from-file=bundle-manifest.json=bundle-v<N>/bundle-manifest.json --dry-run=client -o yaml \
  | kubectl -n <namespace> apply -f -
```

`kind_offline_install.sh install|upgrade` performs the same steps and enforces the version
order. Policy packs from `bundle-v<N>/packs/` are published to the site with the P5 bundle
publisher; the data plane keeps denying privileged execution on a stale or unsigned pack.

## 5. Verify the upgrade

1. `helm -n <namespace> history platform` shows the new revision as `deployed`.
2. `kubectl -n <namespace> get networkpolicy airgap-default-deny-egress` exists.
3. No pod is in `ErrImagePull`/`ImagePullBackOff`: every image came from the bundle.
4. The `airgap-installed-bundle` ConfigMap records version `<N>` and the manifest you verified.
5. Record the result of these checks with the site's change ticket.

## Rollback

Rollback never needs the network and never deletes evidence:

```sh
helm -n <namespace> history platform
helm rollback platform <previous-revision> -n <namespace> --wait
kubectl -n <namespace> create configmap airgap-installed-bundle --from-literal=version=<M> \
  --from-file=bundle-manifest.json=bundle-v<M>/bundle-manifest.json --dry-run=client -o yaml \
  | kubectl -n <namespace> apply -f -
```

The previous version's images are still loaded (step 3 never removes them) and its bundle
directory is still on disk. Remove a replaced image only after the rollback window closes.
Bundle signatures, licenses, policy-pack signatures, audit and gate artifacts are retained.

The `airgap-installed-bundle` ConfigMap is the downgrade guard: `upgrade` refuses any version not
newer than the one it records. Its integrity rests on namespace RBAC: anyone who can edit or delete
it can re-enable installing an older bundle. Restrict `configmaps` update/delete in the release
namespace to the site's platform administrators, and record each install, upgrade and rollback in
the site change log.

## No egress

On `topology: airgap` the chart renders `airgap-default-deny-egress`: every pod in the release
namespace may reach only cluster DNS and pods in the same namespace. Telemetry export, the
outbox sink, ingress, SCIM ingress, in-chart migrations and Temporal are off and
`values.schema.json` keeps them off. The site firewall stays the outer boundary; the
NetworkPolicy is the in-cluster one. To capture egress evidence, run a probe pod in the
release namespace against a service in another namespace and an external address: both must
fail while the same probe from a namespace without the policy reaches the in-cluster service
(`TestEgressDeniedByNetworkPolicy` does this).

DNS is an egress path. The policy allows pods to query cluster DNS, so the site's CoreDNS must not
forward off-site: its `forward` upstream must be a site-local resolver or removed, so that only
cluster and site names resolve. A CoreDNS that forwards to an internet resolver turns the kube-dns
allowance into an exfiltration channel (queries for attacker-chosen names leave the site). Verify
from a pod in the release namespace that an external name (for example `getent hosts example.com`)
does not resolve. The kind development environment enforces this by cutting the node's resolver
path (Docker's embedded resolver on 127.0.0.11) in `kind_offline_install.sh cut-egress`, which
installs the same egress chain under ip6tables so a Docker network with IPv6 enabled does not
bypass the cut.

Policy programming window: a NetworkPolicy is enforced by the CNI, and a CNI may admit a new pod's
first packets before it has programmed that pod into the policy. On kind (kindnet) QA measured
7-730 ms in which a new release-namespace pod reached another namespace before being denied; the
development probes therefore wait 8 s and require three failures. The site must either use a CNI
that enforces policy before a pod starts or rely on the perimeter firewall for that window, and must
validate the settle time for its own CNI before accepting the no-egress evidence.
