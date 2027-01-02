# PingAlert Agent Guard

PingAlert Agent Guard is a self-hosted control plane for governing AI agents: who an agent is, what it may call, what it may see, who approves
risky actions, how to stop it, and a tamper-evident record of all of it.

**Status: beta, tested on a staging environment.** Start with the [beta guide](docs/beta/BETA.md).

## What it does

- **Governance plane.** Agent identity, tool, model and context gateways, risk scoring, human approvals and a kill switch.
- **Trust fabric.** Always on: identity, tenancy, entitlements, policy (OPA), audit and events.
- **Web console.** Set up the installation, manage agents, decide approvals and changes, and read the audit trail in the
  browser. Each person sees what their role allows.
- **Two editions.** An open-source core, and an enterprise edition switched on by a signed licence key. See [Editions](docs/product/editions.md).
- **Governance only.** Datasets, review and evaluation live in a separate project.

## Quickstart

You need `git`, a running Docker daemon, Docker Compose 5.5.1 (`docker-compose` on PATH), `curl`, Python 3 and Go 1.27.5.
If Go 1.27.5 is not on your PATH, this installs it (checksum-verified, a few minutes, needs the network):

```bash
export VERSION_CHECK_HOME="$HOME/agent-guard-toolchain"    # a directory that does not exist yet
bash scripts/provision_toolchain.sh --only go
export PATH="$VERSION_CHECK_HOME/go/bin:$PATH"
```

Then, from the repository root:

```bash
make up          # builds and starts the stack; writes a gitignored deploy/local/.env with random local credentials
make seed-dev    # one local organization, tenant and admin
make smoke-local # endpoint and login-fixture checks
make down        # stops the stack and keeps its database volume
```

For the full demo story (seeded agents, approvals, kills), first build the MinIO fixture once with
`python3 scripts/local_compose.py build-minio` (several minutes, needs the network; step 1 of the [beta guide](docs/beta/BETA.md)
explains why), then run `deploy/local/demo/up.sh`, then `deploy/local/demo/up.sh --status` for the URLs and users.

### The console and the demo UI

**The console** is the product's web interface. The local stack serves it at http://localhost:3001. Sign-in returns to one
address only, so name the console's address before you start the stack:

```bash
export DEMO_PUBLIC_URL=http://localhost:3001
deploy/local/demo/up.sh
```

Then open http://localhost:3001 and pick a person on the sign-in page, for example **Avery Stone**, an admin. So far the
console has been tried on the local stack only, not on a deployed installation.

**The demo UI** at http://localhost:3000 is for demos: it shows the governance features, one seeded person at a time. It is
not for production. Without the setting above, sign-in returns to the demo UI. See [ui/README.md](ui/README.md) and the
[demo flows, one per persona](ui/demos/README.md).

The audit archive uses a MinIO image that you build yourself from upstream source, because it is not distributed with
this repository. The [beta guide](docs/beta/BETA.md) has every step, including that build, and says what to expect.
[Local demo](docs/operator/local-demo.md) lists the services and ports.

## Editions and licence

Without a licence the installation runs the open-source edition. Enterprise features need a signed licence key
(`PLATFORM_LICENCE_FILE`); on the local stack, `init-env` mints a development licence. `GET /v1/edition` tells you which
edition is running. Details: [Editions](docs/product/editions.md).

## Repository layout

| Path | What it is |
|---|---|
| [`cmd/`](cmd/) | The Go services: control API, worker and the other binaries |
| [`console/`](console/) | The web console |
| [`ui/`](ui/README.md) | The demo web UI and its [persona demo flows](ui/demos/README.md) |
| [`ee/`](ee/README.md) | Enterprise-edition code, under the enterprise licence |
| [`deploy/`](deploy/) | Local Compose files and image pins |
| [`docs/`](docs/) | Beta, product, operator, runbook and playbook guides |
| [`scripts/`](scripts/) | Local stack, test and release tooling |

## Documentation

- [Beta guide](docs/beta/BETA.md) and [release notes](docs/beta/RELEASE-NOTES-beta.md)
- [Changelog](CHANGELOG.md)
- [Operator guides](docs/operator/), [runbooks](docs/runbooks/) and [playbooks](docs/playbooks/)
- [Toolchain pins](deploy/toolchain.toml)

## Licence

This product is licensed under the Apache License, Version 2.0 (see LICENSE), except the ee/ directory and every
path listed in ee/PATHS, which are licensed under the PingAlert Agent Guard Enterprise Licence (see ee/LICENSE).
Enterprise features run only with a valid licence key; see docs/product/editions.md.

`ee/LICENSE` is a draft that requires legal review before use. It is not an offer of a licence until reviewed.

## Status

This is a beta, tested on a staging environment. There is no hosted service yet.
