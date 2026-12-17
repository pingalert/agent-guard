# Changelog

Every release is a tag in this repository (`v0.1.0-beta.N`) with the same notes under GitHub Releases. The Python SDK and the npm packages have their own version numbers, given where they change.

## 0.1.0-beta.10 (2026-12-17)

### Documentation

- **Getting the code.** The beta guide now says how to get the code: clone this public repository and check out the latest beta tag.
- **Where to report.** The beta guide names the issue tracker for bugs and questions, and GitHub private vulnerability reporting for security problems.
- **Every release has notes.** This changelog now has a section for each beta tag, and each tag has a GitHub Release with the same notes.

## 0.1.0-beta.9 (2026-12-15)

### Documentation

- **README status.** The Status section and the banner at the top of the README say the beta is tested on a staging environment and that there is no hosted service yet.

## 0.1.0-beta.8 (2026-12-15)

### Changed

- **A release workflow for the SDKs.** The repository has a workflow that publishes the Python SDK and the npm packages through trusted publishing, with no stored registry token, so each package it publishes records the workflow and commit that built it. The SDK versions are now 0.1.0b2 (Python) and 0.1.0-beta.2 (npm).

## 0.1.0-beta.7 (2026-12-15)

### Documentation

- **Where the beta was tested.** The README and the beta guide say the beta is tested on a staging environment, not a hosted service, and has not run at production scale.

## 0.1.0-beta.6 (2026-12-14)

### Fixed

- **The local demo runs the deprovision cascade.** Removing a person through SCIM now also revokes the delegations they granted, expires their pending approvals and suspends the agents they sponsor, as it does in a full installation.
- **Peer calls can be created and revoked in the demo console.** The console dropped permissions whose names contain a digit, so the peer-call actions were disabled for every role.

## 0.1.0-beta.5 (2026-12-14)

### Fixed

- **Continuous integration installs Node.js.** The repository's CI workflow installs the pinned Node.js along with Go. No product change.

## 0.1.0-beta.4 (2026-12-14)

### Fixed

- **A fresh clone starts without guessing.** The README lists every tool the quickstart needs, including Go 1.27.5, and `scripts/provision_toolchain.sh --only go` installs just Go, checksum-verified. The local stack and the demo script name that command when Go is missing, instead of failing with a bare "file not found".
- **The demo story builds MinIO first.** The README says to build the MinIO fixture once with `python3 scripts/local_compose.py build-minio` before `deploy/local/demo/up.sh`. The error for a missing fixture points to step 1 of the beta guide.
- **The beta guide's setup steps were run end to end** from a fresh clone, and the guide says when.

## 0.1.0-beta.3 (2026-12-13)

### Added

- **Demo flows, one per persona.** `ui/demos/` walks through the demo UI as each seeded person (platform admin, security lead, operator, agent owner, change approver, auditor) and across tenants, with screenshots, and shows what each role is refused.
- **The UI is marked as a demo UI.** The README and `ui/README.md` say the web UI is for demos and that the control API and the SDKs are the product surface.

### Fixed

- **Product name in the UI.** The sign-in page and the navigation show "PingAlert / Agent Guard".
- **Decided change requests show their current state.** After an approval, the change-request panel shows the refreshed row once the page has it, so a later execution state is no longer hidden by the approval's answer.

## 0.1.0-beta.2 (2026-12-13)

### Added

- **The SDKs are packaged for PyPI and npm.** The Python SDK is `pingalert-agent-guard` 0.1.0b1, with the `agent_guard_attach` client and the `agent_guard` middleware. The npm packages are `@pingalert/agent-guard-attach` and `@pingalert/agent-guard` 0.1.0-beta.1, built to JavaScript with type definitions, for Node.js 20 or later. Each package carries its README and the Apache License 2.0.

## 0.1.0-beta.1 (2026-12-13)

The first beta of PingAlert Agent Guard, a self-hosted control plane for governing AI agents. It runs as an open-source core with an enterprise edition switched on by a licence key, it can discover agents in AWS and Google Cloud registries, and it stops, audits and separates duties much more strictly than before. It is a local evaluation build: read the [beta guide](docs/beta/BETA.md) first.

### Open source and enterprise, one binary

- **Two editions.** Without a licence the installation runs the open-source core (Apache License 2.0). A signed licence key, checked offline at start, turns the enterprise features on.
- **Ask which edition you run.** `GET /v1/edition` reports the edition and licence status, and the UI shows a badge and an Edition page.
- **Clear refusals.** An enterprise route without a licence answers 403 `enterprise_licence_required` and names the feature it needed.

### See every agent, not only the ones you registered

- **AWS and Google agent-registry connectors (enterprise).** Read-only connectors list the agents in an AWS or a Google Cloud registry. They appear in the inventory as discovered, observe-only agents.
- **Safe by design.** A connector keeps only the name of its credential, never the secret. It makes only list calls and follows no redirects.
- **Try it without a cloud account.** The local stack replays recorded, fictitious registry feeds.

### Kill switches that stop the work

- **Dependants stop too.** A call that passes through a killed agent is denied with `killed_upstream`, and a version kill stops calls whose version is not proven.
- **Checked first.** The tool gateway checks kills straight after authentication, before approval.

### Nobody leaves work behind, nobody approves their own change

- **Deprovision cascade.** When SCIM removes a person, their sessions end, their delegations are revoked and their pending approvals expire. Agents they sponsored are suspended, then killed after a grace period.
- **Separation of duties.** `change-approver` is the only checker of maker-checker changes, `auditor` is read-only, and `rbac.matrix.v2` splits agent management into 19 actions across 8 roles.

### Tainted data stays tainted

- **Run taint.** The tool gateway keeps its own record of what a run has touched. Callers can raise it, never lower it, and a run that loses it is denied with `run_taint_lost`.
- **Gateways that read it.** The model gateway refuses secret or personal data on a public model, and the context firewall scans retrieved text for prompt injection.

### Governance only

- **The data plane has moved out.** Datasets, review and evaluation now live in a separate project. Control API and the worker refuse any data-plane setting.

### Turning it on

| What | How |
|---|---|
| Enterprise edition | Point `PLATFORM_LICENCE_FILE` at a signed licence file. On the local stack, `init-env` mints a development licence for you. |
| AWS and Google connectors | Needs the enterprise licence. Create a connector of kind `aws_agent_registry` or `google_agent_registry`. On the local stack, recorded mode is already on. |

### Upgrading from an earlier build

- **Reset the local database once.** A comment in one database migration changed, so the migration step refuses a database created by an earlier build (any build before this beta) and the local stack does not start. Recreating the database deletes its data. Run `make down`, then `docker volume rm <project>_postgres_data`, where `<project>` is what `python3 scripts/local_compose.py project-name` prints, then `make up`. Load the demo data again (`make seed-dev`) if you used it. An installation outside the local stack needs a fresh database the same way.
- **Air-gap bundles carry the toolchain pin file.** A bundle now holds `contract/toolchain.toml` in place of the version contract document, and this release verifies only that layout. Build bundles again with this release; one built by an earlier release is refused at verification.
- **Editions and roles.** Without a licence the installation runs the open-source edition, and enterprise routes answer 403 `enterprise_licence_required`. Remove any data-plane setting from your configuration, and grant `change-approver` to the people who approve changes.
