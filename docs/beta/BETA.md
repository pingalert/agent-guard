# PingAlert Agent Guard beta

PingAlert Agent Guard is a self-hostable control plane for governing AI agents: who an agent is, what it may call, what it may
see, who approves risky actions, how to stop it, and a tamper-evident record of all of it.

This page says what the beta is, who it is for, how to run it, and, plainly, what it does not do yet. Read
"Known limits" before you plan anything around it. What is new in this beta is in
[RELEASE-NOTES-beta.md](RELEASE-NOTES-beta.md).

## What the beta is

- **A local evaluation build.** You run the whole control plane on one machine with Docker Compose, sign in to a demo
  UI, and walk through a seeded demo tenant. The beta is tested on a staging environment.
- **Not a hosted service and not a production release.** There is no hosted service yet, and nothing here has run
  at production scale.
- **Governance and control only.** Datasets, review and evaluation live in a separate data-plane project. This
  repository holds the control plane and agrees a written contract with it
  (data-plane contracts).

## Who it is for

- Security, platform and AI-engineering teams who want to evaluate an agent governance control plane hands-on,
  and give feedback before anything is promised for production.
- People comfortable with Docker, Go and a terminal. The beta has no installer.

It is not for running real workloads, holding real secrets or putting in front of real customers.

## Getting the code

The repository is public on GitHub. Clone it and work from the latest beta tag:

```bash
git clone https://github.com/pingalert/agent-guard.git
cd agent-guard
git checkout "$(git describe --tags --abbrev=0)"    # the latest v0.1.0-beta.N tag
```

Each tag is listed, with its notes, under [Releases](https://github.com/pingalert/agent-guard/releases) and in
[`CHANGELOG.md`](../../CHANGELOG.md).

## Two editions, one binary

One binary runs two editions. The open-source edition (Apache License 2.0, `LICENSE`) runs when no licence is
supplied. The enterprise edition is switched on by a signed licence key that is checked offline at start; the
enterprise licence text (`ee/LICENSE`) is a draft that needs legal review. Which feature is in which edition, with each
feature's routes and settings, is on one page: [Editions](../product/editions.md). This guide does not repeat it.

### How to tell which edition you run

1. **The badge.** The demo UI shows `Edition` in the side rail: OSS, Enterprise, Enterprise (grace) or
   Enterprise (development). It links to the Edition page (`/operator/edition`), which lists the licence state and
   the enterprise features.
2. **The API.** Any signed-in principal can read the edition. These are the local demo identity headers:

   ```bash
   curl -s http://127.0.0.1:18080/v1/edition \
     -H 'X-Ent-Local-Tenant: 018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d' \
     -H 'X-Ent-Local-Principal: 018f6b2a-7c3e-7a11-9b4d-9e0f1a2b3c4e' \
     -H 'X-Ent-Local-Role: admin'
   ```

   The body has `edition`, `status` (`oss`, `invalid`, `not_yet_valid`, `active`, `grace` or `expired`), `trust`
   (`production` or `development`), the licence fields and one flag per feature. A licence that cannot be read or
   verified runs the open-source edition with status `invalid` and a reason, and the control plane still starts.
3. **A refusal.** An enterprise route on an open-source install answers 403 with `reason_code`
   `enterprise_licence_required` and `details: ["feature:<id>"]`. (A cross-vendor connector create is the one
   exception: without a licence the kind is simply not registered, so that create answers 400.)

### About the licence key in this beta

- **No production licence has been issued yet.** Every build trusts the production signing key, but there is no tool to
  issue licences yet. Enterprise runs on the local stack only, with a development licence that `init-env` mints for you
  (365 days, every feature on, shown as `trust: development`).
- A development licence is honoured only when `CONTROL_API_ENVIRONMENT` is `local` or `ci`. On any other install,
  including Helm installs, you run the open-source edition. The development licence works only in development builds (the local stack, built with the Go tag `devlicence`);
  release images never accept it, and a binary built by hand with plain `go build` is a release build.
- An expired licence keeps its features for a 14-day grace period (status `grace`), then they turn off. The licence
  is read once, at start; fix the file and restart.

## Quickstart: the local stack

### Before you start

- Docker with a running daemon, and Docker Compose 5.5.1 (`docker-compose` on PATH).
- `git`, `curl`, `jq`, `shasum` and Python 3. The toolchain step below installs the pinned Go for you; the pins are in
  [toolchain pins](../../deploy/toolchain.toml). Supported hosts for that step: macOS on Apple silicon, and Linux on
  x86_64 or arm64.
- A clone of the repository (see "Getting the code").

All commands run from the repository root. Run the stack only through `scripts/local_compose.py`; it generates every
credential and refuses unsafe files.

### Step 1: build the MinIO fixture from source

The local stack stores audit archives in a MinIO container. MinIO is AGPLv3, so this repository does not carry it:
you build it yourself, on your machine, from the official upstream source at a pinned tag and commit. The archive is
never committed or distributed.

```bash
export VERSION_CHECK_HOME="$HOME/agent-guard-toolchain"    # a directory that does not exist yet
bash scripts/provision_toolchain.sh --only go              # downloads and checksum-verifies Go 1.27.5
export PATH="$VERSION_CHECK_HOME/go/bin:$PATH"
python3 scripts/local_compose.py build-minio               # builds the archive from the pinned upstream source
```

`build-minio` runs `scripts/build_minio_fixture.sh` with the source, tag and platforms pinned in
`deploy/fixtures/minio/source.lock`. The builder fetches only `https://github.com/minio/minio.git`, checks the tag and
commit against those pins, builds both platforms twice, and refuses to continue if the result differs from the lock.
The archive lands in `deploy/local/generated/minio/oci-layout.tar`, which is git-ignored, and the next step loads it.
`python3 scripts/local_compose.py build-minio --plan` prints the build command without running it. The build needs
the network, and the first run takes several minutes. Drop `--only go` to install every pinned tool. If
`provision_toolchain.sh` says the directory exists, pick another one: it never reuses an extraction directory.
These steps were last run end to end from a fresh clone on 2026-12-13.

### Step 2: start the stack with the development licence (Enterprise edition, the default)

```bash
python3 scripts/local_compose.py init-env      # .env (generated credentials), the key files and the development licence
python3 scripts/local_compose.py load-minio    # loads the MinIO image from the archive built in step 1
COMPOSE_PROFILES=demo python3 scripts/local_compose.py up
COMPOSE_PROFILES=demo ./scripts/seed_dev.sh    # the demo tenant, then the demo bucket
```

`init-env` writes two files next to `.env`, `.env.licence.json` and `.env.licence-public.pem`, and control-api mounts
them. To renew the licence, delete both and run `init-env` again.

For the full demo story (seeded agents, approvals, kills, the demo agent), use the one-command script instead of the
manual start:

```bash
deploy/local/demo/up.sh                # start; seeds the story the first time
deploy/local/demo/up.sh --status       # URLs, users and login buttons
```

Then open http://localhost:3000/login and sign in with one of the demo buttons (use an admin to manage connectors).
The badge in the side rail should read **Enterprise (development)**. The local demo page,
[Local demo](../operator/local-demo.md), lists every service and port.

Stop the stack with `COMPOSE_PROFILES=demo python3 scripts/local_compose.py down` (this keeps the database volume;
`up.sh --down` does the same).

### Running the open-source edition instead

The edition is decided by one setting: `PLATFORM_LICENCE_FILE`. Unset or empty, control-api runs the open-source
edition and no feature is enabled; set to a file it cannot verify, it runs the open-source edition with status
`invalid` and still starts. The local Compose file sets it (with `PLATFORM_LICENCE_DEV_PUBLIC_KEY_FILE`) on the
`control-api` service, which is why the local stack is Enterprise (development) by default. To see the open-source
edition, make that setting empty or remove it from `control-api`'s environment in `deploy/local/docker-compose.yml`
and start the stack again. This is an edit to a checked-in file, not a supported switch, and it has not been run for
this page. Check the result as in "How to tell which edition you run": the badge reads **OSS** and `GET /v1/edition`
answers `"edition":"oss"`. If the Compose tests in `scripts/` pin that environment, expect them to notice the edit.

## Cross-vendor agent inventory

The inventory shows agents your organisation registered in other vendors' agent registries next to your own.
Everything found this way is **observe-only**: a discovered agent is recorded with its origin, cannot execute through
this control plane, and can never qualify. The connectors only read. Full detail:
[Shadow inventory](../operator/shadow-inventory.md).

This is an enterprise feature (`inventory.cross_vendor`).

### Where to find it in the UI

- **Connectors** (`/agents/connectors`): list, create, enable or disable, delete and "Sync now". Creating
  and changing connectors needs the tenant `admin` role; `admin`, `operator` and `agent-owner` can read. A tenant
  holds at most 50 live connectors.
- **Inventory** (`/agents/inventory`): each agent shows where it came from. Use the Source filter
  (All, AWS, Google, Other connectors, Registry) to narrow the list. The agent list API
  (`GET /v1/agents`) also shows `connector_kind` and, for a vendor registry, the agent's `region` and `account`.

### AWS Agent Registry, recorded mode (the demo)

Recorded mode replays a set of agent pages stored inside the build, through the same paging and validation code as a
real pull. No credential is read, no request is signed, and no network call is made. The data is fictitious: three
registries and five agents, one of which is quarantined because its text looks like a credential.

The local stack turns this on for you (`CONTROL_API_SHADOW_VENDOR_FEEDS=recorded`). control-api refuses it unless it
is explicitly in a local environment.

1. Sign in as a tenant admin and open the Connectors page.
2. Create a connector: kind AWS Agent Registry, region `us-east-1`, a credential name of your choice (for example
   `aws-demo`; it is a reference, and recorded mode does not read it), enabled.
3. Choose **Sync now**. Expect four agents recorded and one quarantined.
4. Follow the link to the inventory, filtered to AWS.

The same through the API (writes need an `Idempotency-Key`):

```bash
H='-H X-Ent-Local-Tenant:018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d -H X-Ent-Local-Principal:018f6b2a-7c3e-7a11-9b4d-9e0f1a2b3c4e -H X-Ent-Local-Role:admin'
curl -s -X POST http://127.0.0.1:18080/v1/shadow/connector-configs $H \
  -H 'Idempotency-Key: aws-demo-1' -H 'Content-Type: application/json' \
  -d '{"kind":"aws_agent_registry","name":"AWS demo","enabled":true,
       "config":{"endpoint":"https://agent-registry-control.us-east-1.api.aws","region":"us-east-1"},
       "auth_ref":"aws-demo"}'
# then, with the id from the answer:
curl -s -X POST http://127.0.0.1:18080/v1/shadow/connectors/<id>/sync $H -H 'Idempotency-Key: aws-demo-sync-1'
```

The endpoint is not free text: it must be exactly `https://agent-registry-control.<region>.api.aws`.

### AWS Agent Registry, live mode

Live mode reads a real registry. It has never been run against a real AWS account (see "Known limits"), and in this
beta it can only be tried on the local stack, because that is the only place the enterprise edition runs. What it
needs:

- **Egress allow-list.** List the region's host, for example
  `CONTROL_API_SHADOW_EGRESS_ALLOWED_HOSTS=agent-registry-control.us-east-1.api.aws:443`.
- **Credentials by reference only.** A connector never holds a credential; it holds `auth_ref`, a lowercase name. The
  credential is a file in a mounted secret directory (`CONTROL_API_SHADOW_AUTH_DIR`), named `<tenant id>.<auth_ref>`,
  read at each pull and never stored, logged or returned. It is one JSON object, at most 8 KiB:

  ```json
  {"access_key_id": "<AKIA... or ASIA...>", "secret_access_key": "<secret>", "session_token": "<required for ASIA keys>"}
  ```

- **Least privilege.** Grant the key only the two read calls the connector makes:

  ```json
  {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
    "Action": ["agent-registry:ListRegistries", "agent-registry:ListRegistryRecords"], "Resource": "*"}]}
  ```

- **Live feeds.** `CONTROL_API_SHADOW_VENDOR_FEEDS` is `live` when unset; remove the `recorded` value the local
  Compose file sets.

The local Compose file mounts no credential directory and allows only the demo host, so mounting a secret directory
and changing the allow-list means editing `deploy/local/docker-compose.yml` yourself; that edit is not scripted and
has not been run. Never put a real credential on a shared or networked machine. A sync answers 412 "connector
authentication required" when the credential is missing or malformed, or when AWS answers 401 or 403.

A pull is bounded: at most 100 pages, 50 registries and 1000 agents per connector (a larger estate fails the pull;
split registries over connectors) and 1 MiB per page. A page that does not parse fails the whole pull and records
nothing.

### Google Agent Registry

The connector reads the Agent Registry v1 agent list for one Google Cloud project and location, observe-only like the
AWS one. It authenticates with a service-account JSON key, up to 16 KiB, handed over by `auth_ref` exactly as above: it
signs an RS256 assertion, exchanges it for a read-only token that is held in memory only, and never follows redirects. The service
account needs only `agentregistry.agents.list`. Recorded mode on the local stack covers project `acme-demo`, location
`us-central1`, with no credential and no network. Live mode also needs `agentregistry.googleapis.com:443` and
`oauth2.googleapis.com:443` on the egress allow-list. In the agent list, `region` is the location and `account` is the
project. Like AWS, it has never been run against a real account.

## Known limits

Stated plainly. If something here matters to you, assume it is worse than it sounds.

1. **Tested on staging, not hosted.** The beta is tested on a staging environment. Nothing has run in a hosted
   service or at production scale. Restore drills, alert paging and image admission are not proven yet.
2. **No production licence has been issued.** The enterprise edition is local-only, on a development licence. Every
   non-local install runs the open-source edition. The enterprise licence text (`ee/LICENSE`) is a draft and has not
   had legal review; do not rely on it. The open-source tree does not yet build on its own: some enterprise code still
   lives outside `ee/` and is listed in `ee/PATHS`.
3. **Vendor connectors are not verified against live accounts.** The AWS connector has never made a request to AWS:
   that AWS accepts its requests, and that its request-signing name is right, are not proven. It is tested only against
   local fakes and the recorded pages, and the Google connector the same way. A wrong signing name would show as a 403
   on every request even with a valid key; if you see that, tell us.
4. **Scheduled discovery needs an image you supply.** The scheduled sync job exists, but the chart's CronJob runs an
   image you provide (see [Shadow inventory](../operator/shadow-inventory.md)). On-demand "Sync now" works.
5. **Hybrid data planes execute nothing.** You can register and inspect data planes, but the control plane's hybrid
   worker runs no work yet, and a data plane would deny every call about 35 seconds after losing the control plane.
6. **Setting up the local stack is not turnkey.** You build MinIO yourself (step 1), which needs the network and
   several minutes. A later release replaces MinIO with a permissively licensed object store, so this step is
   expected to go away.
7. **The model gateway in the demo is a mock.** The demo does not call a real model.
8. **Partial or missing in the product.** This list can lag the code, so an item may already be built. Among the open
   items: break-glass grants have no effect once
   approved; there is no usage, quota or spend page; no GDPR export or erasure; one spend limit applies install-wide; no
   SLA document; rotation and revocation of customer-managed (bring-your-own) keys is not built; the audit archive keeps
   no external anchor of its chain head and its segment manifests are unsigned.
9. **Off-by-default switches.** Checking tool results against their approved output schema, signed event delivery,
   the identity-signal receiver, the scheduled archive and backup jobs, replay protection on the gateway
   (`TOOLGW_REPLAY_GUARD`) and fleet-wide status are all off until you set them. A pinned MCP tool definition is held for
   a person's approval before anyone can use it. SIEM sinks are tested only against local fakes.
10. **Tests.** The UI suites are type-check and unit tests; browser end-to-end specs are not part of the release set,
    and some are expected to fail.

## Reporting issues

- Bugs: open an issue at https://github.com/pingalert/agent-guard/issues.
- Security problems: do not open a public issue. Report them privately at
  https://github.com/pingalert/agent-guard/security/advisories/new (GitHub private vulnerability reporting).
- Questions and feedback: open an issue at the same address.

Please include: the edition badge text and `GET /v1/edition` output (it carries no key material), the command you ran,
the Compose service logs around the failure (`python3 scripts/local_compose.py ps` for status), and your OS and Docker
version. Remove credentials and the contents of `deploy/local/.env*` from anything you share.
