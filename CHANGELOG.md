# Changelog

Every release is a tag in this repository (`v0.1.0-beta.N`) with the same notes under GitHub Releases. The Python SDK and the npm packages have their own version numbers, given where they change.

## 0.1.0-beta.11 (2027-01-02)

### Before you upgrade

- **Prepare sign-in first.** If people sign in through OpenID Connect, allow the `profile` and `email` scopes for the application at your identity provider. Unless your `topology` is `local` or `ci`, do two more things. Set `idp.bootstrapAdminGroup`, the group whose members are always admins, and take that group out of your role map if it is there. If your installation already has a tenant, set `tenant.id` to that tenant's ID. [Steps 1 to 3](docs/operator/identity-provider.md#9-upgrading) say how. Outside `local` and `ci`, an installation now serves one tenant: people of any other tenant can no longer sign in, so do not upgrade an installation that serves several.
- **Your role map is copied once.** Until now the control API took roles from the Secret `control-api-role-map`. The new version copies it into the database at its first start; after that, a change to the Secret changes nobody's role. Bring it up to date before the upgrade, with a group for `change-approver`. Afterwards change roles in the console, under **Set up > Groups and roles**. While setup is open, a member of the bootstrap admin group saves the mapping alone; it needs one group for `admin` besides the bootstrap admin group, and one for `change-approver`. Once setup is finished, a change approver must approve each change, which needs [the Temporal worker](docs/operator/worker-governance-workflows.md#turn-the-temporal-worker-on).
- **Upgrade in this order.** If you provision people through SCIM, pause your identity provider's sync first. Then migrate the database: with `migrations.enabled=true` and `migrations.image` set to the new release, the chart does it at the start of the upgrade; otherwise, which is the default, run `/migrate up` of the new release yourself, and check that `/migrate version` prints `module=shared version=36` and `module=governance version=56`, or higher. With a large audit trail, migrate at a quiet time: while an index on it is built, tool calls can be answered `503`. Then upgrade with `console.enabled=false` and your own values file, not `--reuse-values`: this upgrades the control API together with the Tool Gateway and the Temporal worker, where you run them. The console is new in the Helm chart and on by default, so it comes last: when every control API replica runs the new version, resume the sync, set `console.image` to the digest of the image you built ([no images are published](docs/operator/identity-provider.md#build-the-images)) and `console.enabled=true`, and upgrade again. An older control API ignores the console's check for an existing context access list, so adding a list could replace one that is already there. [Upgrading](docs/operator/identity-provider.md#9-upgrading) has the steps, the order for services that you roll out one by one, and the order for a rollback.
- **Do not skip the migration.** Without it the new control API still starts and reports ready, but nobody can sign in. With SCIM on, every deactivation is answered `503`, and so are the open sessions of people who have no entry in your directory.
- **Keep Valkey's data during the upgrade.** Until a person has signed in to the new version, only Valkey holds their ID. If it is lost, they get a new ID and could then approve a request they made themselves. If you cannot keep the data, approve or reject every open request first.
- **Check your session settings.** `session.idleTTL` and `session.absoluteTTL` had no effect before; now they do. Each must be between `1m` and `24h`, and the first not longer than the second. Otherwise the control API does not start.
- **People who were deactivated and came back need a directory entry.** With SCIM on, somebody whom your identity provider deactivated, and who works with you again without an active entry in your directory, can now be refused. Provision them again; they then sign in once more.
- **Pause changes to trusted issuers during the upgrade.** Do not request or approve one until the control API and the Temporal worker have both finished rolling out.
- **Check that your approvers are in your directory.** If an agent's sponsor comes from the directory, the approvers of its high-consequence calls must be listed there too, with an external ID or user name that matches their sign-in.
- **Look for a misplaced context access list.** Earlier versions accepted a malformed source ID and stored the list under `00000000-0000-7000-8000-000000000000`, where it protects no source. After the upgrade, read that ID once in each organisation. If it has a list, create the list again under the source's own ID. The misplaced list cannot be deleted.
- **Turning event delivery on sends the backlog.** If you turn webhook delivery on, every event of a subscribed type since each active subscription was created goes out, and an audit stream sends every audit event since then. Tell the receivers first, or delete the subscriptions and create them again just before.

### Security

- **A sponsor can no longer approve their own agent's high-consequence call.** Such a call needs two approvers, and neither may be the agent's sponsor. A tool version that nobody has declared counts as high-consequence. A sponsor chosen from your directory was not recognised after signing in, so their approval counted. The console, the API and the Tool Gateway now recognise and refuse them. An approver your directory does not list is refused as well when the sponsor comes from the directory.
- **What this means for a team of two approvers.** If one of them sponsors the agent, only the other can approve its high-consequence calls, also while the Tool Gateway's two-approver rule is off, which is the default. With the rule off, that person approves through the API, because the console asks for two people. With the rule on, add an approver or choose a sponsor who does not approve. In either case you can also have the tool version declared not high-consequence, through a change request in the API that a change approver approves. Calls approved before the upgrade that have not run yet may have to be requested again. The [SCIM provisioning runbook](docs/runbooks/scim-provisioning.md), under "Sponsors and approvals", has the details and a check for earlier approvals.
- **Deactivating someone in your identity provider takes effect, or reports an error.** Earlier versions could accept a SCIM update and leave the person with access. A change of a person's status, user name or external ID is now applied or refused with an error, and a request that could not be completed is answered `503`, so that your provider can send it again. A new external ID or user name signs the person out where only the old one matched.
- **A deactivation reaches every sign-in that is provably the person's.** It ends their sessions. It also revokes the delegations they granted, cancels their calls that wait for approval or are approved and have not run, and suspends the agents they sponsor, with a signed record. Everything except ending the sessions is done by the Temporal worker, which must run the [two deprovision workflows](docs/operator/worker-governance-workflows.md#deprovision-cascade); they are not on by default. Without them, what the person granted, requested or sponsors stays in force until you end it by hand; the query of [section 8 of the SCIM provisioning runbook](docs/runbooks/scim-provisioning.md#8-find-what-people-who-left-still-hold) lists it. A sign-in is provably theirs when the ID your identity provider signs them in with is the external ID in their directory entry. Somebody who came back under a new directory entry and signed in to this version before the worker got to them keeps what they hold if that is true of the new entry; otherwise the worker ends it, and it has to be granted again. So do not switch the workflows on in the same upgrade. If people who were deactivated work with you again, or a deactivation covered a colleague by mistake, follow [section 9 of the runbook](docs/runbooks/scim-provisioning.md#9-keep-what-a-colleague-holds-before-the-workflows-run) before you switch the workflows on: it shows what the worker would end and how to keep it. With Microsoft Entra ID, this is for everybody who came back. Records you already have verify as before; one with several sign-ins, or with some left alone, lists them in [additional fields](docs/operator/worker-governance-workflows.md#the-evidence-key).
- **What a deactivation leaves to you.** A sign-in that matches only by user name, or that belongs to an earlier external ID, may be somebody else's. What was granted, requested or sponsored under it stays in force, and a session can go on; the signed record of the two workflows names it, and the chart's alert rules, where you have them, raise an alert. [Section 7 of the SCIM provisioning runbook](docs/runbooks/scim-provisioning.md#7-finish-a-deactivation-that-left-sign-ins-to-you) shows how to list and finish these; without the two workflows, end by hand what such a sign-in holds. With Microsoft Entra ID, do this after each deactivation.
- **If you provision people through SCIM, check once for people who kept access.** The upgrade does not end access that an earlier version left in place. After it, for each tenant, follow [section 6 of the SCIM provisioning runbook](docs/runbooks/scim-provisioning.md#6-after-the-upgrade-find-users-who-kept-access), which also finds people who were deactivated while the sync was paused. Then run the query of [section 7](docs/runbooks/scim-provisioning.md#7-finish-a-deactivation-that-left-sign-ins-to-you) for sign-ins that earlier deactivations left. It can only show people who have signed in to the new version, so also run the query of [section 8](docs/runbooks/scim-provisioning.md#8-find-what-people-who-left-still-hold). It lists what is still held under an ID that nobody has signed in with since the upgrade, or that a deactivation has not finished with. Colleagues who have not signed in yet are in it too, so run both again after a week, and end what belongs to people who have left.
- **One ID per person.** Earlier versions could give a person a second ID, for example after Valkey lost its data, and they could then approve their own request. From their first sign-in to this version, a person keeps one ID for as long as your identity provider signs them in with the same `sub`. A new issuer address, or an account created again there with a new `sub`, gives a new ID: [approve or reject open requests before either](docs/runbooks/scim-provisioning.md#before-you-change-the-issuer-or-when-valkey-loses-its-data).
- **The web apps run on Next.js 16.5.3.** Eight security advisories published in December 2026 affect the version that earlier releases of the demo UI used. We found none of them reachable in the demo UI or the console.
- **Other web pages can no longer get past the demo UI's check for cross-site requests through its image service.** While you ran the demo UI without sign-in (`deploy/local/demo/up.sh --ui-as`), a page open in the same browser could send requests without a body to the API as an admin of the demo, past the check for cross-site requests. The demo UI on port 3000 and the one in the Helm chart ask for sign-in, and the API refused such requests there. Both web apps now turn off the Next.js image service that made this possible.

### Added

- **A web console.** Set up an installation, manage agents and tools, decide approvals and change requests, use the kill switch, write policies and read the audit trail in the browser. It is a new service in the Helm chart, on by default, and takes the demo UI's place at your public address; most of its areas need agent governance, which is off in the chart until you [turn it on](docs/operator/tool-gateway.md#turn-agent-governance-on). On the local stack it opens at http://localhost:3001, and the [beta guide](docs/beta/BETA.md#step-3-sign-in-to-the-console) says how to sign in. The entries below describe its parts.
- **First-run setup in the console.** A new installation is set up from the web console: a checklist confirms sign-in, connects user provisioning, maps groups to roles and finishes setup. Admins then manage people, groups and roles (each role change approved by a second person), agent-owner bindings and the licence view, and everyone has a My account page with their sessions and Sign out everywhere.
- **Policy drafts in the console.** Admins, operators and agent owners write a policy as JSON settings and test cases, starting from a template, the version in force, an earlier version or a written description, and test it on the server, replaying a recorded agent run if they choose. Admins and operators propose a tested draft, or roll back to an earlier version, and either files a change request for someone else to approve. A save that clashes with someone else's keeps your text, settings the template does not accept are listed by where they are, and auditors and change approvers can read every draft and version.
- **Agents in the console.** Operators and admins see each agent with its versions, sponsor, trust score, taint-lost runs, active kills and recent runs, and discovered agents on a read-only tab of their own. Admins can give a suspended agent a new sponsor.
- **Operating agents in the console.** Operators decide held calls, with a second approver first when a call is high-consequence, follow each run on a timeline with its run tree, use the kill switch to stop an agent, a version, a tool, a purpose or the whole organisation and re-enable it afterwards, and review or revoke the calls agents make to each other. Agent owners see their own requests, and auditors see runs only. On a Helm installation, a call that was approved cannot run yet ([known limit 10](docs/beta/BETA.md#known-limits)).
- **Policy advisor and risk proposals in the console.** Admins, operators and agent owners see the policy advisor's suggestions with their evidence, run it on demand, and add a suggestion to the policy draft or dismiss it with a reason; auditors can read them. Anyone who manages agents can propose a new trust score for an agent or blast radius for a tool version, shown beside its current value, and a second person approves or rejects it; agent owners can reject trust score changes for the agents they sponsor or are bound to.
- **Audit menu in the console.** The Audit menu adds Verdict keys, shows Policy decisions and Verdict keys to operators and agent owners as well as to auditors, and lists Compliance report only when the licence includes signed compliance evidence. A page the licence does not cover says which feature it needs, with a link to Edition and licence for admins.
- **Govern menu in the console.** The Govern menu adds Sponsor policy and Context access, shows Policies to auditors and change approvers as well as to admins, operators and agent owners, and lists Risk proposals, Delegations and Marketplace for everyone who manages agents. The change-request card on Home counts only the requests you can still approve: not your own, not ones you have already approved while another approver is needed, and for security leads only break-glass requests.
- **Change requests of every kind in the console.** Change approvers open every kind of change request and see what it would change, field by field, filter the list by kind, and see how many approvals each request has and how many it needs. A role-mapping change shows the mapping it replaces beside the proposal. An approval on a request that needs two approvers is recorded and says so, and security leads approve break-glass grants beyond the renewal cap. Operators can also propose re-enabling an acknowledged kill, which happens once a change approver approves it.
- **Policy decisions in the console.** Auditors, operators and agent owners list policy decisions by time window, outcome, stage, capability, reason, agent or run, see the counts per outcome and the most frequent reasons for the whole window, and page through a window without it moving. The Home card of recent denials counts every denial of the last 24 hours on the agents you sponsor, one line per agent, and each line opens that agent's denials.
- **Compliance report and verdict keys in the console.** Auditors build the signed compliance report for any window of up to 92 days, see its decision, approval, kill switch and audit chain summary, download it as JSON or CSV, and check a downloaded report by uploading it, which shows whether its contents and signature still hold. Verdict keys shows the public key that signs policy decisions and compliance reports, with the other keys in the keyring and which of them are retired.
- **Context access, marketplace and sponsor policy in the console.** Admins, operators and agent owners choose who may retrieve from each context source, for which purposes, up to which classification and what happens to a chunk that looks like a prompt injection, and are told when someone else changed the list first. They register models and tools as public or private destinations, approve a waiting marketplace listing with its signature, and clone an approved listing into a new agent. Admins set how long an agent whose sponsor has left waits for a new sponsor before it is stopped.
- **Why a policy decision was made, in the console.** Auditors, operators and agent owners can open one policy decision to see its stage, every reason, the risk score, the history and injection evidence the policy saw and any failed chain check, with links to its agent, run, approval, kill and audit event for those who may open them. They can check its signature, which reads as verified only when it is valid, and replay it against the policy that made it, a published version or a draft to see whether the outcome would be the same. Replay changes nothing and never shows a steer's arguments.
- **Audit trail in the console.** Auditors and admins search the audit trail by time window, action, outcome, resource, person and request, page through it without the window moving, and open one agent's evidence trail with each event's hash check, its redacted payload and the archive segments that hold it. People show as a kind and a pseudonymous ID, never a name.
- **Delegations in the console.** Admins and operators grant an agent some of their own authority (which tools, in which environments, for up to 366 days) and revoke it; agent owners revoke grants on the agents they sponsor or are bound to. Whoever granted a delegation can let its agent call another agent with one of its tools, for up to 24 hours. A Break-glass grants tab lists active, waiting and ended grants, and operators request one for an agent or an agent version for 1 hour to 7 days, for a change approver to approve. An approved break-glass grant is recorded, but it does not change what the agent may do yet.
- **Govern and Audit tried end to end on the local demo.** Browser checks on the seeded demo now walk through re-enabling a kill and approving break-glass access with two people, drafting, testing, publishing and rolling back a policy, a trust score change, a delegation and a peer call made from it, context access lists, the marketplace and the sponsor grace period. For auditors, they cover searching the audit trail, explaining, verifying and replaying a denied policy decision, and checking an exported compliance report, including one that was changed after export.
- **Tools in the console.** Admins, operators and agent owners register tools, add versions with their arguments, risk and environments, check a set of arguments against a version, and delete a tool. Admins and operators request approval of a version's class and of what a call does with data; a change approver decides, and until then the gateway treats the version as high risk, or refuses every call if the version pins an MCP definition.
- **MCP servers and pinned definitions in the console.** Admins, operators and agent owners register MCP servers and see what your operator must store for each. A tool version can pin the definition its server gives, and says so when the server's definition has changed and the gateway refuses it.
- **Event subscriptions in the console.** Admins send the events of their organisation to an https address or stream the audit trail to it, see each delivery with the newest first, show only the failed ones, and replay from any of them. A stopped stream can be resumed or rewound. Auditors read all of it and change nothing.
- **Audit exports in the console.** Where the licence covers them and your operator has turned them on, admins export up to 30 days of audit events to Splunk and follow the progress.
- **Agent discovery from other systems.** Admins add a connector to an HTTP inventory or, with the matching licence, to the AWS or Google agent registry, turn it on or off and delete it. Admins, operators and agent owners sync it and see how many agents it found.
- **Trusted issuers in the console.** Admins let agents call tools with tokens from your own identity provider: they add, change or remove an issuer and choose which token subject is which agent. Each change waits for a change approver, and one based on values that have since changed is refused.
- **Data planes in the console.** Where the licence covers them, admins register and retire the data planes your organisation runs in its own cluster, and see when each last reported and which policy bundle and kill snapshot it holds, by digest.
- **Secrets stay out of the console.** Forms ask for the name of a stored secret, never its value, and a value that looks like a secret is cleared before anything is sent.
- **Optional connections in the setup checklist.** The checklist links to Connectors and Event subscriptions, and setup can be finished without them.
- **Approvers see what a change replaces.** A request about a tool, its data handling or a trusted issuer shows what is in force beside what is proposed, field by field. A pinned MCP definition is shown in full, with a warning when it reads like instructions to an agent. If the facts cannot be read, the request can only be rejected.
- **Names beside IDs.** Change requests and context access lists name the agents and people they are about, as far as your directory knows them, and auditors see who a person is on the People page. The names of people come from your identity provider through SCIM. A change request also names who asked and who decided, if they sign in with OpenID Connect and their external ID is the ID they sign in with; otherwise it shows their ID. Earlier versions stored the user name as the name, so after the upgrade [remove those and run a full sync](docs/runbooks/scim-provisioning.md#after-the-upgrade-remove-stored-logins-then-sync).
- **Set up tried end to end on the local demo.** Browser checks on the seeded demo walk through a tool from registration to approval, a pinned definition, an event subscription and a replay, a connector, a trusted issuer changed by two admins, and a data plane.

### Fixed

- **Tidier setup screens in the console.** Stacked panels have space between them, People and Groups read as tabs, the inactivity warning is a notice with room below it, wide tables and the role order line up, sign-in names show only where they are visible, a setup checklist drops an old "cannot be finished" message once its steps change, and the side menu marks Change requests and Agent-owner bindings for everyone who can open them.
- **Change requests show only where they work.** The side menu lists Change requests only when both packs they need are on, the page says they are turned off instead of "Not found", and a new SCIM token's panel no longer touches the token list below it.
- **Active kills on Home count past 200.** The Home card reads engaged and acknowledged kills from the server and says "200+" when there are more, and long values in detail panels wrap instead of running off the panel.
- **Tidier Operate screens in the console.** Panels, tables, empty states, the Refresh button and tab rows keep space between them and above action buttons, and a discovered agent's missing connector, region or account reads "None". A held call whose co-approval is already in offers Approve instead of Co-approve, decided held calls and revoked peer calls no longer show a waiting time or an expiry, the Home card of active kills names the agent where it can and says Engaged or Acknowledged as the kill switch does, and a peer call's page has a heading and a link back to the list.
- **Console confirmations stay on screen.** Saving a policy draft, proposing or reopening it, adding a policy advisor suggestion to a draft or dismissing it, and saving a context access list now keep their confirmation visible after the page updates.
- **Re-enabling a kill shows its progress.** After you propose it, the confirmation stays on the page, and the page says that the request is waiting for approval and links to it.
- **Adding a context access list never replaces one.** If the source already has a list, the console says so, keeps what you typed and links to the list.
- **Typing survives a refresh.** The forms for context access lists, tools, connectors and trusted issuers keep your input when the page refreshes and tell you if someone else changed the values meanwhile.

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
