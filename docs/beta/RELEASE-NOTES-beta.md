# Release notes: beta

This beta is about three things: seeing agents across vendors, knowing which edition you run, and tightening the
tool, model and identity paths agents go through. It is a local evaluation build: no staging or hosted environment
exists, and everything below was checked in development only. See the [beta guide](BETA.md) for what it does not do yet.

## One product, two editions

- **Open source by default, enterprise with a key.** One binary runs the open-source core under the Apache License,
  Version 2.0. A signed licence key, checked offline at start, turns the enterprise features on. A key that is
  missing, unreadable or wrongly signed never stops the control plane from starting: it runs the open-source
  edition and says why.
- **Ask the installation which edition it is.** `GET /v1/edition` reports the edition, the licence status
  (`oss`, `active`, `grace`, `expired`, `not_yet_valid` or `invalid`), whether the licence is a development or
  production one, and the on or off state of each of ten enterprise features.
- **See it in the UI.** A badge in the side rail shows OSS, Enterprise, Enterprise (grace) or Enterprise
  (development), and links to a new Edition page that lists the licence and each feature. Where a feature needs
  a licence, the UI says so instead of failing.
- **Clear refusals.** An enterprise route on an unlicensed install answers 403 with `enterprise_licence_required` and
  the feature it needed.
- **Grace, not a cliff.** An expired licence keeps its features for 14 days.
- **Try enterprise locally.** The local setup mints a development licence and mounts it, so the demo runs with
  every feature on. It is honoured only in an explicitly local environment. There is no production licence key yet,
  so the enterprise edition runs on the local stack only for now.
- **Licence texts.** The repository now carries the Apache-2.0 licence and a notice. The enterprise licence text is a
  draft that still needs legal review.

## See every agent, not only the ones you registered

- **AWS Agent Registry connector (enterprise).** A read-only connector lists the registries of an AWS region and the
  agents in them. Each shows up in the agent inventory as a discovered, observe-only agent that can never execute or
  qualify. The connector can only make the two list calls it needs, signs its requests itself, and follows no redirects.
- **Credentials by reference.** A connector stores only the name of a credential held in a mounted secret. The value is
  read at each pull and never stored, logged or returned.
- **Recorded feeds for the demo.** On the local stack the connector replays a set of recorded, fictitious registry
  pages with no credential and no network, so the demo shows agents appearing. Live feeds are the default everywhere else.
- **Source badges and filters.** The inventory labels each agent with where it was found and filters by All, AWS,
  Google, other connectors or your own registry. The agent list also shows the connector kind and, for a vendor
  registry, the agent's region and account, and each pull records when the agent was last seen.
- **A connectors page.** List, create (with a form per kind), enable, disable, delete and sync now, with the result of
  each sync summarised and linked to the inventory.
- **A tenant registry of connectors, and scheduled discovery.** Connectors live in the tenant's own registry
  (up to 50 per tenant) with audit rows and events for every change. A scheduled job can sync every tenant's enabled
  connectors. Syncing on demand works now; the scheduled job runs an image you supply.
- **Google Agent Registry connector.** A read-only connector for one Google Cloud project and location, with recorded pages for the local demo; the same observe-only rules apply.

## Safer tool calls and tool servers

- **MCP in, MCP out.** The tool gateway now speaks the Model Context Protocol on `POST /v1/tool-gateway/mcp`
  (list and call tools), and can call upstream MCP servers as tool executors. Every call goes through the same checks as
  any other tool call.
- **Tool definitions are pinned and held.** An upstream tool's definition is pinned when registered. Every pinned
  version is held until a change approver who is not its author approves it, injection scores for descriptions are
  kept and shown, and a call to a version that is still held is refused.
- **Check what tools return.** Results of upstream MCP tools and webhook tools can be validated against the output
  schema that was approved for them. This is off until an operator turns it on.
- **Tool output labels.** Each tool version declares what its output is (classification), whether it reads private
  data, ingests untrusted content or reaches outside. These are set only through an approved change request, are scored
  for injection, flagged output is datamarked, the label is joined into the run's taint at the gateway, and an unset
  version is treated as the worst case.
  The "egress after a sensitive read" policy lists can now be generated from them instead of kept by hand.
- **Short-lived credentials for tools.** Instead of a placeholder, the gateway can exchange a token for each live call
  (OAuth 2.0 token exchange) or lease a secret from Vault for the call and revoke it afterwards. Both are tested
  against local fakes only.
- **Guardrails you can plug in.** A common guardrail interface with a deadline and a fail mode per tenant and kind
  (closed by default: no usable score means no call), the classifier recorded on the decision, and two adapters: a
  generic HTTP contract (a Llama Prompt Guard sidecar fits) and Azure Prompt Shields. Tested against recorded fixtures.
- **Decisions show how instructions arrived.** Each decision row records whether the call carried declared segments,
  an instruction blob or no instruction text, so you can see which calls the injection checks could act on.
- **Replay and possession checks.** The gateway can accept each long-lived token only once and can accept DPoP-bound
  tokens; both are off until the operator sets `TOOLGW_REPLAY_GUARD`, and the chart does not pass it yet. A token bound
  to a key is never accepted as a plain bearer token. An agent identity can name one version of its agent, which
  the gateway then treats as proven.
- **Fewer denied calls by mistake.** A pair of agent and delegate with many old, expired or revoked grants no longer
  hides a valid grant: live grants are read first.

## Stopping things, and who can stop what

- **A kill reaches approvals.** A killed agent can no longer file approval requests; engaging a kill cancels its pending
  approvals, peer calls and runs; and an approval whose call a kill covers does not resume.
- **See where a kill is enforced.** A kill's read now reports each enforcement point (tool gateway, model gateway,
  context firewall, agent calls, run start, runtime, approvals) and when it last read kills.
- **Suspending a tenant works.** A suspended, offboarding or offboarded tenant's tool calls, model calls and new runs
  are refused through the same path as a kill.
- **Identity-provider signals.** An optional receiver takes signed security events from your identity provider and
  engages kills within seconds when a user or session is revoked. Off until enabled; tested with fixtures, not a
  real provider.
- **Stricter approvals per tenant (enterprise).** A tenant can make the maker-checker table stricter than the
  platform floor, never looser, per kind of change, including requiring several distinct checkers. Break-glass and
  tenant matrices are enterprise features.
- **Explain a role.** `GET /v1/rbac/effective` shows, for each action, whether a role is allowed and what decided it.

## Models behind the gateway

- **OpenAI-compatible endpoint.** Agent frameworks can point at `POST /v1/chat/completions`. It serves only agents
  that prove who they are, ties every call to the run, and goes through the same policy, classification and budget
  checks as other model calls.
- **Streaming.** Streamed answers are supported, and the budget is settled on the final usage chunk.

## Audit, events and operations

- **Signed event delivery.** Tenant event subscriptions can deliver signed CloudEvents with retry, a dead letter and
  replay. Off until the operator enables the publisher.
- **SIEM streams (enterprise).** A continuous audit stream in OCSF form through event subscriptions, with the position
  of each event in the audit chain; plus Microsoft Sentinel and Google SecOps sinks, tested against local fakes.
- **Archive that checks itself.** The audit archive job refuses to run unless the bucket's Object Lock is on in
  compliance mode for at least 365 days, and a sweep removes archive segments after 365 days.
- **Backups on a schedule.** An optional logical Postgres backup job at the topology's recovery point, with alerts.
  Off in every committed values file, and not for use where tenant data exists until its data-placement entries land.
- **A threat model for agents.** The threat model groups 25 agentic threats by layer and maps each to a
  control that exists or is planned. The threat model itself is not part of this repository.

## Known limits that matter for this release

- No staging or hosted environment; everything is development-only.
- No production licence key, so enterprise runs on the local stack only.
- Vendor connectors have not been run against live AWS or Google accounts.
- The local stack needs a MinIO image you build yourself from upstream source; a permissively licensed store is planned to replace it.
- Several protections above are off by default, or tested only against fakes, as marked.

Full list in the [beta guide](BETA.md).
