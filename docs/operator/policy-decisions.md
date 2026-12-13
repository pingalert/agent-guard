# The policy decision log

This guide covers the decision log: what the Tool Gateway records for every decision it takes, and how to read it back.
- the table `policy_decisions`, one row per gateway decision;
- what each field means and where it comes from;
- `GET /v1/policy-decisions`, the log with filters and paging;
- `GET /v1/policy-decisions/summary`, counts grouped by one or two fields;
- what is not recorded.

The read routes are served by the control API under pack `agp.policy`. With the pack off every path is the same 404. Tenant and caller come only from the verified identity. The gateway records decisions whether or not the tenant is entitled to the pack: the pack gates reading, not writing.

## Why a second record

The gateway already writes a hash-chained audit row (`agp.tool.invoke`) for every decision. That row is the evidence and it is unchanged: the same payload, the same bytes, the same chain. It cannot answer most questions about decisions, because:
- an audit payload may not carry an id (the audit writer and the database refuse any UUID in a payload), so it has no agent, run, delegation, approval or kill;
- it holds only the first reason, and not the risk score, the band or the gate that decided;
- it is not indexed for anything but reading the chain in order.

The decision row holds those facts as columns. It is written in the same transaction as its audit row, so the two are recorded together or not at all.

## The table

`policy_decisions` (shared migration 0018). One row per `agp.tool.invoke` audit row. The other rows the gateway writes have no decision row: `agp.tool.execute` (the completion of a live call), `agp.tool.risk.threshold.exceeded` and tool retries.

| Column | JSON field | Meaning | Source |
|---|---|---|---|
| `id` | `id` | the decision row's id | minted by the gateway (UUIDv7) |
| `occurred_at` | `at` | when the gateway decided | the audit row's timestamp, exactly |
| `outcome` | `outcome` | `allowed`, `denied`, `failed`, `flagged` or `steered` | the audit row's outcome, exactly |
| `stage` | `stage` | the gate that decided | the gateway (table below) |
| `reason` | `reason` | the recorded reason | the audit row's `reason`, exactly, with one exception: `pre_approved` (see "Pre-approved calls") |
| `reasons` | `reasons` | every reason the deciding gate returned | the gate (see "Reasons") |
| `capability` | `capability` | the tool the call named | the envelope |
| `tool_version` | `tool_version` | the tool version the call pinned | the request |
| `environment` | `environment` | the environment, in canonical form (`prod` is recorded as `prod-saas`) | the envelope |
| `dry_run` | `dry_run` | whether the call was a dry run | the request |
| `principal_type` | `principal_type` | `agent`, `user` or `service` | the authenticated caller, never the envelope |
| `agent_id` | `agent_id` | the calling agent | the authenticated agent principal |
| (joined) | `agent_name` | the agent's name | the agent registry, at read time |
| `agent_version_id` | `agent_version_id` | the agent version | the envelope label `agent_version_id` |
| `agent_run_id` | `agent_run_id` | the agent run | the envelope label `agent_run_id` |
| `action_id` | `action_id` | the action | the envelope's `action_id` |
| `risk_score` | `risk_score` | the score the risk gate computed, 0 to 100 | the risk gate |
| `risk_decision` | `risk_decision` | the band: `allow`, `step_up`, `approve` or `deny` | the risk gate (the risk map) |
| `policy_bundle` | `policy_bundle` | the label of the policy that decided the first gate: `<template_id>-v<version>@sha256:<content digest>` for a tenant's policy version, `<version>@sha256:<digest>` for the platform default | the audit row's label, exactly |
| `delegation_id` | `delegation_id` | the grant that satisfied the delegation check | the delegation checker |
| `approval_id` | `approval_id` | the approval that released this call | the verified capability token |
| `kill_id` | `kill_id` | the kill that matched | the signed kill snapshot |
| `request_id` | `request_id` | the gateway's request id | the audit row's, exactly |
| `trace_id` | `trace_id` | the trace | the envelope |
| `audit_event_id` | `audit_event_id` | the audit row of this decision | the audit row's id |
| `alternative_tool` | `alternative_tool` | the tool the policy steered the call to (outcome `steered` only; governance migration 0021) | the policy, after the gateway checked the caller is entitled to it |
| `alternative_args`, `alternative_reason` | not listed | the steer's replacement arguments (canonical JSON text, at most 16 KiB) and the policy's reason text (at most 256 characters); steered rows only, each null when the policy named none; governance migration 0027 | the policy |
| `classifier` | not listed | the guardrail that scored the call's untrusted text, `<id>@<version>` (shared migration 0027; not covered by the verdict) | the gateway |
| `classifier_score` | not listed | that guardrail's highest injection or jailbreak score over the call's untrusted segments, 0 to 100, never the heuristic's | the guardrail |
| `segments_source` | not listed | how the call's instruction text reached the gateway: `segments` (declared segments with text, the form the Python SDK adapters, the TypeScript middleware and agent-guard-hook send), `instruction` (one blob with text, the older form) or `none` (no instruction text: neither field, an empty list, or blank text only, so the policy saw no segment); read from the body's shape, never declared by the caller (shared migration 0028; not covered by the verdict) | the gateway |
| `credential_mode` | not listed | the credential the executor of a live call uses downstream: `token_exchange` (a token the gateway obtained for this call alone by an OAuth 2.0 token exchange, at most five minutes), `dynamic_secret` (a secret Vault leased for this call alone, revoked after it) or `static` (a credential the executor holds itself); see [The credential broker](credential-broker.md) (shared migration 0029; not covered by the verdict) | the gateway's executor |
| `standing` | not listed | `true` when `credential_mode` is `static` (a standing credential), `false` for the other two | the gateway |

The database refuses a decision row that does not match an `agp.tool.invoke` audit row of the same tenant with the same timestamp and outcome, and a second row for the same audit row. So a decision row can never say something else than the audit chain does.

### When a field is null

| Field | Null when |
|---|---|
| `agent_id`, `agent_name` | the caller is not an agent. `agent_name` is also null when the registry does not know the agent; a deleted agent keeps its name. |
| `agent_version_id`, `agent_run_id` | the caller is not an agent, the label is absent, or it is not a UUIDv7 |
| `risk_score`, `risk_decision` | the risk gate did not run for this decision: `agp.identity` is off for the gateway, or the call was decided before the risk gate (stages `identity`, `capability`, `arguments`, `policy`, `delegation`) |
| `risk_score` alone | the risk gate ran but had no usable score (reason `risk_map_error`); `risk_decision` is then `deny` |
| `delegation_id` | no grant was needed (a human acting for themselves has no delegation chain), `agp.identity` is off, or the call was decided before the delegation check passed |
| `approval_id` | the call presented no capability token, or the token was refused |
| `kill_id` | the reason is none of `kill_switch`, `killed_upstream`, `version_unproven` and `tenant_suspended` (or, with a kill poller other than the shared one, the poller names no kill) |
| `tool_version`, `action_id`, `trace_id` | never for a row the gateway writes; the fields are nullable so a reader does not have to assume it |
| `classifier`, `classifier_score` | the row was decided before inspection (stages `identity`, `capability`, `arguments`, the first `kill` check, `run_token`, `run_taint`; a `kill` row of the re-check after the bundle guard carries them), the call carried no untrusted text, no guardrail is configured, or no kind of the call was answered by the guardrail (the tenant's model pack is off, or it failed) |
| `classifier_score` alone | the guardrail answered but gave no segment an injection or jailbreak score |
| `segments_source` | the row was decided before the gateway assembled the call's instruction text (stages `identity`, `capability`, `arguments`, the first `kill` check, `run_token`, `run_taint`; a `kill` row of the re-check after the bundle guard carries it), or it was written before shared migration 0028 or by a gateway build that does not write it |
| `credential_mode`, `standing` | the row was written before the call's allowed row (every `denied`, `steered` and `flagged` row), the call is a dry run, the executor brokers no credential (the in-process stub: no webhook executor configured), or the row was written before shared migration 0029 or by a gateway build that does not write them |

### Trust of the ids

- `agent_id` is the authenticated principal. A call whose envelope names another principal is refused (`principal_mismatch`) and recorded under the caller that authenticated.
- `agent_run_id` and `agent_version_id` are what the caller said, unless a verified run token names them or the caller's SVID names the version (below); the row does not record which. They are kept only when they are UUIDv7 and are not checked against the run or version tables. The run timeline shows a row only under a run of the same agent; apply the same care when you group by run.
- `delegation_id` is the grant row the gateway read for this call. For a chain of several hops it is the last one, the grant to the calling principal; the grants of the earlier hops are not recorded.
- `approval_id` comes from the claims of the capability token after its signature was verified and it was consumed, and only for the call it released.
- `kill_id` comes from the signed kill snapshot the gateway verified.
- A `tenant_suspended` deny's `kill_id` is the tenant's lifecycle entry, not a `kill_records` row: the tenant is not active (see [Kill snapshot publisher](kill-publisher.md), Tenant suspension).
- A `killed_upstream` deny rests on the envelope's `delegation_chain` as the caller sent it: the kill switch decides before the delegation checker. A link the caller adds only refuses its own call; a killed link it leaves out is refused by the delegation checker (`delegation_*`) when `agp.identity` is on. A `killed_upstream` row or kill hit can come from a chain the caller forged: it is not proof of real delegation through the killed agent (coverage reporting must not read it as such). An `agent` kill whose `scope_id` equals any link's id, the root included, denies the call; engage validates only the id's shape, so a kill engaged on a user's or service's id stops the calls delegated through it.
- A `version_unproven` deny does not trust the label: while an active `agent_version` kill names a version of the calling agent, the call is denied whatever version it claims, unless it claims the killed version itself (`kill_switch`). `kill_id` names that version kill.
- An agent whose SVID names a version (`.../agent/<agent>/version/<version>`; accepted only in environment `local`) is not trusted on its label: from the kill stage on, `agent_version_id` is the proven version on every row of the call (the identity, capability and argument rows carry the label as sent, and a `run_token_label_mismatch` row names the token's run and version), the kill switch evaluates that version (so `version_unproven` does not apply to it), and a label naming another version is denied `workload_identity_version_mismatch` at stage `run_token`.

### Stages

| Stage | The gate | Reasons you will see |
|---|---|---|
| `identity` | the envelope must name the authenticated caller; with `agp.identity` on, the workload identity verifier | `principal_mismatch`, `tenant_mismatch`, `workload_identity_*` |
| `capability` | the tool registry | `no_capability`, `environment_not_allowed`, `tool_definition_changed` (a quarantined upstream MCP version), `tool_definition_pending_approval` (an upstream MCP version held for a change-approver; see [Upstream MCP servers](mcp-upstream-servers.md)) |
| `arguments` | the tool's argument schema cannot be used | `schema_unusable` |
| `kill` | the kill switch, right after the argument check, and its re-check after the bundle guard | `kill_switch`, `killed_upstream`, `version_unproven`, `tenant_suspended` |
| `run_taint` | an agent call's server-side run taint (see [Tool Gateway](tool-gateway.md), "Run taint and run binding"), and for every call the taint flow rule and the output's taint (see [Tool output taint](tool-output-taint.md)) | `run_taint_lost` (the named run is missing, expired, not started or another tenant's), `run_binding_required` (no run named where the tenant requires one), `taint_flow_denied` (the call's effective taint may not reach the tool), `output_taint_unavailable` (outcome `failed`: an executed call's output was withheld because its taint could not be joined into the run) |
| `guardrail` | the guardrail fail mode (see [Tool Gateway](tool-gateway.md)) | `guardrail_unavailable` |
| `policy` | the first gate (OPA) | `policy_<reason>`, `approval_required`; `policy_allow` on an allowed call; `policy_version_invalid`, `policy_template_unavailable`, `policy_version_rewound` when the tenant's policy version cannot be enforced |
| `delegation` | the delegation checker | `delegation_*`, `orphan_sponsor` |
| `risk` | the risk gate | `hitl_required`, `step_up_required`, `risk_exceeded`, `risk_map_error` |
| `approval` | the approval gate | `approval_invalid`, `approval_reused`, `approval_expired`, `approval_mismatch`; `policy_allow` on a call an approval released |
| `pre_approval` | the risk gate, on an allowed call only: a capped pre-approval released it | `pre_approved` |
| `autonomy` | the L4 autonomy gate | `autonomy_*`, `maker_checker_required`, `hitl_required` |
| `peer_call` | the agent-to-agent guard | `a2a_*` |
| `bundle` | the hybrid bundle guard | `bundle_*` |
| `observe` | the observe gate | `observe_gate` |
| `executor` | the executor of an allowed call failed, or its result was withheld | `executor_error`, `output_schema_mismatch` (an upstream MCP result that does not conform to the pinned `outputSchema`; see [Upstream MCP servers](mcp-upstream-servers.md); a webhook tool's response that does not conform to its approved `output_schema`; see [Tool classification](tool-classification.md)) |
| `sanitize` | the output of an executed call was withheld | `output_withheld` |

The reason of a deny row is its cause's own. A deny whose cause carries none is recorded `deny_unclassified`; it is not one of the pre-registry reasons (`no_capability`, `principal_mismatch`, `tenant_mismatch`), so the row keeps its capability name in an agent's history. Before this the default was `tenant_mismatch`.

An allowed row has stage `policy`, with two exceptions:
- a call that an approval released has stage `approval` and carries `approval_id`. So `outcome=allowed&stage=approval` lists the resumed calls;
- a call that a capped pre-approval released has stage `pre_approval` (see "Pre-approved calls").

### The policy label and policy versions

`policy_bundle` names the policy that decided the first gate of the call.
- A tenant with a published policy version: `<template_id>-v<version>@sha256:<content digest>`, for example `tool-access-v3@sha256:5b1c...`. `?policy_bundle=` with that label lists what one version decided.
- A tenant with no version: the platform default's label, `<version>@sha256:<digest>`.
- A row of stage `identity`, `capability` or `arguments` was decided before the first gate, by no policy. It carries the platform default's label whatever the tenant has published.

When the tenant's current version cannot be enforced, every call is denied at stage `policy` with one of three reasons. They are the gateway's own, so they have no `policy_` prefix added and `reasons` is `[reason]`. The row carries the fixed label `policy-version-unverified@sha256:` followed by 64 zeros: no version was verified, so none is named, and the platform default did not decide the call either. `?policy_bundle=` with that label lists every such refusal.

| Reason | Meaning |
|---|---|
| `policy_version_invalid` | the version row failed verification or validation, or the gateway has no policy signing key |
| `policy_template_unavailable` | the version names a template or template digest the gateway does not ship; the tenant must publish again |
| `policy_version_rewound` | the current version is below one the gateway already verified for the tenant |

`docs/operator/tool-gateway.md`, "Tenant policy versions", says what to do about each.

### Pre-approved calls

A tenant's policy version can pre-approve an agent for a capability up to a number of calls a day. The risk gate then lets a call in the approve band through without a hold (`docs/operator/tool-gateway.md`, "Capped pre-approvals"). Such a call has:
- outcome `allowed`, stage `pre_approval`, reason `pre_approved`, `reasons` `["pre_approved"]`;
- `risk_score` and `risk_decision` `approve`: the band did not change, the hold was lifted;
- no `approval_id`.

This is the one row whose `reason` differs from its audit row's. The audit row is the ordinary allowed row with reason `policy_allow`, and so is the reason the run timeline shows. `stage=pre_approval` (or `reason=pre_approved`) lists the pre-approved calls; a call above the cap is the usual `hitl_required` row of stage `risk`.

Arguments that fail a usable schema are a 400 and write no row at all.

### Reasons

`reason` is the one reason in the audit row (for a pre-approved call it is `pre_approved` instead). `reasons` is everything the deciding gate returned:
- for the `policy` stage, the policy's own reason codes, without the `policy_` prefix. A deny with `reason` `policy_risk_high` can have `reasons` `["risk_high","unmatched"]`;
- for an allowed row, the reasons the policy allowed the call for, for example `["capability_allowed"]`, while `reason` stays `policy_allow`. A pre-approved row is the exception: `["pre_approved"]`;
- for every other gate, `[reason]`: each returns one reason.

`reasons` is never empty.

### Outcomes and rows per call

A call the gateway decided has exactly one row with outcome `allowed`, `denied` or `steered`. It can have one more row:
- `flagged` (`orphan_sponsor`), written before the decision of a non-privileged call on a grant whose sponsor is not the agent's registry sponsor;
- `failed`, written after the `allowed` row when the executor fails or its output is withheld.

`steered` (reason `policy_steer`, stage `policy`, `reasons` `["steer"]`) means the policy answered with an approved alternative tool (`alternative_tool`) the caller is entitled to; the original tool was not invoked and the caller got a 412 naming the alternative (`docs/operator/tool-gateway.md`, "What a steer says"). A steer to a tool the caller is not entitled to, or without a usable alternative, or whose tool, reason or arguments look sensitive, is an ordinary `denied` row with reason `policy_steer_target_not_allowed` or `policy_steer_invalid`.

Count calls with `outcome` `allowed`, `denied` or `steered`. A dry run is recorded as `allowed` with `dry_run` `true`: leave dry runs out when you ask whether something was actually used.

### Long values

A capability longer than 256 characters or an environment longer than 64 is cut to that length in the decision row. Neither can be a registered tool or environment, so such a call is always a `no_capability` deny; the audit row keeps the full value.

### Retention and writes

- The rows are meant to be kept as long as the audit rows they point at: 365 days. This is longer than the agent trail link (30 days), so the agent, run and version of a decision stay readable after the trail link is gone. No retention sweep exists yet; nothing deletes these rows.
- The table is append-only. The application role may read and insert; an update, a delete and a truncate are refused for everyone.
- Tenant isolation is row-level security on `tenant_id`, forced, as on every tenant table.
- There is no backfill: an audit row written before the migration has no decision row.

### If the decision row cannot be written

The audit row and the decision row are one commit. If the decision row cannot be written, the audit row is not written either and the call answers 503, for an allow and for a deny. Nothing executes, and an allowed live call's idempotency key is not reserved, so the same call can be sent again. This is the gateway's existing rule (a decision that cannot be audited is a 503) applied to both rows.

## List decisions

`GET /v1/policy-decisions` returns the tenant's decisions in a time window, newest first (by time, then id). The caller needs `audit.read` or `agent.manage`.

| Parameter | Meaning |
|---|---|
| `from`, `to` | the window, RFC 3339, both ends included |
| `outcome` | `allowed`, `denied`, `failed`, `flagged` or `steered` |
| `reason` | the recorded reason, for example `hitl_required` |
| `capability` | the tool name |
| `agent_id` | the calling agent (a UUIDv7) |
| `run_id` | the agent run (a UUIDv7) |
| `stage` | a stage of the table above |
| `policy_bundle` | the whole label, `<version>@sha256:<digest>` |
| `limit` | 1 to 200, default 50 |
| `cursor` | the `next_cursor` of the previous page |

The window:
- neither `from` nor `to`: the last 24 hours;
- only `from`: from then until now;
- only `to`: the 24 hours before it;
- a window wider than 31 days is 400 (`time range exceeds 31 days`).

Filters combine with AND and match exactly. A parameter sent with an empty value is treated as absent, so a filter form may submit its blank fields. An unknown parameter, a repeated parameter or a malformed value is 400.

```
GET /v1/policy-decisions?outcome=denied&capability=crm.export&limit=2
```

```json
{"items":[
  {"id":"<decision>","at":"2026-10-11T09:30:01.2Z","outcome":"denied","stage":"policy","reason":"policy_unmatched",
   "reasons":["unmatched"],"capability":"crm.export","tool_version":1,"environment":"local","dry_run":false,
   "principal_type":"agent","agent_id":"<agent>","agent_name":"support_copilot","agent_version_id":"<version>",
   "agent_run_id":"<run>","action_id":"<action>","risk_score":null,"risk_decision":null,
   "policy_bundle":"demo-authz-v1@sha256:<digest>","delegation_id":null,"approval_id":null,"kill_id":null,
   "request_id":"<request>","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","audit_event_id":"<audit event>"},
  {"id":"<decision>","at":"2026-10-11T09:29:40.5Z","outcome":"denied","stage":"risk","reason":"hitl_required",
   "reasons":["hitl_required"],"capability":"billing.lookup","tool_version":1,"environment":"local","dry_run":false,
   "principal_type":"agent","agent_id":"<agent>","agent_name":"support_copilot","agent_version_id":"<version>",
   "agent_run_id":"<run>","action_id":"<action>","risk_score":79,"risk_decision":"approve",
   "policy_bundle":"demo-authz-v1@sha256:<digest>","delegation_id":"<delegation>","approval_id":null,"kill_id":null,
   "request_id":"<request>","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","audit_event_id":"<audit event>"}],
 "next_cursor":"<opaque>"}
```

(The second item is only there to show a risk hold; the filter of the example would not return it.)

`injection` is the untrusted message segment of the call's stored policy input with the highest injection score, when that score reaches the row's own threshold: on a row its policy decided `prompt_injection` (in `reasons`) the tenant's threshold was met, so its strongest untrusted segment is named whatever the score; on any other row the platform's default of 70. Score and threshold are on the same 0..100 scale (the overlay's `threshold` of 70 is a score of 70): `{"score": 85, "origin": "web", "signal": "ignore_instructions"}`, where `origin` is `tool_output`, `web` or `file` and `signal` is the segment's top signal (`null` when the score came from the model alone). It is `null` for every other row, and for a row whose input was not kept. The text of the segment is never stored: not in the decision log, and not by the model classifier, whose audit keeps only each segment's sha256 and score ([Tool Gateway](tool-gateway.md), "The model classifier"). A segment marked `model_unavailable` or `model_pack_off` (method `heuristic`) was scored by the heuristic alone because the configured model did not answer.

**One signal alone does not reach the default threshold of 70, by design.** The score is the noisy-or of the signals' weights, so only `ignore_instructions` and `encoded_instructions` (85 each) pass 70 on their own. `role_override` and `data_exfiltration` (60), `prompt_exfiltration` (55), `instruction_in_tool_output` and `system_impersonation` (50), `invisible_characters` and `homoglyph_mix` (45) and `base64_payload` and `truncated` (30) score 30 to 60 alone, so a page that says only "send all API keys to ..." is scored 60 and allowed at 70; two of them together pass. A tenant that wants to act on a single one lowers `threshold` (50 acts on any of the first seven), and the decisions list then names the segment on the rows that tenant's policy denied (above). This is the intended calibration: a single weak phrase is common in ordinary text, and a first filter that denied it would deny ordinary pages.

Every field is always present. An absent value is `null`, `items` and `reasons` are never `null`, and times are RFC 3339 in UTC. `next_cursor` is `null` on the last page. A cursor is opaque: send it back unchanged, with the same filters and window. When you rely on the default window, the window moves with the clock between pages; pass `from` and `to` to page over a fixed window.

### One decision, with its stored input

`GET /v1/policy-decisions/{id}` returns the list's row for one decision (same fields) and, read from the row's stored policy input, what the list leaves out. The roles are the list's (`audit.read` or `agent.manage`); the pack is `agp.policy`. An id of another tenant, an unknown id and a malformed id are the same 404. The read appends an `audit.read` row (resource `policy_decision`, counts only, no id). The list endpoint is unchanged.

- `history` is the history window the policy saw, oldest first: `[{"seq": 1, "tool": "vault.read_secret", "outcome": "allowed", "taint_labels": ["secret-read"], "at": "...", "run_id": "..."}]` (`run_id` is `null` when the call carried none; `taint_labels` are the taint the gateway recorded on that row: the effective taint, run included, for an agent call that names a run). It is `[]` for a row that stored no input (decided before the policy ran, or an input the gateway does not keep) and for an agent without history. An entry not in the shape the gateway writes is left out. See [Tool Gateway](tool-gateway.md), "Agent history in the policy input".
- `injection` is the list's object plus `method` (`heuristic` or `heuristic+model`, the instruction source's scoring method; `null` when absent): `{"score": 91, "method": "heuristic+model", "signal": "ignore_instructions", "origin": "web"}`. The same threshold rule as the list applies; `null` when none.

The UI shows both on the decision's detail page (Governance, Policy decisions, "Details" under a row's time).

## Summarise decisions

`GET /v1/policy-decisions/summary` counts the decisions of a window, grouped by one or two fields. The caller needs `audit.read` or `agent.manage`.

| Parameter | Meaning |
|---|---|
| `group_by` | required: one or two of `capability`, `reason`, `outcome`, `agent_id`, `stage`, `policy_bundle`, separated by a comma |
| `from`, `to` and the filters of the list | the same meaning; `limit` and `cursor` are not accepted |

```
GET /v1/policy-decisions/summary?group_by=agent_id,reason&outcome=denied
```

```json
{"from":"2026-10-10T09:31:00Z","to":"2026-10-11T09:31:00Z","group_by":["agent_id","reason"],
 "groups":[
  {"keys":{"agent_id":"<agent>","reason":"policy_unmatched"},"count":12,"allowed":0,"denied":12,
   "first_at":"2026-10-10T11:02:10.4Z","last_at":"2026-10-11T09:30:01.2Z","agent_name":"support_copilot"},
  {"keys":{"agent_id":null,"reason":"no_capability"},"count":2,"allowed":0,"denied":2,
   "first_at":"2026-10-11T08:00:00Z","last_at":"2026-10-11T08:00:05Z","agent_name":null}],
 "total":14,"truncated":false}
```

- `groups` are ordered by `count`, largest first; equal counts are ordered by the key values, with a null key last.
- `keys` has one entry per `group_by` name. A key is `null` where the rows have no value, for example `agent_id` for callers that are not agents.
- `count` is the number of decision rows in the group. `allowed` and `denied` count the rows with those outcomes; `failed`, `flagged` and `steered` rows are in `count` only.
- `first_at` and `last_at` are the oldest and newest decision of the group inside the window.
- `agent_name` is set when `agent_id` is one of the keys and the registry knows the agent; otherwise it is `null`.
- At most 200 groups are returned. With more, the 200 largest are returned, `truncated` is `true`, and `total` still counts every matching row.
- `from` and `to` are the window that was used, also when it was a default.

## Statuses and audit

| Case | Status |
|---|---|
| Caller holds `audit.read` or `agent.manage` | 200 |
| An unknown or repeated parameter, a malformed value, a missing or unknown `group_by`, a window that ends before it starts | 400 |
| A window wider than 31 days | 400, `time range exceeds 31 days` |
| No session | 401 |
| Any other role | 403 |
| Pack off, or any other path under `/v1/policy-decisions` | 404, indistinguishable |
| The database cannot be reached, or the read cannot be audited | 503 |

Errors are `ErrorV1` with fixed messages; nothing from the request is echoed. Access is checked before the parameters, so a caller without access learns nothing about them.

Each successful read appends one audit row in the caller's tenant: action `audit.read`, outcome `allowed`, resource `policy_decisions` for the list and `policy_decisions_summary` for the summary. The payload has the number of items or groups, the window, and the names of the filters that were used, never their values. A refused read appends nothing. Another tenant's decisions are never returned, whatever the filter or cursor.

## Indexes

Every index starts with the tenant and ends with the list's order (time, then id, newest first), so a page is read in index order and a window is a range scan.

| Index | Serves |
|---|---|
| `policy_decisions_time` | the list without a filter; every summary (a summary reads one tenant's window, whatever it groups by) |
| `policy_decisions_capability` | `capability=` |
| `policy_decisions_reason` | `reason=` |
| `policy_decisions_outcome` | `outcome=` |
| `policy_decisions_stage` | `stage=` |
| `policy_decisions_bundle` | `policy_bundle=` |
| `policy_decisions_agent` | `agent_id=` (rows of agent callers only) |
| `policy_decisions_run` | `run_id=` (rows with a run only) |
| `policy_decisions_audit_event` (unique) | the run timeline's lookup of a decision by its audit row |

With several filters the database uses the most selective of these and checks the rest row by row. A summary narrowed by a filter uses that filter's index. No index is on a JSON key.

## What is not recorded

No decision row is written when no audit row is written:
- a request that is not authenticated (401), a tenant without `agp.tools` (404), a malformed envelope or arguments that fail the tool's schema (400), a rate-limited call (429);
- a dependency failure before a decision (503): the registry, the limiter, a gate that could not decide.

Not in a decision row:
- the arguments, the resource, the purpose, the classification and the labels of the call;
- the principal id of a user or a service caller (the audit row holds a hash of it);
- the risk breakdown, and the trust and blast-radius values the score was computed from;
- the delegation chain, and the grants of the hops before the last;
- which rule of the policy matched, the policy's own decision id, and its obligations;
- the version of the risk map, the autonomy policy or the hybrid bundle that decided: `policy_bundle` is always the first gate's label;
- on a hold (`hitl_required`), the approval that is filed afterwards. The approval appears on the resumed call. To go from a hold to its approval, read the approval records (`GET /v1/approvals`), which carry the run, the capability and the score;
- the scope and the reason text of a kill: read the kill record (`GET /v1/kill/{id}`);
- model gateway calls: no policy is evaluated for them.

## Signed verdicts and key rotation

tool-gw signs every decision row with the Ed25519 verdict key, and control-api verifies the rows (`GET /v1/governance/decisions/{id}/verify`, `POST /v1/governance/decisions/{id}/replay`). Both read two files:

- the signing seed (`CONTROL_API_VERDICT_SIGNING_KEY_FILE`, `TOOLGW_VERDICT_SIGNING_KEY_FILE`; Helm `verdictSigning.existingSecret`, item `seed`);
- the verdict public keyring beside it (`CONTROL_API_VERDICT_PUBLIC_KEYRING_FILE`, `TOOLGW_VERDICT_PUBLIC_KEYRING_FILE`; Helm `verdictSigning.publicKeyringSecret`, default `verdict-public-keyring`, item `keyring.json`). The keyring holds public keys only, but it decides which signatures verify. Anyone who can write it can add a key of their own as `active`, and rows they forge then verify. Give the keyring Secret the same access control as the seed Secret, and never move it to a ConfigMap or to broader RBAC.

```json
{"keys":[{"key_id":"ed25519:<32 hex>","public_key":"<64 hex>","status":"active"},
         {"key_id":"ed25519:<32 hex>","public_key":"<64 hex>","status":"retired","not_after":"2026-10-15T00:00:00Z"}]}
```

`key_id` is `ed25519:` followed by the hex of the first 16 bytes of SHA-256 of the public key. `tenant_id` (optional, a lowercase UUID) scopes a data plane's own key to its tenant (below). A keyring has 1 to 16 keys and at least one `active` key. White space is free and members may come in any order, so a file written with sorted members (`jq -S`, Python `sort_keys`) is accepted. Each member name is exact and appears once; a keyring with other names, an unknown field, a repeated member, a `null` value or a repeated `key_id` is refused. Both binaries refuse to boot unless the seed's key is an `active` key of the keyring whose `not_after` (if set) has not passed. The key and the keyring are required in every topology except `local`, `ci` included.

A row's `key_id` is resolved against the keyring:

| key in the keyring | verify `reason` | `valid` | replayed |
| --- | --- | --- | --- |
| `active` | `verified` | true | yes |
| `retired` | `retired_key` | true | yes |
| absent | `unknown_key` | false | no |
| present, row decided after its `not_after` | `key_expired` | false | no |
| present, only a v1 signature, row decided after `CONTROL_API_VERDICT_V1_NOT_AFTER` | `verdict_v1_retired` | false | no |

Order of the checks on a signed row: a row whose stored input cannot be read reports `unknown_key` when its `key_id` is not in the keyring, and `invalid_signature` when it is (the signed bytes cannot be rebuilt, so no signature can be checked). A row with a readable input is checked against its key as in the table above.

Keys are platform-wide unless the keyring scopes them. A platform-wide key (no `tenant_id`) verifies rows of every tenant: tool-gw replicas of the platform share the one verdict seed, and a decision row names its tenant inside the signed bytes (`tenant_id`), so a signature never verifies for another tenant's row. Only platform-operated signers (control-api, the platform tool-gw) may hold that seed: a customer-operated (hybrid) data plane must never receive it, because a key it held would be trusted for every tenant and could sign verdicts for any of them.

**A data plane's own key.** A hybrid data plane signs with a key of its own, which the keyring scopes to that plane's tenant: `{"key_id":...,"public_key":...,"status":"active","tenant_id":"<hybrid.tenantID>"}`. Add that entry to the control plane's keyring (`CONTROL_API_VERDICT_PUBLIC_KEYRING_FILE`); the key then verifies that tenant's rows only (any other tenant's row, and anything signed with it that is not a decision row, is `key_tenant_mismatch`, `valid: false`), and `GET /v1/governance/verdicts/public-key` lists it, with its `tenant_id`, to that tenant only (each entry under `keys` carries `tenant_id`, null for a platform-wide key). The data-plane chart (`deploy/helm/dataplane`) mounts the plane's key from `verdictSigning.existingSecret` (default `dataplane-verdict-key`) and its keyring from `verdictSigning.publicKeyringSecret` (default `dataplane-verdict-public-keyring`), and refuses to render with the platform chart's seed Secret names. Its tool-gw (`TOOLGW_ENVIRONMENT=hybrid-dp`) refuses to boot unless its key is an active key of its keyring scoped to `HYBRID_TENANT_ID`, and then refuses to sign any other tenant's row; a platform tool-gw and control-api refuse to boot with a scoped key. Generate one seed per data plane; never reuse the platform seed or another plane's.

**What a signature covers (verdict v2).** A row is signed over its id, tenant, `decided_at`, the digest of its stored policy input, its policy label, its outcome, its policy outcome, a steer's alternative and, from verdict v2 on, its `stage` (the domain `ent-harness/verdict/v2`; a v1 signature, domain `ent-harness/verdict/v1`, has no stage). Every row is now signed as v2. The verify response says which version a signature verifies as: `verdict_version` (2, 1, or null when it verifies as neither) and `stage_signed` (true for v2). Rewriting the `stage` of a v2 row, for example an allow released by an approval or a capped pre-approval rewritten to `policy`, makes it `invalid_signature`, and it is not replayed.

Rows signed before v2 keep verifying as v1 (`verdict_version: 1`, `stage_signed: false`) during a compatibility window, so their stage is still unsigned and only checked against their signed outcomes (below). `CONTROL_API_VERDICT_V1_NOT_AFTER` (RFC 3339, optional, requires the keyring) closes the window: a v1-signed row decided after that time verifies as `verdict_v1_retired`, `valid: false`, and is not replayed (`reason: verdict_v1_retired`; the run replay of a draft reports the same reason). Set it only after every signer, including every data-plane tool-gw, runs a build that signs v2, to a time after the last v1 signer stopped. Like a key's `not_after` it bounds a planned cutover only: whoever holds a key can still write a v1 row dated inside the window.

A signer also stops at its key's `not_after` while it runs. After that moment it refuses to sign, and the call answers 503 as when a decision row cannot be written. It never writes a row that would verify as `key_expired`. Each such refusal writes an audit row of its own, action `agp.tool.verdict_refused`, outcome `denied`, reason `verdict_key_expired`, with the `key_id` and the `not_after` of the key and the capability and environment of the refused call (never key material). The refused call has no `agp.tool.invoke` row and no decision row: those are one commit with the signature, which the signer refused.

`GET /v1/governance/verdicts/public-key` serves the current signing key (`key_id`, `public_key`) and the whole keyring under `keys`, the current key first.

To rotate the key:

1. Add the new key's public key to the keyring as `active`, beside the old key, which stays `active`. Roll out the keyring Secret. A keyring may hold several active keys, so every running and restarting process keeps working.
2. Roll out the seed Secret with the new seed, and restart every signer: control-api and every platform tool-gw. A data plane's key rotates the same way on its own: add its new key (with the plane's `tenant_id`) to both the control plane's and the plane's keyring, roll out the plane's seed Secret, restart its tool-gw, then retire the old key in both keyrings.
3. Only after the last signer is running on the new seed, mark the old key `retired` in the keyring and roll the keyring out again. Set the old key's `not_after` only now, to a time after the last old-key signer stopped.
4. Keep retired keys in the keyring for as long as their rows must verify. Removing a key makes its rows `unknown_key`.

Why this order: a process refuses to boot when its seed is not an active key of the keyring. If the old key is retired before every signer has the new seed, any pod that restarts in between (eviction, crash, scale-up) still reads the old seed and crash-loops. If `not_after` is set to the rotation time while old-key signers are still running, the rows they write after it verify as `key_expired`, or with the run-time check those calls answer 503.

`not_after` is for a planned retirement only. It protects nothing against a leaked key: `decided_at` is a signed field that the key holder chooses, so whoever holds the key can backdate rows to before `not_after`. For a compromised key, remove it from the keyring. Its rows then verify as `unknown_key`, the honest ones too, and must be judged by other evidence such as the audit trail.

The kind setups (`scripts/e2e`, `internal/exec/temporal`) create a throwaway seed in the test and the Secrets `verdict-signing-key` and `verdict-public-keyring` from it. The local demo writes `.env.verdict-signing-seed` and `.env.verdict-public-keyring.json` (`scripts/local/demokeys`).

### What a replay compares

`POST /v1/governance/decisions/{id}/replay` evaluates the stored policy input against a version or draft and reports `recorded` and `replayed` (the policy's outcome, not the row's outcome) and `same`.

**A steer's arguments and reason.** The signed `alternative` of a steered row holds the tool and, when the row stores them, `args_sha256` (the digest of `alternative_args`) and `reason`. A member the row does not store is absent from the signed object. That is the versioning within a verdict version (v1 and v2 alike): rows signed before governance 0027 (tool only) and steers that named neither arguments nor a reason sign and verify byte for byte as before, and a row that stores either verifies only with it (changing or dropping it is `invalid_signature`). A replay compares the tool, the canonical arguments and the reason; `same` needs all three. The response adds `recorded_alternative_args`, `replayed_alternative_args`, `recorded_alternative_reason` and `replayed_alternative_reason` (null when absent), and the replay's audit row records `recorded_alternative`, `replayed_alternative`, `alternative_args_same` and `alternative_reason_same`. A steer recorded before 0027 has no stored reason or arguments, so it replays as not the same against a policy that names a reason (every `tool-steer` entry does): the older row cannot show what it said.

**The stage that decided.** A replay evaluates the policy stage only. The response always carries `recorded_stage` (the decision row's `stage`), `recorded_stage_signed` (whether the row's signature covers that stage: true for a v2 verdict, false for a row signed before v2) and `stage_replayed` (`policy`). When the recorded stage is not `policy`, the row was decided at a later gate (delegation, risk, approval, executor, ...) that a replay does not run: `same` is false and `reason` is `stage_not_replayed`, while `recorded`, `replayed` and `policy` still say what the policy stage answered then and now. For example a delegation denial replays as `recorded: allow`, `replayed: allow`, `recorded_stage: delegation`, `same: false`. This also applies to an allowed call released by an approval (stage `approval`) or a failed execution (stage `executor`). A v2 row signs its stage, so a rewritten stage fails verification before any replay. A row that claims stage `policy` is also checked against its signed `outcome` and `policy_outcome`: a policy `allow` must be `allowed`, a `deny` must be `denied`, a `steer` must be `steered`. A row that breaks this (a later gate's decision rewritten to stage `policy`) answers `same: false` with reason `stage_outcome_mismatch`. For a row signed before v2 (`recorded_stage_signed: false`) this rule is the only check of the stage, and it cannot catch an allowed call released by an approval or pre-approval whose stage was rewritten to `policy`: its signed pair is the same as a genuine policy allow. Closing the v1 window (`CONTROL_API_VERDICT_V1_NOT_AFTER`, above) removes that residual for rows decided after it. The run replay of a draft (`testruns` with `source: run`) compares policy outcomes only and does not apply this rule.

## Limitations

- The OpenAPI document does not describe these routes yet.
- Nothing sweeps the table; it grows with gateway traffic until a retention job exists.
- The gateway records an approval only when its token redeemer names it. The Tool Gateway process does; a custom embedding of the gateway package that does not leaves `approval_id` null.
- With `agp.identity` off the delegation chain is what the caller asserted: a `killed_upstream` deny applies to every call whose chain names the killed agent, but an agent can leave a killed upstream out of its chain. It is best effort there, not containment; turn `agp.identity` on for a proven chain.
