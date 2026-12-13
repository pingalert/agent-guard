# The Policy Advisor

This guide covers the Policy Advisor: a job in the control API that reads what the Tool Gateway decided and proposes policy changes, with the evidence for each.

- The advisor **proposes**. A person decides. It never changes a policy, a policy draft or a delegation by itself.
- A run looks at one tenant's decisions over a window (7 days by default) and applies three rules.
- A person dismisses a proposal with a reason, adds it to the tenant's policy draft, or applies it on the delegations page.
- Adding a proposal to the draft publishes nothing. The draft still needs its test run and the two-person change request of the [Policy Studio](policy-studio.md).

All routes are served by the control API under pack `agp.policy`, the pack of the [decision log](policy-decisions.md) and of the studio. With the pack off every path is the same 404, and the periodic runner skips the tenant. Tenant and caller come only from the verified identity.

## What a run reads and writes

A run reads, for one tenant:

- `policy_decisions`, the gateway's decision log;
- `delegations`, to know which grants are active;
- `hitl_approval_requests`, to know whether a person denied an approval or let it expire (that is not a gateway decision, so it is not in the log);
- `tools`, to know whether a capability is a registered tool;
- `agents`, for names.

A run writes two tables and nothing else (governance migration 0020):

| Table | Content |
|---|---|
| `policy_advisor_proposals` | one row per proposal |
| `policy_advisor_runs` | one row per tenant: when the advisor last ran and what that run counted |

A run writes no event, no draft and no delegation, and a periodic run no audit row; a "run now" writes its one audit row (`agp.policy.advisor.run`). A test compares every row of every other table before and after a run.

## The three rules

Each rule is one SQL statement over the window. Common to all three:

- A **dry run is never counted**. It shows what would be decided, not what was used or refused.
- A **call** is a decision row with outcome `allowed` or `denied`. A `flagged` or `failed` row is a second row of a call.
- Only a capability in the overlay schema's grammar is considered (lower case, dotted, at most 128 characters), so every proposal can be written into an overlay or a grant.
- A finding a person has already dismissed or converted is left out first. It takes no place in the limits below.
- Each rule raises or refreshes at most **200** proposals in one run (`MaxPerRule`). When a rule finds more, the rest are raised by later runs, as a person decides the ones before them.
- Each rule raises at most **20** new proposals for one agent in one run (`MaxNewPerAgent`). Callers that are not agents count together as one. The rest are raised by the following runs. Refreshing an open proposal does not count.

Both limits are fixed in `internal/modules/governance/sod/policyadvisor/model.go`. A run that left candidates out because of them is reported in the runner's log (see [The periodic runner](#the-periodic-runner)).

### Always approved

An agent's calls of a capability are held for a person, and a person approves every one.

It fires for an agent and a capability when, in the window:

1. at least **5** calls were released by an approval (`CONTROL_API_POLICY_ADVISOR_MIN_APPROVALS`). Approvals are counted on allowed rows only, because an approval id also appears on a later denied or failed row of the same call;
2. no call was denied for a reason other than the hold itself (`hitl_required`);
3. no approval request of that agent and capability was denied by a person or left to expire. A request belongs to the agent when the agent filed it, or when its run is a run of the agent.

Proposed action: `capped_pre_approval` with `{"agent_id","capability","max_per_day"}`. `max_per_day` is twice the number of approvals on the busiest UTC day, at least 5 and at most the overlay schema's maximum (10000).

### Clustered denials

An agent keeps being denied a capability for one reason that means "this caller is not allowed this".

It fires when at least **5** denials (`CONTROL_API_POLICY_ADVISOR_MIN_DENIALS`) share the caller, the capability and the reason, and:

- the gate that decided is one of `capability`, `policy`, `delegation` or `risk`;
- the reason is not excluded (below);
- at the first policy gate (`policy`), the reason is one of the four that gate is allowed to cluster (below);
- for the reason `no_capability`, the capability is a tool in the tenant's registry that is not deleted.

Proposed action:

- `delegation_revoke` with `{"delegation_id","capability"}` when an active delegation still grants the agent that capability. It names the oldest such grant, the one the delegation checker uses. A person applies it on the delegations page.
- otherwise `overlay_deny` with `{"capability","agent_id"}`: an explicit deny for that agent in the policy overlay.

Callers that are not agents (people and services) have no agent id. Their cluster proposes `overlay_deny` with `"agent_id": null`, a deny for every caller. Because that is broad, it is proposed only when no caller at all was allowed the capability in the window.

**Excluded reasons.** These never make a cluster, whatever the gate:

| Why | Reasons |
|---|---|
| a hold for a person | `hitl_required`, `step_up_required`, `approval_required`, `maker_checker_required` |
| a kill | `kill_switch` |
| a capability token (invalid, reused, expired, for another call) | `approval_invalid`, `approval_reused`, `approval_expired`, `approval_mismatch` |
| a rate limit | `rate_limited` |
| a dependency or evaluation fault | `risk_map_error`, `risk_gate`, `policy_evaluator_error`, `policy_bundle_missing`, `policy_unknown_outcome`, `schema_unusable`, `executor_error`, `output_withheld`, `observe_gate` |
| a malformed request | `policy_invalid_input`, `policy_input_not_authorization_subset`, `policy_secret_in_input`, `policy_sanitized`, `policy_input_too_large` |
| the tenant's published policy version cannot be enforced | `policy_version_invalid`, `policy_template_unavailable`, `policy_version_rewound` |

Any reason that ends in `_error`, `_unavailable` or `_timeout` is also left out, so a fault reason added later is not counted before it is listed. The list is `ExcludedDenialReasons` in `internal/modules/governance/sod/policyadvisor/rules.go`.

The last row is a platform fault, not the caller's. While the gateway cannot enforce a tenant's published version (for example, it has no public key, or a version row fails verification), it refuses every call of that tenant. The advisor proposes no deny and no revocation for those refusals, for any caller, with or without a delegation.

**The first policy gate clusters only four reasons.** At the gate `policy` the rule works the other way round: a reason makes a cluster only when it is listed. A reason that gate starts to write later raises nothing until it is added here.

| Reason | Meaning |
|---|---|
| `policy_unmatched` | no rule of the policy allows the caller the capability (also the answer of an explicit deny in the tenant's overlay) |
| `policy_risk_high` | the policy refuses the call at high risk |
| `policy_risk_medium` | the policy refuses the call at medium risk. The platform policy asks for an approval instead, which is recorded as `approval_required` and is excluded |
| `policy_deny` | the policy denied and gave no reason |

The list is `PolicyClusterReasons` in the same file. Every other reason of that gate raises nothing: the excluded ones above, and any reason nobody has listed.

**The other three gates are allowlists too**: they cluster only `no_capability` and `environment_not_allowed` (the tool registry), `risk_exceeded` (the risk gate), and `orphan_sponsor` and the `delegation_*` reasons (`delegation_missing`, `delegation_revoked`, `delegation_expired`, `delegation_not_yet_valid`, `delegation_capability`, `delegation_environment`, `delegation_chain_invalid`, `delegation_depth_exceeded`; the delegation checker). A reason one of these gates starts to write later raises nothing until it is added to `StageClusterReasons` in `rules.go`.

**`no_capability` needs a registered tool.** The registry answers `no_capability` for a name nobody registered and for a version that does not exist. Only the second makes a cluster: the capability must be a tool of the tenant that is not deleted. A caller that invents capability names raises nothing.

### Unused permission

A delegation grants an agent a capability the agent has not used.

It fires for a capability of a delegation when:

1. the delegation is active, and has been granted and valid since before the window began;
2. the grantee is a registered agent that is not deleted;
3. the agent had no allowed live call of that capability in the window.

Proposed action: `delegation_narrow` with `{"delegation_id","capability"}`. A person applies it on the delegations page (a grant is immutable, so narrowing means revoking it and granting again without the capability).

When two valid grants overlap, the delegation checker always uses the oldest, so the newer one never appears in the decision log. For that reason "used" means any allowed live call by the agent, whichever grant it rested on, and one proposal is raised per agent and capability, naming the oldest grant.

## A proposal

```json
{"id":"<proposal>","status":"open","rule":"clustered_denials",
 "title":"crm.export keeps being denied for support_copilot",
 "summary":"In the last 7 days, support_copilot was denied crm.export 12 times with the reason policy_unmatched. Proposed: deny this agent the capability in the policy, so that the refusal is a decision and not an omission.",
 "capability":"crm.export","agent_id":"<agent>","agent_name":"support_copilot","reason":"policy_unmatched",
 "action":{"kind":"overlay_deny","convertible":true,"params":{"capability":"crm.export","agent_id":"<agent>"}},
 "evidence":{"from":"2026-10-04T09:00:00Z","to":"2026-10-11T09:00:00Z",
  "counts":{"calls":12,"allowed":0,"denied":12,"held":0,"approved":0},
  "sample_decision_ids":["<decision>","<decision>"],
  "decisions_query":"capability=crm.export&agent_id=<agent>&outcome=denied&reason=policy_unmatched&from=2026-10-04T09%3A00%3A00Z&to=2026-10-11T09%3A00%3A00Z"},
 "created_at":"2026-10-11T09:00:00Z","updated_at":"2026-10-11T09:00:00Z",
 "dismissed_by":null,"dismissed_at":null,"dismiss_reason":null,
 "converted_by":null,"converted_at":null,"draft_id":null}
```

- `status` is `open`, `dismissed` or `converted`. It changes once.
- `reason` is the shared denial reason of a cluster, and `null` for the other two rules.
- `action.convertible` is `true` for `capped_pre_approval` and `overlay_deny`, and `false` for the two delegation kinds.
- `evidence.counts` are the live decisions of the proposal's agent and capability in the window, for every rule: `calls` (allowed plus denied), `allowed`, `denied`, `held` (denials that were a hold for a person) and `approved` (calls an approval released). For a cluster, `denied` counts every denial of that agent and capability; the summary says how many share the reason.
- `evidence.sample_decision_ids` holds at most five decision ids, newest first. It is an empty array when there are none.
- `evidence.decisions_query` is a query string for `GET /v1/policy-decisions` that lists the decisions behind the proposal.
- `agent_name` is read from the agent registry when the proposal is read. The title and the summary keep the name the agent had when the advisor last ran.

Every field is always present. An absent value is `null`, an array is never `null`, and times are RFC 3339 in UTC.

### One proposal per finding

Each proposal has a fingerprint: a digest of its rule, agent, capability, reason and action kind. It is unique per tenant.

- A run that finds the same thing again **refreshes** the open proposal: the evidence, the title and summary, and the parameters that can move (`max_per_day`, `delegation_id`). The run counts it as `unchanged`.
- A **dismissed** proposal is not raised again. Neither is a **converted** one.
- A finding with a different action is a different proposal. For example, after an `overlay_deny` was dismissed, a new grant of the capability makes the advisor propose `delegation_revoke`.

Proposals are retained. The database refuses a change to a dismissed or converted proposal, a change to what a proposal is about, and a delete.

## Routes

Reads need `audit.read` or `agent.manage`. Dismiss, convert and run need `policy.draft` and a human principal: an agent or a service that holds the role is refused with 403 `human_principal_required`. Writes go through the control API's CSRF check like every other write. An `Idempotency-Key` header is accepted and not used: a proposal is decided once, and a second attempt is 409 `not_open`.

Errors are `{"code","message","request_id","details":[]}`. `details[0]` is a fixed reason.

### `GET /v1/policy/advisor/proposals`

The tenant's proposals of one status, newest first.

| Parameter | Meaning |
|---|---|
| `status` | `open` (the default), `dismissed` or `converted` |
| `rule` | `always_approved`, `clustered_denials` or `unused_permission` |
| `limit` | 1 to 200, default 50 |
| `cursor` | the `next_cursor` of the previous page |

Answer: `{"items":[Proposal],"next_cursor":"<opaque>"}`. `next_cursor` is `null` on the last page. A parameter sent with an empty value is treated as absent. An unknown parameter, a repeated one or a malformed value is 400.

### `GET /v1/policy/advisor/proposals/{id}`

One proposal. A missing id, a malformed id and another tenant's proposal are the same 404.

### `POST /v1/policy/advisor/proposals/{id}/dismiss`

Body `{"reason":"<1 to 500 characters>"}`. Answers the proposal with `status` `dismissed`, who dismissed it and when. A proposal that is not open is 409 `not_open`.

### `POST /v1/policy/advisor/proposals/{id}/convert`

No body. Answers `{"proposal":Proposal,"draft_id":"<draft>"}`.

It adds the proposed change to the tenant's policy draft and marks the proposal converted, in one transaction:

- The draft is the tenant's most recently changed draft in state `draft`. When there is none, a draft is started from the tenant's current policy version, or from the `tool-access` template's default overlay when nothing is published.
- `capped_pre_approval` adds the entry to `pre_approvals`. If an entry for that agent and capability exists, its `max_per_day` is set to the proposed value.
- `overlay_deny` adds `{agent_id, capability}` to `deny_agent_capabilities` when the proposal names an agent, and the capability to `deny_capabilities` when it does not.
- A change that is already in the draft adds nothing: the draft is not touched and its revision does not advance.
- The change goes through the Policy Studio's own draft store. It is validated against the template's schema, it makes the draft's last test run stale, and it is audited as a draft edit by the person who converted, with `origin: policy-advisor` and an `origin_key_sha256` that the advisor's own convert row repeats.
- An `always_approved` proposal is checked again first: if, since its evidence window began, a person denied or let expire an approval of its agent and capability, or the gateway denied that pair (outside a dry run) for another reason than the hold, it is 412 `proposal_stale`.

Nothing is proposed or published. The draft still needs a passing test run and a change request that a second person approves.

Refusals:

| Status | `details[0]` | When |
|---|---|---|
| 409 | `not_open` | the proposal was already dismissed or converted |
| 409 | `not_convertible` | a delegation kind: a person applies it on the delegations page |
| 412 | `overlay_invalid` | the draft with the change would break the template's schema (for example a list that is full); JSON pointers follow |
| 412 | `too_many_drafts` | a draft would have to be started and the tenant already has 50 unpublished drafts |
| 412 | `current_version_unverified` | a draft would have to be started from the tenant's current version, and the control plane cannot verify that version (its row was altered, it is signed with a key the control API does not hold, or the control API has no public key). Repair the tenant first (`docs/operator/policy-studio.md`, "When the current version fails verification"), or start a draft from a template and convert into that. |
| 412 | `draft_template_unsupported` | the tenant's draft is for a template other than `tool-access` |
| 412 | `proposal_stale` | an `always_approved` proposal no longer holds (above); run the advisor again or dismiss it |
| 503 | `policy_drafts_unavailable` | the installation did not compose the draft store |

After a refusal the proposal is still open and the draft is unchanged.

### `GET /v1/policy/advisor/status`

`{"enabled":false,"window_days":7,"last_run_at":"2026-10-11T09:00:00Z","open":3}`. `enabled` says whether the periodic runner is on in this installation. `last_run_at` is the tenant's last run, periodic or manual, and `null` before the first.

### `POST /v1/policy/advisor/run`

No body. Runs the rules for the caller's tenant now and answers `{"ran_at":"...","created":1,"unchanged":2,"open":3}`. It works whether or not the periodic runner is on. If a run of the same tenant is in progress it waits for it and then runs. Less than one minute after the tenant's last run, periodic or manual, it is 429 `run_throttled` and runs nothing. Each run now writes one audit row.

## Audit

| Action | Resource | When |
|---|---|---|
| `agp.policy.advisor.dismiss` | `policy_advisor_proposal` | a person dismissed a proposal |
| `agp.policy.advisor.convert` | `policy_advisor_proposal` | a person added a proposal to the draft |
| `agp.policy.advisor.run` | `policy_advisor_run` | a person ran the advisor now (payload: the window and the three counts) |
| `agp.policy.draft.create` or `agp.policy.draft.update` | `policy_draft` | the draft store's own row for the same conversion, with its event |

The actor is the person, as the digest every audit row uses. The payload carries the rule, the action kind, the capability and a digest of the proposal id. It carries no id and none of the person's words (for a dismissal, only the length of the reason). The rows are written in the transaction of the decision.

A periodic run and a read are not audited. A proposal is derived data, not audit evidence; the decision log's own reads stay audited.

## The periodic runner

The advisor can run by itself inside the control API. It is off by default and allowed in every environment.

| Variable | Value | Default |
|---|---|---|
| `CONTROL_API_POLICY_ADVISOR` | `enabled` or unset | unset: no periodic runs |
| `CONTROL_API_POLICY_ADVISOR_INTERVAL` | a Go duration from `10s` to `24h` | `1h` |
| `CONTROL_API_POLICY_ADVISOR_WINDOW_DAYS` | 1 to 31 | 7 |
| `CONTROL_API_POLICY_ADVISOR_MIN_APPROVALS` | 1 to 10000 | 5 |
| `CONTROL_API_POLICY_ADVISOR_MIN_DENIALS` | 1 to 10000 | 5 |

- A value outside its bounds stops the process at boot with a message that names the variable. So does `enabled` without a database.
- The window and the two thresholds also apply to "run now", so they are read with the switch off too.
- The window is at most 31 days because that is the widest range the decision log's list accepts.

A pass starts when the control API starts and then once per interval. In a pass:

- tenants are listed through `kill.tenant_ids()`, as the campaign runner lists them;
- tenants are run one at a time, each under its own tenant's row-level security;
- a tenant without pack `agp.policy` is skipped;
- a tenant whose run fails does not stop the others, and is tried again on the next pass;
- two runs of one tenant never overlap. A run holds an advisory lock for its transaction; the periodic run skips a tenant that is being run, and "run now" waits. Several replicas may therefore run the advisor.

The runner logs one fixed line when a pass could not run every tenant.

It logs one more line when the limits of a run left candidates out: `policy advisor: <n> candidates of <m> tenants were not raised this pass (the per-run limits; raised once earlier ones are decided)`. The line carries the two counts only, no tenant and no proposal. "Run now" does not log it, and its answer is unchanged.

## Limits

- **A person's denial is read from the approval requests, not the log.** "Always approved" reads `hitl_approval_requests` for it. A request that is still pending when the window ends is not counted as denied.
- **The log names one grant per call.** For a chain of several hops it is the last one, and with overlapping grants it is always the oldest. "Unused permission" therefore works per agent and capability, not per grant.
- **An explicit deny and a missing rule look the same in the log.** Both are `policy_unmatched`. The advisor can propose a deny that the tenant's policy already contains. Converting it adds nothing; dismissing it stops it.
- **The advisor does not read the tenant's published policy.** It reasons from decisions only.
- **An open proposal is not closed by the advisor.** When the pattern stops, the proposal stays open with the evidence of the last run that found it. A person dismisses it.
- **A dismissed or converted proposal is final.** The same finding is never raised again, also when a converted draft was never published.
- **An open proposal keeps its place in the per-rule limit.** While a rule has 200 open proposals that it still finds, it raises nothing new until a person decides some of them.
- **The evidence link covers the window of the last run.** `decisions_query` carries `from` and `to`; a page that shows a relative range will show the current range instead.
- **Thresholds are per installation,** not per tenant.
- **A converted pre-approval takes effect only when it is published.** Converting writes the entry into the draft. Once the draft is tested, approved by a second person and published, the gateway's risk gate lets that agent's calls of the capability through without a hold, up to `max_per_day` a day, and holds the rest (`docs/operator/tool-gateway.md`, "Capped pre-approvals"). The `tool-access` policy itself ignores the entry.
- **The proposed cap comes from the busiest day in the window.** It is twice that day's approvals (at least 5). A person can change the number in the draft before proposing it.
- **A pre-approved call is not an approval.** Once a pre-approval is in force the calls it releases carry no approval id, so they add nothing to "always approved". The rule keeps counting the approvals that are still in the window.
- **No retention sweep.** Proposals are kept.
