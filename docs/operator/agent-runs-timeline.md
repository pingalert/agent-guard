# Agent runs and the run timeline

This guide covers what the control API records about an agent run and how to read it back:
- an attached run, which stays `running` until its agent ends it;
- the list of runs across agents;
- how Tool Gateway and model gateway records are linked to a run;
- the run timeline, one read that shows what happened in a run.

All routes are served by the control API under pack `agp.core`. With the pack off every path is the same 404. Tenant and caller come only from the verified identity.

## Attached runs

`POST /v1/agents/{id}/runs` accepts one more optional field:

```json
{"agent_version_id":"<version>","purpose":"support.agent","environment":"local","attached":true}
```

- Without the field (or with `false`) nothing changes: the run is handed to the runtime adapter named by `CONTROL_API_RUNTIME`, and with the `script` adapter of the local demo it is `succeeded` within moments. The response has no `attached` key.
- With `"attached": true` the run belongs to the caller's own process, for example an agent that calls the Tool Gateway itself. The control API never hands it to a runtime adapter, so it stays `running` until it is ended. The response carries `"attached": true`.
- Every other rule of a run start applies unchanged: `agent.manage`, an `Idempotency-Key` header, and the qualification gate (412 when the version is not qualified).
- **An agent for itself (local only).** An agent principal, with its own control-api token (its JWT-SVID for audience `control-api`, see [control-api demo composition](control-api-demo-composition.md)), may start and end its own attached runs without `agent.manage`: the path agent must be the token's agent (another agent's is 404), the run is always attached whatever the body says, the version must be one of that agent's, and every other rule of a run start applies. Its audit rows and events carry `started_by=agent` and `ended_by=agent`. `agent-guard-hook` starts its runs this way.
- **`lease_until`.** When control-api runs with run taint (`CONTROL_API_RUN_TAINT=enabled`), the start answer of an attached run (and its idempotent replay) carries `lease_until`: `started_at` plus `CONTROL_API_RUN_LEASE`, the end of the run's taint lease. Attached runs are not renewed: the Tool Gateway answers `run_taint_lost` to a call naming the run two minutes after `lease_until`, so a long-lived caller starts a new run before then. No other answer carries the field.

The flag is stored in `agent_runs.attached` (governance migration 0018) and never changes after the start.

### End an attached run

`POST /v1/agents/{id}/runs/{run}/end` with an `Idempotency-Key` header and a body naming the final state:

```json
{"state":"succeeded"}
```

`state` is `succeeded`, `failed` or `cancelled`. The response is 200 with the run (the `Run` shape below). The end, its audit row (`agp.agent.run.end`) and its event (`agp.agent.run.succeeded`, `.failed` or `.cancelled`) commit together.

| Case | Status |
|---|---|
| The run was running and is attached | 200, the run is ended |
| The run already ended in the same state (any key) | 200, the stored run, nothing written |
| The run already ended in another state | 409 |
| The key was already used for another change | 409 |
| The run is not attached (its runtime adapter ends it) and not `taint_lost` | 412, `run is not attached` |
| Unknown state, unknown field, or no `Idempotency-Key` | 400 |
| No session (or an agent token that is refused) | 401 |
| The caller lacks `agent.manage` (an agent's own token is admitted only for an attached run of its own agent) | 403 |
| Pack off, or an unknown, malformed or other-tenant agent or run | 404, indistinguishable |

An attached run of a deleted agent is ended the same way: the route does not need the agent to be live, because nothing else ends an attached run. The caller still needs `agent.manage`, the run must be a run of the agent in the path, and both must belong to the caller's tenant. The other run routes under `/v1/agents/{id}` stay 404 for a deleted agent.

A kill switch does not end a run: it refuses the run's tool calls while the run stays `running`.

## List runs

`GET /v1/agent-runs` returns the tenant's runs, newest first (by start time, then id). The caller needs `agent.manage` or `audit.read`.

| Parameter | Meaning |
|---|---|
| `agent_id` | only runs of this agent |
| `state` | `running`, `succeeded`, `failed`, `cancelled` or `taint_lost` |
| `limit` | 1 to 100, default 50 |
| `cursor` | the `next_cursor` of the previous page (the id of its last run) |

Any other parameter, a repeated parameter, an empty value, a malformed id or a cursor that is not a run of the tenant is 400.

```json
{"items":[{"id":"<run>","agent_id":"<agent>","agent_name":"support_copilot","agent_version_id":"<version>",
           "agent_version_ordinal":1,"purpose":"support.agent","environment":"local","state":"running",
           "started_at":"2026-10-11T09:30:00.123456Z","ended_at":null,"attached":true}],
 "next_cursor":null}
```

`next_cursor` is `null` on the last page. Runs of a deleted agent stay in the list, and one that is attached and still `running` can be ended. Listing runs appends no audit row.

## Run state taint_lost

`taint_lost` (governance migration 0042) means the run's taint key in Valkey (`taint:run:{id}`) was lost: evicted, expired, or found owned by another tenant at a renewal. Its earlier taint is unknown, so every gateway already denies the run's calls (`run_taint_lost`); the state now says so. It is not terminal: the run has no `ended_at`, keeps its supervision lease, and is still reclaimed (`failed`, `supervisor_lost`) when its supervising replica is gone.

**Who marks it.** Only the control-api replica that supervises the run, from its own renewal of the run's taint key, never a request. With `CONTROL_API_RUN_TAINT=enabled` the key is renewed at least every 30 s, so a loss shows within about 30 s. The mark is written as the fixed system principal `00000000-0000-7000-8000-000000004178` (role `system`), with the audit row `agp.agent.run.taint_lost` and the CloudEvent `agp.agent.run.taint-lost` (`state`, `purpose`, `environment`). Neither records why the key was lost. The adapter run is not stopped. Attached runs are never marked: nothing supervises them.

After a loss reported because the replica's local lease ran out before a renewal succeeded (rather than because the key was found missing), the key may still be armed for up to 2 minutes (`taint.RunTaintGrace`): for that time the state can lead the key, showing `taint_lost` while a gateway may still admit the run's calls. The state never shows `running` while the key is lost.

Find them with `GET /v1/agent-runs?state=taint_lost`. A child run cannot start under a `taint_lost` parent (412 `parent run is not running`), and an approval of a held call of the run expires (`run_ended`), as for an ended run: after a resume the agent asks again.

### Resume a taint_lost run

`POST /v1/agents/{id}/runs/{run}/taint-resume` with an `Idempotency-Key` header and the taint the run should carry from then on:

```json
{"classification":["confidential"],"labels":["finance"]}
```

`classification` holds one to four of `public`, `internal`, `confidential` and `secret`; `labels` at most 16 labels (`^[a-z][a-z0-9-]{0,31}$`). The run resumes with these, joined with every taint label the Tool Gateway recorded on the run's decisions (bound to the run's agent) and the label `restored`, so later envelopes, decisions and policies can tell. The restored taint is staged in the run's key unarmed in the resume's transaction; the run's supervisor arms it within its end-watch interval (5 s), and the run's calls are denied until then. The resume, its audit row `agp.agent.run.taint_resume` (with the declared levels, the labels, `recorded_labels`, a count, and the hashed actor) and its CloudEvent `agp.agent.run.taint-resumed` commit together. The caller needs `kill.engage` (admin, operator): the action that lifts a containment.

| Case | Status |
|---|---|
| The run was `taint_lost` | 200, the run, `running` again |
| The same key again while the run is still `running` | 200, the run, nothing written |
| No level, an unknown level, more than four levels or 16 labels, a malformed label, an unknown field, or no or a bad `Idempotency-Key` | 400 |
| No session | 401 |
| Any role but admin and operator, or an agent principal (its own run included) | 403 |
| Pack off; another tenant's run, a run of another agent than the path's, an unknown run, or a deleted agent's run | 404 |
| The key belongs to another change, or to a resume of this run that was lost again or ended since | 409 |
| The run is not `taint_lost` | 412, `run taint is not lost` |
| The taint cannot be restored (below) | 412, `run taint cannot be restored` |
| The agent is suspended | 412, `agent is suspended pending a sponsor` |
| Run taint is not composed, or Valkey did not answer the stage | 503, the run stays `taint_lost` |

**`run taint cannot be restored`.** No resume of the run can succeed, and ending it (`cancelled` or `failed`) is the only path, when:
- more than 96 distinct labels were recorded on the run's decisions;
- a recorded label is outside the label grammar, or of a shape the audit trail refuses as a secret (a label starting `sk-`, or holding `akia`, followed by 12 or more characters, or holding `-----begin`);
- the run's key cannot take the restored taint (for example, the union would pass 128 members).

A declared label of a secret shape gives the same answer; that one is the request's, and a resume without it may succeed. A 412 `agent is suspended pending a sponsor` lasts until a sponsor reinstates the agent; ending the run stays allowed meanwhile.

### End a taint_lost run

`POST /v1/agents/{id}/runs/{run}/end` also ends a run that is not attached while it is `taint_lost`, as `cancelled` or `failed` (`succeeded` is 400); the supervising replica's end watch then stops its adapter run. The caller needs `agent.manage` (admin, operator, agent-owner); every other role is 403, and an agent principal is refused (412 `run is not attached`). Its audit row is `agp.agent.run.end` with `attached=false`; replaying its key returns the ended run. Ending stays allowed when the agent is suspended or deleted.

The run timeline shows neither the mark nor the resume: the audit trail carries both.

## How records are linked to a run

Audit payloads never carry ids (the audit writer and the database refuse any UUID in a payload). The ids that tie a record to a run are kept on the agent trail link of the audit row instead: `agent_trail_events` gained the columns `agent_run_id`, `agent_version_id` and `action_id` (shared migration 0017). The link is written in the same transaction as the audit row, so a row is never recorded without its link.

### Tool Gateway

Every audit row the gateway writes for an agent caller (`agp.tool.invoke`, `agp.tool.execute`) is linked to:
- the agent: the authenticated agent principal, never a value from the request;
- the run: the envelope label `agent_run_id`, when it is a UUIDv7;
- the agent version: the envelope label `agent_version_id`, when it is a UUIDv7;
- the action: the envelope's `action_id`.

Nothing else is read from the labels, and the audit payload is unchanged. A label that is not a UUIDv7 is ignored: the row is linked to the agent only. A caller that is not an agent is recorded exactly as before, with no link.

The run label is the caller's own statement. The timeline therefore shows a row only under a run of the same agent: an agent cannot place a record in another agent's run.

Linking an agent's rows also makes `GET /api/v1/agents/{id}/evidence-trail` return them. Links follow the agent trail's retention: they may be removed after 30 days unless the tenant is on legal hold, while the audit rows themselves are kept for 365 days. A timeline older than 30 days can therefore lose its tool and model events and keep its approvals and kills.

### Model gateway

`POST /api/v1/model-gateway/completions` accepts three more optional fields. Unknown fields are still refused.

| Field | Rule |
|---|---|
| `agent_id` | a UUIDv7; an agent of the caller's tenant |
| `agent_run_id` | a UUIDv7; a run of the caller's tenant in state `running`, and of `agent_id` when both are given |
| `trace_id` | 32 lowercase hex digits, not all zero |

```json
{"purpose":"support.agent","classification":["internal"],"model":"mock-echo","prompt_ref":"prompts/demo.txt",
 "idempotency_key":"turn-7","agent_id":"<agent>","agent_run_id":"<run>","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736"}
```

- A malformed value is 400.
- The run id alone is enough: the agent is read from the run.
- A call that sends neither `agent_id` nor `agent_run_id` is not attributed and is not subject to the rules below: it is served as before for every caller the route admits.

A call is attributed to a run only when all three hold:
1. the run exists in the caller's tenant;
2. the run's state is `running`;
3. the caller is the run's agent (the authenticated principal id is the agent's id) or the caller's role holds `agent.manage`.

A call that names only `agent_id` needs the same caller: that agent, or a role with `agent.manage`.

Everything else is 404, with the body of a missing run, so a caller cannot tell the cases apart:
- an agent or a run the tenant does not have, including another tenant's;
- a run of another agent than the `agent_id` sent;
- a run that has ended (`succeeded`, `failed` or `cancelled`);
- a caller that is neither the agent nor a holder of `agent.manage`.

The 404 is decided before the prompt is read and before any budget is reserved: nothing is spent, and no audit row, trail link or ledger entry is written. The run's state is checked once, before the provider is called, so a completion already in flight when its run is ended is still recorded against it.

With a database configured, every completion attempt that passed validation writes one audit row:
- action `agp.model.complete`, resource `agp.model`, outcome `success` or `failed`;
- payload: `model`, `purpose`, `reason`, `usage_input`, `usage_output`, `cost_micros` and a digest of the idempotency key. The reason is `completed`, or why the attempt failed: `budget_exceeded`, `provider_error`, `secret_unavailable`, `budget_unavailable`, `not_found` (no such prompt), `invalid` (an empty or oversized prompt), `run_taint_lost`, `secret_to_public`, `pii_to_public` or `run_taint_unavailable` (see Run taint below);
- the trace id is the request's `trace_id`, or the request span's when none was sent;
- never the prompt, the output or the provider key.

A call that is attributed to an agent is linked to the agent's trail. A successful call attributed to a run also appends its cost to the cost ledger (`agp_sre_cost_events`), one entry per completion, so `GET /v1/sre/cost-rollups/{run_id}` returns the run's total. A request refused before the attempt starts writes nothing: a malformed body or field, an unknown model, an attribution refused with 404, or no verified identity.

A retried completion is a second completion. The gateway does not deduplicate on `idempotency_key`: it forwards the key to the provider and stores a digest of it in the audit row, and does nothing else with it. A request sent again with the same key calls the provider again, debits the tenant budget again, and writes a second audit row and, for a run, a second ledger entry. So the audit rows, the ledger and the budget agree with each other, and each counts a retry twice: `model_calls` and `cost_micros` in the timeline, the cost roll-up and the budget all include it. They are higher than the provider's bill when the provider deduplicates on the forwarded key.

No outbox event is written for a completion.

The audit row is written after the attempt, in its own transaction. What happens when the audit store (the database) cannot be reached depends on when it fails and on whether the call names an agent or a run:

| The audit store is down | The call names `agent_id` or `agent_run_id` | The call names neither |
|---|---|---|
| before the provider is called | 503. The ids are checked against the store first, so the provider is not called and nothing is spent. Logged as `modelgw.audit_unavailable`. | The store is not read before the call, so the outage is not noticed: the provider is called and paid and the budget is debited. |
| when the row is written | The caller still gets the completion (or the error of a failed attempt). The audit row, its trail link and its ledger entry are lost. Logged as `modelgw.audit_failed`. | The caller still gets the completion (or the error of a failed attempt). The audit row is lost. Logged as `modelgw.audit_failed`. |

So an unattributed completion is never refused because the audit store is down: during an outage it is served, paid for and not audited. The `modelgw.audit_failed` log line is then the only record of it. The line carries `request_id` (the id the lost audit row would have had; empty on the ext_proc path, which has no HTTP request), `model`, `result` (`ok`, or why the attempt failed) and `cost_micros`, and never the prompt or the output. Rebuild a lost row or reconcile the spend from these lines.

The two attach SDKs send `agent_id` and `agent_run_id` from the attach context on every `complete` call, each only when it is a UUIDv7, and `trace_id` when the caller passes a trace.

**Run taint.** A completion that names a run is decided on the run's server-side taint (`taint:run:{run}`, which control-api starts with `CONTROL_API_RUN_TAINT=enabled`) joined with the request's `classification`. The run is read once, after the attribution check and before the provider key, the prompt or the budget is touched, so a refusal spends nothing and is audited and linked like any failed attempt. A running run whose key is gone, for example an attached run past its lease plus 2 minutes, is 403 with reason `run_taint_lost`; so is a run of another tenant. A public model refuses a classification that holds `secret` or `pii` (403, `secret_to_public` or `pii_to_public`; see [Model gateway](control-api-demo-composition.md#model-gateway)). The 403 body is the same for every reason (`ERROR_CODE_V1_PERMISSION_DENIED`, no details). No run-taint store, or one that cannot be read, is 503 with reason `run_taint_unavailable`. `modelgw_run_taint_total{result}` counts `merged`, `no_run`, `lost`, `tenant_mismatch` and `unavailable`, all exported from zero. The 503 logs `modelgw.run_taint_unavailable` with a `cause`: `cause=store` alone is the store-outage signal; `cancelled` is a caller that went away during the read, `invalid` a malformed run key (its completions stay 503 until the key expires: start a new run) and `no_store` a control-api without run taint.

## Run timeline

`GET /v1/agent-runs/{run}/timeline` returns the run and what happened in it. The caller needs `agent.manage` or `audit.read`. The read joins, inside the caller's tenant:
- the run, with its agent and version;
- the audit rows linked to the run (`agp.tool.invoke`, `agp.tool.execute`, `agp.model.complete`);
- the run's approvals (`hitl_approval_requests.agent_run_id`);
- the kills whose scope is the run's agent, agent version, purpose or tenant and that were engaged or re-enabled between the run's start and its end (or now, while it runs).

```json
{"run":{"id":"<run>","agent_id":"<agent>","agent_name":"support_copilot","agent_version_id":"<version>","agent_version_ordinal":1,
        "purpose":"support.agent","environment":"local","state":"succeeded",
        "started_at":"2026-10-11T09:30:00.123456Z","ended_at":"2026-10-11T09:31:12.5Z","attached":true},
 "events":[
  {"id":"run.started:<run>","at":"2026-10-11T09:30:00.123456Z","kind":"run.started","outcome":null,"reason":null,"capability":null,
   "tool_version":null,"model":null,"policy_bundle":null,"cost_micros":null,"risk_score":null,"approval_id":null,"kill_id":null,
   "action_id":null,"request_id":null,"trace_id":null,"audit_event_id":null},
  {"id":"<audit event>","at":"2026-10-11T09:30:01.2Z","kind":"tool.invoke","outcome":"denied","reason":"policy_risk_high",
   "capability":"crm.export","tool_version":1,"model":null,"policy_bundle":"demo-authz-v1@sha256:<digest>","cost_micros":null,
   "risk_score":null,"approval_id":null,"kill_id":null,"action_id":"<action>","request_id":"<request>",
   "trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","audit_event_id":"<audit event>"}],
 "totals":{"tool_calls":1,"allowed":0,"denied":1,"approvals":0,"model_calls":0,"cost_micros":0},
 "truncated":false}
```

Every field is always present. An absent value is `null`, `events` is never `null`, and times are RFC 3339 in UTC. Events are ordered by time; at the same instant `run.started` comes first and `run.ended` last, and recorded calls keep their audit order.

| Kind | Time | Outcome | What else is set |
|---|---|---|---|
| `run.started` | the run's start | `null` | nothing |
| `tool.invoke` | the gateway's decision | `allowed`, `denied`, `failed` or `flagged` | `reason`, `capability`, `tool_version`, `policy_bundle`, `action_id`, `request_id`, `trace_id`, `audit_event_id`; `risk_score` when the risk gate ran for the decision |
| `tool.execute` | the completed live call | `success` | the same fields as `tool.invoke`, without `risk_score` |
| `model.complete` | the completion | `success` or `failed` | `reason`, `model`, `cost_micros`, `request_id`, `trace_id`, `audit_event_id` |
| `approval.requested` | the request | `pending` | `capability`, `tool_version`, `risk_score`, `approval_id` |
| `approval.decided` | the decision | `approved`, `denied` or `expired` | the same fields |
| `approval.resumed` | the resume attempt | `resumed` or `failed` | the same fields |
| `kill.engaged` | the kill | `engaged` | `kill_id`; `reason` is the kill's scope (`agent`, `agent_version`, `purpose` or `tenant`) |
| `kill.reenabled` | the re-enable | `reenabled` | `kill_id`; `reason` is the kill's scope |
| `run.output` | when the runtime adapter emitted it | `null` | nothing else is set; recorded only for runs the control plane supervised (not attached runs); kept 365 days, not swept with the agent trail |
| `run.awaiting_input` | when the runtime adapter emitted it | `null` | nothing else is set; recorded only for runs the control plane supervised (not attached runs); kept 365 days, not swept with the agent trail |
| `run.resumed` | when the runtime adapter emitted it | `null` | nothing else is set; recorded only for runs the control plane supervised (not attached runs); kept 365 days, not swept with the agent trail |
| `run.ended` | the run's end | `null` | `reason` is the final state (`succeeded`, `failed` or `cancelled`) |

Notes on the fields:
- `id` is stable for a run: the audit event id for a recorded call, otherwise `<kind>:<id of the run, approval or kill>`; a runtime event is `<kind>:<run id>:<seq>`.
- `reason` of a call is the recorded reason, for example `policy_allow`, `policy_risk_high`, `policy_unmatched`, `hitl_required`, `kill_switch` or `executed`.
- `risk_score` on an approval event is the score the requester reported. On a `tool.invoke` event it is the score the gateway's risk gate computed for that decision, read from the decision log (see [policy-decisions.md](policy-decisions.md)). It is `null` when the risk gate did not run for the decision (the call was decided earlier, for example by the policy, or `agp.identity` is off for the gateway) and for a call recorded before the decision log existed. `tool.execute` and `model.complete` events never carry one.
- The text an operator typed as a kill's reason is not in the timeline; read it through the kill record (`GET /v1/kill/{id}`), which has its own permission.
- A kill engaged before the run started appears only if it was re-enabled during the run. A call it refused still shows as `denied` with reason `kill_switch`.
- A call recorded after the run ended (an agent that kept calling) is still listed, after `run.ended`.
- Tool retries and risk-threshold events are not timeline events.

`totals` are counted over every recorded row of the run:
- `tool_calls` is the number of tool calls the gateway decided, one per call: `allowed` plus `denied`. It is not the number of `tool.invoke` events. One call can have a second `tool.invoke` event (`flagged` before its decision, or `failed` when the executor of an allowed call fails or its output is withheld) and a `tool.execute` event; none of these adds to `tool_calls`.
- `allowed` and `denied` are the calls the gateway allowed and refused.
- `approvals` is the number of approval requests.
- `model_calls` is the number of completion attempts, failed ones included.
- `cost_micros` is the sum of the model calls' costs. Tool calls have no cost.

A timeline holds at most 1000 events. A run with more keeps the earliest 1000 and sets `truncated` to `true`; the totals still cover every recorded row.

Each successful read appends one audit row in the caller's tenant: action `audit.read`, resource `agent_run_timeline`, outcome `allowed`.

| Case | Status |
|---|---|
| Caller holds `agent.manage` or `audit.read` | 200 |
| A query string | 400 |
| No session | 401 |
| Any other role | 403 |
| Pack off, or an unknown, malformed or other-tenant run | 404, indistinguishable |

## Child runs and the run tree

A run can start as the child of another run (governance migration 0040). The platform records the lineage; the request never sets the root.

### Start a child run

`POST /v1/agents/{id}/runs` takes two optional body fields:
- `parent_run_id`: a running run of the same tenant, in the same environment as the new run, whose agent is active.
- `peer_call_id`: needed when the parent is a run of another agent. It names the PeerCall that lets the parent's agent call this agent: `active`, not expired, with the parent's agent as caller, this agent as callee and the run's environment. It is refused (400) on a child of the same agent's run, and without `parent_run_id`.

`root_run_id` and `hop_token_id` in a body are 400. The platform sets `root_run_id` (the parent's root, or the parent itself); `hop_token_id` stays null: per-task hop tokens do not exist yet. A child's answer carries `parent_run_id`, `root_run_id` and, across agents, `peer_call_id`; a root run's answer has none of these keys.

The checks run in this order for every caller: the parent is visible, then the relation (same agent, or a valid PeerCall), then the parent is running, its agent is active, and its environment is the run's.

| Case | Status | Message |
|---|---|---|
| Malformed `parent_run_id` or `peer_call_id`, `peer_call_id` without a parent, `peer_call_id` on a same-agent child, `root_run_id` or `hop_token_id` in the body | 400 | `invalid request` |
| Missing parent, or another tenant's | 404 | `not found` |
| Another agent's parent without `peer_call_id` | 412 | `peer call required` |
| A PeerCall that is missing, another tenant's, suspended, revoked, expired, or of other agents or another environment | 412 | `peer call does not authorize this run` |
| The parent has ended | 412 | `parent run is not running` |
| The parent's agent is suspended pending a sponsor, or deleted | 412 | `parent agent is not active` |
| The parent runs in another environment | 412 | `parent run is in another environment` |
| The same `Idempotency-Key` with another parent or PeerCall | 409 | `conflict` |

An agent token (local only) starts only its own attached runs. It may name a run of its own agent, or another agent's run through a PeerCall whose callee is itself. Any other run is 404 `not found`, the same answer as a random id, so an agent learns nothing about runs it may not name. A refused start writes nothing, and only `control_api_requests_total{group="governance",result="4xx"}` counts it; there is no per-reason counter.

The start's audit row and `agp.agent.run.started` event carry `lineage=child`, and `hop=peer_call` when a PeerCall proved the hop. They carry no id. Operator query, as the migration owner:

```sql
SELECT parent_run_id, root_run_id, peer_call_id, hop_token_id FROM agent_runs WHERE id = $1;
```

There is no holder-bound run token and there are no hop tokens yet, so a parent is what the agent claimed within these bounds; nothing proves the parent's process asked for the child.

### Read a run tree

`GET /v1/agent-runs/{root}/tree` returns the root run and every run whose root is that run: the root first, then by `started_at` and `id`. It needs `agent.manage` or `audit.read`, as the timeline does. An agent token gets 403.

Each node carries:
- the run view (as in the run list), `parent_run_id`, `root_run_id`, `peer_call_id` and `hop_token_id` (always null for now);
- `depth`: 0 for the root;
- `peer_call_state`: `active`, `suspended`, `revoked`, or `expired` for an active PeerCall past its expiry; null without a PeerCall;
- `totals`, counted as the timeline counts them;
- `taint_labels`: the distinct taint labels the Tool Gateway recorded on the node's decisions, sorted, at most 32.

Calls, cost and taint count only rows whose authenticated agent is the node's agent. Approvals are counted by the run label alone, as on the timeline, so an approval another agent of the tenant filed naming the node's run is counted. Totals come from the agent trail, which is swept after 30 days. The tree's `totals` sum the returned nodes.

A tree holds at most 500 nodes, the root included; the earliest started are kept and `truncated` is `true`. A node whose parent fell past the cap has a null `depth`. Fan-out and depth are not limited, so a caller that starts many children early can push later runs past the cap. Read a truncated tree's later runs through `GET /v1/agent-runs` or each node's timeline.

The tree is not a snapshot: a run that ends or starts during the read may show in one part and not another.

Each successful read appends one audit row: action `audit.read`, resource `agent_run_tree`, payload `nodes` and `truncated`.

| Case | Status |
|---|---|
| Caller holds `agent.manage` or `audit.read` | 200 |
| A query string | 400 |
| No session | 401 |
| Any other role, or an agent token | 403 |
| Pack off, or an unknown, malformed or other-tenant run | 404, indistinguishable |
| The run has a parent | 412 `run is not a root run`; read its `root_run_id` |

### Ending a tree

Ending a parent ends none of its children (killing a whole tree is not supported yet). To find and end children left running, list the tree's running nodes, through the tree route or as the migration owner:

```sql
SELECT id FROM agent_runs WHERE root_run_id = $1 AND state = 'running';
```

and end each through `POST /v1/agents/{id}/runs/{run}/end`. That route ends attached runs; a supervised (not attached) run is ended by its runtime adapter, and the route answers it 412 `run is not attached`.

The lineage columns are never updated. A wrongly claimed lineage is not repaired in place: end that run and start it again.

## What an attached agent must send

For an agent's calls to appear in its run's timeline:
1. Start the run with `"attached": true` and keep the returned `id`.
2. On every Tool Gateway call, authenticate as the agent and set the envelope labels `agent_run_id` (the run id) and `agent_version_id` (the version id). The attach SDKs set both from the attach context.
3. On every model gateway call, send `agent_run_id` (and `agent_id`) in the request body, while the run is `running`, and authenticate as the agent or as a principal whose role holds `agent.manage` (`admin`, `operator` or `agent-owner`). Any other caller, or a run that has ended, gets 404 and no completion. The attach SDKs send both ids from the attach context; pass a trace to also send `trace_id`.
4. When filing an approval (`POST /v1/approvals`), keep `envelope.labels.agent_run_id` set to the run id.
5. End the run with `POST /v1/agents/{id}/runs/{run}/end`.

## Limitations

- Supervision of an attached run is the agent's own job: a run whose agent exits without ending it stays `running`.
- Only the model gateway records a per-call cost.
- The OpenAPI document does not describe these routes and fields yet.
