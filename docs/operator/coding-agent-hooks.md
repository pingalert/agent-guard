# Hooks for coding agents (`agent-guard-hook`)

`agent-guard-hook` puts a coding agent's actions under the Tool Gateway's policy. The agent calls it from its own pre-action hook. It is one binary with one adapter per agent:

| Subcommand | Agent | Contract |
|---|---|---|
| `agent-guard-hook claude-code` | Claude Code | `PreToolUse` command hook |
| `agent-guard-hook cursor` | Cursor | hooks file, version 1 (`.cursor/hooks.json`) |
| `agent-guard-hook generic` | any other agent | the pre-command contract below |

Build it with `go build -o agent-guard-hook ./cmd/agent-guard-hook`. It is not part of any image or chart.

## What it asks

Each hook event becomes one of four actions. Each action is one capability in the tenant's tool registry (`POST /v1/tools`, `POST /v1/tools/{name}/versions`). The capability is named `<AGENT_GUARD_CAPABILITY_PREFIX>.<kind>`; the prefix defaults to `coding`.

| Kind | Capability | Arguments sent |
|---|---|---|
| `shell` | `coding.shell` | `{"command": "<command line>"}` |
| `edit` | `coding.edit` | `{"path": "<file path>"}` |
| `fetch` | `coding.fetch` | `{"url": "<URL>"}` |
| `exec` | `coding.exec` | `{"tool": "<tool name>", "args": {...}}` |

`args` is present only when the event carries extra arguments. Today that means an MCP tool's input, or the `args` of a generic request. The gateway validates the arguments against the tool version's JSON schema, so each version's schema must accept this shape. For example, for `coding.shell`:

```json
{"type": "object", "required": ["command"], "properties": {"command": {"type": "string"}, "args": {"type": "object"}}, "additionalProperties": false}
```

The tool versions must allow the environment named by `AGENT_GUARD_ENVIRONMENT`.

`agent-guard-hook` sends the action to `POST /v1/tool-gateway/invoke` as a **dry run** (`"dry_run": true`). The gateway does everything except run the action: authentication, the tenant's policy version, the risk gate and the holds, plus its audit and decision rows. A dry run is never sent to an executor, so the gateway runs nothing. The agent runs the action itself after an allow. In the audit trail and the decision log these calls are dry runs with the label `hook=<adapter>`.

## Verdicts

| Gateway answer | Verdict | What the agent is told |
|---|---|---|
| 200 `application/json` with `dry_run: true`, `decision: allow`, a UUIDv7 `request_id` and this action's `action_id` | `allow` | proceed |
| any other 2xx, or a 200 of any other shape | `deny` | blocked, "the tool gateway's answer is not a dry-run allow of this action" |
| 403 | `deny` | blocked, denied by policy (the request id names the audit row) |
| 412 `reason=steer` | `steer` | blocked, with the alternative tool, its arguments and the policy's reason |
| 412 `reason=hitl_required` | `require_approval` | blocked, with the approvals link (`AGENT_GUARD_CONSOLE_URL` + `/approvals/inbox`) |
| any other 412 (for example `step_up_required`) | `deny` | blocked, `held: <reason>` |
| any other 4xx (400, 401, 404, 409, 413, 429, ...) | `deny` | blocked, with the reason (invalid arguments, credential rejected, unknown tenant or pack, rate limited, ...) |
| a 4xx whose body is not ErrorV1 (a proxy or WAF refusal) | `deny` | blocked, "refused (HTTP n) with an answer that is not the tool gateway's ErrorV1" |
| no answer: connection error, time-out, 5xx, or a redirect (never followed) | `deny` (fail closed) | blocked, "the tool gateway could not be reached" |
| the agent's run start (below) not answered by control-api: no answer, a time-out, a 5xx (such as the 503 control-api answers when the run taint, the database, the audit or the outbox is unavailable) or a redirect | `deny` (fail closed) | blocked, "control-api could not be reached to start the agent's run"; the gateway is not called |
| the agent's run start refused or malformed: any 4xx, any 2xx other than a 201 that is a started attached run of this tenant and agent version, or a body over 1 MiB | `deny` | blocked, "control-api refused to start the agent's run (HTTP n)" or "control-api's answer is not a started attached run of this agent version"; the gateway is not called |

**Fail open.** With `AGENT_GUARD_HOOK_FAIL_OPEN=1` (exactly `1`), an action goes ahead when the gateway cannot be reached. Every time this happens, `agent-guard-hook` writes a `WARNING` line on stderr and puts it in the answer shown to the user (Claude Code `systemMessage`, Cursor `userMessage`, generic `reason`). The setting covers only the two "not answered" rows of the table (the gateway's and the run start's); under it, a run start control-api does not answer lets the action through with the warning "control-api could not be reached to start the agent's run", and the gateway is not called. Every other answer (any 2xx or 4xx), a malformed hook event, a missing or malformed setting and an internal failure of `agent-guard-hook` are blocks whatever its value.

**Internal failures.** A panic inside `agent-guard-hook` is answered as a block in the adapter's own form. Any exit status or output an adapter does not document (a killed process, for example) must be treated as a block by whatever runs the hook.

**Approvals.** `require_approval` blocks the action and points at the console's approvals inbox. `agent-guard-hook` does not file an approval itself, and the message says so. An approval of a dry run has nothing to resume, so approving it does not let a later attempt through. A held hook action is never approved or released by the hook: a person approves through the normal routes (the approvals inbox; `toolcall.py approve <id>` in the demo), and the agent's own approval flow releases the call. Until a hook files approvals, change the policy or the risk inputs.

## Environment

The gateway URL, the credentials and the identities come from these variables. `agent-guard-hook` never prints or logs a credential. One of `AGENT_GUARD_RUN_ID`, `AGENT_GUARD_RUN_RELAY=1` (hosted) or the pair `AGENT_GUARD_CONTROL_API_URL` and `AGENT_GUARD_CONTROL_API_TOKEN_FILE` (local) is required; setting more than one, or none, is a block.

| Variable | Required | Meaning |
|---|---|---|
| `AGENT_GUARD_GATEWAY_URL` | yes | `https://host[:port]` of the Tool Gateway (or the full `.../v1/tool-gateway/invoke` URL). `http://` is accepted only for a loopback host, such as the local demo's `http://127.0.0.1:18443`. |
| `AGENT_GUARD_AGENT_TOKEN_FILE` | yes | A file that holds the agent's bearer credential: a JWT-SVID for the gateway's audience. Something else keeps the file fresh, such as a SPIFFE helper or `cmd/local-svid` in the local demo. It must be a regular file with no group or other permissions (mode 0600 or stricter); anything else is a block. |
| `AGENT_GUARD_TENANT_ID` | yes | The tenant (UUIDv7). |
| `AGENT_GUARD_AGENT_ID` | yes | The agent principal (UUIDv7). It must be the agent named in the credential. |
| `AGENT_GUARD_AGENT_VERSION_ID` | yes | The agent version (UUIDv7). The gateway reads the kill switch and observe gate from it. |
| `AGENT_GUARD_CONTROL_API_URL` | one of these | `https://host[:port]` of control-api, where `agent-guard-hook` starts the agent's own attached run (see "The agent's run"). `http://` is accepted only for a loopback host, such as the local demo's `http://127.0.0.1:18080`. Exclusive with `AGENT_GUARD_RUN_ID`. |
| `AGENT_GUARD_CONTROL_API_TOKEN_FILE` | with `AGENT_GUARD_CONTROL_API_URL` | A file that holds the agent's JWT-SVID for the audience `control-api` (`local-svid --audience control-api` in the demo). The same file rules as `AGENT_GUARD_AGENT_TOKEN_FILE`. |
| `AGENT_GUARD_STATE_DIR` | no | Where the run state is kept. Default `$XDG_STATE_HOME/agent-guard-hook`, else `$HOME/.local/state/agent-guard-hook`. An absolute path; created with mode 0700. |
| `AGENT_GUARD_RUN_ID` | one of these | A run you started and manage (UUIDv7): a run started through `POST /v1/agents/{id}/runs` (`{"agent_version_id": ..., "purpose": ..., "environment": ..., "attached": true}`) and still within its lease. `agent-guard-hook` then starts and ends nothing. Exclusive with `AGENT_GUARD_CONTROL_API_URL` and `AGENT_GUARD_CONTROL_API_TOKEN_FILE`. |
| `AGENT_GUARD_RUN_RELAY` | one of these | `1` (hosted topologies): `agent-guard-hook` starts, rotates and ends the agent's own attached run through the Tool Gateway's run relay at `AGENT_GUARD_GATEWAY_URL`, with `AGENT_GUARD_AGENT_TOKEN_FILE` (see "The agent's run", "Hosted"). Any other value is a block. Exclusive with `AGENT_GUARD_RUN_ID`, `AGENT_GUARD_CONTROL_API_URL` and `AGENT_GUARD_CONTROL_API_TOKEN_FILE`, and refused together with `AGENT_GUARD_HOOK_FAIL_OPEN=1`. |
| `AGENT_GUARD_ENVIRONMENT` | yes | The call's environment, as the tool versions name it (`dev`, `staging`, `prod-saas`, ...). |
| `AGENT_GUARD_DELEGATED_BY` | no | The user the agent acts for (UUIDv7). It is sent as the delegation chain, which the identity pack requires. |
| `AGENT_GUARD_PURPOSE` | no | The envelope purpose. Default `coding.agent`. |
| `AGENT_GUARD_CAPABILITY_PREFIX` | no | The capability prefix. Default `coding`. |
| `AGENT_GUARD_TOOL_VERSION` | no | The tool version ordinal. Default `1`. |
| `AGENT_GUARD_POLICY_BUNDLE_ID`, `AGENT_GUARD_POLICY_VERSION`, `AGENT_GUARD_POLICY_DIGEST` | no | The policy reference in the envelope. It is informational: the gateway decides with the tenant's published policy. Defaults `agent-guard-hook`, `1`, `unpinned`. |
| `AGENT_GUARD_CONSOLE_URL` | no | The console base URL, used for the approvals link. |
| `AGENT_GUARD_HOOK_TIMEOUT_SECONDS` | no | The time of the whole hook event, 1 to 60. Default `10`. The lock wait, the run start and the gateway ask share it, and the superseded run's end gets only what is left, so `agent-guard-hook` answers within it plus local file work. |
| `AGENT_GUARD_HOOK_FAIL_OPEN` | no | `1` lets actions proceed when the gateway cannot be reached (logged). Refused (a block) with `AGENT_GUARD_RUN_RELAY=1`. |

### The agent's run

The gateway reads the run taint of every agent call that names a run (see [Tool Gateway](tool-gateway.md), "Run taint and run binding"). Where its run-taint store is on (the hosted topologies and the local compose demo), a run that was never started, or whose lease has ended, is denied `run_taint_lost`: a 403, which `AGENT_GUARD_HOOK_FAIL_OPEN` never lifts. So `agent-guard-hook` names a run it started itself:

- **The start.** Without `AGENT_GUARD_RUN_ID`, `agent-guard-hook` starts an attached run of its own agent, with a fresh Idempotency-Key, at one of two endpoints. Locally: `POST /v1/agents/{AGENT_GUARD_AGENT_ID}/runs` on `AGENT_GUARD_CONTROL_API_URL`, with the agent's control-api token, body `{"agent_version_id", "purpose", "environment", "attached": true}`. Hosted (`AGENT_GUARD_RUN_RELAY=1`): `POST /v1/tool-gateway/runs` on `AGENT_GUARD_GATEWAY_URL`, with the agent's gateway token, body `{"agent_version_id", "purpose", "environment"}` (the relay names the agent from the SVID and forces `attached`). control-api answers 201 with the run and `lease_until`, the end of its taint lease. The agent may start and end only its own attached runs (the path agent must be the token's; the run is always attached).
- **The state.** The run id is kept in a private state file in `AGENT_GUARD_STATE_DIR`, one per control-api URL (or relay origin), tenant, agent, version, environment, purpose, adapter and hook session (Claude Code `session_id`, Cursor `conversation_id`, the generic request's `session`). The directory must be mode 0700 or stricter and not a link (otherwise every call is a block naming `AGENT_GUARD_STATE_DIR`); the files are written 0600 through a rename, are named by a SHA-256 digest and hold no credential. A file that is foreign, broken or not private is ignored and replaced.
- **Rotation.** A run is used until five sixths of its lease (`lease_until` minus `started_at`; 30 minutes when control-api reports none) have passed on this machine's clock, or until the clock goes back before the run's start. Then a new run is started, and the superseded one is ended `succeeded` after the gateway's answer, only within the hook's time-out. When control-api cannot be reached at rotation, the previous run is still named until its lease ends; after that the hook blocks (or fails open).
- **The end.** Claude Code's `SessionEnd` ends the session's run and removes its state. Cursor and generic sessions have no end event: their runs rotate and are left running, and stay `running` in the run list (their taint keys expire two minutes after their lease).
- **Parallel hooks.** Hooks of one session share one run through a lock file. A lock is waited for at most half of the hook's remaining time, and a lock older than 60 s is broken; either way, at worst one extra run is started and left running.
- **Growth.** One state file of at most 4 KiB per session, never pruned, plus the `.tmp` file of a hook that crashed mid-write. The directory is safe to delete at any time; the cost is one new run per active session.
- **Runs left running** (a crash, Cursor, generic sessions, a start answer lost to a time-out): list them with `GET /v1/agent-runs?state=running&agent_id=<agent>` and end each with `POST /v1/agents/{id}/runs/{run}/end`.
- **Hosted.** control-api accepts an agent's own token only in the local topology. In hosted topologies (staging, prod-saas, dedicated) set `AGENT_GUARD_RUN_RELAY=1`: `agent-guard-hook` starts and rotates its run with `POST /v1/tool-gateway/runs` and ends it with `POST /v1/tool-gateway/runs/end` (`{"run_id", "state"}`), both at `AGENT_GUARD_GATEWAY_URL` with `AGENT_GUARD_AGENT_TOKEN_FILE`; it needs no second token. The Tool Gateway verifies the agent's SVID and calls control-api's service listener for that agent only (see [Tool Gateway](tool-gateway.md), "Run relay (hosted)"). The chart switch is `agp.tools.gateway.runRelay.enabled`.
  - **Prerequisite.** Hosted `agent-guard-hook` reaches the gateway only through a transport that does not exist in the hosted chart today. The hosted gateway listener requires a client certificate and refuses a certificate together with a bearer (`ambiguous_credentials`), while `agent-guard-hook` always sends `AGENT_GUARD_AGENT_TOKEN_FILE` as a bearer and presents no certificate. It needs either a SPIFFE-aware local proxy that presents the agent's X.509-SVID and drops the `Authorization` header, or an optional client certificate (trusted issuers, with a SPIRE JWT-SVID bearer), which the chart does not configure yet. Until one exists, keep `AGENT_GUARD_RUN_ID` with operator-started runs; invoke has the same gap.
  - **Fail-open is refused.** `AGENT_GUARD_RUN_RELAY=1` together with `AGENT_GUARD_HOOK_FAIL_OPEN=1` is a configuration block: the relay is hosted only, where fail-open is forbidden.
  - **The relay's answers.** A 503 (control-api or the relay's counter unavailable, or no answer in time), another 5xx or no answer is "control-api could not be reached to start the agent's run through the Tool Gateway's run relay": a block, and at rotation the previous run stays named while its lease holds. A 429 (this agent's run starts over the relay's per-minute limit) is a block ("over its per-minute limit (HTTP 429)"), except at rotation, where the previous run stays named while its lease holds. A 502 means control-api refused the relay itself (its SPIFFE ID lacks the allowlist group `agent-run-relay`) or answered with a run of another tenant, agent or version: always a block, with no fallback. A 404 means the relay is not configured (`agp.tools.gateway.runRelay.enabled` off), the tenant lacks `agp.core`, `agp.tools` or `agp.identity`, or the agent or version is not the caller's: a block naming the status.
  - **Time-outs.** Keep `AGENT_GUARD_HOOK_TIMEOUT_SECONDS` above `TOOLGW_RUN_RELAY_TIMEOUT` (default 5 s; the hook's default is 10 s). A hook that gives up first can cancel a start control-api is committing, which leaves an orphan `running` run; end such runs as under "Runs left running".
  - Where the gateway has no run-taint store (hybrid-dp, ci), a call naming a run answers 503, which `agent-guard-hook` treats as an unreachable gateway: `AGENT_GUARD_HOOK_FAIL_OPEN=1` would then skip the gateway entirely, with no decision and no row, so it must not be set in hosted topologies.
- **Taint.** Each rotation starts a run with an empty taint. Nothing merges taint into an `agent-guard-hook` run today, so nothing is lost now.

### `AGENT_GUARD_*` and the SDKs

The SDKs read **no environment variables**: `agent_guard_attach` (Python) and the TypeScript package take everything through constructor arguments, and the `AGENT_GUARD_*` names exist only in `agent-guard-hook`. They are not renamed after the SDKs' arguments; this is how they line up, for a team that moves between the two:

| `agent-guard-hook` | SDK (Python `AttachContext` / `AgentGuardClient`; TypeScript in camelCase) |
|---|---|
| `AGENT_GUARD_GATEWAY_URL` | `tool_base_url` (`toolBaseUrl`) |
| `AGENT_GUARD_AGENT_TOKEN_FILE` | `token_file` (the SDK also takes `token`) |
| `AGENT_GUARD_TENANT_ID` | `AttachContext.tenant_id` |
| `AGENT_GUARD_AGENT_ID` | `AttachContext.agent_id` (and `principal`) |
| `AGENT_GUARD_AGENT_VERSION_ID` | `AttachContext.agent_version_id` |
| `AGENT_GUARD_RUN_ID` | `AttachContext.agent_run_id` |
| `AGENT_GUARD_ENVIRONMENT` | `AttachContext.environment` |
| `AGENT_GUARD_PURPOSE` | `AttachContext.purpose` |
| `AGENT_GUARD_DELEGATED_BY` | `AttachContext.delegation_chain` (one user) |
| `AGENT_GUARD_POLICY_BUNDLE_ID`, `AGENT_GUARD_POLICY_VERSION`, `AGENT_GUARD_POLICY_DIGEST` | `AttachContext.policy` (`bundle_id`, `version`, `digest`) |
| `AGENT_GUARD_TOOL_VERSION` | the `tool_version` argument of `tool.invoke` |
| `AGENT_GUARD_CONSOLE_URL`, `AGENT_GUARD_HOOK_TIMEOUT_SECONDS`, `AGENT_GUARD_HOOK_FAIL_OPEN`, `AGENT_GUARD_CAPABILITY_PREFIX` | no SDK counterpart (hook behaviour) |
| `AGENT_GUARD_CONTROL_API_URL`, `AGENT_GUARD_CONTROL_API_TOKEN_FILE`, `AGENT_GUARD_RUN_RELAY`, `AGENT_GUARD_STATE_DIR` | no SDK counterpart (the SDKs take a run id; the demo agent starts its run as its owner) |

**The policy reference.** The envelope must carry a policy reference with a non-empty bundle id, version and digest, so `agent-guard-hook` fills in `agent-guard-hook`, `1` and `unpinned` when the three variables are unset. They are labels only: the gateway never trusts them and decides with the tenant's published policy version (or the platform policy), and each decision row names the version that decided (`tool-access-v1@sha256:...`). Set them only to put your own bundle name into the request for correlation.

The coding agent passes its environment on to the hook. Set these variables where the agent is started, for example in a wrapper script or a dev container. Do not put them in a committed settings file.

The hook's own configuration can be changed through the tools it governs. Give the tenant a policy that denies `coding.edit` (and `coding.shell` commands that write) on `settings*.json` in the project's `.claude` directory, `.cursor/hooks.json`, the token file and the wrapper script.

> **Where the agent message shapes come from.** The Claude Code hook contract (exit codes, `systemMessage`) and the Cursor version 1 hooks contract (`permission`, `userMessage`, `agentMessage`) are written from the vendors' documentation as of October 2026. They have not been checked against a running agent of a later release; check the vendor's current hook documentation before relying on a message shape. The generic contract below is agent-guard-hook's own.

## Claude Code

Add a `PreToolUse` hook, and a `SessionEnd` hook that ends the session's run, to `settings.json` in the project's `.claude` directory (project), or to `~/.claude/settings.json` (user):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": ".*",
        "hooks": [{ "type": "command", "command": "agent-guard-hook claude-code", "timeout": 30 }]
      }
    ],
    "SessionEnd": [{ "hooks": [{ "type": "command", "command": "agent-guard-hook claude-code" }] }]
  }
}
```

- The event on stdin carries `tool_name` and `tool_input`. The mapping is `Bash` → `shell` (`command`); `Edit`, `Write` and `MultiEdit` → `edit` (`file_path`); `NotebookEdit` → `edit` (`notebook_path`); `WebFetch` → `fetch` (`url`); every other tool (`mcp__<server>__<tool>`, `WebSearch`, `Task`, `Skill`, any tool Claude Code adds later) → `exec`, with the tool name as `tool` and `tool_input` as `args`.
- Only the read-only tools `Read`, `Glob`, `Grep`, `LS`, `NotebookRead`, `TodoWrite` and `BashOutput`, and hook events other than `PreToolUse`, are let through without a request; `SessionEnd` ends the session's run (best effort, never a block, no output). The matcher only narrows what reaches `agent-guard-hook`; it is not the boundary. The matcher `.*` (every tool) is the safe choice; the narrower one above leaves tools it does not name ungoverned.
- Allow: exit 0, and Claude Code's own permission rules still apply (stdout is empty, or carries a `systemMessage` under fail open). Block: exit 2, with the reason on stderr, which Claude Code shows to the model. A missing field for a mapped tool (for example `Bash` without `command`) is a block.
- Claude Code treats an exit status other than 0 and 2 (a killed process, for example) as a non-blocking error. If you wrap `agent-guard-hook` in a script, pass its exit status through unchanged and never turn exit 2 into anything else.
- Keep the hook `timeout` above `AGENT_GUARD_HOOK_TIMEOUT_SECONDS`: the hook answers within `AGENT_GUARD_HOOK_TIMEOUT_SECONDS` plus local file work, run start included.

## Cursor

`agent-guard-hook cursor` targets the version 1 hooks file of Cursor 1.7 (`.cursor/hooks.json` in the project or `~/.cursor/hooks.json`):

```json
{
  "version": 1,
  "hooks": {
    "beforeShellExecution": [{ "command": "agent-guard-hook cursor" }],
    "beforeMCPExecution": [{ "command": "agent-guard-hook cursor" }]
  }
}
```

- The event on stdin carries `hook_event_name` and the common fields (`conversation_id`, `generation_id`, `workspace_roots`). The agent's run is kept per `conversation_id`; version 1 has no conversation-end event, so the run is never ended by the hook (it rotates).
- `beforeShellExecution` (`command`, `cwd`) is a `shell` action.
- `beforeMCPExecution` (`tool_name`, `tool_input`) is an `exec` action. `tool_input` may be an object or a string that holds one; any other string is sent as `{"input": "..."}`.
- The answer is on stdout with exit 0: `{"permission":"allow"}` (with a `userMessage` under fail open) or `{"permission":"deny","userMessage":"...","agentMessage":"..."}`. `agentMessage` carries the reason, the alternative or the approvals link.
- An event that cannot be read, or that has no `hook_event_name`, is answered with a deny.
- `beforeReadFile` is answered `{"permission":"allow"}` without a request. Other events get no output. Version 1 has a closed set of events, and none of the others can refuse an action before it happens.
- Treat any other exit status, or an exit 0 without a JSON answer for the two decided events, as a block. Cursor may treat a crashed hook as an allow, so do not wrap `agent-guard-hook` in a script that can fail on its own.
- Cursor's version 1 contract has no event before a file edit (`afterFileEdit` runs after the edit) and none before a web fetch. Under Cursor, edits and fetches are therefore not governed.

## Generic pre-command contract

For any agent that can run a command before an action and act on its exit status:

```
agent-guard-hook generic < request.json
```

Request (stdin, one JSON object, unknown fields refused):

```json
{"kind": "shell", "target": "make deploy", "args": {"cwd": "/work/app"}, "session": "build-42"}
```

- `kind`: `shell`, `edit`, `fetch` or `exec`.
- `target`: the command line, file path, URL or tool name. Required.
- `args`: an optional object, sent to the gateway as `args`.
- `session`: optional, at most 256 printable characters: the session the agent's own run is kept for (one run per session; without it, one run for every request). There is no session end: the run rotates.

Answer (stdout, one JSON object):

```json
{"decision": "steer", "reason": "use the dry-run deploy", "alternative": {"tool": "coding.shell", "kind": "shell", "args": {"command": "make deploy-plan"}}, "request_id": "<uuidv7>"}
```

- `decision`: `allow`, `deny`, `steer` or `require_approval`.
- `reason`: why. Under fail open it is `fail-open: ...`.
- `alternative` (steer only): the tool, its kind when it is one of the four hook capabilities, and its arguments (the policy's JSON object, verbatim) when the policy named any.
- `approval_url` (`require_approval`, when `AGENT_GUARD_CONSOLE_URL` is set) and `request_id` (the gateway's request id), when known.

The exit status is 0 for `allow` and 1 for anything else. A malformed request is `deny` with exit 1. Exit 2 means a usage error (no or unknown subcommand). The caller must treat every exit status other than 0, and an exit 0 without a `decision` of `allow` on stdout, as a block.
