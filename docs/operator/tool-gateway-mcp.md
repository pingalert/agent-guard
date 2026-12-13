# The Tool Gateway's MCP endpoint

## What it is

`POST /v1/tool-gateway/mcp` lets an agent point an MCP client at the Tool Gateway. It speaks MCP 2026-07-28 over
Streamable HTTP, statelessly: one JSON-RPC 2.0 request per POST, one JSON object back, no session and no stream. It
serves two methods:

- `tools/list` returns the tools the calling agent is granted: a live tool with a version allowed in the gateway's
  environment (`TOOLGW_ENVIRONMENT`) that an active delegation to the agent names, with an open window and that
  environment. At most 256 tools, by name; each carries the version a call resolves to in `_meta`
  (`io.pingalert.agentguard/tool_version`). A version held for classification and not yet approved is never listed or
  resolved; a call that names a held version that pins an upstream MCP definition is refused `-32010` (the
  gateway's `409`, `tool definition pending approval`; see Answers). It debits the tenant's gateway quota and
  writes no decision row. The list is advisory: it checks the
  agent's own grant, not the grants above it, so a tool whose parent grant was revoked or has expired can be listed
  and its call denied by the delegation gate.
- `tools/call` is one call of `POST /v1/tool-gateway/invoke`, decided by the same gateway through every stage: the
  limiter, the identity binding, the registry, the kill switch, the run token, the run taint, the guardrail, the
  policy, the delegation, risk and approval gates, the peer-call and hybrid guards, the observe gate, the executor,
  the sanitizer and the audit rows. The endpoint only translates.

Every other method answers `-32601`. A notification (no `id`) is accepted (202) and runs nothing.

## Turning it on

Nothing to set. The route exists when `AGP_TOOLS_ENABLED=true` and `AGP_IDENTITY_ENABLED=true`; with identity off
there is no route (every call would be 401 anyway). With `TOOLGW_TRUSTED_ISSUERS=true` on the mTLS listener a client
without a certificate reaches it and authenticates by bearer, as for the invoke route.

## What a client sends

- Headers: `Content-Type: application/json`, `MCP-Protocol-Version: 2026-07-28`, `Mcp-Method` equal to the body's
  method, and on `tools/call` `Mcp-Name` equal to the tool's name (absent on every other method); the agent's
  credential exactly as for the invoke route (SVID, JWT-SVID bearer, DPoP or a trusted issuer's token); and, where
  the tenant uses them, `X-Ent-Run-Token` and the approval token header. A request whose headers disagree with its
  body is 400 and nothing runs.
- `tools/call` params: `name` (a dotted tool name), `arguments` (an object; absent is `{}`) and optionally in `_meta`:
  - `io.pingalert.agentguard/tool_version` (otherwise the newest version allowed in the environment);
  - `io.pingalert.agentguard/purpose` (`[A-Za-z0-9._:/-]{1,128}`, default `mcp.tools.call`);
  - `io.pingalert.agentguard/idempotency_key` (`[A-Za-z0-9._:/-]{1,256}`, no credential-like word such as `token` or
    `secret`): send one and reuse it when retrying, so a retry of a call already admitted under that key is refused (409) instead of
    running the tool again; without it every call gets a fresh key and a retry runs again;
  - `io.pingalert.agentguard/delegation_chain` (the invoke envelope's `delegation_chain`, checked by the gateway). Without it,
    the endpoint proposes the chain of the agent's one active direct grant of the tool in the environment (the grant
    that makes `tools/list` show it), and the gateway's delegation gate checks it like any chain. With no such grant,
    or several, nothing is proposed and the call is denied `delegation_missing`: send the chain to choose one.
- A request body is at most 1 MiB, and so is the invoke body the endpoint builds from it, which adds about 1 KiB of
  envelope to the arguments: a call whose arguments come near 1 MiB is refused `-32602` with the gateway's
  `ERROR_CODE_V1_INVALID_ARGUMENT` body, and nothing runs.

The endpoint builds the rest of the envelope itself: tenant and agent from the verified credential, a fresh action id
and, without a client key, idempotency key `mcp:<action id>`, the deployment environment, classification `internal`,
the request's trace and the label `mcp_method=tools/call`.

## Policy

A tenant policy sees an MCP call as any other: `input.capability` is the `Mcp-Name`, and `input.labels.mcp_method` is
`tools/call`. Only the MCP endpoint can set that label: an invoke body that names `mcp_method` is refused 400.

## Answers

| Gateway answer | MCP answer |
|---|---|
| 200 | result: the gateway's output as one text content, `isError: false`, and `_meta` with the request id, action id, tool version and redactions; the gateway's `X-Agent-Guard-Output-*` headers are copied |
| 200 the endpoint cannot read | JSON-RPC error `-32011`, message "the tool ran but its answer could not be read; do not retry", `data` `{"message": ...}` with no `code`, no `Retry-After` |
| 400 | JSON-RPC error `-32602`, `data` the gateway's error body |
| 401 | HTTP 401, JSON-RPC error `-32001` |
| any other (403 deny, 404, 409, 412 approval or steer, 429, 503) | JSON-RPC error `-32010`, `data` the gateway's error body as the tenant's `explain_to_agent` level wrote it; a 429 keeps `Retry-After` |

An approval the gateway asks for (412 `hitl_required`) is a `-32010` error whose `data.details` carry the reason,
the risk score and its breakdown. Through this endpoint that is where the call ends: an approval cannot be completed
through MCP yet (see Limits). `input_required` is not emitted.

Which answers a client may retry, by `data.code`:

| `data.code` | Retry? |
|---|---|
| `ERROR_CODE_V1_RESOURCE_EXHAUSTED` | yes, after `Retry-After` seconds |
| `ERROR_CODE_V1_UNAVAILABLE` from the endpoint's own registry, grant or limiter read (`data` has no `request_id`) | yes: nothing ran |
| `ERROR_CODE_V1_UNAVAILABLE` from the gateway (`data.request_id` set) | only with the same `io.pingalert.agentguard/idempotency_key`: the gateway's reservation refuses a call already admitted under that key |
| `ERROR_CODE_V1_PERMISSION_DENIED`, `ERROR_CODE_V1_FAILED_PRECONDITION`, `ERROR_CODE_V1_NOT_FOUND` | not unchanged: the same call is decided the same way (`FAILED_PRECONDITION` with the message `tool definition pending approval` is the exception: next row) |
| `ERROR_CODE_V1_FAILED_PRECONDITION` with the message `tool definition pending approval` (the call named a version held for a change-approver) | not yet: the version is held for a change-approver. Retry when its `tool_classification` change request is approved (callable on every gateway within 5 s of the approval), or call an approved version. Nothing was sent to the upstream server |
| `ERROR_CODE_V1_ALREADY_EXISTS` | no: a call with this idempotency key was already admitted and may have run |
| `-32011` (no `data.code`) | never: the tool ran |

An operator finds an MCP call in the decision log by its `request_id` (`_meta` `io.pingalert.agentguard/request_id` of a
result, `data.request_id` of a gateway error) or by the stored policy input's `labels.mcp_method = tools/call`.

## What to watch

- `toolgw_mcp_requests_total{method, result}`: `method` is `tools/list`, `tools/call` or `other`; `result` is `ok`,
  `refused` (the gateway refused the call), `unavailable` (the endpoint's own registry, grant or limiter read
  failed), `rate_limited` (a `tools/list` quota denial), `outcome_unknown` (the tool ran and its answer could not be
  read: investigate), `invalid`, `unauthenticated`, `not_found`, `unknown_method` or `notification`.
- Every `tools/call` is also in `toolgw_invocations_total`, the stage histogram and the decision log, whose stored
  policy input carries `labels.mcp_method`.
- A call refused because its version is still held counts as `refused` in `toolgw_mcp_requests_total` and as
  `toolgw_invocations_total{result="definition_pending", stage="capability"}`; its decision row's reason is
  `tool_definition_pending_approval`.

## Limits

- Tools served by an upstream MCP server are described in [Upstream MCP servers](mcp-upstream-servers.md).
- No `outputSchema` or `structuredContent`, no cursor (more than 256 granted tools are not all listed),
  no `initialize`, `ping`, resources or prompts, no SSE stream and no session.
- Approvals cannot be completed through MCP: a call that needs one ends at its `-32010` error. `POST /v1/approvals`
  takes the invoke body the endpoint built, which the agent never sees, and after approval the call is resumed on the
  invoke route, not here. The endpoint does not yet file the approval, answer `input_required` with
  an `approval_id`, or carry the `mcp_method` label on the resumed call.
- Without `io.pingalert.agentguard/idempotency_key` retries are not de-duplicated: a retry after a lost answer runs the tool
  again.
