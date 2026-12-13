# Upstream MCP servers as tool executors

## What it is

A tool registered in the tool registry can be served by one of the tenant's upstream MCP servers. The Tool Gateway
then executes a call of that tool by sending `tools/call` to the server, after every stage of the invoke pipeline has
allowed it (authentication, quota, identity, registry, kill switch, run token and taint, guardrail, policy,
delegation, risk and approval, peer call, bundle, observe gate and the pre-execute audit row). Nothing reaches an
upstream server any other way.

Each version of such a tool pins the server's definition of the tool: its name, title, description, input schema,
output schema and annotations, and the SHA-256 digest of their canonical JSON. Before every call the gateway reads
the server's `tools/list` and compares. If the server lists another definition, lists the tool twice or no longer
lists it, the call is refused `409` with the message `tool definition changed` (code `FAILED_PRECONDITION`), nothing
is sent to the tool, and the version is **quarantined**: every later call of it is refused the same way at the
registry stage, with a decision row whose reason is `tool_definition_changed`, even if the server goes back to the
pinned definition. The refusal reaches every gateway within 5 s (the capability cache) of the quarantine; calls in
that window still re-check the live definition before anything is sent.

## Registering a server and pinning a tool

0. The deployment binds each capability to its server and upstream tool; the registry cannot change it (see
   Deployment configuration). A version pinning any other server or tool is refused `503` and nothing is sent.
1. Register the server: `POST /v1/mcp-servers` with `name` (a dotted name such as `github.mcp`), `endpoint_ref` (an
   opaque label for your records) and `declared_tools` (role `mcp.register`: admin, operator or agent-owner). The
   registry never connects to it.
2. Register the tool bound to it: `POST /v1/tools` with `mcp_server_ref` set to the server's name.
3. Pin a version: `POST /v1/tools/{name}/versions` with `base_risk`, `reversibility`, `environments` and
   `mcp_definition`, the tool object exactly as the server's `tools/list` returns it. Do not send `json_schema` or
   `description`: the version takes them from the definition. Members other than the six pinned ones (`_meta`,
   `icons`, `execution`) are ignored.
4. Every version that pins a definition is held, whatever its class: it reads `pending_classification` until the
   maker files a `tool_classification` change request (`POST /v1/change-requests`, kind `tool_classification`, naming
   the tool, the version and its class) and a change-approver who is not the version's author approves it. Until
   then the gateway's MCP endpoint does not list or resolve the version, and a call that names the version is
   refused `409` with the message `tool definition pending approval` (code `FAILED_PRECONDITION`) at the registry
   stage, with a decision row whose reason is `tool_definition_pending_approval`; nothing is sent to the server. The
   approved version is callable on every gateway within 5 s (the capability cache) of the approval; a version whose
   request is rejected stays refused. While one version of a tool waits for its review, a further version that needs
   one is refused `412` `classification_pending`.

The registry scores the definition's text for prompt injection when it pins it: every string of the six pinned
members (the description and title, and every description, title, property name, enum value and default inside the
schemas and annotations), with the same detector and threshold the gateway applies to tool output (70 of 100). When
`CONTROL_API_INJECTION_MODEL` is set, the same text (its first 64 KiB) is also scored by that model, once per pin,
under the maker's tenant and its model budget, within 10 seconds; a tenant without the `exec.modelgw` pack is not
asked. No score refuses a pin: a flagged definition is pinned and held like every other, and the change-approver
decides. Approving the version's change request accepts the definition, flagged or not; to refuse it, reject the
change request (the version then stays held and is never listed). The detector is a list of English phrases and
patterns and the model a second opinion: a definition neither flags still needs the reviewer's reading.

The version's `mcp_definition` reports the server, the tool's name there, the stored definition, its `digest`,
`injection` and, once quarantined, `quarantine.observed_digest` (null when the server did not list the tool exactly
once) and `quarantine.quarantined_at`. `injection` holds the detector's `score` (0 to 100) and `signals`, `flagged`
(the detector flagged it, or the model scored it 70 or more), `scored_at` and `model`: null when no model was
configured at pin time, else its `status` (`scored`, `unusable`, `unavailable`: the model failed or timed out, or
`not_entitled`), `classifier` (`modelgw:<model>@<prompt version>`) and `score`. A definition longer than the detector
reads (64 KiB) is flagged with the signal `truncated`. Review a flagged definition before approving it: read every
string the signals point at, and prefer asking the server's owner to fix it.

## Re-approving a changed definition

A quarantined version stays quarantined. Read the server's new definition, review it (a changed description can carry
instructions to the model; a changed schema can widen what the tool accepts), and pin it as a new version (step 3).
Callers that name no version use the newest one; callers that pin the old version keep getting `409` until they move.
The gateway's MCP endpoint (`POST /v1/tool-gateway/mcp`) does not list a tool in `tools/list` while its newest
version is quarantined; a `tools/call` of it without a version is still refused `409`. A new version that re-pins
the definition is held for a change-approver (step 4); once approved, the tool is listed again at that version.

When the changed definition the gateway found scores as a prompt injection, the gateway also logs
`toolgw.mcp.definition_flagged` (warning, with the capability, server, `injection_score` and `injection_signals`):
treat it as an attack on the agent, not a routine change. A changed definition the server lists twice, or that
cannot be read, is not scored, so the absence of this line does not clear a change.

Pins made by an earlier control-api keep their classification (held only if they lowered the class) and have no kept score:
their `injection` is the detector's score of the stored definition, computed on every read, with `scored_at` and
`model` null. After upgrading, read each such version (`GET /v1/tools/{name}/versions`) and re-pin any whose
`injection.flagged` is true; the flagged version stays listed to agents until the new, held version is approved.

## Deployment configuration

Upstream servers use the webhook executor's outbound settings, and one setting of their own turns result checking
on (see Protocol).

| What | Where |
| --- | --- |
| Capability binding (required) | secret `toolgw/mcp/<tenant_id>/binding/<capability>` = `<server name>/<upstream tool name>` |
| Server URL (https only) | secret `toolgw/mcp/<tenant_id>/<server name>/url` in the gateway's secret provider (`TOOLGW_SECRET_DIR`) |
| Standing access token | secret `toolgw/mcp/<tenant_id>/<server name>/access-token`, sent as `Authorization: Bearer` |
| Minted token instead | a `token_exchange` entry for the tenant and tool in `TOOLGW_WEBHOOK_BROKER` (RFC 8693, as for webhooks), whose audience names this server |
| Allowed hosts | the server's `host:port` in `TOOLGW_WEBHOOK_ALLOWED_HOSTS` |
| Timeout, breaker | `TOOLGW_WEBHOOK_TIMEOUT_SECONDS` per request, `TOOLGW_WEBHOOK_BREAKER_*` |
| Result checking against `outputSchema` (off by default) | `TOOLGW_WEBHOOK_MCP_CHECK_OUTPUT_SCHEMA=true`; unset or `false` is off |

A missing or different binding, a URL that is not https, a host not in the allowlist, a link-local, multicast or
unspecified destination, a redirect, a missing URL or token, or a token that is not a plain bearer value refuses the
call with `503` and sends nothing. One `token_exchange` entry serves every version of its capability: for a
capability bound to an MCP server its audience must name that server, or the minted token reaches a recipient
outside its audience.

## Protocol

MCP `2026-07-28`, stateless Streamable HTTP, no MCP SDK: one `POST` per JSON-RPC request with
`MCP-Protocol-Version: 2026-07-28`, `Mcp-Method` and, on `tools/call`, `Mcp-Name`; `Accept: application/json,
text/event-stream`. The gateway reads an `application/json` answer or the first matching response of an event stream,
at most 1 MiB per answer (each `tools/list` page), and closes an event stream once its answer is read. It follows
`nextCursor` for at most 16 pages of `tools/list`, all within one `TOOLGW_WEBHOOK_TIMEOUT_SECONDS`, so a call holds
at most two timeouts: the whole `tools/list`, then `tools/call`. `tools/call` carries the call's W3C
`traceparent` in `params._meta` and is never retried. Servers that need `initialize` or a session (MCP 2025-06-18 and
older) are not supported.

The call's output is the server's `result` object as it is (`content`, `isError`, `structuredContent`), sanitized,
scored and scrubbed of the access token like any tool output. A result with `isError: true` is a completed call.

Result checking is off by default: the result is returned as the server sent it, whatever the definition's
`outputSchema`. To turn it on, set `TOOLGW_WEBHOOK_MCP_CHECK_OUTPUT_SCHEMA=true` (any value other than `true` or
`false` is invalid, and the executor is then not installed, so every live call is refused `503`); the gateway logs the
warning `toolgw.mcp.output_schema_check_enabled` at startup. The check runs a third-party JSON Schema validator that
has no work budget of its own, inside the gateway's static bounds below. The worst cases measured within those
bounds cost about 2 to 3.5 s of CPU and about 250 MB of memory per call, on the shared gateway, so turn it on only
when every upstream server whose pinned tools declare an `outputSchema` is trusted.

With checking on, when the pinned definition has an `outputSchema` (JSON Schema draft 2020-12; the only `$schema`
accepted is 2020-12's, and no external reference is ever loaded), the result's `structuredContent` must conform to it. A result
without `structuredContent` is accepted only as an error report (`isError: true`). Any other result is withheld: the
call is refused `503` (`ERROR_CODE_V1_UNAVAILABLE`), the decision row is `failed` with reason
`output_schema_mismatch` at stage `executor`, and nothing of the result reaches the caller or the logs. The tool has
run and its result cannot be fetched again: a retry with the same idempotency key is refused `409`
(`ERROR_CODE_V1_ALREADY_EXISTS`) and never reaches the server, and a retry with a new key, including an MCP
`tools/call` without `io.pingalert.agentguard/idempotency_key` (which gets a new key every call), runs the tool, and its side
effect, again. The `content` blocks are not compared with `structuredContent`. Other members of the result are not
checked either. A definition without an `outputSchema` is not checked. Validation is about what the server sent: the
redaction of secrets and spotlighting still change what the caller receives afterwards. A schema whose references
fan out (the same definitions combined again and again), that uses `$dynamicRef` or `$recursiveRef`, or that asserts
the `regex` format (only a resource declaring draft-04, -06 or -07 asserts formats) cannot be checked within the
gateway's bound, and every call of it is refused `output_schema_mismatch`. The bound counts the subschemas a value
may meet, each value an `enum` lists and each `const` (twice), each `minimum`, `maximum`, `exclusiveMinimum`,
`exclusiveMaximum`, `multipleOf` and integer type, each name `required`, `dependentRequired` and `dependencies` list
or look up, `uniqueItems` (as 20) and long chains of `$ref` applied to one value, times the values in the result, a
long number counting as several (64 digits as nine) and a value counting once more for every 32 levels it nests: a
large result under a wide schema (a long `enum` under `items`) is refused the same way. It also counts the passes
over the result's text, in the same budget: every subschema applied to a string copies it, and each `pattern` and
`patternProperties` pattern (by its compiled size), length keyword, `uniqueItems`, `enum` value and asserted format
walks it again. A schema whose patterns are large or many, or that applies thousands of subschemas to a long string,
is refused the same way against a long result: a pattern of 1,000 steps (`[ab]{1000}c`) allows about 260 KB of text,
and a result of 1 MiB of text allows about three identifier patterns (`^[a-z0-9-]{1,40}$`). A schema whose patterns
together compile to more than about 131,000 steps (131 patterns of `[ab]{1000}c`, or 512 Unicode classes such as
`\pL`) is refused on every call, whatever the result. So is a result or a schema holding a number longer than 64
characters or with an exponent beyond 400 either way (`1e401`, `1e-401`): the gateway compares numbers exactly, at a
cost that grows with their length. Every value counts twice, because the failing branches of `anyOf` and `oneOf`
keep a little memory each. Under `uniqueItems`, an array of more than 20 items also counts the comparisons between
its items that share a hash (the validator's hash does not tell strings split at different places, or numbers that
differ only in sign, apart): a result with too many is refused the same way.

## What to watch

- `toolgw_mcp_upstream_calls_total{outcome}`: `ok`, `definition_changed`, and the failure reasons `tool_not_bound`,
  `url_unavailable`, `url_not_allowed`, `credential_unavailable`, `circuit_open`, `upstream_unreachable`,
  `upstream_status`, `upstream_invalid`, `upstream_error`, `list_too_long`, `invalid_call`, and with result checking
  on `output_schema_mismatch` (the result did not conform to the pinned `outputSchema`; counted as a breaker failure)
  and `output_schema_unusable` (a pinned `outputSchema` the gateway cannot compile; the registry never pins one).
  Alert on any `definition_changed`, and on a run of `output_schema_mismatch` for one tool.
- Log line `toolgw.mcp.definition_flagged` (warning): a changed definition that also scores as a prompt injection.
- Decision rows with reason `output_schema_mismatch` (stage `executor`): the tool ran and its result was withheld.
- Log lines `toolgw.tool_quarantined` (warning, with capability, version and server) and `toolgw.quarantine_failed`
  (error: the call was still refused; the next call finds the change again).
- Decision rows with reason `tool_definition_changed` (stage `capability` for a quarantined version, `executor` for
  the call that found the change).
- Decision rows with reason `tool_definition_pending_approval` (stage `capability`): a call named a pinned version that
  still waits for its change-approver. `toolgw_invocations_total{result="definition_pending", stage="capability"}`
  counts them; a steady count means a caller uses a version nobody approved, or an approval is stuck.
- A quarantine that holds moves `toolgw_invocations_total{result="definition_changed"}` from stage `execute` to stage
  `capability`; repeated `execute` counts for one version mean the quarantine write is failing (see
  `toolgw.quarantine_failed`).

## Rollback

Rolling control-api back to a release without pin scoring makes new pins declared again when they lower nothing, and refuses flagged
definitions `400` again; versions already held stay held, and their kept scores are ignored. Do not run governance
0049's down migration outside an empty local or CI database.

Rolling the image back stops calling upstream servers: a pinned version then goes to the webhook executor, which
finds no executor URL for it and refuses the call (`503`). The tables of governance 0047 stay and are ignored.
Rolling back also stops enforcing quarantines: if `toolgw/webhook/<tenant>/<capability>/executor-url` exists for a
pinned capability, its quarantined versions run on that webhook; remove it, or delete the tool, first.

Rolling the Tool Gateway back to an earlier release stops refusing `tool_definition_pending_approval`: a call that names a
pinned version still waiting for its change-approver runs at the worst class again (high risk, irreversible)
instead of being refused `409`. Nothing is stored that the older gateway cannot read; its decision rows with that
reason stay as history.
