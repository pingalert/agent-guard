# Attach SDK example: a LangGraph agent governed by the platform

Two things live here:

- **`demo_agent/`**: a real LangGraph agent that runs as a container in the local demo stack. Every tool call it makes goes through the attach SDK to the Tool Gateway, its
  model call goes through the SDK to the model gateway, and a call the gateway holds is filed for
  approval through the SDK: the graph pauses until a person decides, then goes on.
- **`main.py`**: the original recorded replay example. It imports no `langgraph`, opens no
  socket, and is unchanged (see "The recorded replay example" below).

## The agent

`demo_agent/graph.py` is an ordinary `langgraph` `StateGraph` with four nodes:

```
START -> planner -> tools -> planner -> ... -> summariser -> END
                \         \-> await_approval -> planner   (the call is held: pause for a person)
                 \-> END   (refused in the loop, a denied or expired approval, or the call path is broken)
```

| Node | What it does |
|---|---|
| `planner` | Decides the next move and says it as an `AIMessage`; a tool call is a normal `tool_calls` entry. The local mock model returns no tool calls, so the decision comes from the scenario's script (`plan.next_move`), not from a model. |
| `tools` | A plain function node. It makes each requested call through the packaged middleware core (`agent_guard.Guard`, `sdks/python/src/agent_guard`) over the SDK client, never over HTTP itself, and follows a steer once to the alternative the policy names, recording the two calls as one step with `steered_from`; and answers with a `ToolMessage`. The SDK's `on_before_tool` / `on_after_tool` hooks record the step. A refusal is a recorded step with its HTTP status, not an exception, and the graph routes on it. A call the gateway holds (412, `ApprovalRequired`) is filed for approval here, once, with `client.approvals.request(error)`, and gets no `ToolMessage` yet. |
| `await_approval` | Pauses the run with LangGraph's `interrupt()` until the approval is decided. Resumed with the decision, it answers the held tool call with a `ToolMessage` that carries the call's real output when it was approved and ran, and records an approval step. |
| `summariser` | Calls `client.model.complete(...)` (the model gateway) on a seeded prompt object and puts the answer, the token usage and the cost in the state. |

State: `messages` (the framework's `add_messages` reducer), `steps` (appended), `status`,
`summary`. What a run needs but must not be checkpointed (the SDK client, the step recorder, the
sleep function) is the graph's run context: `StateGraph(AgentState, context_schema=RunContext)`,
read in a node as `runtime.context`, given to `graph.invoke(..., context=...)` at the start and
again on every resume.

Four scripted scenarios (`plan.py`):

| Scenario | Calls | How the run ends |
|---|---|---|
| `allowed` | `kb.search` | `completed`, with a summary from the model gateway |
| `denied` | `kb.search`, then `crm.export` (refused, 403) | The agent says it could not export, summarises anyway: `completed` |
| `approval` | `billing.lookup` (held, 412) | The agent files the approval and the run is `waiting_for_approval`. Approved: the platform runs the held call, the agent continues with its real output and summarises, `completed`. Denied: `denied`. Expired: `expired`. In both the agent says so and makes no further call |
| `killed` | `kb.search` every 4 s, at most 15 times | `stopped` at the first refused call (engage the kill switch while it loops) |

The gateway sends no reason with a refusal: a policy refusal and a kill are the same 403 to the
agent. The reason is in the platform's audit row, which the driver reads (below). A hold is
different: the 412 says why (`hitl_required`) and gives the risk score and its breakdown, which is
what the agent files.

### A held call: pause, approval, resume

1. `client.tool.invoke("billing.lookup", ...)` raises `ApprovalRequired` (412). The error carries
   `reason`, `risk_score`, `risk_breakdown` (from the 412's `details`) and `invocation` (what was
   sent).
2. The `tools` node files it: `client.approvals.request(error)` is `POST /v1/approvals` on
   control-api, authenticated with the agent's own token for audience `control-api`, with exactly
   the held envelope and exactly the gateway's score and breakdown. The step gets the approval id.
3. The graph goes to `await_approval`, whose first statement is
   `interrupt({"approval_id": ..., "capability": ..., ...})`. `graph.invoke` returns; the state is
   in the checkpointer (`InMemorySaver`, thread id = run id). The scenario request answers with
   status `waiting_for_approval` and the approval id. The run on control-api is still `running`.
4. A watcher thread calls `client.approvals.wait(id, timeout=..., poll=2)`: it polls the approval
   with the agent's token until it is decided and, when approved, until the platform has resumed the
   held call; then it reads the call's output (`GET /v1/approvals/{id}/result`).
5. The watcher resumes the graph: `graph.invoke(Command(resume={"state": ..., "output": ...}),
   {"configurable": {"thread_id": run_id}}, context=...)`. LangGraph runs `await_approval` again from
   its first line; `interrupt()` now returns the decision. Nothing before it has an effect, so
   nothing is repeated: the tool call and the filing happened in `tools`, once.
6. Approved: the `ToolMessage` carries the real output, the planner goes on, the summariser calls
   the model gateway, the agent ends its run `succeeded`. Denied or expired: the agent says so and
   ends its run `cancelled`. Approved but the resumed call failed: `failed`.

The agent itself never runs the held call a second time: the platform's worker does, once, with
the stored invocation, when the approval is approved. `POST /v1/runs/{run_id}/resume` makes the
agent read the approval now instead of at its next poll; it resumes only a decided approval.

What is lost on a restart: the checkpointer is in memory, so a run that is waiting when the
container stops is gone. Its control-api run would stay `running` for good, so the next run start
first ends, as `cancelled`, every attached run of this agent that is still open (the agent makes
one run at a time, so such a run can only be a leftover). The approval itself stays pending and can
still be decided; nothing is waiting for it any more.

### The run on control-api

Each scenario run is one agent run, started **attached** (`"attached": true`), so no runtime of the
platform drives it and it stays `running` until the agent ends it
(`POST /v1/agents/{id}/runs/{run}/end`). The agent ends it after its last call:

| The graph reached | The run ends | |
|---|---|---|
| `completed` | `succeeded` | |
| `failed` | `failed` | a call path or the model gateway broke, an approval could not be filed or read, or the approved call failed |
| `stopped` | `cancelled` | the platform refused a call in the loop (the kill switch) |
| `denied`, `expired` | `cancelled` | a person denied the held call, or nobody decided before the approval expired |
| `timed_out` | `cancelled` | the agent stopped waiting (`DEMO_AGENT_APPROVAL_WAIT_SECONDS`, default 1800); the approval stays open |

The run timeline (`GET /v1/agent-runs/{run}/timeline`, the UI's `/agents/runs/{run}`) shows the run
while it is running because the platform links each call to it: tool calls by the agent's
authenticated identity and the run id label of the envelope, the model call by the `agent_id` and
`agent_run_id` the SDK sends (the model gateway links a completion only to a run that is still
running, which is why the run is ended after the summary), and the approval by the run id label of
the filed envelope. If no version of the agent can start a run, the scenario is refused (503): the
agent makes no call under a run the platform does not have.

### Where each call goes

| Call | Through | Authenticated by |
|---|---|---|
| Each tool call | attach SDK, `POST <tool gateway>/v1/tool-gateway/invoke` | The agent's own JWT-SVID for audience `tool-gw`. `token_file`: the SDK reads it from a file on every call, so a rotated token is used at once. It is sent to the Tool Gateway only. |
| Filing and reading an approval | attach SDK, `POST <control-api>/v1/approvals`, `GET /v1/approvals/{id}`, `GET /v1/approvals/{id}/result` | The agent's own JWT-SVID for audience `control-api` (`control_token_file`, a second file from a second sidecar). control-api accepts it on these three routes only, and only for approvals this agent filed. It is sent to control-api only, with no other identity header. |
| The model call | attach SDK, `POST <control-api>/api/v1/model-gateway/completions` | The local mock identity headers of the agent's owner, passed as `model_headers`: the route is not one an agent's token opens. The owner holds `agent.manage`, which the gateway requires to link the call to the run. |
| Run start, run end, the list of open runs | The agent's own requests, `POST <control-api>/v1/agents/{id}/runs`, `.../runs/{run}/end`, `GET /v1/agent-runs` | The same mock identity headers. Not tool calls: they tell the platform that the run exists and when it is over. |

A token has one audience, and each service refuses the other's: the Tool Gateway's token is never
sent to control-api and control-api's never to a gateway (the image tests assert both).

Every tool call of a run carries the same trace id (one span per call), the delegation chain (the
grantor the agent acts for), environment `local`, purpose `support.agent`, and the run and version
ids as envelope labels. The model call carries the same trace id.

### The service

`python -m demo_agent` serves a small standard-library HTTP endpoint:

| Route | |
|---|---|
| `GET /healthz` | The process is up; whether a run is in progress (`busy`) and which run waits for an approval (`waiting_run`, with its approval in `waiting_approval`). `active_run` and `active_scenario` name the run in progress or waiting when the agent knows its id: at once for a run started with `{"wait": false}`, from the hold on for a run the caller waits for |
| `POST /v1/scenarios/{name}` | Runs the scenario and returns its transcript as JSON. A run whose call is held answers at once with status `waiting_for_approval` and `waiting.approval_id`; it is paused, not over. One run at a time: a second request while one runs or waits is 409. Needs `Content-Type: application/json` (415 otherwise). With the JSON body `{"wait": false}` it instead answers 202 with `{"run_id", "scenario", "status": "running"}` as soon as the run exists on control-api and plays the scenario in a thread; the transcript is under `GET /v1/runs/{run_id}` once the run is over or held (404 until then). Any other body, `{}` included, waits as before |
| `GET /v1/runs` | The last 20 transcripts, newest first (run id, scenario, status, the approval a run waits on) |
| `GET /v1/runs/{run_id}` | One transcript, as it stands now (a waiting run's is replaced when the run goes on) |
| `POST /v1/runs/{run_id}/resume` | For the run that waits: read its approval now and go on if it is decided. Returns the transcript (still `waiting_for_approval` when nobody has decided). 409 for a run that is not waiting |

**It has no authentication.** It is a local demo control: Compose publishes it on 127.0.0.1 only,
and the agent refuses to start unless `DEMO_AGENT_ENVIRONMENT` is exactly `local`. Two checks keep
a web page in a browser on the same machine from driving it: the JSON content type on a POST, and
the `Host` header, which must name `127.0.0.1`, `localhost` or `demo-agent` (421 otherwise).
Transcripts are kept in memory only.

A transcript holds the run id, the trace id, each step (capability, arguments, HTTP status, error
code, the gateway's request id, a short output, the expiry of the token that was current; for a
held call the gateway's reason and risk score and the approval id; for a decided approval its
outcome and the held call's output), the summary (the model's answer, usage and cost), the
conversation, `waiting` (the approval a paused run waits on) and `run_end` (the state the agent
ended its control-api run with, and the HTTP status of that request). It never holds a token.

### Run it

The agent starts with the demo stack (`bash deploy/local/demo/up.sh`; see
[Local demo](../../docs/operator/local-demo.md), "Demo agent"). Drive it with:

```
python3 deploy/local/demo/toolcall.py agent allowed
python3 deploy/local/demo/toolcall.py agent denied
python3 deploy/local/demo/toolcall.py agent approval       # waits; decide it in another shell:
python3 deploy/local/demo/toolcall.py approvals            #   the pending approvals
python3 deploy/local/demo/toolcall.py approve <id>         #   or: deny <id>
python3 deploy/local/demo/toolcall.py agent killed         # and `toolcall.py kill engage` in another shell
python3 deploy/local/demo/toolcall.py timeline <run>       # what the platform recorded for a run
```

### Tests

Everything that does not import `langgraph` (the plans, the routing decisions, the HTTP handler
with a fake runner, the transcript, the configuration, the run start and end) is tested on the host
with the standard library, with no network:

```
python3 -m unittest discover -s examples/attach-langgraph/tests -t examples/attach-langgraph
```

The graph itself is tested inside the image, against a fake platform, for all four scenarios and
for every way an approval can end (approved and resumed, denied, expired, resume failed, not decided
in time, not filed, not readable), including that a resume repeats no call (`image_tests/`). The
build fails if a test fails:

```
docker build --target test -f deploy/local/Dockerfile.demo-agent .
```

Only `graph.py` and `runner.py` import `langgraph`; a host test checks that.

### The Python toolchain

This is the only place in the repository that installs a Python package, and only inside the
agent image. `requirements.in` holds the one requirement (`langgraph` at an exact version).
`requirements.lock` holds every distribution it pulls in, each at an exact version with the
SHA-256 of its `linux/amd64` and `linux/arm64` wheel and its declared licence. The image installs
it with `pip install --require-hashes --no-deps --only-binary=:all:`. The attach SDK is copied
into the image, not installed (it is standard library only).

To change the version: edit `requirements.in` and the `LangGraph` pin of
`deploy/toolchain.toml`, then run

```
bash examples/attach-langgraph/lock.sh
```

It runs `lock.py` inside a container of the Python image the Dockerfile pins (the host installs
nothing), resolves for both platforms, refuses any difference between them, and downloads every
locked wheel to check the hashes. Read the diff and the licence lines before committing.
`ci/version-check` compares the Dockerfile, `requirements.in` and the lock with the contract.

## The recorded replay example

`main.py` shows the attach pattern without `langgraph` and without a gateway:
`build_attach_node(client, capability, tool_version)` returns a plain `state -> state` function
that calls `client.tool.invoke(...)`, and the script replays the committed
`testdata/local-gw.httprr` through an in-process transport that never opens a socket.

```
python3 examples/attach-langgraph/main.py \
  --gateway http://127.0.0.1:18080 \
  --recorded examples/attach-langgraph/testdata/local-gw.httprr
```

`--gateway` is never dialed. The fixture was recorded from a local stub server (not the Tool
Gateway) with the fixed ids `main.py` uses, so the replay matches byte for byte; it carries no
credential. CI runs this command (`.github/workflows/attach-sdk-sample.yml`).

## What an attached call needs

`build_context()` in `main.py` and `Runner.__call__` in `demo_agent/runner.py` show the same
three things:

- `delegation_chain=(Principal(id=..., type="PRINCIPAL_TYPE_V1_USER"),)`: whom the agent acts
  for. With the gateway's identity pack on, an agent call with no chain is refused (403).
- A classification. The SDK defaults to `("INTERNAL",)` for a tool call's envelope. The model
  gateway wants lower-case tokens: `model.complete` sends the context's classification lower-cased
  by default, and a new UUIDv7 as the idempotency key. The agent passes both itself
  (`classification=["internal"]`, a key that names the run).
- `token_file` (or `token`) for the Tool Gateway only. The model client sends no `Authorization`
  header; use `model_headers` for what the model gateway needs.
- For approvals, `control_base_url` and `control_token_file` (or `control_token`): control-api and
  the agent's token for audience `control-api`. `client.approvals` uses nothing else.

The SDK copies `agent_run_id` and `agent_version_id` from the context into the envelope labels
(the gateway reads its kill subject and approval digest from them, and links the call to the run).
Gateway refusals raise `ErrorV1` subclasses (`ApprovalRequired` 412 with `.reason`, `.risk_score`,
`.risk_breakdown` and `.invocation`, `PermissionDenied` 403, `Unauthenticated` 401, `Unavailable`
503, `RateLimited` 429 with `.retry_after`). `on_before_tool` / `on_after_tool` must be plain
functions; `on_after_tool` is not called when the request got no answer.
