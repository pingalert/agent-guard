# agent_guard: PingAlert Agent Guard packaged middleware

Python: `sdks/python/src/agent_guard` (part of the `pingalert-agent-guard` distribution). TypeScript: `sdks/typescript/middleware`.

Agent Guard is thin before-tool middleware over the attach clients (`sdks/python`, `sdks/typescript`). The gateway
decides and executes; an adapter turns its answer into the framework's tool-error path.

| Gateway answer | Verdict | Framework sees |
|---|---|---|
| 200 | allow | the gateway's output as the tool result |
| 403 | deny | a tool error with the reason |
| 412 steer | steer | a tool error naming the alternative; with `follow_steer=True` the alternative is called once and its result returned |
| 412 hold | approval | the approval is filed (`approval_timeout`: `None` leave it to the caller, `0` file, `>0` file and wait); not approved in time: a tool error naming the approval |

Python (standard library plus `agent_guard_attach`):

- `agent_guard.Guard(client, tool_version=1, follow_steer=False, approval_timeout=0.0)`; `.call(capability, arguments) -> Verdict`
- `agent_guard.langgraph`: `middleware(guard)` for `langchain.agents.create_agent(middleware=[...])` (`wrap_tool_call(request, handler)`); written against langchain 1.0.0 / langgraph 1.2.14, sync `wrap_tool_call` and async `awrap_tool_call`
- `agent_guard.adk`: `AgentGuardToolCallback(guard)` as `LlmAgent(before_tool_callback=...)`, `(tool, args, tool_context) -> Optional[dict]`; google-adk 1.18.0
- `agent_guard.strands`: `AgentGuardHooks(guard)` as `Agent(hooks=[...])`, a `BeforeToolCallEvent` callback; strands-agents 1.12.0 (the allow path yields a `ToolResultEvent` from a private strands module and is unverified; deny, steer and hold use `cancel_tool` and are the supported path)

TypeScript (`sdks/typescript/middleware`): `Guard`, `agentGuardMiddleware(guard)` for `createMiddleware(...)` (`wrapToolCall`) of `langchain` 1.x.

None of the frameworks is installed here: they are imported lazily and the adapters are tested with fakes of the hook signatures.

    PYTHONPATH=sdks/python/src python3 -m unittest discover -s sdks/python/tests
    ui/node_modules/.bin/vitest run --root sdks/typescript/middleware
