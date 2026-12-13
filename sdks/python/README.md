# PingAlert Agent Guard for Python

Governed tool calls for AI agents. The `pingalert-agent-guard` distribution holds two import packages:

- `agent_guard_attach`: the attach client. It wraps the Tool Gateway and Model Gateway base URLs, sends an action envelope with every tool call, and fails closed before any network call if a required telemetry attribute is missing.
- `agent_guard`: before-tool middleware built on the client. `agent_guard.Guard` makes one governed tool call and answers it as a verdict: allow, deny, steer or approval.

It uses the Python standard library only (Python 3.11 or later). This is a beta release.

## Install

    pip install --pre pingalert-agent-guard

## Attach client

```python
from agent_guard_attach import AgentGuardClient, AttachContext, Policy, Principal

ctx = AttachContext(
    tenant_id="01999999-0000-7000-8000-000000000001",
    principal=Principal(id="01999999-0000-7000-8000-0000000000aa", type="PRINCIPAL_TYPE_V1_AGENT"),
    agent_id="01999999-0000-7000-8000-0000000000b1",
    agent_version_id="01999999-0000-7000-8000-0000000000b2",
    agent_run_id="01999999-0000-7000-8000-0000000000b3",
    pack_id="agp-tools",
    purpose="support.triage",
    environment="staging",
    policy=Policy(bundle_id="platform-authz", version="platform-authz-v1", digest="sha256:..."),
)
client = AgentGuardClient(
    tool_base_url="http://127.0.0.1:18080",
    model_base_url="http://127.0.0.1:18080",
    ctx=ctx,
)
```

The identifiers above are placeholders; use the ones issued for your agent. `client.tool.invoke(capability, version, arguments, ...)` sends one governed tool call.

## Middleware

```python
from agent_guard import Guard

verdict = Guard(client).call("kb.search", {"q": "x"})
# verdict.kind is "allow", "deny", "steer" or "approval"
```

| Gateway answer | Verdict | What the framework sees |
|---|---|---|
| 200 | allow | the gateway's output as the tool result |
| 403 | deny | a tool error with the reason |
| 412 steer | steer | a tool error naming the alternative; with `follow_steer=True` the alternative is called once and its result returned |
| 412 hold | approval | the approval is filed; not approved in time, a tool error names the approval |

## Framework adapters

- `agent_guard.langgraph`: `middleware(guard)` for `langchain.agents.create_agent(middleware=[...])`.
- `agent_guard.adk`: `AgentGuardToolCallback(guard)` as `LlmAgent(before_tool_callback=...)`.
- `agent_guard.strands`: `AgentGuardHooks(guard)` as `Agent(hooks=[...])`.

The frameworks are not dependencies of this package. The adapters import them only when used, so install the framework you use yourself.

## Source and licence

Source and issues: <https://github.com/pingalert/agent-guard>. Licensed under Apache-2.0.
