"""The demo LangGraph agent of the local stack.

A small `langgraph` StateGraph (planner, tools, await_approval, summariser) that plays one of four
scripted scenarios as the seeded agent `support_copilot`. Every tool call goes through the in-repo
attach SDK to the Tool Gateway with the agent's own short-lived token, the model call goes through
the SDK to the model gateway, and a call the gateway holds is filed for approval through the SDK
with the agent's control-api token: the graph pauses with `interrupt()` and goes on, with the held
call's real output, once a person has approved. Each scenario is one attached agent run on
control-api, running while the agent works and ended by the agent. Local demo only.

Modules that import `langgraph`: graph.py and runner.py (tested inside the image). Everything else
(config.py, plan.py, transcript.py, runs.py, server.py) is standard library plus the SDK and is
tested on the host.
"""
