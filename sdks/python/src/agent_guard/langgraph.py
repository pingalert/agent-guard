"""LangGraph / LangChain adapter: a tool-call middleware.

Targets `langchain.agents.middleware.AgentMiddleware.wrap_tool_call(self, request, handler)` as used
by `langchain.agents.create_agent(..., middleware=[...])` (written against langchain 1.0.0 on
langgraph 1.2.14 and langchain-core 1.6.9, the pins of examples/attach-langgraph/requirements.lock). `request.tool_call` is
`{"name", "args", "id"}`; the hook returns a `langchain_core.messages.ToolMessage`.

The gateway executes the tool, so `handler` (the framework's own tool run) is not called: an allow
answers with the gateway's output as a success ToolMessage; deny, a steer that is not followed, and a
hold answer with `status="error"` and the reason, which is the framework's tool-error path (the model
sees it and can recover).

`ToolMessage` and `AgentMiddleware` are imported lazily (`AgentGuardToolGuard` imports nothing).
`middleware(guard)` builds the class a real `create_agent` accepts, which must subclass AgentMiddleware.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Mapping
from typing import Any, Callable

from .core import Guard
from .segments import SegmentOptions, options_for, safely

# the framework's own history is read at the hook and sent with the call as segments: the latest human
# message as `user`, the last 8 tool outputs as `tool_output`, each cut to its first 16 KiB (`agent_guard.segments`),
# with the call as `intent`. `ai`, `system` and every other kind are skipped. The history is read, never written,
# never logged and never put into an error. A held call's filed invocation carries no segments. `segments=False`
# turns it off; a `SegmentOptions` can only lower the bounds.
_HUMAN = ("human", "user")


def _field(message, name):
    return message.get(name) if isinstance(message, Mapping) else getattr(message, name, None)


def _text(content) -> str | None:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = [b if isinstance(b, str) else b.get("text") for b in content if isinstance(b, str) or (isinstance(b, Mapping) and b.get("type") == "text")]
        return "\n".join(p for p in parts if isinstance(p, str))
    return None


def _history(request) -> tuple:
    state = getattr(request, "state", None)
    messages = state.get("messages") if isinstance(state, Mapping) else getattr(state, "messages", None)
    human, outputs = None, []
    if not isinstance(messages, (list, tuple)):
        return human, outputs
    for message in messages:
        kind = _field(message, "type")
        if kind is None:
            kind = _field(message, "role")
        if kind in _HUMAN:
            human = _text(_field(message, "content"))
        elif kind == "tool":
            outputs.append(_text(_field(message, "content")))
    return human, outputs


class AgentGuardToolGuard:
    def __init__(self, guard: Guard, *, message: Callable[..., Any] | None = None, segments: bool | SegmentOptions = True):
        self.guard = guard
        self._options = None if segments is False else options_for(segments)
        self._message = message  # tests pass a fake; default is langchain_core's ToolMessage

    def wrap_tool_call(self, request, handler=None):
        call = request.tool_call
        found = safely(lambda: _history(request), self._options) if self._options is not None else []
        verdict = self.guard.call(call["name"], dict(call.get("args") or {}), segments=found)
        if verdict.allowed:
            content = verdict.output if isinstance(verdict.output, str) else json.dumps(verdict.output, sort_keys=True)
            return self._make(content, call, verdict.capability, "success")
        return self._make(verdict.text(), call, call["name"], "error")

    async def awrap_tool_call(self, request, handler=None):
        """The async hook (`ainvoke` / `astream` use it; a sync-only middleware would be bypassed there).
        The Guard is blocking, so it runs in a worker thread and the event loop stays free."""
        return await asyncio.to_thread(self.wrap_tool_call, request, handler)

    def _make(self, content: str, call: dict, name: str, status: str):
        factory = self._message
        if factory is None:
            from langchain_core.messages import ToolMessage as factory  # lazy: not a dependency
        return factory(content=content, tool_call_id=call["id"], name=name, status=status)


def middleware(guard: Guard, *, segments: bool | SegmentOptions = True):
    """The middleware object for `create_agent(middleware=[middleware(guard)])`."""
    from langchain.agents.middleware import AgentMiddleware  # lazy: not a dependency

    class AgentGuardMiddleware(AgentGuardToolGuard, AgentMiddleware):
        def __init__(self):
            AgentGuardToolGuard.__init__(self, guard, segments=segments)

    return AgentGuardMiddleware()
