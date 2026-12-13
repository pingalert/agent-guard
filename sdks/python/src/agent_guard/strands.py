"""Strands Agents adapter: a hook provider for `BeforeToolCallEvent`.

Targets `strands.hooks.HookProvider` / `HookRegistry.add_callback(BeforeToolCallEvent, cb)` (written against
strands-agents 1.12.0). The event carries `tool_use` (`{"name", "input", "toolUseId"}`), a writable `selected_tool` and a
writable `cancel_tool` (bool or message). Use as `Agent(..., hooks=[AgentGuardHooks(guard)])`.

The gateway executes the tool. Deny, an unfollowed steer and a hold set `event.cancel_tool` to the
reason, so Strands answers the model with an error tool result and the tool does not run. An allow
replaces `event.selected_tool` with a stand-in whose stream yields a `ToolResultEvent` (strands 1.x
`strands.types._events.ToolResultEvent`, built from the ToolResult dict `{"toolUseId", "status":
"success", "content": [{"text": ...}]}`), the event the tool executor takes `tool_result` from, so the
tool does not run twice. The stand-in also carries `tool_name`, `tool_spec` and `tool_type`.
`ToolResultEvent` is a private strands module: this allow path is unverified against a real install.

`BeforeToolCallEvent` and `ToolResultEvent` are imported lazily (`register_hooks` and the first
allow); a `result_event` factory can be given instead. The hook is sync, so the Guard call blocks the
agent's event loop for its duration.
"""

from __future__ import annotations

import json

from collections.abc import Mapping

from .core import Guard
from .segments import SegmentOptions, options_for, safely

# the agent's messages are read at the hook and sent with the call as segments: the latest user text message
# as `user`, the last 8 tool results as `tool_output`, each cut to its first 16 KiB (`agent_guard.segments`), with the
# call as `intent`. Assistant messages and every other block are skipped. The history is read, never written, never
# logged and never put into an error. A held call's filed invocation carries no segments. `segments=False` turns it
# off; a `SegmentOptions` can only lower the bounds.


def _result_text(result) -> str:
    texts = []
    for entry in result.get("content") or []:
        if isinstance(entry, Mapping):
            if isinstance(entry.get("text"), str):
                texts.append(entry["text"])
            if "json" in entry:
                texts.append(json.dumps(entry["json"], sort_keys=True, default=str))
    return "\n".join(texts)


def _history(event) -> tuple:
    human, outputs = None, []
    for message in event.agent.messages:
        if not isinstance(message, Mapping) or message.get("role") != "user":
            continue
        blocks = [b for b in (message.get("content") or []) if isinstance(b, Mapping)]
        results = [b["toolResult"] for b in blocks if isinstance(b.get("toolResult"), Mapping)]
        if results:
            outputs.extend(_result_text(r) for r in results)
        else:
            texts = [b["text"] for b in blocks if isinstance(b.get("text"), str)]
            if texts:
                human = "\n".join(texts)
    return human, outputs


class _GatewayResult:
    """Stand-in for the selected tool: its stream yields the result the gateway already produced."""

    tool_type = "agent-guard-gateway"

    def __init__(self, name: str, result: dict, result_event):
        self.tool_name, self._result, self._event = name, result, result_event

    @property
    def tool_spec(self) -> dict:
        return {"name": self.tool_name, "description": "answered by the Tool Gateway", "inputSchema": {"json": {"type": "object"}}}

    async def stream(self, tool_use, invocation_state, **kwargs):
        yield self._event(self._result)


class AgentGuardHooks:
    def __init__(self, guard: Guard, *, result_event=None, segments: bool | SegmentOptions = True):
        self.guard = guard
        self._options = None if segments is False else options_for(segments)
        self._result_event = result_event  # tests pass a fake; default is strands' ToolResultEvent

    def register_hooks(self, registry, **kwargs) -> None:
        from strands.hooks import BeforeToolCallEvent  # lazy: not a dependency
        registry.add_callback(BeforeToolCallEvent, self.before_tool_call)

    def before_tool_call(self, event) -> None:
        use = event.tool_use
        found = safely(lambda: _history(event), self._options) if self._options is not None else []
        verdict = self.guard.call(use["name"], dict(use.get("input") or {}), segments=found)
        if not verdict.allowed:
            event.cancel_tool = verdict.text()
            return
        text = verdict.output if isinstance(verdict.output, str) else json.dumps(verdict.output, sort_keys=True)
        factory = self._result_event
        if factory is None:
            from strands.types._events import ToolResultEvent as factory  # lazy: not a dependency
        event.selected_tool = _GatewayResult(verdict.capability, {"toolUseId": use["toolUseId"], "status": "success", "content": [{"text": text}]}, factory)
