"""Google ADK adapter: a `before_tool_callback`.

Targets `google.adk.agents.LlmAgent(before_tool_callback=...)` with the signature
`(tool: BaseTool, args: dict, tool_context: ToolContext) -> Optional[dict]` (written against google-adk 1.18.0). A
returned dict skips the tool and becomes the tool's response; None lets the tool run. The gateway
executes the tool, so every answer is a dict: an allow returns `{"result": <output>}`, and deny, an
unfollowed steer or a hold return `{"error": <reason>, ...}`, ADK's convention for a failed tool.

Nothing from google.adk is imported: the callback only reads `tool.name`.
"""

from __future__ import annotations

import json
from collections.abc import Mapping

from .core import Guard
from .segments import SegmentOptions, options_for, safely

# the session's events are read at the callback and sent with the call as segments: the latest user event's
# text as `user`, the last 8 function responses as `tool_output`, each cut to its first 16 KiB (`agent_guard.segments`),
# with the call as `intent`. The model's own text and function calls are skipped. The history is read, never written,
# never logged and never put into an error. A held call's filed invocation carries no segments. `segments=False`
# turns it off; a `SegmentOptions` can only lower the bounds.


def _parts_text(content) -> str | None:
    texts = [getattr(part, "text", None) for part in (getattr(content, "parts", None) or [])]
    texts = [t for t in texts if isinstance(t, str)]
    return "\n".join(texts) if texts else None


def _history(tool_context) -> tuple:
    human, outputs = None, []
    for event in tool_context.session.events:
        content = getattr(event, "content", None)
        if getattr(event, "author", None) == "user":
            text = _parts_text(content)
            if text is not None:
                human = text
        for part in getattr(content, "parts", None) or []:
            response = getattr(part, "function_response", None)
            if response is not None:
                result = getattr(response, "response", None)
                outputs.append(result["result"] if isinstance(result, Mapping) and isinstance(result.get("result"), str)
                               else json.dumps(result, sort_keys=True, default=str))
    if human is None:
        human = _parts_text(tool_context.user_content)
    return human, outputs


class AgentGuardToolCallback:
    """Use as `LlmAgent(..., before_tool_callback=AgentGuardToolCallback(guard))`."""

    def __init__(self, guard: Guard, *, segments: bool | SegmentOptions = True):
        self.guard = guard
        self._options = None if segments is False else options_for(segments)

    def __call__(self, tool, args, tool_context=None):
        found = safely(lambda: _history(tool_context), self._options) if self._options is not None else []
        verdict = self.guard.call(tool.name, dict(args or {}), segments=found)
        if verdict.allowed:
            return {"result": verdict.output}
        answer = {"error": verdict.text(), "verdict": verdict.kind}
        if verdict.tool:
            answer.update(steer_tool=verdict.tool, steer_arguments=verdict.arguments)
        if verdict.approval_id:
            answer["approval_id"] = verdict.approval_id
        return answer
