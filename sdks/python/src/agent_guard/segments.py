"""The transcript segments an adapter sends with a tool call, assembled from the framework's own history.

Framework-neutral and stdlib only; it imports nothing from `agent_guard_attach` or any framework. The adapters
(`agent_guard.langgraph`, `.adk`, `.strands`) read their framework's history and hand the texts here.

What is sent: the latest human message as one `user` segment, then the last `max_tool_outputs` (8) tool outputs, oldest
first, as `tool_output` segments, each kept to its first `max_segment_bytes` (16 KiB) bytes. That is at most 9
segments against the gateway's cap of 16, so an injection placed beyond the last 8 tool outputs or past the 16 KiB
head of a text is not seen: a named limit. The history is read, never written, never logged and never put into an
error or a `repr`; nothing here logs.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Iterable

MAX_TOOL_OUTPUT_SEGMENTS = 8
MAX_SEGMENT_BYTES = 16 << 10
MAX_DECLARED_SEGMENTS = 16  # the gateway's cap (internal/exec/toolgw/instruction.go)


@dataclass(frozen=True)
class SegmentOptions:
    """Bounds for the assembly. Values are clamped so a caller can lower them, never exceed the defaults' ceilings:
    `max_tool_outputs` to 0..15 (with the user segment that is the gateway's 16) and `max_segment_bytes` to 1..16384."""

    max_tool_outputs: int = MAX_TOOL_OUTPUT_SEGMENTS
    max_segment_bytes: int = MAX_SEGMENT_BYTES

    def __post_init__(self):
        object.__setattr__(self, "max_tool_outputs", max(0, min(MAX_DECLARED_SEGMENTS - 1, int(self.max_tool_outputs))))
        object.__setattr__(self, "max_segment_bytes", max(1, min(MAX_SEGMENT_BYTES, int(self.max_segment_bytes))))


def options_for(segments: Any) -> SegmentOptions:
    """The options an adapter's `segments=` keyword means once it is not `False`: a `SegmentOptions`, else the defaults."""
    return segments if isinstance(segments, SegmentOptions) else SegmentOptions()


def cut(text: str, limit: int) -> str:
    """The head of `text` of at most `limit` UTF-8 bytes; a partial trailing character is dropped, so the result is valid UTF-8."""
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= limit:
        return text
    return encoded[:limit].decode("utf-8", errors="ignore")


def assemble(human: Any, tool_outputs: Iterable[Any], options: SegmentOptions) -> list[dict]:
    """The `user` segment (when `human` is a non-blank string) first, then the last `max_tool_outputs` non-blank
    tool outputs, oldest first, as `tool_output` segments. Blank means only whitespace."""
    out: list[dict] = []
    if isinstance(human, str) and human.strip():
        out.append({"origin": "user", "text": cut(human, options.max_segment_bytes)})
    outputs = [t for t in tool_outputs if isinstance(t, str) and t.strip()]
    if options.max_tool_outputs > 0:
        for text in outputs[-options.max_tool_outputs:]:
            out.append({"origin": "tool_output", "text": cut(text, options.max_segment_bytes)})
    return out


def safely(read: Callable[[], tuple], options: SegmentOptions) -> list[dict]:
    """Run a framework reader (it returns `(human, tool_outputs)`) and assemble; any exception means no segments, so a
    missing or odd history sends the call without segments (the gateway's `require_segments` is the fail-closed side)."""
    try:
        human, tool_outputs = read()
        return assemble(human, tool_outputs, options)
    except Exception:
        return []
