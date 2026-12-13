"""agent_guard: PingAlert Agent Guard, packaged before-tool middleware for agent frameworks.

`Guard` is the framework-neutral core: one governed tool call through the attach client, answered as
a `Verdict` (allow, deny, steer, approval). The adapters (`agent_guard.langgraph`, `agent_guard.adk`,
`agent_guard.strands`) are thin: each maps a Verdict onto its framework's tool-error path. Standard
library plus `agent_guard_attach` only; the frameworks are imported lazily and are not dependencies.
"""

from .core import CHILD_REFUSALS, ChildVerdict, Guard, Verdict
from .segments import MAX_SEGMENT_BYTES, MAX_TOOL_OUTPUT_SEGMENTS, SegmentOptions

__all__ = ["Guard", "Verdict", "ChildVerdict", "CHILD_REFUSALS", "SegmentOptions", "MAX_TOOL_OUTPUT_SEGMENTS", "MAX_SEGMENT_BYTES"]
