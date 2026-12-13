"""Host tests of the demo agent: everything that does not import `langgraph`. Standard library and
the in-repo attach SDK only; no network.

    python3 -m unittest discover -s examples/attach-langgraph/tests -t examples/attach-langgraph
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
for path in (ROOT / "sdks" / "python" / "src",):  # agent_guard_attach and the packaged middleware (agent_guard) are both in this tree
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))
