#!/usr/bin/env python3
"""LangGraph attach example.

Shows how a LangGraph agent node attaches the agent_guard_attach SDK to the Tool
Gateway instead of dialing a tool provider directly: `build_attach_node`
returns a plain `state -> state` function -- the exact calling convention a
LangGraph graph node uses (see README.md "How this plugs into a real
LangGraph graph" for the langgraph.graph.StateGraph wiring). Wrapping the
node this way means the envelope and the required OTel attributes are always
injected before any tool call, whether or not the graph library itself is
present.

This script never imports the `langgraph` PyPI package: deploy/toolchain.toml
pins no Python package (LangGraph would be a new, unpinned third-party
dependency). README.md documents the exact integration point and names the
package for a future reviewed toolchain change.

There is no live Tool Gateway to dial in CI or in this repo's local dev
environment: this script always replays the committed httprr v1 fixture
(examples/attach-langgraph/testdata/local-gw.httprr) through an in-process
transport that never opens a socket. --gateway is the address a staging
deployment would use; it is never dialed here.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SDK_SRC = Path(__file__).resolve().parents[2] / "sdks" / "python" / "src"
sys.path.insert(0, str(SDK_SRC))

from agent_guard_attach import AgentGuardClient, AttachContext, Policy, Principal  # noqa: E402
from agent_guard_attach.client import ReplayMismatchError  # noqa: E402

HTTPRR_HEADER = "httprr trace v1\n"

# Fixed, deterministic ids so this script's request bytes exactly match the
# committed fixture (see testdata/README generation note below).
FIXED_TENANT_ID = "01999999-0000-7000-8000-000000000001"
FIXED_PRINCIPAL_ID = "01999999-0000-7000-8000-0000000000aa"
# The human or service the agent acts for; the gateway's delegation gate
# refuses an agent call with no chain when identity is on.
FIXED_DELEGATOR_ID = "01999999-0000-7000-8000-0000000000a0"
FIXED_AGENT_ID = "01999999-0000-7000-8000-0000000000b1"
FIXED_AGENT_VERSION_ID = "01999999-0000-7000-8000-0000000000b2"
FIXED_AGENT_RUN_ID = "01999999-0000-7000-8000-0000000000b3"
FIXED_ACTION_ID = "01999999-0000-7000-8000-0000000000c1"
FIXED_RESOURCE_ID = "01999999-0000-7000-8000-0000000000d1"
FIXED_TRACE = {"trace_id": "0123456789abcdef0123456789abcdef", "span_id": "0123456789abcdef"}
FIXED_OCCURRED_AT = "2026-09-29T12:00:00Z"


def _serialize_request(method: str, url: str, headers: dict, body: bytes, recorded_host: str) -> bytes:
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    lines = [f"{method} {path} HTTP/1.1", f"Host: {recorded_host}"]
    for h in ("Accept", "Content-Type"):
        lines.append(f"{h}: {headers.get(h, '')}")
    lines.append(f"Content-Length: {len(body)}")
    head = "\n".join(lines) + "\n\n"
    return head.encode("utf-8") + body


def _parse_response_bytes(raw: bytes):
    head, _, body = raw.partition(b"\n\n")
    lines = head.decode("utf-8").split("\n")
    status = int(lines[0].split(" ")[1])
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()
    return status, headers, body


def decode_trace(data: bytes) -> list[tuple[bytes, bytes]]:
    header = HTTPRR_HEADER.encode("utf-8")
    if not data.startswith(header):
        raise ValueError("httprr: bad header")
    rest = data[len(header):]
    xs = []
    while rest:
        nl = rest.index(b"\n")
        n1, n2 = (int(x) for x in rest[:nl].decode("ascii").split(" "))
        rest = rest[nl + 1:]
        req, resp = rest[:n1], rest[n1:n1 + n2]
        xs.append((req, resp))
        rest = rest[n1 + n2:]
    if not xs:
        raise ValueError("httprr: empty trace")
    return xs


class ReplayTransport:
    """Serves the recorded trace in order; never opens a socket. A request
    that does not match the next recorded one, or arrives after the trace is
    exhausted, raises instead of reaching any network (there is no live
    gateway for this example to reach)."""

    RECORDED_HOST = "local-gw.recorded.invalid"

    def __init__(self, exchanges: list[tuple[bytes, bytes]]):
        self._xs = exchanges
        self._next = 0

    def __call__(self, method: str, url: str, headers: dict, body: bytes):
        req_bytes = _serialize_request(method, url, headers, body, self.RECORDED_HOST)
        if self._next >= len(self._xs) or self._xs[self._next][0] != req_bytes:
            raise ReplayMismatchError("httprr replay: unexpected request; no live gateway is dialed")
        _, resp_bytes = self._xs[self._next]
        self._next += 1
        return _parse_response_bytes(resp_bytes)


def build_attach_node(client: AgentGuardClient, capability: str, tool_version: int):
    """Returns a plain `state -> state` function: the same shape a LangGraph
    graph node (or a `langgraph.prebuilt.ToolNode` wrapper) calls. See
    README.md for the langgraph.graph.StateGraph wiring."""

    def node(state: dict) -> dict:
        result = client.tool.invoke(
            capability,
            tool_version,
            state.get("arguments", {}),
            resource=state["resource"],
            dry_run=state.get("dry_run", True),
            action_id=state.get("action_id"),
            idempotency_key=state.get("idempotency_key"),
            occurred_at=state.get("occurred_at"),
            trace=state.get("trace"),
        )
        return {**state, "result": result}

    return node


def build_context() -> AttachContext:
    return AttachContext(
        tenant_id=FIXED_TENANT_ID,
        principal=Principal(id=FIXED_PRINCIPAL_ID, type="PRINCIPAL_TYPE_V1_AGENT"),
        agent_id=FIXED_AGENT_ID,
        agent_version_id=FIXED_AGENT_VERSION_ID,
        agent_run_id=FIXED_AGENT_RUN_ID,
        pack_id="agp-tools",
        purpose="agent.langgraph_demo",
        environment="local",
        # The policy evaluator denies an empty classification; the SDK would
        # default to INTERNAL, stated here so the choice is visible.
        classification=("INTERNAL",),
        # Default chain for every call from this context (a call can pass its own).
        delegation_chain=(Principal(id=FIXED_DELEGATOR_ID, type="PRINCIPAL_TYPE_V1_USER"),),
        policy=Policy(
            bundle_id="platform-authz",
            version="platform-authz-v1",
            digest="sha256:b4a16e58aee20a151ff0978bde07b7404d77eaaa7cc8637ebc0ae188b73639c6",
        ),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateway", required=True, help="Tool Gateway base URL (never dialed; replay only)")
    parser.add_argument("--recorded", required=True, help="Path to an httprr v1 fixture to replay")
    parser.add_argument("--token-file", default=None,
                        help="File holding the agent bearer token; re-read on every call so a rotated token is used")
    args = parser.parse_args(argv)

    exchanges = decode_trace(Path(args.recorded).read_bytes())
    transport = ReplayTransport(exchanges)
    client = AgentGuardClient(
        tool_base_url=args.gateway, model_base_url=args.gateway, ctx=build_context(), transport=transport,
        token_file=args.token_file,
    )

    node = build_attach_node(client, "dataset.read", 1)
    state = {
        "resource": {"type": "dataset", "id": FIXED_RESOURCE_ID},
        "arguments": {"dataset": "support-tickets", "limit": 3},
        "dry_run": True,
        "action_id": FIXED_ACTION_ID,
        "idempotency_key": "langgraph-demo-1",
        "occurred_at": FIXED_OCCURRED_AT,
        "trace": FIXED_TRACE,
    }
    out_state = node(state)
    result = out_state["result"]
    print(json.dumps({
        "decision": result["decision"],
        "capability": result["capability"],
        "dry_run": result["dry_run"],
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
