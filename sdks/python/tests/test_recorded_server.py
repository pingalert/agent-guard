"""Unit tests for the agent_guard_attach SDK against a recorded local stub server.

Fixture format: this repo's httprr v1 convention, first established by
internal/modules/dataeval/graders/llmjudge/httptest_integration_test.go
(header line "httprr trace v1\n", then per-exchange "<reqlen> <resplen>\n"
followed by the raw request bytes then the raw response bytes). Requests are
serialized canonically with a fixed Host header (the real stub's port is
random) and WITHOUT credentials, so the fixture never carries a secret.

Set AGP_ATTACH_RECORD=1 to re-record sdks/python/tests/testdata/recorded-gw.httprr
from a real local http.server stub over a real loopback socket, driven by the
SDK's own production (urllib) transport. Default CI never sets this: it
replays the fixture and never dials the network -- an unexpected request (one
that does not match the next recorded exchange) fails instead of reaching out.
"""

from __future__ import annotations

import json
import os
import re
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SDK_SRC = TESTS_DIR.parent / "src"
sys.path.insert(0, str(SDK_SRC))

from agent_guard_attach.client import (  # noqa: E402
    AgentGuardClient,
    ErrorV1,
    ReplayMismatchError,
    urllib_transport,
)
from agent_guard_attach.envelope import AttachContext, Policy, Principal  # noqa: E402
from agent_guard_attach.otel import (  # noqa: E402
    REQUIRED_ATTRIBUTES,
    MissingAttributesError,
    build_attributes,
)

# attach-fix tests ride along so the CI command naming this file runs them.
from test_attach_fixes import AuthTest, EnvelopeTest, ErrorsTest, HooksTest, ModelAttributionTest  # noqa: E402,F401
from test_approvals import (  # noqa: E402,F401 --: the approvals tests ride along for the same reason
    HoldDetailsTest, InvocationTest, ModelDefaultsTest, ReadTest, RequestTest, WaitTest)

FIXTURE_PATH = TESTS_DIR / "testdata" / "recorded-gw.httprr"
HTTPRR_HEADER = "httprr trace v1\n"
RECORDED_HOST = "gw.recorded.invalid"
REPO_ROOT = TESTS_DIR.parents[2]
OBSERVE_GATE_SRC = REPO_ROOT / "internal" / "exec" / "toolgw" / "observe" / "coverage.go"


# --- httprr v1 canonical serialization (test-only; production transport never
# needs this -- only the record/replay harness does) ------------------------


def _serialize_request(method: str, url: str, headers: dict, body: bytes) -> bytes:
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    lines = [f"{method} {path} HTTP/1.1", f"Host: {RECORDED_HOST}"]
    for h in ("Accept", "Content-Type"):
        v = headers.get(h, "")
        lines.append(f"{h}: {v}")
    lines.append(f"Content-Length: {len(body)}")
    head = "\n".join(lines) + "\n\n"
    return head.encode("utf-8") + body


def _serialize_response(status: int, reason: str, headers: dict, body: bytes) -> bytes:
    lines = [f"HTTP/1.1 {status:03d} {reason}"]
    for h in ("Cache-Control", "Content-Type"):
        v = headers.get(h, "")
        if v:
            lines.append(f"{h}: {v}")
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


def encode_trace(exchanges: list[tuple[bytes, bytes]]) -> bytes:
    out = [HTTPRR_HEADER.encode("utf-8")]
    for req, resp in exchanges:
        out.append(f"{len(req)} {len(resp)}\n".encode("utf-8"))
        out.append(req)
        out.append(resp)
    return b"".join(out)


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


class _ReplayTransport:
    """Serves a decoded trace in order; never touches the network. A request
    that differs from the next recorded one, or arrives after the trace is
    exhausted, raises ReplayMismatchError instead of making any real call."""

    def __init__(self, exchanges: list[tuple[bytes, bytes]]):
        self._xs = exchanges
        self._next = 0

    def __call__(self, method: str, url: str, headers: dict, body: bytes):
        req_bytes = _serialize_request(method, url, headers, body)
        if self._next >= len(self._xs) or self._xs[self._next][0] != req_bytes:
            raise ReplayMismatchError("httprr replay: unexpected request")
        _, resp_bytes = self._xs[self._next]
        self._next += 1
        return _parse_response_bytes(resp_bytes)


class _RecordingTransport:
    """Wraps a real transport and captures each exchange for -record mode."""

    def __init__(self, base):
        self._base = base
        self.exchanges: list[tuple[bytes, bytes]] = []

    def __call__(self, method: str, url: str, headers: dict, body: bytes):
        req_bytes = _serialize_request(method, url, headers, body)
        status, resp_headers, resp_body = self._base(method, url, headers, body)
        reason = {200: "OK", 400: "Bad Request", 403: "Forbidden", 404: "Not Found"}.get(status, "Error")
        resp_bytes = _serialize_response(status, reason, resp_headers, resp_body)
        self.exchanges.append((req_bytes, resp_bytes))
        return status, resp_headers, resp_body


# --- local stub gateway (real http.server over a real loopback socket) -----


class _StubHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # silence
        pass

    def _write(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        req = json.loads(raw)
        if self.path == "/v1/tool-gateway/invoke":
            env = req.get("envelope") or {}
            cap = env.get("capability", "")
            if cap == "denied.capability":
                self._write(403, {"code": "ERROR_CODE_V1_PERMISSION_DENIED", "message": "denied", "request_id": env.get("action_id", "")})
                return
            self._write(200, {
                "request_id": env.get("action_id", ""),
                "action_id": env.get("action_id", ""),
                "capability": cap,
                "tool_version": req.get("tool_version"),
                "dry_run": bool(req.get("dry_run", False)),
                "decision": "allow",
                "output": {"echo": req.get("arguments")},
                "redactions": [],
            })
            return
        if self.path == "/api/v1/model-gateway/completions":
            self._write(200, {
                "model": req.get("model"),
                "output": '{"score":95}',
                "usage": {"input_tokens": 10, "output_tokens": 3},
                "cost_micros": 130,
                "idempotency_key": req.get("idempotency_key"),
            })
            return
        self._write(404, {"code": "ERROR_CODE_V1_NOT_FOUND", "message": "not found", "request_id": ""})


class _Stub:
    def __enter__(self):
        self.server = HTTPServer(("127.0.0.1", 0), _StubHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


def _fixed_ctx() -> AttachContext:
    return AttachContext(
        tenant_id="01999999-0000-7000-8000-000000000001",
        principal=Principal(id="01999999-0000-7000-8000-0000000000aa", type="PRINCIPAL_TYPE_V1_AGENT"),
        agent_id="01999999-0000-7000-8000-0000000000b1",
        agent_version_id="01999999-0000-7000-8000-0000000000b2",
        agent_run_id="01999999-0000-7000-8000-0000000000b3",
        pack_id="agp-tools",
        purpose="support.triage",
        environment="staging",
        policy=Policy(bundle_id="platform-authz", version="platform-authz-v1",
                       digest="sha256:b4a16e58aee20a151ff0978bde07b7404d77eaaa7cc8637ebc0ae188b73639c6"),
    )


FIXED_ACTION_ID = "01999999-0000-7000-8000-0000000000c1"
FIXED_RESOURCE_ID = "01999999-0000-7000-8000-0000000000d1"
FIXED_TRACE = {"trace_id": "0123456789abcdef0123456789abcdef", "span_id": "0123456789abcdef"}
FIXED_OCCURRED_AT = "2026-09-29T12:00:00Z"


def _run_scenario(client: AgentGuardClient):
    """Fixed, deterministic call sequence so record and replay byte-match."""
    out = []
    out.append(client.tool.invoke(
        "dataset.read", 1, {"dataset": "support-tickets", "limit": 3},
        resource={"type": "dataset", "id": FIXED_RESOURCE_ID},
        dry_run=True, action_id=FIXED_ACTION_ID, idempotency_key="attach-sdk-test-1",
        occurred_at=FIXED_OCCURRED_AT, trace=FIXED_TRACE,
    ))
    try:
        client.tool.invoke(
            "denied.capability", 1, {}, resource={"type": "dataset", "id": FIXED_RESOURCE_ID},
            dry_run=True, action_id=FIXED_ACTION_ID, idempotency_key="attach-sdk-test-2",
            occurred_at=FIXED_OCCURRED_AT, trace=FIXED_TRACE,
        )
        out.append(None)
    except ErrorV1 as e:
        out.append(e.code)
    out.append(client.model.complete(
        "fake-judge-small", "prompts/p1.txt", purpose="eval.llm_judge",
        idempotency_key="attach-sdk-test-3", trace=FIXED_TRACE,
    ))
    return out


class RecordedServerTest(unittest.TestCase):
    def test_record_or_replay_matches_fixture(self):
        if os.environ.get("AGP_ATTACH_RECORD") == "1":
            with _Stub() as stub:
                rec = _RecordingTransport(urllib_transport)
                client = AgentGuardClient(tool_base_url=stub.base_url, model_base_url=stub.base_url,
                                          ctx=_fixed_ctx(), transport=rec)
                _run_scenario(client)
                FIXTURE_PATH.write_bytes(encode_trace(rec.exchanges))
            return
        exchanges = decode_trace(FIXTURE_PATH.read_bytes())
        transport = _ReplayTransport(exchanges)
        client = AgentGuardClient(tool_base_url="http://127.0.0.1:18080", model_base_url="http://127.0.0.1:18080",
                                  ctx=_fixed_ctx(), transport=transport)
        results = _run_scenario(client)
        self.assertEqual(results[0]["decision"], "allow")
        self.assertEqual(results[1], "ERROR_CODE_V1_PERMISSION_DENIED")
        self.assertEqual(results[2]["model"], "fake-judge-small")

    def test_replay_rejects_unexpected_request(self):
        exchanges = decode_trace(FIXTURE_PATH.read_bytes())
        transport = _ReplayTransport(exchanges)
        client = AgentGuardClient(tool_base_url="http://127.0.0.1:18080", model_base_url="http://127.0.0.1:18080",
                                  ctx=_fixed_ctx(), transport=transport)
        with self.assertRaises(ReplayMismatchError):
            client.tool.invoke("some.other.capability", 1, {}, resource={"type": "dataset", "id": FIXED_RESOURCE_ID},
                                dry_run=True, action_id=FIXED_ACTION_ID, idempotency_key="unexpected",
                                occurred_at=FIXED_OCCURRED_AT, trace=FIXED_TRACE)

    def test_omitted_required_otel_attribute_fails_closed(self):
        ctx = _fixed_ctx()
        ctx.agent_run_id = ""  # simulate a caller that forgot to set it
        with self.assertRaises(MissingAttributesError) as exc:
            build_attributes(ctx, capability="dataset.read")
        self.assertIn("platform.agent_run.id", str(exc.exception))

    def test_invoke_fails_before_network_when_attribute_missing(self):
        ctx = _fixed_ctx()
        ctx.pack_id = ""
        exchanges = decode_trace(FIXTURE_PATH.read_bytes())
        transport = _ReplayTransport(exchanges)
        client = AgentGuardClient(tool_base_url="http://127.0.0.1:18080", model_base_url="http://127.0.0.1:18080",
                                  ctx=ctx, transport=transport)
        with self.assertRaises(MissingAttributesError):
            client.tool.invoke("dataset.read", 1, {}, resource={"type": "dataset", "id": FIXED_RESOURCE_ID},
                                dry_run=True, action_id=FIXED_ACTION_ID, idempotency_key="attach-sdk-test-1",
                                occurred_at=FIXED_OCCURRED_AT, trace=FIXED_TRACE)
        # never consumed the recorded exchange because it failed before send
        self.assertEqual(transport._next, 0)

    def test_action_id_must_be_canonical_uuidv7(self):
        ctx = _fixed_ctx()
        with self.assertRaises(ValueError):
            client = AgentGuardClient(tool_base_url="http://127.0.0.1:18080", model_base_url="http://127.0.0.1:18080",
                                      ctx=ctx, transport=lambda *a: (_ for _ in ()).throw(AssertionError("network touched")))
            client.tool.invoke("dataset.read", 1, {}, resource={"type": "dataset", "id": FIXED_RESOURCE_ID},
                                dry_run=True, action_id="not-a-uuid", idempotency_key="x",
                                occurred_at=FIXED_OCCURRED_AT, trace=FIXED_TRACE)

    def test_otel_attribute_names_match_observe_gate(self):
        """Cross-check: the SDK's required OTel attribute names must never
        drift from internal/exec/toolgw/observe (the fail-closed observation
        gate). This reads that Go source as text; it never imports Go."""
        src = OBSERVE_GATE_SRC.read_text(encoding="utf-8")
        m = re.search(r"AttrTenantID\s*=\s*\"[^\"]+\".*?\)", src, re.S)
        self.assertIsNotNone(m, "could not locate observe's Attr* const block")
        names = re.findall(r'=\s*"(platform\.[a-zA-Z0-9_.]+)"', m.group(0))
        self.assertEqual(tuple(names), REQUIRED_ATTRIBUTES)


if __name__ == "__main__":
    unittest.main()
