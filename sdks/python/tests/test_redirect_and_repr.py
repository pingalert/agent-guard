"""No transport follows a redirect, and no printable form of a
client shows a token or a model header. Real loopback listeners; made-up secrets."""

from __future__ import annotations

import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS_DIR.parent / "src"))

from agent_guard_attach import AgentGuardClient, AttachContext, ErrorV1, Policy, Principal  # noqa: E402

CTX = AttachContext(
    tenant_id="01999999-0000-7000-8000-000000000001",
    principal=Principal(id="01999999-0000-7000-8000-0000000000aa"),
    agent_id="01999999-0000-7000-8000-0000000000b1",
    agent_version_id="01999999-0000-7000-8000-0000000000b2",
    agent_run_id="01999999-0000-7000-8000-0000000000b3",
    pack_id="agp-tools", purpose="support.triage", environment="local",
    policy=Policy("platform-authz", "platform-authz-v1", "sha256:" + "0" * 64),
)
RES = {"type": "dataset", "id": "01999999-0000-7000-8000-0000000000d1"}
TOOL_TOKEN, CONTROL_TOKEN, MODEL_HEADER = "tool-secret-aaa111", "control-secret-bbb222", "model-header-secret-ccc333"


class Listener:
    """A loopback server. With `redirect_to`, every request is answered 302 to that URL; otherwise 200."""

    def __init__(self, redirect_to: str | None = None):
        self.requests = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def handle_any(self):
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                outer.requests.append((self.command, self.path, dict(self.headers.items())))
                if redirect_to:
                    self.send_response(302)
                    self.send_header("Location", redirect_to + self.path)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                else:
                    body = b'{"decision":"allow","output":{}}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            do_GET = do_POST = handle_any

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class NoRedirectTests(unittest.TestCase):
    def setUp(self):
        self.target = Listener()
        self.redirector = Listener(redirect_to=self.target.url)
        self.addCleanup(self.target.close)
        self.addCleanup(self.redirector.close)

    def client(self):
        # Default transport: the SDK's own.
        return AgentGuardClient(tool_base_url=self.redirector.url, model_base_url=self.redirector.url, ctx=CTX,
                               token=TOOL_TOKEN, model_headers={"X-Model-Key": MODEL_HEADER},
                               control_base_url=self.redirector.url, control_token=CONTROL_TOKEN)

    def assertNothingFollowed(self, error):
        self.assertEqual(error.status, 302)
        self.assertEqual(self.target.requests, [])
        self.assertEqual(len(self.redirector.requests), 1)

    def test_tool_client_does_not_follow(self):
        with self.assertRaises(ErrorV1) as caught:
            self.client().tool.invoke("dataset.read", 1, {"a": 1}, resource=RES, dry_run=True)
        self.assertNothingFollowed(caught.exception)

    def test_approvals_client_does_not_follow(self):
        with self.assertRaises(ErrorV1) as caught:
            self.client().approvals.get("01999999-0000-7000-8000-0000000000e1")
        self.assertNothingFollowed(caught.exception)

    def test_model_client_does_not_follow(self):
        with self.assertRaises(ErrorV1) as caught:
            self.client().model.complete("m", "prompts/p.txt")
        self.assertNothingFollowed(caught.exception)

    def test_nothing_secret_reaches_the_target(self):
        for call in (lambda c: c.tool.invoke("dataset.read", 1, {}, resource=RES, dry_run=True),
                     lambda c: c.approvals.get("01999999-0000-7000-8000-0000000000e1"),
                     lambda c: c.model.complete("m", "p")):
            with self.assertRaises(ErrorV1):
                call(self.client())
        self.assertEqual(self.target.requests, [])


class ReprTests(unittest.TestCase):
    def test_no_printable_form_shows_a_token_or_a_header(self):
        c = AgentGuardClient(tool_base_url="http://t", model_base_url="http://m", ctx=CTX, token=TOOL_TOKEN,
                            model_headers={"X-Model-Key": MODEL_HEADER}, control_base_url="http://c",
                            control_token=CONTROL_TOKEN)
        for obj in (c, c.tool, c.model, c.approvals):
            for form in (repr(obj), str(obj), f"{obj}", format(obj)):
                for secret in (TOOL_TOKEN, CONTROL_TOKEN, MODEL_HEADER):
                    self.assertNotIn(secret, form)

    def test_a_token_file_path_may_be_shown(self):
        c = AgentGuardClient(tool_base_url="http://t", model_base_url="http://m", ctx=CTX, token_file="/run/tok")
        self.assertIn("/run/tok", repr(c.tool))


if __name__ == "__main__":
    unittest.main()
