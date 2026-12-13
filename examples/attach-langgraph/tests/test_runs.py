"""The agent's run on control-api (start, end, orphans) and its HTTP transport (demo_agent/runs.py)."""

import unittest
import urllib.request
from unittest import mock

import tests  # noqa: F401 -- puts the in-repo SDK on the path
from demo_agent import runs
from image_tests import fakes
from image_tests.fakes import FakePlatform


class StartRunTests(unittest.TestCase):
    def api(self, platform):
        return runs.ControlApi(fakes.CONTROL_API + "/", runs.user_headers(fakes.TENANT, fakes.GRANTOR), platform)

    def test_starts_a_run_on_the_newest_version_as_the_agents_owner(self):
        platform = FakePlatform()
        run = self.api(platform).start_run(fakes.AGENT, (fakes.VERSION_NEW, fakes.VERSION_OLD), "support.agent", "local")
        self.assertEqual(run, {"id": fakes.RUN, "version_id": fakes.VERSION_NEW,
                               "note": "attached agent run started through control-api on its newest version"})
        [request] = platform.requests
        self.assertEqual((request["method"], request["url"]), ("POST", fakes.RUNS))
        # Attached: no runtime of the platform drives the run, so it stays running until the agent ends it.
        self.assertEqual(request["body"], {"agent_version_id": fakes.VERSION_NEW, "purpose": "support.agent", "environment": "local", "attached": True})
        headers = request["headers"]
        self.assertEqual((headers["X-Ent-Local-Tenant"], headers["X-Ent-Local-Principal"], headers["X-Ent-Local-Role"]),
                         (fakes.TENANT, fakes.GRANTOR, "agent-owner"))
        self.assertEqual((headers["Content-Type"], headers["Accept"]), ("application/json", "application/json"))
        self.assertRegex(headers["Idempotency-Key"], r"^demo-agent\.run\.[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
        self.assertNotIn("Authorization", headers)

    def test_each_attempt_has_its_own_idempotency_key(self):
        platform = FakePlatform(run_statuses=(412, 412, 201))
        api = self.api(platform)
        self.assertRaises(runs.RunError, api.start_run, fakes.AGENT, (fakes.VERSION_NEW, fakes.VERSION_OLD), "support.agent", "local")
        api.start_run(fakes.AGENT, (fakes.VERSION_NEW,), "support.agent", "local")
        keys = [request["headers"]["Idempotency-Key"] for request in platform.requests]
        self.assertEqual((len(keys), len(set(keys))), (3, 3))

    def test_falls_back_to_an_older_version(self):
        platform = FakePlatform(run_statuses=(412, 201))
        run = self.api(platform).start_run(fakes.AGENT, (fakes.VERSION_NEW, fakes.VERSION_OLD), "support.agent", "local")
        self.assertEqual((run["id"], run["version_id"]), (fakes.RUN, fakes.VERSION_OLD))
        self.assertEqual(run["note"], "attached agent run started through control-api on an older version (number 2 of 2, newest first; "
                                      "the run-start route answered 412 for each newer one)")
        self.assertEqual([r["body"]["agent_version_id"] for r in platform.requests], [fakes.VERSION_NEW, fakes.VERSION_OLD])

    def test_no_run_is_a_run_error_when_every_version_is_refused(self):
        # No made-up run id: a model call that names a run the platform does not have is refused, and
        # nothing under such an id reaches a timeline.
        for status in (412, 403, 404, 500):
            platform = FakePlatform(run_statuses=(status,))
            with self.assertRaises(runs.RunError) as raised:
                self.api(platform).start_run(fakes.AGENT, (fakes.VERSION_NEW, fakes.VERSION_OLD), "support.agent", "local")
            self.assertEqual(str(raised.exception), f"control-api started no run for the agent: the run-start route answered {status} for every "
                                                    f"version, so there is no run to make the calls under")
            self.assertNotIsInstance(raised.exception, runs.PlatformUnreachable)
            self.assertEqual(len(platform.requests), 2)

    def test_a_success_without_a_usable_id_counts_as_refused(self):
        for raw in (b"", b"[]", b'{"id": 7}', b'{"id": ""}', b"not json", b'{"id": "run-1"}', b'{"id": "../x"}'):
            transport = lambda method, url, headers, body, raw=raw: (201, {}, raw)
            api = runs.ControlApi(fakes.CONTROL_API, {}, transport)
            self.assertRaises(runs.RunError, api.start_run, fakes.AGENT, (fakes.VERSION_NEW,), "support.agent", "local")


class EndRunTests(unittest.TestCase):
    def api(self, platform):
        return runs.ControlApi(fakes.CONTROL_API, runs.user_headers(fakes.TENANT, fakes.GRANTOR), platform)

    def test_ends_the_run_as_the_agents_owner_with_the_runs_own_key(self):
        platform = FakePlatform()
        self.assertEqual(self.api(platform).end_run(fakes.AGENT, fakes.RUN, "succeeded"), {"state": "succeeded", "http_status": 200})
        [request] = platform.requests
        self.assertEqual((request["method"], request["url"], request["body"]), ("POST", fakes.RUN_END, {"state": "succeeded"}))
        headers = request["headers"]
        self.assertEqual((headers["X-Ent-Local-Tenant"], headers["X-Ent-Local-Principal"], headers["X-Ent-Local-Role"]),
                         (fakes.TENANT, fakes.GRANTOR, "agent-owner"))
        self.assertEqual((headers["Idempotency-Key"], headers["Content-Type"]), ("demo-agent.run-end." + fakes.RUN, "application/json"))
        self.assertNotIn("Authorization", headers)
        # The key holds no word control-api's idempotency rule refuses.
        self.assertNotRegex(headers["Idempotency-Key"], "(?i)token|secret|credential|password|bearer|authorization|api_key")

    def test_a_refusal_or_no_answer_is_reported_not_raised(self):
        for end_status in (409, 412, 404, 503):
            self.assertEqual(self.api(FakePlatform(end_status=end_status)).end_run(fakes.AGENT, fakes.RUN, "failed"),
                             {"state": "failed", "http_status": end_status})
        self.assertEqual(self.api(FakePlatform(end_status=None)).end_run(fakes.AGENT, fakes.RUN, "cancelled"), {"state": "cancelled", "http_status": None})

    def test_orphans_are_the_agents_own_attached_running_runs(self):
        mine = {"id": fakes.ORPHAN, "agent_id": fakes.AGENT, "state": "running", "attached": True}
        platform = FakePlatform(orphans=[mine, {"id": fakes.RUN, "agent_id": fakes.AGENT, "state": "running", "attached": False},
                                         {"id": fakes.VERSION_NEW, "agent_id": fakes.GRANTOR, "state": "running", "attached": True},
                                         {"id": "x", "agent_id": fakes.AGENT, "attached": True}, None, 7])
        self.assertEqual(self.api(platform).end_orphans(fakes.AGENT), [fakes.ORPHAN])
        listed, ended = platform.requests
        self.assertEqual((listed["method"], listed["url"], listed["body"]), ("GET", fakes.RUN_LIST, None))
        self.assertNotIn("Content-Type", listed["headers"])
        self.assertEqual((ended["url"], ended["body"]), (fakes.RUNS + "/" + fakes.ORPHAN + "/end", {"state": "cancelled"}))

    def test_orphan_cleanup_is_best_effort(self):
        self.assertEqual(self.api(FakePlatform(control_api_down=True)).end_orphans(fakes.AGENT), [])
        self.assertEqual(self.api(FakePlatform(orphans=[{"id": fakes.ORPHAN, "agent_id": fakes.AGENT, "attached": True}], end_status=409))
                         .end_orphans(fakes.AGENT), [])  # listed but not ended: not reported as ended
        for raw in (b"", b"[]", b'{"items": 7}', b"not json"):
            transport = lambda method, url, headers, body, raw=raw: (200, {}, raw)
            self.assertEqual(runs.ControlApi(fakes.CONTROL_API, {}, transport).end_orphans(fakes.AGENT), [])
        refused = lambda method, url, headers, body: (403, {}, b'{"items": [{"id": "%s", "agent_id": "%s", "attached": true}]}' % (fakes.ORPHAN.encode(), fakes.AGENT.encode()))
        self.assertEqual(runs.ControlApi(fakes.CONTROL_API, {}, refused).end_orphans(fakes.AGENT), [])

    def test_no_answer_is_platform_unreachable(self):
        platform = FakePlatform(control_api_down=True)
        with self.assertRaises(runs.PlatformUnreachable) as raised:
            self.api(platform).start_run(fakes.AGENT, (fakes.VERSION_NEW, fakes.VERSION_OLD), "support.agent", "local")
        self.assertIsInstance(raised.exception, runs.RunError)
        self.assertEqual(str(raised.exception), "control-api did not answer the run start")
        self.assertIsNone(raised.exception.__cause__)
        self.assertEqual(len(platform.requests), 1)  # no second attempt against a dead address


class TransportTests(unittest.TestCase):
    def test_uses_a_timeout_and_no_proxy_and_returns_refusals_as_answers(self):
        seen = {}

        class Response:
            status = 200
            headers = {"Content-Type": "application/json"}

            def read(self):
                return b"{}"

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

        class Opener:
            def open(self, request, timeout=None):
                seen.update(url=request.full_url, method=request.get_method(), timeout=timeout, data=request.data,
                            headers=dict(request.header_items()))
                return Response()

        with mock.patch.object(urllib.request, "build_opener", return_value=Opener()) as build:
            transport = runs.http_transport(timeout=7)
            status, headers, body = transport("POST", "http://tool-gw:8443/v1/tool-gateway/invoke", {"X-A": "b"}, b"{}")
        handler, no_redirect = build.call_args.args
        self.assertTrue(issubclass(no_redirect, runs._NoRedirect))
        self.assertIsNone(no_redirect().redirect_request(None, None, 302, "Found", {}, "http://elsewhere/"))
        self.assertIsInstance(handler, urllib.request.ProxyHandler)
        self.assertEqual(handler.proxies, {})
        self.assertEqual((status, headers, body), (200, {"Content-Type": "application/json"}, b"{}"))
        self.assertEqual((seen["url"], seen["method"], seen["timeout"], seen["data"]),
                         ("http://tool-gw:8443/v1/tool-gateway/invoke", "POST", 7, b"{}"))
        self.assertEqual(runs.TIMEOUT_SECONDS, 30)

    def test_an_http_error_is_returned_not_raised(self):
        import io
        import urllib.error

        class Opener:
            def open(self, request, timeout=None):
                raise urllib.error.HTTPError(request.full_url, 403, "Forbidden", {"X-R": "1"}, io.BytesIO(b'{"code":"x"}'))

        with mock.patch.object(urllib.request, "build_opener", return_value=Opener()):
            status, headers, body = runs.http_transport()("POST", "http://tool-gw:8443/x", {}, b"")
        self.assertEqual((status, headers, body), (403, {"X-R": "1"}, b'{"code":"x"}'))


class NoRedirectTests(unittest.TestCase):
    """ review F1: the agent's transport never follows a redirect."""

    def test_a_302_is_the_answer_and_the_target_gets_no_request(self):
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer

        seen = {"target": [], "redirector": []}

        def listener(name, location=None):
            class Handler(BaseHTTPRequestHandler):
                def handle_any(self):
                    length = int(self.headers.get("Content-Length") or 0)
                    if length:
                        self.rfile.read(length)
                    seen[name].append(dict(self.headers.items()))
                    self.send_response(302 if location else 200)
                    if location:
                        self.send_header("Location", location)
                    self.send_header("Content-Length", "0")
                    self.end_headers()

                do_GET = do_POST = handle_any

                def log_message(self, *args):
                    pass

            server = HTTPServer(("127.0.0.1", 0), Handler)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
            return f"http://127.0.0.1:{server.server_port}"

        target = listener("target")
        redirector = listener("redirector", target + "/elsewhere")
        transport = runs.http_transport(timeout=5)
        for method, body in (("POST", b"{}"), ("GET", None)):
            status, _, _ = transport(method, redirector + "/x", {"Authorization": "Bearer made-up-token", "X-Model-Key": "made-up"}, body)
            self.assertEqual(status, 302)
        self.assertEqual(seen["target"], [])
        self.assertEqual(len(seen["redirector"]), 2)


if __name__ == "__main__":
    unittest.main()
