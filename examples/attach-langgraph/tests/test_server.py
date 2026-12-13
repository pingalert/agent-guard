"""The agent's control endpoint with a fake runner (demo_agent/server.py)."""

import contextlib
import http.client
import io
import json
import socket
import threading
import time
import types
import unittest
from unittest import mock

import tests  # noqa: F401 -- puts the in-repo SDK on the path
from demo_agent import server
from demo_agent.runs import RunError

JSON = "application/json"


class FakeRunner:
    scenarios = ("allowed", "denied", "approval", "killed")

    def __init__(self):
        self.calls, self.count = [], 0
        self.started, self.release = threading.Event(), threading.Event()
        self.block = False
        self.error = None
        self.hold, self.paused, self.finished, self.decisions, self.broke = set(), {}, {}, {}, {}
        self.decided, self.lock = threading.Event(), threading.Lock()
        self.watched, self.nudged = [], []
        self.watch_error = self.nudge_error = None
        self.begun, self.begin_error = [], None

    def __call__(self, name):
        self._work(name)
        self.count += 1
        return self._transcript(self.count, name)

    def _work(self, name):
        self.calls.append(name)
        if self.block:
            self.started.set()
            self.release.wait(10)
        if self.error is not None:
            raise self.error

    def _transcript(self, number, name):
        transcript = {"run_id": f"run-{number}", "scenario": name, "status": "completed", "started_at": f"t{number}", "steps": []}
        if name in self.hold:
            # The held call was filed: the run is paused inside the runner, not over.
            transcript.update(status="waiting_for_approval", waiting={"approval_id": f"approval-{number}"})
            self.paused[transcript["run_id"]] = transcript
        return transcript

    # The two halves of a run that is started without waiting for it: the run exists after `begin`
    # (it has its id), and `play` is the scenario itself.
    def begin(self, name):
        self.begun.append(name)
        if self.begin_error is not None:
            raise self.begin_error
        self.count += 1
        return types.SimpleNamespace(run_id=f"run-{self.count}", number=self.count, name=name)

    def play(self, started):
        self._work(started.name)
        return self._transcript(started.number, started.name)

    # A run that waits: `decide` is what a person does; watch blocks until then, nudge looks once.
    def decide(self, run_id, status="completed"):
        self.decisions[run_id] = status
        self.decided.set()

    def _go_on(self, run_id):
        waiting = self.paused.pop(run_id, None)
        if waiting is None:
            return self.finished.get(run_id)
        self.finished[run_id] = {**waiting, "status": self.decisions[run_id], "waiting": None}
        return self.finished[run_id]

    def watch(self, run_id):
        self.watched.append(run_id)
        self.decided.wait(10)
        if self.watch_error is not None:
            raise self.watch_error
        with self.lock:
            return self._go_on(run_id)

    def nudge(self, run_id):
        self.nudged.append(run_id)
        if self.nudge_error is not None:
            raise self.nudge_error
        with self.lock:
            if run_id in self.paused and run_id not in self.decisions:
                return self.paused[run_id]
            return self._go_on(run_id)

    def latest(self, run_id):
        return self.broke.get(run_id)


class AppTests(unittest.TestCase):
    def setUp(self):
        self.runner = FakeRunner()
        self.events = []
        self.app = server.App(self.runner, self.runner.scenarios, info={"agent_id": "a-1"}, max_runs=3,
                              log=lambda event, **fields: self.events.append((event, fields)))

    def test_healthz(self):
        self.assertEqual(self.app.handle("GET", "/healthz"),
                         (200, {"status": "ok", "busy": False, "waiting_run": None, "active_run": None, "active_scenario": None,
                                "waiting_approval": None, "scenarios": ["allowed", "denied", "approval", "killed"], "agent_id": "a-1"}))
        self.assertEqual(self.app.handle("GET", "/healthz?x=1")[0], 200)
        self.assertEqual(self.app.handle("POST", "/healthz", JSON)[0], 405)

    def test_post_runs_the_scenario_and_returns_its_transcript(self):
        status, document = self.app.handle("POST", "/v1/scenarios/denied", JSON)
        self.assertEqual((status, document["run_id"], document["scenario"]), (200, "run-1", "denied"))
        self.assertEqual(self.runner.calls, ["denied"])
        self.assertEqual(self.app.handle("POST", "/v1/scenarios/denied", "application/json; charset=utf-8")[0], 200)

    def test_unknown_scenario_wrong_method_and_wrong_content_type(self):
        self.assertEqual(self.app.handle("POST", "/v1/scenarios/unmatched", JSON),
                         (404, {"error": "unknown scenario", "scenarios": ["allowed", "denied", "approval", "killed"]}))
        self.assertEqual(self.app.handle("GET", "/v1/scenarios/allowed"), (405, {"error": "method not allowed: use POST"}))
        for content_type in ("", "text/plain", "application/x-www-form-urlencoded", "multipart/form-data"):
            self.assertEqual(self.app.handle("POST", "/v1/scenarios/allowed", content_type), (415, {"error": "send Content-Type: application/json"}))
        for path in ("/", "/v1", "/v1/scenarios", "/v1/scenarios/allowed/extra", "/v2/scenarios/allowed", "/v1/runs/a/b", "/v1/runs/a/resume/x"):
            self.assertEqual(self.app.handle("POST", path, JSON)[0], 404, path)
        self.assertEqual(self.runner.calls, [])

    def test_only_the_loopback_and_service_names_are_answered(self):
        # A web page that re-points its own host name at 127.0.0.1 still sends that name as Host.
        for host in ("127.0.0.1", "127.0.0.1:18445", "localhost:18445", "LOCALHOST:18445", "demo-agent:8445", "demo-agent"):
            self.assertEqual(self.app.handle("GET", "/healthz", host=host)[0], 200, host)
        for host in ("", "evil.example", "evil.example:18445", "127.0.0.1.evil.example:18445", "demo-agent.evil.example", "[::1]:18445", "0.0.0.0:18445"):
            for method, path in (("GET", "/healthz"), ("GET", "/v1/runs"), ("POST", "/v1/scenarios/allowed")):
                self.assertEqual(self.app.handle(method, path, JSON, host),
                                 (421, {"error": "this endpoint answers only on the loopback and the service name"}), host)
        self.assertEqual(self.runner.calls, [])
        self.assertEqual(server.HOSTS, ("127.0.0.1", "localhost", "demo-agent"))

    def test_a_second_request_while_one_runs_is_409(self):
        self.runner.block = True
        first = {}
        thread = threading.Thread(target=lambda: first.update(answer=self.app.handle("POST", "/v1/scenarios/killed", JSON)))
        thread.start()
        self.assertTrue(self.runner.started.wait(5))
        health = self.app.handle("GET", "/healthz")[1]
        # The caller waits for this run: the agent learns its id only when the runner returns.
        self.assertEqual((health["busy"], health["active_run"], health["active_scenario"]), (True, None, None))
        self.assertEqual(self.app.handle("POST", "/v1/scenarios/allowed", JSON),
                         (409, {"error": "a run is in progress; this agent makes one run at a time"}))
        self.assertEqual(self.app.handle("GET", "/v1/runs"), (200, {"items": []}))  # reads still answer
        self.runner.release.set()
        thread.join(5)
        self.assertEqual(first["answer"][0], 200)
        self.assertEqual(self.runner.calls, ["killed"])  # the refused request never reached the runner
        self.runner.block = False
        self.assertEqual(self.app.handle("POST", "/v1/scenarios/allowed", JSON)[0], 200)  # free again
        self.assertEqual(self.app.handle("GET", "/healthz")[1]["busy"], False)

    def test_runs_keeps_the_last_transcripts_newest_first(self):
        for name in ("allowed", "denied", "approval", "killed"):
            self.app.handle("POST", "/v1/scenarios/" + name, JSON)
        status, listing = self.app.handle("GET", "/v1/runs")
        self.assertEqual(status, 200)
        self.assertEqual(listing["items"], [
            {"run_id": "run-4", "scenario": "killed", "status": "completed", "started_at": "t4", "approval_id": None},
            {"run_id": "run-3", "scenario": "approval", "status": "completed", "started_at": "t3", "approval_id": None},
            {"run_id": "run-2", "scenario": "denied", "status": "completed", "started_at": "t2", "approval_id": None}])
        self.assertEqual(self.app.handle("GET", "/v1/runs/run-4")[1]["scenario"], "killed")
        self.assertEqual(self.app.handle("GET", "/v1/runs/run-1")[0], 404)  # the oldest fell out (max_runs=3)
        self.assertEqual(self.app.handle("GET", "/v1/runs/nope")[0], 404)
        self.assertEqual(self.app.handle("POST", "/v1/runs/run-4", JSON)[0], 405)
        self.assertEqual(server.MAX_RUNS, 20)

    def test_a_run_error_is_503_with_its_line_and_the_lock_is_released(self):
        self.runner.error = RunError("control-api did not answer the run start")
        self.assertEqual(self.app.handle("POST", "/v1/scenarios/allowed", JSON), (503, {"error": "control-api did not answer the run start"}))
        self.runner.error = None
        self.assertEqual(self.app.handle("POST", "/v1/scenarios/allowed", JSON)[0], 200)
        self.assertEqual(self.app.handle("GET", "/v1/runs")[1]["items"][0]["run_id"], "run-1")
        self.assertEqual(self.events[0], ("run_refused", {"scenario": "allowed", "reason": "control-api did not answer the run start"}))

    def test_an_unexpected_error_is_500_with_the_type_only(self):
        self.runner.error = KeyError("Authorization: Bearer abc.def.ghi")
        status, document = self.app.handle("POST", "/v1/scenarios/allowed", JSON)
        self.assertEqual((status, document), (500, {"error": "the run failed with an unexpected KeyError"}))
        self.assertNotIn("abc.def.ghi", json.dumps(document) + json.dumps(self.events))
        self.runner.error = None
        self.assertEqual(self.app.handle("POST", "/v1/scenarios/allowed", JSON)[0], 200)

    # A run that waits for an approval ----------------------------------------------------------
    def join_watchers(self):
        for watcher in self.app.watchers:
            watcher.join(5)
            self.assertFalse(watcher.is_alive())

    def wait_for(self, condition):
        for _ in range(500):
            if condition():
                return
            threading.Event().wait(0.01)
        self.fail("the condition never became true")

    def test_a_held_run_answers_at_once_and_stays_the_one_run(self):
        self.runner.hold = {"approval"}
        status, document = self.app.handle("POST", "/v1/scenarios/approval", JSON)
        self.assertEqual((status, document["status"], document["waiting"]), (200, "waiting_for_approval", {"approval_id": "approval-1"}))
        self.wait_for(lambda: self.runner.watched == ["run-1"])  # a watcher waits for the decision
        # One run at a time: the waiting run is that run. Reads all answer meanwhile.
        self.assertEqual(self.app.handle("POST", "/v1/scenarios/allowed", JSON),
                         (409, {"error": "a run is in progress; this agent makes one run at a time (run run-1 waits for an approval)"}))
        health = self.app.handle("GET", "/healthz")[1]
        self.assertEqual((health["busy"], health["waiting_run"]), (True, "run-1"))
        self.assertEqual((health["active_run"], health["active_scenario"], health["waiting_approval"]), ("run-1", "approval", "approval-1"))
        self.assertEqual(self.app.handle("GET", "/v1/runs")[1]["items"],
                         [{"run_id": "run-1", "scenario": "approval", "status": "waiting_for_approval", "started_at": "t1", "approval_id": "approval-1"}])
        self.assertEqual(self.app.handle("GET", "/v1/runs/run-1")[1]["status"], "waiting_for_approval")
        self.assertEqual(self.runner.calls, ["approval"])
        # A person decides: the watcher resumes the run, the transcript is replaced, the agent is free.
        self.runner.decide("run-1")
        self.join_watchers()
        self.assertEqual(self.app.handle("GET", "/v1/runs/run-1")[1], {"run_id": "run-1", "scenario": "approval", "status": "completed",
                                                                        "started_at": "t1", "steps": [], "waiting": None})
        self.assertEqual(self.app.handle("GET", "/healthz")[1]["busy"], False)
        self.assertEqual(self.app.handle("POST", "/v1/scenarios/allowed", JSON)[0], 200)
        self.assertEqual([item["run_id"] for item in self.app.handle("GET", "/v1/runs")[1]["items"]], ["run-2", "run-1"])

    def test_resume_reads_now_and_goes_on_only_when_decided(self):
        self.runner.hold = {"approval"}
        self.app.handle("POST", "/v1/scenarios/approval", JSON)
        status, document = self.app.handle("POST", "/v1/runs/run-1/resume", JSON)  # nobody has decided yet
        self.assertEqual((status, document["status"]), (200, "waiting_for_approval"))
        self.assertEqual(self.app.handle("GET", "/healthz")[1]["waiting_run"], "run-1")
        self.runner.decisions["run-1"] = "denied"  # decided, and the watcher has not noticed yet
        status, document = self.app.handle("POST", "/v1/runs/run-1/resume", JSON)
        self.assertEqual((status, document["status"], document["waiting"]), (200, "denied", None))
        self.assertEqual((self.runner.nudged, self.app.handle("GET", "/healthz")[1]["busy"]), (["run-1", "run-1"], False))
        self.assertEqual(self.app.handle("GET", "/v1/runs/run-1")[1]["status"], "denied")
        # The run is over: a second resume is refused, and the late watcher changes nothing.
        self.assertEqual(self.app.handle("POST", "/v1/runs/run-1/resume", JSON),
                         (409, {"error": "this run is not waiting for an approval", "status": "denied"}))
        self.runner.decided.set()
        self.join_watchers()
        self.assertEqual(self.app.handle("GET", "/v1/runs/run-1")[1]["status"], "denied")
        self.assertEqual(self.app.handle("GET", "/healthz")[1]["busy"], False)

    def test_resume_refuses_what_is_not_the_waiting_run(self):
        self.app.handle("POST", "/v1/scenarios/allowed", JSON)
        self.assertEqual(self.app.handle("POST", "/v1/runs/run-1/resume", JSON),
                         (409, {"error": "this run is not waiting for an approval", "status": "completed"}))
        self.assertEqual(self.app.handle("POST", "/v1/runs/nope/resume", JSON)[0], 404)
        self.assertEqual(self.app.handle("GET", "/v1/runs/run-1/resume"), (405, {"error": "method not allowed: use POST"}))
        self.assertEqual(self.app.handle("POST", "/v1/runs/run-1/resume", "text/plain"), (415, {"error": "send Content-Type: application/json"}))
        self.assertEqual(self.app.handle("POST", "/v1/runs/run-1/resume", JSON, "evil.example")[0], 421)
        self.assertEqual(self.runner.nudged, [])

    def test_a_watcher_that_breaks_frees_the_agent_and_shows_the_run_as_it_ended(self):
        self.runner.hold = {"approval"}
        self.runner.watch_error = KeyError("Authorization: Bearer abc.def.ghi")
        self.runner.broke["run-1"] = {"run_id": "run-1", "scenario": "approval", "status": "failed", "waiting": None}
        self.app.handle("POST", "/v1/scenarios/approval", JSON)
        self.runner.decided.set()
        self.join_watchers()
        self.assertEqual(self.app.handle("GET", "/v1/runs/run-1")[1]["status"], "failed")
        self.assertEqual(self.app.handle("GET", "/healthz")[1]["busy"], False)
        self.assertIn(("run_crashed", {"run_id": "run-1", "error": "KeyError"}), self.events)
        self.assertNotIn("abc.def.ghi", json.dumps(self.events))

    def test_a_resume_that_breaks_is_500_with_the_type_only(self):
        self.runner.hold = {"approval"}
        self.app.handle("POST", "/v1/scenarios/approval", JSON)
        self.runner.nudge_error = ValueError("Bearer abc.def.ghi")
        self.runner.broke["run-1"] = {"run_id": "run-1", "scenario": "approval", "status": "failed", "waiting": None}
        status, document = self.app.handle("POST", "/v1/runs/run-1/resume", JSON)
        self.assertEqual((status, document), (500, {"error": "the resume failed with an unexpected ValueError"}))
        self.assertEqual((self.app.handle("GET", "/v1/runs/run-1")[1]["status"], self.app.handle("GET", "/healthz")[1]["busy"]), ("failed", False))
        self.runner.decide("run-1")
        self.join_watchers()

    # A run started without waiting for it (the body {"wait": false}) --------------------------------
    NO_WAIT = b'{"wait": false}'

    def join_players(self):
        for player in list(self.app.players):
            player.join(5)
            self.assertFalse(player.is_alive())

    def start_only(self, name):
        return self.app.handle("POST", "/v1/scenarios/" + name, JSON, body=self.NO_WAIT)

    def test_wait_false_answers_202_with_the_run_id_and_plays_the_scenario_in_a_thread(self):
        self.runner.block = True
        self.assertEqual(self.start_only("killed"), (202, {"run_id": "run-1", "scenario": "killed", "status": "running"}))
        self.assertTrue(self.runner.started.wait(5))  # the scenario is being played, after the answer
        health = self.app.handle("GET", "/healthz")[1]
        self.assertEqual((health["busy"], health["active_run"], health["active_scenario"], health["waiting_run"], health["waiting_approval"]),
                         (True, "run-1", "killed", None, None))
        # One run at a time, whichever way the second one is asked for; nothing reached the runner.
        busy = (409, {"error": "a run is in progress; this agent makes one run at a time"})
        self.assertEqual((self.start_only("allowed"), self.app.handle("POST", "/v1/scenarios/allowed", JSON)), (busy, busy))
        self.assertEqual((self.runner.begun, self.runner.calls), (["killed"], ["killed"]))
        # The transcript exists once the run is over; until then the run has an id and nothing else.
        self.assertEqual(self.app.handle("GET", "/v1/runs/run-1")[0], 404)
        self.assertEqual(self.app.handle("POST", "/v1/runs/run-1/resume", JSON)[0], 404)
        self.runner.release.set()
        self.join_players()
        self.assertEqual(self.app.handle("GET", "/v1/runs/run-1")[1], {"run_id": "run-1", "scenario": "killed", "status": "completed", "started_at": "t1", "steps": []})
        health = self.app.handle("GET", "/healthz")[1]
        self.assertEqual((health["busy"], health["active_run"], health["active_scenario"]), (False, None, None))
        self.runner.block = False
        self.assertEqual(self.app.handle("POST", "/v1/scenarios/allowed", JSON)[0], 200)  # free again, and the waiting mode is unchanged

    def test_wait_false_checks_what_the_waiting_mode_checks_before_anything_starts(self):
        self.assertEqual(self.app.handle("POST", "/v1/scenarios/unmatched", JSON, body=self.NO_WAIT)[0], 404)
        self.assertEqual(self.app.handle("POST", "/v1/scenarios/allowed", "text/plain", body=self.NO_WAIT)[0], 415)
        self.assertEqual(self.app.handle("GET", "/v1/scenarios/allowed", JSON, body=self.NO_WAIT)[0], 405)
        self.assertEqual(self.app.handle("POST", "/v1/scenarios/allowed", JSON, "evil.example", self.NO_WAIT)[0], 421)
        self.assertEqual((self.runner.begun, self.runner.calls, self.app.handle("GET", "/healthz")[1]["busy"]), ([], [], False))

    def test_only_a_json_object_with_wait_false_starts_without_waiting(self):
        self.assertTrue(server.answers_at_start(b'{"wait": false}'))
        self.assertTrue(server.answers_at_start(b' {"other": 1, "wait":false} '))
        for body in (b"", b"{}", b'{"wait": true}', b'{"wait": 0}', b'{"wait": null}', b'{"wait": "false"}', b"[false]", b"false", b'"wait"',
                     b"wait=false", b'{"wait": false', b"\xff\xfe", b"[" * 5000):
            self.assertFalse(server.answers_at_start(body), body[:20])
            status, document = self.app.handle("POST", "/v1/scenarios/allowed", JSON, body=body)
            self.assertEqual((status, document["status"]), (200, "completed"), body[:20])  # the transcript, as always
        self.assertEqual(self.runner.begun, [])

    def test_wait_false_with_a_held_call_waits_for_the_approval_like_any_run(self):
        self.runner.hold = {"approval"}
        self.assertEqual(self.start_only("approval"), (202, {"run_id": "run-1", "scenario": "approval", "status": "running"}))
        self.join_players()
        self.wait_for(lambda: self.runner.watched == ["run-1"])
        health = self.app.handle("GET", "/healthz")[1]
        self.assertEqual((health["busy"], health["waiting_run"], health["active_run"], health["active_scenario"], health["waiting_approval"]),
                         (True, "run-1", "run-1", "approval", "approval-1"))
        self.assertEqual(self.start_only("allowed"),
                         (409, {"error": "a run is in progress; this agent makes one run at a time (run run-1 waits for an approval)"}))
        self.assertEqual(self.app.handle("GET", "/v1/runs/run-1")[1]["status"], "waiting_for_approval")
        self.runner.decide("run-1")
        self.join_watchers()
        health = self.app.handle("GET", "/healthz")[1]
        self.assertEqual((health["busy"], health["waiting_run"], health["active_run"], health["waiting_approval"]), (False, None, None, None))
        self.assertEqual(self.app.handle("GET", "/v1/runs/run-1")[1]["status"], "completed")

    def test_wait_false_when_no_run_can_be_started_is_503_or_500_and_the_agent_stays_free(self):
        self.runner.begin_error = RunError("control-api did not answer the run start")
        self.assertEqual(self.start_only("allowed"), (503, {"error": "control-api did not answer the run start"}))
        self.runner.begin_error = KeyError("Authorization: Bearer abc.def.ghi")
        self.assertEqual(self.start_only("allowed"), (500, {"error": "the run failed with an unexpected KeyError"}))
        self.assertNotIn("abc.def.ghi", json.dumps(self.events))
        self.assertEqual((self.runner.calls, self.app.players, self.app.handle("GET", "/healthz")[1]["busy"]), ([], [], False))
        self.runner.begin_error = None
        self.assertEqual(self.start_only("allowed")[0], 202)
        self.join_players()
        self.assertEqual(self.app.handle("GET", "/v1/runs/run-1")[1]["status"], "completed")

    def test_wait_false_a_run_that_breaks_while_it_is_played_frees_the_agent(self):
        self.runner.error = ValueError("Bearer abc.def.ghi")
        self.assertEqual(self.start_only("allowed"), (202, {"run_id": "run-1", "scenario": "allowed", "status": "running"}))
        self.join_players()
        self.assertIn(("run_crashed", {"scenario": "allowed", "error": "ValueError"}), self.events)
        self.assertNotIn("abc.def.ghi", json.dumps(self.events))
        health = self.app.handle("GET", "/healthz")[1]
        self.assertEqual((health["busy"], health["active_run"]), (False, None))
        self.assertEqual(self.app.handle("GET", "/v1/runs/run-1")[0], 404)  # the runner ended the run as failed; there is no transcript

    def test_wait_false_needs_a_runner_with_the_two_halves(self):
        calls = []
        app = server.App(lambda name: calls.append(name) or {"run_id": "r", "status": "completed"}, ("allowed",))
        self.assertEqual(app.handle("POST", "/v1/scenarios/allowed", JSON, body=self.NO_WAIT),
                         (501, {"error": "this agent cannot start a run without waiting for it"}))
        self.assertEqual((calls, app.handle("GET", "/healthz")[1]["busy"]), ([], False))
        self.assertEqual(app.handle("POST", "/v1/scenarios/allowed", JSON)[0], 200)

    def test_json_log_writes_one_sorted_line_per_event(self):
        stream = io.StringIO()
        log = server.json_log(stream)
        log("step", run_id="r", n=1)
        log("run_ended", status="completed")
        lines = [json.loads(line) for line in stream.getvalue().splitlines()]
        self.assertEqual([(line["event"], sorted(line)) for line in lines],
                         [("step", ["event", "n", "run_id", "ts"]), ("run_ended", ["event", "status", "ts"])])


class SocketTests(unittest.TestCase):
    """The same behaviour through the real handler on a loopback port (no outside network)."""

    def setUp(self):
        self.runner = FakeRunner()
        self.events = []
        app = server.App(self.runner, self.runner.scenarios, info={"agent_id": "a-1"}, log=lambda event, **fields: self.events.append((event, fields)))
        self.server = server.serve(app, "127.0.0.1", 0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)

    def stop(self):
        self.runner.release.set()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)

    def request(self, method, path, headers=None, body=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=10)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), json.loads(response.read())
        finally:
            connection.close()

    def test_round_trip(self):
        status, headers, document = self.request("GET", "/healthz")
        self.assertEqual((status, document["status"], headers["Content-Type"], headers["Cache-Control"]), (200, "ok", JSON, "no-store"))
        self.assertEqual(headers["Server"].strip(), "demo-agent")  # no Python version in the banner
        status, _, transcript = self.request("POST", "/v1/scenarios/allowed", {"Content-Type": JSON}, b"{}")
        self.assertEqual((status, transcript["run_id"]), (200, "run-1"))
        self.assertEqual(self.request("GET", "/v1/runs/run-1")[2], transcript)
        self.assertEqual(self.request("GET", "/v1/runs")[2]["items"][0]["run_id"], "run-1")
        self.assertEqual(self.request("POST", "/v1/scenarios/allowed")[0], 415)  # no content type: a browser form post
        # The body says whether the caller waits: {"wait": false} is answered when the run exists.
        status, _, started = self.request("POST", "/v1/scenarios/denied", {"Content-Type": JSON, "Host": "demo-agent:8445"}, b'{"wait": false}')
        self.assertEqual((status, started), (202, {"run_id": "run-2", "scenario": "denied", "status": "running"}))
        for _ in range(500):
            if self.request("GET", "/healthz")[2]["busy"] is False:
                break
            time.sleep(0.01)
        self.assertEqual(self.request("GET", "/v1/runs/run-2", {"Host": "demo-agent:8445"})[2]["status"], "completed")
        self.assertEqual(self.request("POST", "/v1/scenarios/nope", {"Content-Type": JSON})[0], 404)
        self.assertEqual(self.request("PUT", "/v1/scenarios/allowed", {"Content-Type": JSON})[0], 405)
        self.assertEqual(self.request("DELETE", "/v1/runs/run-1")[0], 405)
        self.assertEqual(self.request("GET", "/nothing")[0], 404)
        self.assertEqual(self.request("GET", "/healthz", {"Host": "evil.example"})[0], 421)
        self.assertEqual(self.request("POST", "/v1/scenarios/allowed", {"Content-Type": JSON, "Host": "evil.example:18445"})[0], 421)
        self.assertEqual(self.runner.calls, ["allowed", "denied"])
        # One log line per request except the health probe: method, path and status only.
        http_events = [fields for event, fields in self.events if event == "http"]
        self.assertEqual(http_events[0], {"method": "POST", "path": "/v1/scenarios/allowed", "status": "200"})
        self.assertNotIn("/healthz", [fields["path"] for fields in http_events])

    def test_an_oversized_body_is_refused_before_the_runner(self):
        status, _, document = self.request("POST", "/v1/scenarios/allowed", {"Content-Type": JSON, "Content-Length": str(server.MAX_BODY_BYTES + 1)},
                                           b"")
        self.assertEqual((status, document), (413, {"error": "request body too large"}))
        self.assertEqual(self.runner.calls, [])

    def test_health_answers_while_a_run_is_in_progress(self):
        self.runner.block = True
        answer = {}
        worker = threading.Thread(target=lambda: answer.update(first=self.request("POST", "/v1/scenarios/killed", {"Content-Type": JSON})))
        worker.start()
        self.assertTrue(self.runner.started.wait(5))
        self.assertEqual(self.request("GET", "/healthz")[2]["busy"], True)
        self.assertEqual(self.request("POST", "/v1/scenarios/allowed", {"Content-Type": JSON})[0], 409)
        self.runner.release.set()
        worker.join(10)
        self.assertEqual(answer["first"][0], 200)


class RawSocketTests(unittest.TestCase):
    """Requests http.client cannot send: a broken request line, a client that goes silent."""

    def start(self, timeout=None):
        self.runner = FakeRunner()
        self.events = []
        if timeout is not None:
            patch = mock.patch.object(server, "SOCKET_TIMEOUT_SECONDS", timeout)
            patch.start()
            self.addCleanup(patch.stop)
        app = server.App(self.runner, self.runner.scenarios, log=lambda event, **fields: self.events.append((event, fields)))
        self.server = server.serve(app, "127.0.0.1", 0)
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()

        def stop():
            self.server.shutdown()
            self.server.server_close()
            thread.join(5)

        self.addCleanup(stop)

    def connect(self):
        sock = socket.create_connection(("127.0.0.1", self.server.server_address[1]), timeout=10)
        self.addCleanup(sock.close)
        return sock

    @staticmethod
    def read_all(sock):
        data = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                return data
            data += chunk

    def test_a_malformed_request_line_gets_a_400_and_no_traceback(self):
        self.start()
        for raw in (b"GARBAGE\r\n\r\n", b"GET\r\n\r\n", b"GET / HTTP/9.9 extra words\r\n\r\n"):
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                sock = self.connect()
                sock.sendall(raw)
                answer = self.read_all(sock)
            # http.server answers a request line it cannot parse with its 400 page (no status line when the
            # protocol version is unknown); what matters is that it answers 400 and the log stays clean.
            self.assertIn(b"Error code: 400", answer, raw)
            self.assertNotIn("Traceback", stderr.getvalue(), raw)
            self.assertNotIn("AttributeError", stderr.getvalue(), raw)
        self.assertEqual(self.runner.calls, [])
        # The server is still answering afterwards.
        sock = self.connect()
        sock.sendall(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        self.assertTrue(self.read_all(sock).startswith(b"HTTP/1.1 200 "))

    def test_a_silent_client_is_dropped_so_the_next_one_is_served(self):
        self.assertEqual(server.SOCKET_TIMEOUT_SECONDS, 10)  # the production value; the timeout is shortened below
        self.start(timeout=0.5)
        # Declares a body and never sends it.
        silent = self.connect()
        silent.sendall(b"POST /v1/scenarios/allowed HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n")
        started = time.monotonic()
        self.assertEqual(self.read_all(silent), b"")  # the server closes the connection without answering
        self.assertLess(time.monotonic() - started, 5)
        # A client that sends nothing at all is dropped too.
        idle = self.connect()
        self.assertEqual(self.read_all(idle), b"")
        # And the endpoint serves the next request.
        sock = self.connect()
        sock.sendall(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        self.assertTrue(self.read_all(sock).startswith(b"HTTP/1.1 200 "))
        self.assertEqual(self.runner.calls, [])


if __name__ == "__main__":
    unittest.main()
