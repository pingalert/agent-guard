"""The agent's control endpoint: a small standard-library HTTP server.

    GET  /healthz                   the process is up; whether a run is in progress or waiting, and which
    POST /v1/scenarios/{name}       run a scenario and return its transcript (one run at a time: 409);
                                    with the body {"wait": false}: start it and answer 202 with the run id
    GET  /v1/runs                   the last transcripts, newest first (run id, scenario, status)
    GET  /v1/runs/{run_id}          one of the last transcripts
    POST /v1/runs/{run_id}/resume   a run that waits for an approval: read the approval now and go on
                                    if it is decided (the agent also does this by itself, polling)

A scenario whose call is held for approval answers at once with status `waiting_for_approval` and
the approval id; the run is then paused inside the agent, not over. A watcher thread waits for the
decision and resumes the run; `GET /v1/runs/{run_id}` shows the transcript as it stands. The agent
still makes one run at a time: while a run waits, another scenario is 409, and every GET answers.

A scenario answers when its run is over or held (the `killed` loop takes up to a minute). A caller
that cannot wait sends the JSON body `{"wait": false}`: the agent starts the run on control-api,
answers 202 with `{"run_id", "scenario", "status": "running"}` and plays the scenario in a thread.
Everything else is the same run: the same one-run-at-a-time rule, the same transcript under
`GET /v1/runs/{run_id}` once the run is over or held (404 until then), the same watcher for a held
call. Any other body, an empty one and one that is not JSON included, is the waiting mode.

There is no authentication. This is a local demo control: Compose publishes it on 127.0.0.1 only,
and the agent refuses to start unless DEMO_AGENT_ENVIRONMENT is exactly `local`. Two checks keep a
web page in a browser on the same machine from driving it: a POST must say
`Content-Type: application/json` (a plain form post cannot), and the `Host` header must name the
loopback or the service (a page that re-points its own host name at 127.0.0.1 sends that name).
Transcripts live in memory and are gone when the container stops.

This module does not import `langgraph`: the thing that runs a scenario is passed in as `runner`.
"""

from __future__ import annotations

import json
import sys
import threading
import time
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .runs import RunError

MAX_RUNS = 20
# The names this endpoint is reached by: the host loopback, and the Compose service name.
HOSTS = ("127.0.0.1", "localhost", "demo-agent")
MAX_BODY_BYTES = 64 << 10
# Seconds a connection may stay silent: one slow client must not hold the only worker.
SOCKET_TIMEOUT_SECONDS = 10
JSON = "application/json"


def json_log(stream=None):
    """`log(event, **fields)`: one JSON line per event on standard error. Callers pass ids,
    statuses and counts only; never a header, a token or a tool output."""
    stream = stream or sys.stderr
    lock = threading.Lock()

    def log(event, **fields):
        line = json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": event, **fields}, sort_keys=True)
        with lock:
            stream.write(line + "\n")
            stream.flush()

    return log


WAITING = "waiting_for_approval"


def answers_at_start(body: bytes) -> bool:
    """True only for a JSON object whose `wait` is exactly false: start the run and answer at once.
    Every other body (none, `{}`, not JSON) asks for what this endpoint always did: wait for the run."""
    try:
        document = json.loads(body) if body else None
    except (ValueError, RecursionError):
        return False
    return isinstance(document, dict) and document.get("wait") is False


class App:
    """The endpoint's behaviour without the socket: `handle(method, path, content_type)` returns
    `(status, document)`. `runner(name)` returns a transcript (a dict with `run_id` and `status`).
    When the status is waiting_for_approval the run is not over: `runner.watch(run_id)` blocks until
    it has gone on and returns its transcript, and `runner.nudge(run_id)` looks once, now.
    Starting without waiting needs the runner's two halves: `runner.begin(name)` starts the run and
    returns something with a `run_id`, and `runner.play(started)` plays it and returns the transcript."""

    def __init__(self, runner, scenarios, info=None, max_runs=MAX_RUNS, log=None):
        self.runner, self.scenarios, self.info, self.max_runs = runner, tuple(scenarios), dict(info or {}), max_runs
        self.log = log or (lambda event, **fields: None)
        # The one run this agent is making: None, True while a scenario request is being served, or
        # the id of the run that waits for an approval.
        self._active = None
        # (run id, scenario) of that run once its id is known: at once for a run started without
        # waiting, and from the moment it is held for a run the caller waits for.
        self._current = None
        self._active_lock = threading.Lock()
        self._runs = OrderedDict()
        self._runs_lock = threading.Lock()
        self.watchers = []  # the watcher threads started (tests join them)
        self.players = []  # the threads that play a run started without waiting (tests join them)

    def handle(self, method: str, path: str, content_type: str = "", host: str = "127.0.0.1", body: bytes = b""):
        if host.rsplit(":", 1)[0].lower() not in HOSTS:
            return 421, {"error": "this endpoint answers only on the loopback and the service name"}
        path = path.split("?", 1)[0]
        parts = [part for part in path.split("/") if part]
        if parts == ["healthz"]:
            return self._only("GET", method) or (200, self.health())
        if parts == ["v1", "runs"]:
            return self._only("GET", method) or (200, {"items": self.runs()})
        if len(parts) == 3 and parts[:2] == ["v1", "runs"]:
            return self._only("GET", method) or self.run(parts[2])
        if len(parts) == 3 and parts[:2] == ["v1", "scenarios"]:
            return self._only("POST", method) or self.start(parts[2], content_type, wait=not answers_at_start(body))
        if len(parts) == 4 and parts[:2] == ["v1", "runs"] and parts[3] == "resume":
            return self._only("POST", method) or self.resume(parts[2], content_type)
        return 404, {"error": "not found"}

    @staticmethod
    def _only(allowed: str, method: str):
        return None if method == allowed else (405, {"error": f"method not allowed: use {allowed}"})

    def health(self) -> dict:
        """`busy` and `waiting_run` as they always were, plus which run is the active one when the
        agent knows its id (`active_run`, `active_scenario`) and the approval a waiting run waits on."""
        with self._active_lock:
            active, current = self._active, self._current
        waiting_run = active if isinstance(active, str) else None
        with self._runs_lock:
            waiting = (self._runs.get(waiting_run) or {}).get("waiting") if waiting_run else None
        return {"status": "ok", "busy": active is not None, "waiting_run": waiting_run,
                "active_run": current[0] if active is not None and current else None,
                "active_scenario": current[1] if active is not None and current else None,
                "waiting_approval": (waiting or {}).get("approval_id"), "scenarios": list(self.scenarios), **self.info}

    def runs(self) -> list:
        with self._runs_lock:
            items = list(self._runs.values())
        return [{"run_id": t.get("run_id"), "scenario": t.get("scenario"), "status": t.get("status"), "started_at": t.get("started_at"),
                 "approval_id": (t.get("waiting") or {}).get("approval_id")} for t in reversed(items)]

    def run(self, run_id: str):
        with self._runs_lock:
            transcript = self._runs.get(run_id)
        return (200, transcript) if transcript is not None else (404, {"error": "no transcript for this run id (only the last runs are kept, in memory)"})

    def start(self, name: str, content_type: str, wait: bool = True):
        if name not in self.scenarios:
            return 404, {"error": "unknown scenario", "scenarios": list(self.scenarios)}
        if content_type.split(";", 1)[0].strip().lower() != JSON:
            return 415, {"error": "send Content-Type: application/json"}
        with self._active_lock:
            if self._active is not None:
                waits = f" (run {self._active} waits for an approval)" if isinstance(self._active, str) else ""
                return 409, {"error": "a run is in progress; this agent makes one run at a time" + waits}
            self._active = True
        if wait:
            return self._play(name, lambda: self.runner(name))
        return self._start_and_answer(name)

    def _start_and_answer(self, name: str):
        """Start the run (the agent is already marked busy), answer with its id, play it in a thread."""
        begin, play = getattr(self.runner, "begin", None), getattr(self.runner, "play", None)
        answered = False
        try:
            if begin is None or play is None:
                return 501, {"error": "this agent cannot start a run without waiting for it"}
            started = begin(name)
            run_id = str(started.run_id)
            with self._active_lock:
                self._current = (run_id, name)
            player = threading.Thread(target=self._play, args=(name, lambda: play(started)), name="scenario-player", daemon=True)
            self.players = [thread for thread in self.players if thread.is_alive()] + [player]
            player.start()
            answered = True
        except RunError as error:
            self.log("run_refused", scenario=name, reason=str(error))
            return 503, {"error": str(error)}
        except Exception as error:  # noqa: BLE001 -- the type only: a message could carry a header value
            self.log("run_crashed", scenario=name, error=type(error).__name__)
            return 500, {"error": f"the run failed with an unexpected {type(error).__name__}"}
        finally:
            if not answered:
                self._release()
        return 202, {"run_id": run_id, "scenario": name, "status": "running"}

    def _play(self, name: str, play):
        """Play the scenario (`play()` returns its transcript) for the caller that waits, or in the
        thread of a run started without waiting: keep the transcript, and free the agent unless the
        run is held, in which case a watcher takes over."""
        waiting = False
        try:
            transcript = play()
            waiting = transcript.get("status") == WAITING
        except RunError as error:
            self.log("run_refused", scenario=name, reason=str(error))
            return 503, {"error": str(error)}
        except Exception as error:  # noqa: BLE001 -- the type only: a message could carry a header value
            self.log("run_crashed", scenario=name, error=type(error).__name__)
            return 500, {"error": f"the run failed with an unexpected {type(error).__name__}"}
        finally:
            if not waiting:
                self._release()
        run_id = self._keep(transcript)
        if waiting:
            # The run is paused, not over: the agent stays busy with it, and a thread waits for the decision.
            with self._active_lock:
                self._active, self._current = run_id, (run_id, name)
            watcher = threading.Thread(target=self._watch, args=(run_id,), name="approval-watcher", daemon=True)
            self.watchers.append(watcher)
            watcher.start()
        return 200, transcript

    def _release(self, run_id=None):
        """The agent is free for the next run (when `run_id` is given: only if that run is the active one)."""
        with self._active_lock:
            if run_id is None or self._active == run_id:
                self._active = self._current = None

    def _keep(self, transcript) -> str:
        run_id = str(transcript.get("run_id"))
        with self._runs_lock:
            self._runs[run_id] = transcript
            self._runs.move_to_end(run_id)
            while len(self._runs) > self.max_runs:
                self._runs.popitem(last=False)
        return run_id

    def _settle(self, run_id: str, transcript):
        """Keep what the runner says the run looks like now, and free the agent once it is over."""
        if isinstance(transcript, dict):
            self._keep(transcript)
            if transcript.get("status") != WAITING:
                self._release(run_id)
        return transcript

    def _watch(self, run_id: str):
        try:
            approval = None
            while True:
                transcript = self._settle(run_id, self.runner.watch(run_id))
                waits_on = (transcript.get("waiting") or {}).get("approval_id") if isinstance(transcript, dict) and transcript.get("status") == WAITING else None
                if waits_on is None or waits_on == approval:
                    break  # over; or still on the same approval, which the runner only returns when it gave up
                approval = waits_on  # the run went on and is held again, on another call
        except Exception as error:  # noqa: BLE001 -- the type only
            self.log("run_crashed", run_id=run_id, error=type(error).__name__)
            latest = getattr(self.runner, "latest", lambda _run_id: None)(run_id)
            self._settle(run_id, latest)
        finally:
            # Whatever happened, a run nobody watches any more must not keep the agent busy.
            self._release(run_id)

    def resume(self, run_id: str, content_type: str):
        if content_type.split(";", 1)[0].strip().lower() != JSON:
            return 415, {"error": "send Content-Type: application/json"}
        with self._runs_lock:
            known = self._runs.get(run_id)
        if known is None:
            return 404, {"error": "no transcript for this run id (only the last runs are kept, in memory)"}
        if self._active != run_id:
            return 409, {"error": "this run is not waiting for an approval", "status": known.get("status")}
        try:
            transcript = self._settle(run_id, self.runner.nudge(run_id))
        except Exception as error:  # noqa: BLE001 -- the type only
            self.log("run_crashed", run_id=run_id, error=type(error).__name__)
            self._settle(run_id, getattr(self.runner, "latest", lambda _run_id: None)(run_id))
            return 500, {"error": f"the resume failed with an unexpected {type(error).__name__}"}
        return 200, transcript if isinstance(transcript, dict) else known


def make_handler(app: App):
    class Handler(BaseHTTPRequestHandler):
        server_version = "demo-agent"
        sys_version = ""
        protocol_version = "HTTP/1.1"
        timeout = SOCKET_TIMEOUT_SECONDS  # applied to the connection's socket by StreamRequestHandler

        def _answer(self, method: str):
            length = self.headers.get("Content-Length", "0")
            if not length.isdigit() or int(length) > MAX_BODY_BYTES:
                self.close_connection = True
                return self._send(413, {"error": "request body too large"})
            # A scenario takes no input; the body only says whether the caller waits for the run.
            body = self.rfile.read(int(length)) if int(length) else b""
            status, document = app.handle(method, self.path, self.headers.get("Content-Type", ""), self.headers.get("Host", ""), body)
            self._send(status, document)

        def _send(self, status: int, document: dict):
            body = json.dumps(document, sort_keys=True).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", JSON)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802 (http.server's naming)
            self._answer("GET")

        def do_POST(self):  # noqa: N802
            self._answer("POST")

        def do_PUT(self):  # noqa: N802
            self._answer("PUT")

        def do_DELETE(self):  # noqa: N802
            self._answer("DELETE")

        def log_message(self, format, *args):  # noqa: A002 -- one line per request: method, path, status only
            # http.server logs a rejected request line (and a timeout) before it has set command or path.
            path = getattr(self, "path", "")
            if path != "/healthz":
                app.log("http", method=getattr(self, "command", None) or "", path=path.split("?", 1)[0], status=args[1] if len(args) > 1 else None)

    return Handler


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def serve(app: App, host: str, port: int) -> Server:
    """A bound server (not yet serving): the caller runs `serve_forever()` and `shutdown()`."""
    return Server((host, port), make_handler(app))
