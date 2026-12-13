"""One scenario run, end to end: start an attached agent run on control-api, build the SDK client
for that run, invoke the graph, pause it on a held call and resume it when the approval is decided,
end the run, shape the transcript. Imports `langgraph` (through graph.py).

A run that reaches a held call does not end: the graph is interrupted (`interrupt()` in
graph.await_approval) and its state stays in the checkpointer under the run's id. The runner keeps,
in memory, what it needs to go on (the SDK client and the step recorder of that run), and three
things can then happen, each at most once per run because they share one lock:

    watch(run_id)    wait for the decision (polling control-api with the agent's own token), then resume
    nudge(run_id)    read the approval once, now; resume if it is decided (POST /v1/runs/{run}/resume)
    a restart        the paused run is lost with the process; the next run start ends it on control-api

On resume LangGraph runs the interrupted node again from its first line. That node's first statement
is the interrupt, so nothing is repeated: the held tool call and the filing of its approval happened
in the node before it and are in the checkpoint.
"""

import hashlib
import os
import threading
import time
from dataclasses import dataclass

from langchain_core.messages import HumanMessage
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command

from agent_guard_attach import AgentGuardClient, AttachContext, ErrorV1, Policy, Principal

from . import plan
from .config import Config
from .graph import RunContext, build_graph
from .runs import ControlApi, RunError, http_transport, user_headers
from .transcript import StepRecorder, build, credential_expiry, iso

# What the envelope names as the policy in force. The gateway requires the field and never reads it
# (it audits the bundle it loaded itself); the digest is of the policy file mounted into the agent,
# computed as deploy/local/demo/toolcall.py computes it.
POLICY_BUNDLE, POLICY_VERSION = "demo", "demo-authz-v1"
PACK_ID = "agp.tools"
# Where a person decides a held call in the UI (it lists the pending approvals of the tenant).
APPROVALS_PAGE = "/approvals/inbox"


@dataclass
class ActiveRun:
    """What a run needs from its start to its end and is not in the checkpoint."""

    name: str
    run: dict
    trace_id: str
    started: float
    context: RunContext

    @property
    def run_id(self) -> str:
        return self.run["id"]

    @property
    def thread(self) -> dict:
        return {"recursion_limit": 4 * plan.MAX_LOOP_CALLS + 10, "configurable": {"thread_id": self.run["id"]}}


class Runner:
    """`runner(scenario_name) -> transcript`, and `watch` / `nudge` for a run that came back
    waiting for approval. One graph, compiled once with an in-memory checkpointer; one SDK client
    per run, because the client's context carries the run id. `runner(name)` is `begin` (the run
    exists on control-api, nothing was called yet) followed by `play` (the graph, to its end or to
    a held call): the endpoint uses the two halves to answer with the run id before the run is over."""

    scenarios = tuple(plan.SCENARIOS)

    def __init__(self, config: Config, transport=None, sleep=time.sleep, clock=time.time, log=None, wait_sleep=None, wait_clock=None):
        self.config, self.sleep, self.clock = config, sleep, clock
        # The approval wait has its own sleep and (monotonic) clock: tests replace them apart from the loop's.
        self.wait_sleep, self.wait_clock = wait_sleep or time.sleep, wait_clock or time.monotonic
        self.transport = transport or http_transport()
        self.log = log or (lambda event, **fields: None)
        self.users = user_headers(config.tenant_id, config.grantor_id)
        self.control = ControlApi(config.control_api_url, self.users, self.transport)
        self.checkpointer = InMemorySaver()
        self.graph = build_graph(self.checkpointer)
        self._paused = {}  # run id -> ActiveRun, while the graph is interrupted
        self._latest = {}  # run id -> the newest transcript of a run that was ever paused
        self._lock = threading.Lock()  # one resume at a time, and one per run

    def policy(self) -> Policy:
        try:
            with open(self.config.policy_file, "rb") as file:
                return Policy(POLICY_BUNDLE, POLICY_VERSION, "sha256:" + hashlib.sha256(file.read()).hexdigest())
        except OSError:
            raise RunError("the policy file the agent names in its calls is not readable") from None

    # start -----------------------------------------------------------------------------------
    def __call__(self, name: str) -> dict:
        return self.play(self.begin(name))

    def begin(self, name: str) -> ActiveRun:
        """Start the scenario's run on control-api and build what the run needs. No tool or model
        call is made here. Raises RunError when there is no run to make the calls under."""
        config = self.config
        if name not in plan.SCENARIOS:
            raise KeyError(name)  # before anything is started
        started = self.clock()
        policy = self.policy()
        # This agent makes one run at a time: a run of it that is still open on control-api was
        # left behind by an earlier process (see runs.ControlApi.end_orphans).
        orphans = self.control.end_orphans(config.agent_id)
        if orphans:
            self.log("orphan_runs_ended", count=len(orphans), run_ids=orphans)
        run = self.control.start_run(config.agent_id, config.version_ids, plan.PURPOSE, plan.ENVIRONMENT)
        trace_id = os.urandom(16).hex()  # one trace for the run; each call gets its own span
        recorder = StepRecorder(self.clock, lambda: credential_expiry(config.token_file))
        attach = AttachContext(
            tenant_id=config.tenant_id, principal=Principal(config.agent_id), agent_id=config.agent_id,
            agent_version_id=run["version_id"], agent_run_id=run["id"], pack_id=PACK_ID, purpose=plan.PURPOSE,
            environment=plan.ENVIRONMENT, policy=policy,
            delegation_chain=(Principal(config.grantor_id, "PRINCIPAL_TYPE_V1_USER"),))
        # Three identities, each sent to one place only. token_file: the agent's token for the Tool
        # Gateway, read from the sidecar's file on every tool call. control_token_file: the agent's
        # token for control-api, which lets it file and read its own approvals and nothing else.
        # model_headers: the model gateway is control-api too, but it is not one of the routes an
        # agent's token opens, so the model call is made as the agent's owner with the local mock
        # identity headers (the owner holds agent.manage, which the gateway requires to link the
        # completion to the run).
        client = AgentGuardClient(
            tool_base_url=config.tool_gateway_url, model_base_url=config.control_api_url, ctx=attach, transport=self.transport,
            token_file=config.token_file, model_headers=self.users, on_before_tool=recorder.before, on_after_tool=recorder.after,
            control_base_url=config.control_api_url, control_token_file=config.control_token_file)
        client.approvals.sleep, client.approvals.clock = self.wait_sleep, self.wait_clock
        context = RunContext(client=client, recorder=recorder, run_id=run["id"], trace_id=trace_id, model=config.model,
                             prompt_ref=config.prompt_ref, loop_seconds=config.loop_seconds, sleep=self.sleep, clock=self.clock, log=self.log)
        active = ActiveRun(name=name, run=run, trace_id=trace_id, started=started, context=context)
        self.log("run_started", scenario=name, run_id=run["id"], trace_id=trace_id, note=run["note"])
        return active

    def play(self, active: ActiveRun) -> dict:
        """Run the graph of a run `begin` started, to its end or to a held call; the transcript."""
        request = plan.SCENARIOS[active.name].request
        return self._advance(active, {"scenario": active.name, "messages": [HumanMessage(content=request)], "steps": [], "status": plan.RUNNING})

    # pause and resume ------------------------------------------------------------------------
    def _advance(self, active: ActiveRun, graph_input) -> dict:
        """Run the graph from `graph_input` (the first input, or a resume command) until it ends or
        pauses again, and return the transcript. A run that ends is ended on control-api; a run
        that breaks in between is ended there as failed, so it never stays `running`."""
        run_id = active.run["id"]
        try:
            self.graph.invoke(graph_input, active.thread, context=active.context)
            snapshot = self.graph.get_state(active.thread)
        except BaseException:
            self._paused.pop(run_id, None)
            run_end = self.control.end_run(self.config.agent_id, run_id, plan.run_end_state(plan.FAILED))
            self._forget(run_id)
            if run_id in self._latest:  # it was paused: what a reader of the run sees must not stay "waiting"
                self._latest = {run_id: {**self._latest[run_id], "status": plan.FAILED, "waiting": None, "ended_at": iso(self.clock()),
                                         "run_end": run_end, "broke": "the run broke while it was resumed; see the agent's log"}}
            raise
        values, waiting, run_end = snapshot.values, None, None
        if snapshot.next:  # interrupted in await_approval: the run goes on when the approval is decided
            held = values["steps"][-1]
            waiting = {"approval_id": held["approval_id"], "capability": held["capability"], "request_id": held["request_id"],
                       "risk_score": held.get("risk_score"), "reason": held.get("hold_reason"), "since": held.get("ended_at"),
                       "wait_seconds": self.config.approval_wait_seconds, "approvals_page": APPROVALS_PAGE}
            status = plan.WAITING
            self._paused[run_id] = active
        else:
            status = values["status"]
            self._paused.pop(run_id, None)
            run_end = self.control.end_run(self.config.agent_id, run_id, plan.run_end_state(status))
            self._forget(run_id)
        transcript = build(
            scenario=active.name, shows=plan.SCENARIOS[active.name].shows, run=active.run, trace_id=active.trace_id, status=status,
            steps=values.get("steps", []), summary=values.get("summary"), messages=values["messages"], started=active.started,
            ended=self.clock(), waiting=waiting, run_end=run_end,
            identity={"agent_id": self.config.agent_id, "tenant_id": self.config.tenant_id, "purpose": plan.PURPOSE, "environment": plan.ENVIRONMENT})
        if waiting:
            self._latest[run_id] = transcript
            self.log("run_waiting", scenario=active.name, run_id=run_id, trace_id=active.trace_id, approval_id=waiting["approval_id"])
        else:
            if run_id in self._latest:
                self._latest = {run_id: transcript}  # one run at a time: nothing older is ever asked for
            self.log("run_ended", scenario=active.name, run_id=run_id, trace_id=active.trace_id, status=status, steps=len(transcript["steps"]),
                     run_end=run_end["state"], run_end_http_status=run_end["http_status"])
        return transcript

    def _forget(self, run_id: str) -> None:
        """Drop the finished run's checkpoints (they are only needed while it can be resumed)."""
        try:
            self.checkpointer.delete_thread(run_id)
        except Exception:  # noqa: BLE001 -- housekeeping only; the saver lives and dies with the process
            pass

    def latest(self, run_id: str):
        """The newest transcript of a run that paused at least once (None for any other run)."""
        return self._latest.get(run_id)

    def waiting(self, run_id: str):
        """The approval a paused run waits on, or None when the run is not paused here."""
        transcript = self._latest.get(run_id) if run_id in self._paused else None
        return transcript["waiting"]["approval_id"] if transcript and transcript.get("waiting") else None

    def _decision(self, outcome, approval_id: str) -> dict:
        # The id binds the decision to the approval it was read for: the graph refuses any other.
        return {"approval_id": approval_id, "state": outcome.state, "output": outcome.output, "withheld_reason": outcome.withheld_reason}

    def _read(self, active: ActiveRun, approval_id: str, timeout: float) -> dict:
        """The decision on the approval, waiting up to `timeout` seconds: the SDK's typed outcome as
        the graph's resume value. control-api not answering is tried again until the time is up; a
        refusal to read the approval at all is `unreadable`."""
        approvals = active.context.client.approvals
        deadline = self.wait_clock() + timeout
        while True:
            try:
                return self._decision(approvals.wait(approval_id, timeout=max(0.0, deadline - self.wait_clock()), poll=self.config.approval_poll_seconds), approval_id)
            except ErrorV1 as error:
                return {"approval_id": approval_id, "state": plan.UNREADABLE, "detail": f"control-api answered HTTP {error.status}"}
            except (OSError, ValueError):  # no answer, or the token file is missing or empty for a moment
                if self.wait_clock() + self.config.approval_poll_seconds > deadline:
                    return {"approval_id": approval_id, "state": plan.TIMED_OUT}
                self.wait_sleep(self.config.approval_poll_seconds)

    def _resume(self, run_id: str, decision: dict):
        """Resume the paused run with the decision; the transcript, or the newest one when another
        caller resumed it first (None when the run was never paused here)."""
        with self._lock:
            active = self._paused.pop(run_id, None)
            if active is None:
                return self._latest.get(run_id)
            self.log("run_resumed", scenario=active.name, run_id=run_id, decision=decision.get("state"))
            return self._advance(active, Command(resume=decision))

    def watch(self, run_id: str):
        """Wait for the paused run's approval to be decided (at most the configured wait), then
        resume the graph with the outcome. Returns the run's transcript once it has gone on."""
        active, approval_id = self._paused.get(run_id), self.waiting(run_id)
        if active is None or approval_id is None:
            return self._latest.get(run_id)
        return self._resume(run_id, self._read(active, approval_id, self.config.approval_wait_seconds))

    def nudge(self, run_id: str):
        """Read the paused run's approval once, now, and resume the graph if it is decided. Returns
        the run's transcript: still waiting_for_approval when nobody has decided yet."""
        active, approval_id = self._paused.get(run_id), self.waiting(run_id)
        if active is None or approval_id is None:
            return self._latest.get(run_id)
        decision = self._read(active, approval_id, 0)
        if decision["state"] == plan.TIMED_OUT:  # one read, still undecided: keep waiting
            with self._lock:
                transcript = self._latest.get(run_id)
                if transcript is not None and transcript.get("waiting") and run_id in self._paused:
                    transcript = {**transcript, "waiting": {**transcript["waiting"], "checked_at": iso(self.clock())}}
                    self._latest[run_id] = transcript
                return transcript
        return self._resume(run_id, decision)
