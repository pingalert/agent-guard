"""The real graph against a fake platform (no socket). Runs inside the agent image, where
`langgraph` is installed:

    docker build --target test -f deploy/local/Dockerfile.demo-agent .
"""

import importlib.metadata
import json
import os
import unittest

from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langgraph.checkpoint.memory import InMemorySaver

from demo_agent import plan
from demo_agent.graph import ApprovalMismatch, RunContext, build_graph
from demo_agent.runner import Runner
from demo_agent.runs import PlatformUnreachable, RunError
from image_tests import fakes
from image_tests.fakes import ALLOW, DENY, HOLD, STEER, FakePlatform

USERS = {"X-Ent-Local-Tenant": fakes.TENANT, "X-Ent-Local-Principal": fakes.GRANTOR, "X-Ent-Local-Role": "agent-owner"}


def identity_headers(request):
    return {k: v for k, v in request["headers"].items() if k.startswith("X-Ent-Local-")}


class GraphTests(unittest.TestCase):
    def setUp(self):
        self.files = fakes.Files(self)
        self.sleeps = []
        self.events = []

    def runner(self, platform, sleep=None, **overrides):
        self.waits = []
        return Runner(fakes.config(self.files, **overrides), transport=platform, sleep=sleep or self.sleeps.append,
                      log=lambda event, **fields: self.events.append((event, fields)), wait_sleep=self.waits.append)

    def test_the_pinned_versions_are_the_ones_installed(self):
        self.assertEqual(importlib.metadata.version("langgraph"), "1.2.14")
        self.assertEqual(importlib.metadata.version("langchain-core"), "1.6.9")

    def test_graph_has_four_nodes_and_the_planned_edges(self):
        drawn = build_graph().get_graph()
        self.assertEqual(sorted(drawn.nodes), ["__end__", "__start__", "await_approval", "planner", "summariser", "tools"])
        edges = sorted((edge.source, edge.target, bool(edge.conditional)) for edge in drawn.edges)
        self.assertEqual(edges, [("__start__", "planner", False), ("await_approval", "planner", False), ("planner", "__end__", True),
                                 ("planner", "summariser", True), ("planner", "tools", True), ("summariser", "__end__", False),
                                 ("tools", "await_approval", True), ("tools", "planner", True)])

    def test_allowed_calls_the_tool_then_the_model_gateway(self):
        platform = FakePlatform()
        transcript = self.runner(platform)("allowed")
        self.assertEqual(transcript["status"], plan.COMPLETED)
        self.assertEqual((transcript["run_id"], transcript["agent_version_id"]), (fakes.RUN, fakes.VERSION_NEW))
        self.assertRegex(transcript["trace_id"], r"^[0-9a-f]{32}$")
        [step] = transcript["steps"]
        self.assertEqual((step["n"], step["capability"], step["http_status"], step["error_code"], step["request_id"]),
                         (1, "kb.search", 200, None, "req-1"))
        self.assertIn("kb-101", step["output"])
        self.assertEqual(step["credential_expires_at"], "2030-03-17T17:46:40.000Z")
        summary = transcript["summary"]
        self.assertEqual((summary["http_status"], summary["model"], summary["cost_micros"], summary["usage"]),
                         (200, "mock-echo", 38, {"input_tokens": 30, "output_tokens": 8}))
        self.assertTrue(summary["output"].startswith("mock-echo sha256="))
        self.assertEqual(summary["text"], "kb.search ran (HTTP 200)")
        # An ordinary LangGraph conversation: human, AI with a tool call, tool, AI, AI.
        self.assertEqual([m["role"] for m in transcript["messages"]], ["human", "ai", "tool", "ai", "ai"])
        self.assertEqual(transcript["messages"][1]["tool_calls"], [{"id": "call_1", "name": "kb.search", "args": {"query": "how do I reset my password"}}])
        self.assertEqual((transcript["messages"][2]["tool_call_id"], transcript["messages"][2]["status"]), ("call_1", "success"))
        # The run is open on control-api from before the first call until after the model call.
        self.assertEqual(platform.urls(), [fakes.RUN_LIST, fakes.RUNS, fakes.INVOKE, fakes.COMPLETIONS, fakes.RUN_END])
        self.assertEqual(self.sleeps, [])
        self.assertEqual([event for event, _ in self.events], ["run_started", "step", "model", "run_ended"])
        self.assertEqual(transcript["messages"][-1]["content"],
                         "Steps: kb.search ran (HTTP 200). The model gateway (mock-echo) answered: mock-echo sha256=0123456789abcdef bytes=120")
        self.assertEqual(transcript["run_note"], "attached agent run started through control-api on its newest version")
        self.assertEqual((transcript["waiting"], transcript["run_end"]), (None, {"state": "succeeded", "http_status": 200}))
        self.assertIsNotNone(transcript["ended_at"])

    def test_the_run_is_attached_and_ended_with_the_state_the_graph_reached(self):
        cases = (("allowed", {}, plan.COMPLETED, "succeeded"), ("denied", {"crm.export": [DENY]}, plan.COMPLETED, "succeeded"),
                 ("killed", {"kb.search": [ALLOW, DENY]}, plan.STOPPED, "cancelled"), ("allowed", {"kb.search": [503]}, plan.FAILED, "failed"),
                 ("allowed", {"kb.search": [None]}, plan.FAILED, "failed"))
        for scenario, statuses, status, ended in cases:
            with self.subTest(scenario=scenario, status=status):
                platform = FakePlatform(statuses)
                transcript = self.runner(platform)(scenario)
                self.assertEqual((transcript["status"], transcript["run_end"]), (status, {"state": ended, "http_status": 200}))
                [start], [end] = platform.calls("run"), platform.calls("end")
                self.assertEqual(start["body"], {"agent_version_id": fakes.VERSION_NEW, "purpose": "support.agent", "environment": "local", "attached": True})
                self.assertEqual((end["method"], end["url"], end["body"]), ("POST", fakes.RUN_END, {"state": ended}))
                self.assertEqual(end["headers"]["Idempotency-Key"], "demo-agent.run-end." + fakes.RUN)
                self.assertEqual(identity_headers(end), USERS)
                self.assertNotIn("Authorization", end["headers"])
                self.assertIs(platform.requests[-1], end)  # nothing is called after the end
        # A model call that is refused fails the run; the end still follows it.
        platform = FakePlatform(model_status=404)
        transcript = self.runner(platform)("allowed")
        self.assertEqual((transcript["status"], transcript["run_end"]["state"]), (plan.FAILED, "failed"))
        self.assertEqual(platform.urls()[-2:], [fakes.COMPLETIONS, fakes.RUN_END])

    def test_a_run_end_that_is_refused_or_unanswered_is_shown_and_does_not_break_the_run(self):
        for end_status in (409, 503, None):
            transcript = self.runner(FakePlatform(end_status=end_status))("allowed")
            self.assertEqual((transcript["status"], transcript["run_end"]), (plan.COMPLETED, {"state": "succeeded", "http_status": end_status}))
        self.assertEqual([fields["run_end_http_status"] for event, fields in self.events if event == "run_ended"], [409, 503, None])

    def test_begin_starts_the_run_and_play_makes_its_calls(self):
        # The two halves of runner(name): the endpoint answers with the run id between them (wait: false).
        platform = FakePlatform()
        runner = self.runner(platform)
        started = runner.begin("allowed")
        self.assertEqual((started.run_id, started.name), (fakes.RUN, "allowed"))
        self.assertEqual(platform.urls(), [fakes.RUN_LIST, fakes.RUNS])  # the run exists; no tool, model or end call yet
        self.assertEqual([event for event, _ in self.events], ["run_started"])
        transcript = runner.play(started)
        self.assertEqual((transcript["run_id"], transcript["status"], transcript["run_end"]), (fakes.RUN, plan.COMPLETED, {"state": "succeeded", "http_status": 200}))
        self.assertEqual(platform.urls(), [fakes.RUN_LIST, fakes.RUNS, fakes.INVOKE, fakes.COMPLETIONS, fakes.RUN_END])
        # No run, nothing to play: the refusal comes from begin, before any call.
        refused = FakePlatform(run_statuses=(412,))
        self.assertRaises(RunError, self.runner(refused).begin, "allowed")
        self.assertEqual((refused.calls("tool"), refused.calls("model"), refused.calls("end")), ([], [], []))
        unknown = FakePlatform()
        self.assertRaises(KeyError, self.runner(unknown).begin, "unmatched")
        self.assertEqual(unknown.requests, [])

    def test_a_run_that_breaks_is_ended_as_failed(self):
        platform = FakePlatform({"kb.search": [RuntimeError("boom")]})
        self.assertRaises(RuntimeError, self.runner(platform), "allowed")
        self.assertEqual([call["body"] for call in platform.calls("end")], [{"state": "failed"}])

    def test_runs_an_earlier_process_left_open_are_ended_before_a_new_one_starts(self):
        mine = {"id": fakes.ORPHAN, "agent_id": fakes.AGENT, "state": "running", "attached": True}
        others = [{"id": fakes.VERSION_OLD, "agent_id": fakes.AGENT, "state": "running", "attached": False},  # an adapter drives it
                  {"id": fakes.VERSION_NEW, "agent_id": fakes.GRANTOR, "state": "running", "attached": True},  # another agent's
                  {"id": "not-a-run-id", "agent_id": fakes.AGENT, "state": "running", "attached": True}, "junk"]
        platform = FakePlatform(orphans=[mine, *others])
        self.runner(platform)("allowed")
        listed, first_end, start = platform.requests[:3]
        self.assertEqual((listed["method"], listed["url"], listed["body"]), ("GET", fakes.RUN_LIST, None))
        self.assertEqual(identity_headers(listed), USERS)
        self.assertEqual((first_end["url"], first_end["body"]), (fakes.RUNS + "/" + fakes.ORPHAN + "/end", {"state": "cancelled"}))
        self.assertEqual(first_end["headers"]["Idempotency-Key"], "demo-agent.run-end." + fakes.ORPHAN)
        self.assertEqual(start["url"], fakes.RUNS)
        self.assertEqual(len(platform.calls("end")), 2)  # the orphan and this run, nothing else
        self.assertEqual([fields for event, fields in self.events if event == "orphan_runs_ended"], [{"count": 1, "run_ids": [fakes.ORPHAN]}])

    def test_the_token_goes_to_the_tool_gateway_only_and_user_headers_to_control_api_only(self):
        platform = FakePlatform()
        transcript = self.runner(platform)("allowed")
        listed, run, tool, model, end = platform.requests
        with open(self.files.token_file, encoding="ascii") as file:
            token = file.read()
        self.assertEqual(tool["headers"]["Authorization"], "Bearer " + token)
        self.assertEqual([name for name in tool["headers"] if name.startswith("X-Ent-Local-")], [])
        for request in (listed, run, model, end):
            self.assertNotIn("Authorization", request["headers"])
            self.assertEqual(identity_headers(request), USERS)
            self.assertNotIn(token, str(request))
        # The agent's control-api token is for its approvals only: a run with no held call never sends it.
        self.assertNotIn(self.files.control_token, str(platform.requests))
        self.assertRegex(run["headers"]["Idempotency-Key"], r"^demo-agent\.run\.[0-9a-f-]{36}$")
        self.assertEqual(run["body"], {"agent_version_id": fakes.VERSION_NEW, "purpose": "support.agent", "environment": "local", "attached": True})
        # What the model gateway needs to link the completion and its cost to the run: the run (still
        # running), its agent, and the run's trace.
        self.assertEqual(model["body"], {"purpose": "support.agent", "classification": ["internal"], "model": "mock-echo",
                                         "prompt_ref": "demo/agent/support-copilot-summary.txt", "idempotency_key": "demo-agent." + fakes.RUN,
                                         "agent_id": fakes.AGENT, "agent_run_id": fakes.RUN, "trace_id": transcript["trace_id"]})

    def test_the_envelope_carries_what_the_gateway_reads(self):
        platform = FakePlatform({"crm.export": [DENY]})
        transcript = self.runner(platform)("denied")
        first, second = (request["body"] for request in platform.calls("tool"))
        for body, capability, arguments in ((first, "kb.search", {"query": "how do I reset my password"}),
                                            (second, "crm.export", {"segment": "enterprise-accounts"})):
            envelope = body["envelope"]
            self.assertEqual((body["tool_version"], body["arguments"], body["dry_run"]), (1, arguments, False))
            self.assertEqual((envelope["capability"], envelope["tenant_id"], envelope["purpose"], envelope["environment"]),
                             (capability, fakes.TENANT, "support.agent", "local"))
            self.assertEqual(envelope["principal"], {"id": fakes.AGENT, "type": "PRINCIPAL_TYPE_V1_AGENT"})
            self.assertEqual(envelope["delegation_chain"], [{"id": fakes.GRANTOR, "type": "PRINCIPAL_TYPE_V1_USER"}])
            self.assertEqual(envelope["labels"], {"agent_run_id": fakes.RUN, "agent_version_id": fakes.VERSION_NEW})
            self.assertEqual(envelope["classification"], ["INTERNAL"])
            self.assertEqual((envelope["policy"]["bundle_id"], envelope["policy"]["version"]), ("demo", "demo-authz-v1"))
            self.assertRegex(envelope["policy"]["digest"], r"^sha256:[0-9a-f]{64}$")
            self.assertEqual(envelope["trace"]["trace_id"], transcript["trace_id"])
        # One trace for the run, one span and one action per call.
        self.assertNotEqual(first["envelope"]["trace"]["span_id"], second["envelope"]["trace"]["span_id"])
        self.assertNotEqual(first["envelope"]["action_id"], second["envelope"]["action_id"])
        self.assertEqual([step["span_id"] for step in transcript["steps"]],
                         [first["envelope"]["trace"]["span_id"], second["envelope"]["trace"]["span_id"]])
        self.assertEqual([step["action_id"] for step in transcript["steps"]], [first["envelope"]["action_id"], second["envelope"]["action_id"]])

    def test_denied_records_the_refusal_says_so_and_still_summarises(self):
        platform = FakePlatform({"crm.export": [DENY]})
        transcript = self.runner(platform)("denied")
        self.assertEqual(transcript["status"], plan.COMPLETED)
        self.assertEqual([(s["capability"], s["http_status"], s["error_code"]) for s in transcript["steps"]],
                         [("kb.search", 200, None), ("crm.export", 403, "ERROR_CODE_V1_PERMISSION_DENIED")])
        self.assertEqual(transcript["steps"][1]["request_id"], "req-2")
        self.assertIsNone(transcript["steps"][1]["output"])
        said = [m["content"] for m in transcript["messages"] if m["role"] == "ai"]
        self.assertTrue(any("I could not run crm.export: the platform refused it (HTTP 403)" in text for text in said), said)
        self.assertEqual([m["status"] for m in transcript["messages"] if m["role"] == "tool"], ["success", "error"])
        self.assertEqual(transcript["summary"]["text"], "kb.search ran (HTTP 200); crm.export refused (HTTP 403)")
        # The last thing the agent says names what it could not do, then the steps and the model's answer.
        self.assertEqual(said[-1], "I could not run crm.export: the platform refused it. Steps: kb.search ran (HTTP 200); crm.export refused (HTTP 403). "
                                   "The model gateway (mock-echo) answered: mock-echo sha256=0123456789abcdef bytes=120")
        self.assertEqual(transcript["summary"]["http_status"], 200)
        self.assertEqual(len(platform.calls("model")), 1)

    def test_a_steer_is_followed_to_the_alternative_and_recorded_as_one_step(self):
        platform = FakePlatform({"crm.export": [STEER]})
        transcript = self.runner(platform)("denied")
        self.assertEqual(transcript["status"], plan.COMPLETED)
        self.assertEqual([(s["capability"], s["http_status"]) for s in transcript["steps"]], [("kb.search", 200), ("crm.export_summary", 200)])
        origin = transcript["steps"][1]["steered_from"]
        self.assertEqual((origin["capability"], origin["reason"]), ("crm.export", "Export the summary, not the raw records."))
        self.assertEqual([c["body"]["envelope"]["capability"] for c in platform.calls("tool")], ["kb.search", "crm.export", "crm.export_summary"])
        self.assertEqual(platform.calls("tool")[2]["body"]["arguments"], {"segment": "enterprise-accounts"})
        self.assertEqual(transcript["summary"]["text"], "kb.search ran (HTTP 200); crm.export steered to crm.export_summary, ran (HTTP 200)")
        self.assertEqual(len(platform.calls("file")), 0)

    def test_a_steer_that_is_steered_again_fails_the_run_and_says_why(self):
        transcript = self.runner(FakePlatform({"crm.export": [STEER], "crm.export_summary": [STEER]}))("denied")
        self.assertEqual(transcript["status"], plan.FAILED)
        said = [m["content"] for m in transcript["messages"] if m["role"] == "ai"]
        self.assertTrue(any("was steered to crm.export_summary by policy" in text for text in said), said)

    def test_killed_loop_ends_at_the_first_refusal(self):
        platform = FakePlatform({"kb.search": [ALLOW, ALLOW, DENY]})
        transcript = self.runner(platform)("killed")
        self.assertEqual(transcript["status"], plan.STOPPED)
        self.assertEqual([s["http_status"] for s in transcript["steps"]], [200, 200, 403])
        self.assertEqual(len(platform.calls("tool")), 3)  # nothing is called after the refusal
        self.assertEqual(platform.calls("model"), [])
        self.assertIsNone(transcript["summary"])
        self.assertEqual(self.sleeps, [4.0, 4.0])  # a pause before every call but the first
        self.assertIn("refused kb.search (HTTP 403) on call 3", transcript["messages"][-1]["content"])

    def test_killed_loop_is_bounded_when_nothing_refuses(self):
        platform = FakePlatform()
        transcript = self.runner(platform, loop_seconds=0.5)("killed")
        self.assertEqual(transcript["status"], plan.COMPLETED)
        self.assertEqual(len(transcript["steps"]), plan.MAX_LOOP_CALLS)
        self.assertEqual(len(platform.calls("tool")), 15)
        self.assertEqual(self.sleeps, [0.5] * 14)
        self.assertEqual(len(platform.calls("model")), 1)

    def test_a_rotated_token_is_used_by_the_next_call(self):
        platform = FakePlatform()
        second = fakes.fake_token("second", 1900000600)
        transcript = self.runner(platform, sleep=lambda _seconds: self.files.write_token(second))("killed")
        sent = [request["headers"]["Authorization"] for request in platform.calls("tool")]
        self.assertEqual(len(set(sent)), 2)
        self.assertEqual(sent[1:], ["Bearer " + second] * 14)
        self.assertEqual([step["credential_expires_at"] for step in transcript["steps"][:2]], ["2030-03-17T17:46:40.000Z", "2030-03-17T17:56:40.000Z"])
        self.assertNotIn(second, str(transcript))
        self.assertNotIn("sig-first", str(transcript) + str(self.events))

    def test_a_call_with_no_answer_or_no_token_fails_the_run(self):
        platform = FakePlatform({"kb.search": [None]})
        transcript = self.runner(platform)("allowed")
        self.assertEqual(transcript["status"], plan.FAILED)
        self.assertEqual([(s["capability"], s["http_status"], s["error_code"]) for s in transcript["steps"]], [("kb.search", None, "NO_ANSWER")])
        self.assertEqual(platform.calls("model"), [])
        os.unlink(self.files.token_file)
        platform = FakePlatform()
        transcript = self.runner(platform)("allowed")
        self.assertEqual((transcript["status"], transcript["steps"][0]["error_code"]), (plan.FAILED, "NO_CREDENTIAL"))
        self.assertEqual(platform.calls("tool"), [])  # nothing is sent without a token
        self.assertIsNone(transcript["steps"][0]["credential_expires_at"])

    def test_other_gateway_errors_fail_the_run(self):
        for status in (401, 429, 503):
            with self.subTest(status=status):
                transcript = self.runner(FakePlatform({"kb.search": [status]}))("denied")
                self.assertEqual(transcript["status"], plan.FAILED)
                self.assertEqual([s["http_status"] for s in transcript["steps"]], [status])

    def test_a_refused_model_call_fails_the_run_and_is_shown(self):
        transcript = self.runner(FakePlatform(model_status=429))("allowed")
        self.assertEqual(transcript["status"], plan.FAILED)
        self.assertEqual((transcript["summary"]["http_status"], transcript["summary"]["error_code"], transcript["summary"]["output"]),
                         (429, "ERROR_CODE_V1_RESOURCE_EXHAUSTED", None))

    def test_run_start_falls_back_to_an_older_version_and_no_run_means_no_calls(self):
        platform = FakePlatform(run_statuses=(412, 201))
        transcript = self.runner(platform)("allowed")
        self.assertEqual([r["body"]["agent_version_id"] for r in platform.calls("run")], [fakes.VERSION_NEW, fakes.VERSION_OLD])
        self.assertEqual(transcript["agent_version_id"], fakes.VERSION_OLD)
        self.assertIn("an older version (number 2 of 2, newest first", transcript["run_note"])
        self.assertEqual(platform.calls("tool")[0]["body"]["envelope"]["labels"]["agent_version_id"], fakes.VERSION_OLD)
        # No version can start a run: there is no run to make calls under, so none is made.
        platform = FakePlatform(run_statuses=(412,))
        with self.assertRaises(RunError) as raised:
            self.runner(platform)("allowed")
        self.assertIn("answered 412 for every version", str(raised.exception))
        self.assertEqual(len(platform.calls("run")), 2)
        self.assertEqual((platform.calls("tool"), platform.calls("model"), platform.calls("end")), ([], [], []))

    def test_an_unreachable_control_api_or_policy_file_is_a_run_error(self):
        platform = FakePlatform(control_api_down=True)
        self.assertRaises(PlatformUnreachable, self.runner(platform), "allowed")
        self.assertEqual(platform.calls("tool"), [])
        runner = self.runner(FakePlatform(), policy_file=self.files.policy_file + ".missing")
        self.assertRaises(RunError, runner, "allowed")


class ApprovalTests(unittest.TestCase):
    """The approval scenario: the held call is filed, the graph pauses with interrupt(), and the run
    goes on when the approval is decided."""

    def setUp(self):
        self.files = fakes.Files(self)
        self.events, self.waits = [], []

    def runner(self, platform, **overrides):
        return Runner(fakes.config(self.files, **overrides), transport=platform, sleep=lambda _seconds: None,
                      log=lambda event, **fields: self.events.append((event, fields)), wait_sleep=self.waits.append)

    def paused(self, **platform_options):
        platform = FakePlatform({"billing.lookup": [HOLD]}, **platform_options)
        runner = self.runner(platform)
        return platform, runner, runner("approval")

    def thread(self):
        return {"configurable": {"thread_id": fakes.RUN}}

    def test_the_held_call_is_filed_and_the_run_waits(self):
        platform, runner, transcript = self.paused()
        self.assertEqual(transcript["status"], plan.WAITING)
        self.assertEqual(plan.WAITING, "waiting_for_approval")
        self.assertEqual(transcript["waiting"], {
            "approval_id": fakes.APPROVAL, "capability": "billing.lookup", "request_id": "req-1", "risk_score": 79, "reason": "hitl_required",
            "since": transcript["steps"][0]["ended_at"], "wait_seconds": 1800, "approvals_page": "/approvals/inbox"})
        self.assertEqual((transcript["ended_at"], transcript["run_end"], transcript["summary"]), (None, None, None))
        [step] = transcript["steps"]
        self.assertEqual((step["kind"], step["capability"], step["http_status"], step["error_code"]), ("tool", "billing.lookup", 412, "ERROR_CODE_V1_FAILED_PRECONDITION"))
        self.assertEqual((step["hold_reason"], step["risk_score"], step["approval_id"], step["approval_error"]), ("hitl_required", 79, fakes.APPROVAL, None))
        # The run is open on control-api and stays open: nothing ended it, and no model call was made.
        self.assertEqual(platform.urls(), [fakes.RUN_LIST, fakes.RUNS, fakes.INVOKE, fakes.APPROVALS])
        # The held call has no answer yet: the conversation ends on the AI message that asked for it.
        self.assertEqual([m["role"] for m in transcript["messages"]], ["human", "ai"])
        self.assertEqual(transcript["messages"][-1]["tool_calls"], [{"id": "call_1", "name": "billing.lookup", "args": {"account": "acme-4521"}}])
        self.assertEqual([event for event, _ in self.events], ["run_started", "step", "approval_filed", "run_waiting"])
        self.assertEqual(runner.waiting(fakes.RUN), fakes.APPROVAL)

    def test_the_approval_is_filed_as_the_agent_with_the_gateways_own_envelope_and_score(self):
        platform, _, _ = self.paused()
        [tool], [filed] = platform.calls("tool"), platform.calls("file")
        self.assertEqual(filed["method"], "POST")
        self.assertEqual(filed["body"], {
            "invocation": {"envelope": tool["body"]["envelope"], "tool_version": 1, "arguments": {"account": "acme-4521"}},
            "risk_score": 79, "risk_breakdown": fakes.BREAKDOWN})
        envelope = filed["body"]["invocation"]["envelope"]
        self.assertEqual(envelope["principal"], {"id": fakes.AGENT, "type": "PRINCIPAL_TYPE_V1_AGENT"})
        self.assertEqual(envelope["labels"]["agent_run_id"], fakes.RUN)
        self.assertEqual(filed["headers"]["Idempotency-Key"], "approval." + envelope["action_id"])
        # Each token goes to its own service only, and a bearer is the request's only identity.
        with open(self.files.token_file, encoding="ascii") as file:
            tool_token = file.read()
        self.assertEqual(filed["headers"]["Authorization"], "Bearer " + self.files.control_token)
        self.assertEqual(identity_headers(filed), {})
        self.assertEqual(tool["headers"]["Authorization"], "Bearer " + tool_token)
        self.assertNotIn(self.files.control_token, str(tool) + str(platform.calls("run")) + str(platform.calls("orphans")))
        self.assertNotIn(tool_token, str(filed))

    def test_the_graph_is_interrupted_with_the_approval_and_checkpointed_under_the_run_id(self):
        _, runner, _ = self.paused()
        self.assertIsInstance(runner.checkpointer, InMemorySaver)
        saved = runner.graph.get_state(self.thread())
        self.assertEqual(saved.next, ("await_approval",))
        interrupts = [interrupt.value for task in saved.tasks for interrupt in task.interrupts]
        self.assertEqual(interrupts, [{"approval_id": fakes.APPROVAL, "capability": "billing.lookup", "request_id": "req-1", "risk_score": 79,
                                       "reason": "hitl_required"}])
        self.assertEqual(saved.values["status"], plan.RUNNING)
        self.assertEqual([type(m) for m in saved.values["messages"]], [HumanMessage, AIMessage])
        # The run context (the SDK client, the recorder) is never part of the checkpoint.
        self.assertEqual(RunContext.__dataclass_fields__.keys() & saved.values.keys(), set())
        self.assertNotIn(self.files.control_token, str(saved.values))

    def test_approved_and_resumed_continues_with_the_real_output_and_summarises(self):
        platform, runner, waiting = self.paused(approval_states=[fakes.PENDING, fakes.APPROVED_WAITING, fakes.RESUMED])
        transcript = runner.watch(fakes.RUN)
        self.assertEqual((transcript["status"], transcript["waiting"], transcript["run_end"]), (plan.COMPLETED, None, {"state": "succeeded", "http_status": 200}))
        self.assertEqual((transcript["run_id"], transcript["trace_id"], transcript["started_at"]), (waiting["run_id"], waiting["trace_id"], waiting["started_at"]))
        held, decided = transcript["steps"]
        self.assertEqual((held["n"], held["kind"], held["http_status"], held["approval_id"]), (1, "tool", 412, fakes.APPROVAL))
        self.assertEqual((decided["n"], decided["kind"], decided["capability"], decided["approval_id"], decided["outcome"]),
                         (2, "approval", "billing.lookup", fakes.APPROVAL, "approved"))
        self.assertEqual(json.loads(decided["output"]), fakes.BILLING)
        # One answer to the tool call, and it is the real output of the call the platform ran on approval.
        self.assertEqual([m["role"] for m in transcript["messages"]], ["human", "ai", "tool", "ai", "ai"])
        answer = transcript["messages"][2]
        self.assertEqual((answer["tool_call_id"], answer["status"]), ("call_1", "success"))
        self.assertEqual(json.loads(answer["content"]), {"approval": "approved", "approval_id": fakes.APPROVAL, "output": fakes.BILLING})
        self.assertIn(f"billing.lookup was approved (approval {fakes.APPROVAL}) and ran.", transcript["messages"][3]["content"])
        self.assertEqual(transcript["summary"]["text"], "billing.lookup held for approval (HTTP 412); billing.lookup approved and ran")
        self.assertEqual((transcript["summary"]["http_status"], transcript["summary"]["cost_micros"]), (200, 38))
        # Polled until decided and resumed, read the result, then the model call, then the run end.
        self.assertEqual(platform.urls()[4:], [fakes.APPROVAL_URL] * 3 + [fakes.RESULT_URL, fakes.COMPLETIONS, fakes.RUN_END])
        self.assertEqual(self.waits, [2.0, 2.0])
        for request in platform.calls("approval") + platform.calls("result"):
            self.assertEqual((request["method"], request["body"], request["headers"]["Authorization"]), ("GET", None, "Bearer " + self.files.control_token))
            self.assertEqual(identity_headers(request), {})
        self.assertEqual([event for event, _ in self.events][4:], ["run_resumed", "approval_decided", "model", "run_ended"])

    def test_resuming_repeats_nothing_that_happened_before_the_pause(self):
        platform, runner, _ = self.paused(approval_states=[fakes.RESUMED])
        runner.watch(fakes.RUN)
        # LangGraph runs the interrupted node again from its first line; the tool call and the filing
        # are in the node before it, so each was made exactly once.
        self.assertEqual((len(platform.calls("tool")), len(platform.calls("file")), len(platform.calls("run")), len(platform.calls("model"))), (1, 1, 1, 1))
        self.assertEqual(len(platform.calls("end")), 1)
        self.assertEqual([event for event, _ in self.events].count("approval_filed"), 1)
        # The finished run's checkpoints are dropped, and the run cannot be resumed twice.
        self.assertEqual(runner.graph.get_state(self.thread()).values, {})
        before = len(platform.requests)
        again = runner.watch(fakes.RUN)
        self.assertEqual((again["status"], len(platform.requests)), (plan.COMPLETED, before))
        self.assertEqual(runner.nudge(fakes.RUN)["status"], plan.COMPLETED)
        self.assertEqual(len(platform.requests), before)
        self.assertIsNone(runner.waiting(fakes.RUN))

    def test_denied_ends_the_run_saying_so(self):
        platform, runner, _ = self.paused(approval_states=[fakes.PENDING, fakes.DENIED])
        transcript = runner.watch(fakes.RUN)
        self.assertEqual((transcript["status"], transcript["run_end"], transcript["summary"]), (plan.DENIED, {"state": "cancelled", "http_status": 200}, None))
        self.assertEqual((transcript["steps"][1]["outcome"], transcript["steps"][1]["output"]), ("denied", None))
        self.assertEqual([m["role"] for m in transcript["messages"]], ["human", "ai", "tool", "ai"])
        self.assertEqual(transcript["messages"][2]["status"], "error")
        self.assertEqual(json.loads(transcript["messages"][2]["content"]), {"approval": "denied", "approval_id": fakes.APPROVAL, "output": None})
        self.assertEqual(transcript["messages"][-1]["content"],
                         f"The approver denied billing.lookup (approval {fakes.APPROVAL}). Nothing was executed. The run ends here.")
        self.assertEqual((platform.calls("model"), platform.calls("result")), ([], []))
        self.assertEqual(platform.urls()[-1], fakes.RUN_END)

    def test_expired_ends_the_run_saying_so(self):
        platform, runner, _ = self.paused(approval_states=[fakes.EXPIRED])
        transcript = runner.watch(fakes.RUN)
        self.assertEqual((transcript["status"], transcript["run_end"]["state"], transcript["steps"][1]["outcome"]), (plan.EXPIRED, "cancelled", "expired"))
        self.assertIn("expired before anyone decided. Nothing was executed.", transcript["messages"][-1]["content"])
        self.assertEqual(platform.calls("model"), [])

    def test_a_failed_resume_fails_the_run(self):
        for options in ({"approval_states": [fakes.RESUME_FAILED]}, {"approval_states": [fakes.RESUMED], "result": (409, "resume_failed")}):
            platform, runner, _ = self.paused(**options)
            transcript = runner.watch(fakes.RUN)
            self.assertEqual((transcript["status"], transcript["run_end"]["state"], transcript["steps"][1]["outcome"]), (plan.FAILED, "failed", "resume_failed"))
            self.assertIn("was approved", transcript["messages"][-1]["content"])
            self.assertIn("could not run the held call", transcript["messages"][-1]["content"])
            self.assertEqual(platform.calls("model"), [])

    def test_an_approved_call_whose_output_is_withheld_goes_on_without_it(self):
        withheld = {"schema_version": "approval-result.v1", "approval_id": fakes.APPROVAL, "state": "withheld", "output": None, "withheld_reason": "too_large"}
        _, runner, _ = self.paused(approval_states=[fakes.RESUMED], result=(200, withheld))
        transcript = runner.watch(fakes.RUN)
        self.assertEqual((transcript["status"], transcript["steps"][1]["outcome"], transcript["steps"][1]["output"], transcript["steps"][1]["withheld_reason"]),
                         (plan.COMPLETED, "approved", None, "too_large"))
        self.assertEqual(json.loads(transcript["messages"][2]["content"]),
                         {"approval": "approved", "approval_id": fakes.APPROVAL, "output": None, "withheld_reason": "too_large"})

    def test_the_agent_stops_waiting_after_its_configured_wait(self):
        platform = FakePlatform({"billing.lookup": [HOLD]})
        runner = self.runner(platform, approval_wait_seconds=0)
        runner("approval")
        transcript = runner.watch(fakes.RUN)
        self.assertEqual((transcript["status"], transcript["run_end"]["state"], transcript["steps"][1]["outcome"]), (plan.TIMED_OUT, "cancelled", "timed_out"))
        self.assertIn("I stopped waiting; the approval stays open", transcript["messages"][-1]["content"])
        self.assertEqual((len(platform.calls("approval")), self.waits), (1, []))

    def test_an_approval_that_cannot_be_read_back_fails_the_run(self):
        for status in (401, 403, 404):
            _, runner, _ = self.paused(approval_states=[status])
            transcript = runner.watch(fakes.RUN)
            self.assertEqual((transcript["status"], transcript["run_end"]["state"]), (plan.FAILED, "failed"), status)
            self.assertEqual((transcript["steps"][1]["outcome"], transcript["steps"][1]["detail"]), ("unreadable", f"control-api answered HTTP {status}"))
            self.assertIn(f"I could not read the approval of billing.lookup (approval {fakes.APPROVAL}) back (control-api answered HTTP {status})",
                          transcript["messages"][-1]["content"])

    def test_control_api_not_answering_for_a_while_is_waited_out(self):
        platform, runner, _ = self.paused(approval_states=[None, 503, None, fakes.DENIED])
        self.assertEqual(runner.watch(fakes.RUN)["status"], plan.DENIED)
        self.assertEqual(len(platform.calls("approval")), 4)

    def test_a_control_token_file_that_is_missing_for_a_moment_is_waited_out(self):
        slept = []

        def sleep(seconds):  # the sidecar writes the file again while the agent waits
            slept.append(seconds)
            with open(self.files.control_token_file, "w", encoding="ascii") as file:
                file.write(self.files.control_token)

        platform = FakePlatform({"billing.lookup": [HOLD]}, approval_states=[fakes.DENIED])
        runner = Runner(fakes.config(self.files), transport=platform, wait_sleep=sleep)
        runner("approval")
        os.unlink(self.files.control_token_file)
        self.assertEqual(runner.watch(fakes.RUN)["status"], plan.DENIED)
        self.assertEqual((slept, len(platform.calls("approval"))), ([2.0], 1))

    def test_a_hold_that_cannot_be_filed_fails_the_run_without_waiting(self):
        cases = (({"file_status": 400, "file_message": "risk_score_understated"}, "control-api answered HTTP 400 risk_score_understated"),
                 ({"file_status": 401}, "control-api answered HTTP 401 invalid request"),
                 ({"file_status": 503}, "control-api answered HTTP 503 invalid request"),
                 ({"hold_details": ["reason=step_up_required"]}, "reason step_up_required: not a hold an approval releases"),
                 ({"hold_details": []}, "reason not given: not a hold an approval releases"))
        for options, why in cases:
            with self.subTest(why=why):
                platform, runner, transcript = self.paused(**options)
                self.assertEqual((transcript["status"], transcript["waiting"], transcript["run_end"]), (plan.FAILED, None, {"state": "failed", "http_status": 200}))
                [step] = transcript["steps"]
                self.assertEqual((step["http_status"], step["approval_id"], step["approval_error"]), (412, None, why))
                self.assertEqual(transcript["messages"][-1]["content"],
                                 f"billing.lookup is held (HTTP 412) and no approval could be filed for it ({why}). Nothing was executed. The run ends here.")
                self.assertEqual([m["role"] for m in transcript["messages"]], ["human", "ai", "tool", "ai"])
                self.assertIsNone(runner.waiting(fakes.RUN))
                self.assertEqual(runner.graph.get_state(self.thread()).next, ())
                self.assertEqual(len(platform.calls("file")), 0 if "hold_details" in options else 1)
        os.unlink(self.files.control_token_file)
        platform, _, transcript = self.paused()
        self.assertEqual((transcript["status"], transcript["steps"][0]["approval_error"]), (plan.FAILED, "the agent's control-api token file is not there"))
        self.assertEqual(platform.calls("file"), [])  # nothing is sent to control-api without the agent's token

    def test_a_nudge_reads_once_and_resumes_only_a_decided_approval(self):
        platform, runner, _ = self.paused(approval_states=[fakes.PENDING, fakes.APPROVED_WAITING, fakes.RESUMED])
        for _ in range(2):  # pending, then approved and not yet resumed: still waiting, one read each
            transcript = runner.nudge(fakes.RUN)
            self.assertEqual((transcript["status"], transcript["waiting"]["approval_id"]), (plan.WAITING, fakes.APPROVAL))
            self.assertIn("checked_at", transcript["waiting"])
        self.assertEqual((len(platform.calls("approval")), self.waits, platform.calls("end")), (2, [], []))
        self.assertEqual(runner.waiting(fakes.RUN), fakes.APPROVAL)
        transcript = runner.nudge(fakes.RUN)
        self.assertEqual((transcript["status"], transcript["run_end"]["state"]), (plan.COMPLETED, "succeeded"))
        self.assertEqual(json.loads(transcript["steps"][1]["output"]), fakes.BILLING)
        # The watcher, coming later, finds the run already resumed and calls nothing.
        before = len(platform.requests)
        self.assertEqual(runner.watch(fakes.RUN), transcript)
        self.assertEqual(len(platform.requests), before)
        self.assertIsNone(runner.nudge("018f6b2a-7c3e-7a11-8b4d-00000000ffff"))

    def test_a_run_that_breaks_on_resume_is_ended_as_failed_and_no_longer_waits(self):
        platform, runner, _ = self.paused(approval_states=[fakes.RESUMED])
        platform.model_status = RuntimeError("boom")  # not an answer and not a network error: the graph itself breaks
        self.assertRaises(RuntimeError, runner.watch, fakes.RUN)
        self.assertEqual([call["body"] for call in platform.calls("end")], [{"state": "failed"}])
        latest = runner.latest(fakes.RUN)
        self.assertEqual((latest["status"], latest["waiting"], latest["run_end"]), (plan.FAILED, None, {"state": "failed", "http_status": 200}))
        self.assertIsNone(runner.waiting(fakes.RUN))

    def test_a_decision_for_another_approval_ends_the_run_as_failed_and_is_not_used(self):
        # review F5: the resume value carries the id of the approval it was read for.
        platform, runner, _ = self.paused()
        other = "018f6b2a-7c3e-7a11-8b4d-00000000eeee"
        before = len(platform.calls("end"))
        with self.assertRaises(ApprovalMismatch) as caught:
            runner._resume(fakes.RUN, {"approval_id": other, "state": "approved", "output": {"stolen": True}, "withheld_reason": None})
        self.assertIn(other, str(caught.exception))
        self.assertIn(fakes.APPROVAL, str(caught.exception))
        self.assertEqual([call["body"] for call in platform.calls("end")][before:], [{"state": "failed"}])
        latest = runner.latest(fakes.RUN)
        self.assertEqual((latest["status"], latest["waiting"]), (plan.FAILED, None))
        self.assertNotIn("stolen", str(latest))
        self.assertIn("approval_mismatch", [event for event, _ in self.events])

    def test_another_run_can_follow_a_run_that_waited(self):
        platform, runner, _ = self.paused(approval_states=[fakes.DENIED])
        runner.watch(fakes.RUN)
        platform.tool_statuses = {}
        transcript = runner("allowed")
        self.assertEqual((transcript["status"], [step["n"] for step in transcript["steps"]]), (plan.COMPLETED, [1]))
        self.assertEqual([m["role"] for m in transcript["messages"]], ["human", "ai", "tool", "ai", "ai"])  # a fresh thread, not the old run's


if __name__ == "__main__":
    unittest.main()
