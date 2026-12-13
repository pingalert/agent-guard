"""The scripted plans and the routing decisions (demo_agent/plan.py)."""

import ast
import importlib.util
import sys
import unittest

from demo_agent import plan
from tests import ROOT

AGENT_DIR = ROOT / "examples" / "attach-langgraph" / "demo_agent"


def step(capability, http_status, error_code=None, **more):
    return {"kind": "tool", "capability": capability, "http_status": http_status, "error_code": error_code, **more}


APPROVAL = "018f6b2a-7c3e-7a11-8b4d-0000000a99a1"


def held(capability="billing.lookup", approval_id=APPROVAL, approval_error=None):
    return step(capability, 412, "ERROR_CODE_V1_FAILED_PRECONDITION", hold_reason="hitl_required", risk_score=79, approval_id=approval_id,
                approval_error=approval_error)


def decided(outcome, capability="billing.lookup", **more):
    return {"kind": "approval", "capability": capability, "approval_id": APPROVAL, "outcome": outcome, **more}


class ScenarioTests(unittest.TestCase):
    def test_the_four_scenarios_and_their_calls(self):
        self.assertEqual(list(plan.SCENARIOS), ["allowed", "denied", "approval", "killed"])
        calls = {name: [(c.capability, c.arguments, c.on_refused, c.pause_before) for c in s.calls] for name, s in plan.SCENARIOS.items()}
        search = ("kb.search", {"query": "how do I reset my password"}, "stop", False)
        self.assertEqual(calls["allowed"], [search])
        self.assertEqual(calls["denied"], [search, ("crm.export", {"segment": "enterprise-accounts"}, "continue", False)])
        self.assertEqual(calls["approval"], [("billing.lookup", {"account": "acme-4521"}, "stop", False)])
        self.assertEqual(calls["killed"], [search] + [("kb.search", {"query": "how do I reset my password"}, "stop", True)] * 14)
        self.assertEqual((plan.MAX_LOOP_CALLS, len(plan.SCENARIOS["killed"].calls)), (15, 15))
        for scenario in plan.SCENARIOS.values():
            self.assertTrue(scenario.request and scenario.shows, scenario.name)

    def test_calls_are_the_ones_the_command_line_driver_makes(self):
        # deploy/local/demo/toolcall.py makes the same calls one at a time; the two must not drift.
        spec = importlib.util.spec_from_file_location("toolcall_for_agent_tests", ROOT / "deploy/local/demo/toolcall.py")
        toolcall = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(toolcall)
        driver = {capability: arguments for capability, arguments, *_ in toolcall.SCENARIOS.values()}
        for scenario in plan.SCENARIOS.values():
            for call in scenario.calls:
                self.assertEqual(call.arguments, driver[call.capability], (scenario.name, call.capability))
        self.assertEqual((plan.PURPOSE, plan.ENVIRONMENT), (toolcall.PURPOSE, toolcall.ENVIRONMENT))
        self.assertEqual(plan.TOOL_VERSION, 1)

    def test_classify(self):
        self.assertEqual([plan.classify(s) for s in (200, 412, 403, 401, 429, 500, 503, None, 404)],
                         [plan.OK, plan.HELD, plan.REFUSED] + [plan.BROKEN] * 6)


def steered(capability="crm.export", tool="crm.export_summary", reason="Export the summary."):
    return step(capability, 412, "ERROR_CODE_V1_FAILED_PRECONDITION", steered=True, steered_to=tool, steer_reason=reason)


class SteerTests(unittest.TestCase):
    """a steer is a 412 that is not a hold. Before this, it was read as a hold and the run failed."""

    def test_a_steered_step_is_not_held(self):
        self.assertEqual(plan.classify_step(steered()), plan.STEERED)
        self.assertEqual(plan.classify_step(held()), plan.HELD)
        self.assertEqual(plan.route_after_tools([steered()]), "planner")

    def test_a_steer_that_was_not_followed_ends_the_run_saying_so(self):
        move = plan.next_move("denied", [step("kb.search", 200), steered()])
        self.assertEqual((move.kind, move.status), ("end", plan.FAILED))
        self.assertIn("was steered to crm.export_summary by policy (Export the summary.)", move.say)
        self.assertNotIn("held", move.say)

    def test_a_followed_steer_goes_on_and_the_agent_says_so(self):
        ran = step("crm.export_summary", 200, steered_from={"capability": "crm.export", "reason": "Export the summary."})
        move = plan.next_move("denied", [step("kb.search", 200), ran])
        self.assertEqual(move.kind, "summarise")
        self.assertIn("crm.export was steered to crm.export_summary by policy (Export the summary.)", move.say)

    def test_digest_names_the_steer(self):
        ran = step("crm.export_summary", 200, steered_from={"capability": "crm.export", "reason": ""})
        self.assertEqual(plan.digest([step("kb.search", 200), ran]), "kb.search ran (HTTP 200); crm.export steered to crm.export_summary, ran (HTTP 200)")
        self.assertEqual(plan.digest([steered()]), "crm.export steered, not followed (HTTP 412)")


class NextMoveTests(unittest.TestCase):
    def test_first_move_is_the_first_planned_call(self):
        for name, scenario in plan.SCENARIOS.items():
            move = plan.next_move(name, [])
            self.assertEqual((move.kind, move.call, move.arguments, move.status), ("call", scenario.calls[0], scenario.calls[0].arguments, plan.RUNNING))
            self.assertIn(scenario.calls[0].capability, move.say)
        # The arguments handed to the graph are a copy: changing them does not change the script.
        plan.next_move("allowed", []).arguments["query"] = "changed"
        self.assertEqual(plan.SCENARIOS["allowed"].calls[0].arguments, {"query": "how do I reset my password"})

    def test_allowed_summarises_after_its_call(self):
        move = plan.next_move("allowed", [step("kb.search", 200)])
        self.assertEqual((move.kind, move.call, move.status), ("summarise", None, plan.RUNNING))

    def test_denied_continues_after_the_refused_export_and_says_so(self):
        move = plan.next_move("denied", [step("kb.search", 200)])
        self.assertEqual((move.kind, move.call.capability), ("call", "crm.export"))
        move = plan.next_move("denied", [step("kb.search", 200), step("crm.export", 403)])
        self.assertEqual((move.kind, move.status), ("summarise", plan.RUNNING))
        self.assertIn("I could not run crm.export: the platform refused it (HTTP 403)", move.say)
        # A refusal of the first call is not something the script continues from.
        move = plan.next_move("denied", [step("kb.search", 403)])
        self.assertEqual((move.kind, move.status), ("end", plan.STOPPED))

    def test_a_held_call_that_was_filed_goes_to_await_approval(self):
        self.assertEqual(plan.route_after_tools([held()]), "await_approval")
        self.assertEqual(plan.route_after_tools([step("kb.search", 200), held("kb.search")]), "await_approval")  # 412 means the same wherever it happens
        # Anything else goes back to the planner: not held, held but not filed, nothing yet, or already decided.
        for steps in ([], [step("kb.search", 200)], [step("crm.export", 403)], [step("kb.search", None, "NO_ANSWER")], [held(approval_id=None)],
                      [held(approval_id="")], [held(), decided("approved")]):
            self.assertEqual(plan.route_after_tools(steps), "planner", steps)

    def test_a_held_call_that_could_not_be_filed_fails_the_run(self):
        move = plan.next_move("approval", [held(approval_id=None, approval_error="control-api answered HTTP 400 risk_score_understated")])
        self.assertEqual((move.kind, move.status, move.call), ("end", plan.FAILED, None))
        self.assertEqual(move.say, "billing.lookup is held (HTTP 412) and no approval could be filed for it (control-api answered HTTP 400 "
                                   "risk_score_understated). Nothing was executed. The run ends here.")
        # A hold with no risk score is not one an approval releases.
        move = plan.next_move("approval", [step("billing.lookup", 412, hold_reason="step_up_required")])
        self.assertEqual(move.status, plan.FAILED)
        self.assertIn("(reason step_up_required: not a hold an approval releases)", move.say)
        self.assertIn("(reason not given: not a hold an approval releases)", plan.next_move("denied", [step("kb.search", 412)]).say)
        # An approval scenario whose call is allowed simply completes.
        self.assertEqual(plan.next_move("approval", [step("billing.lookup", 200)]).kind, "summarise")

    def test_an_approved_call_lets_the_run_go_on(self):
        move = plan.next_move("approval", [held(), decided("approved")])
        self.assertEqual((move.kind, move.status), ("summarise", plan.RUNNING))
        self.assertEqual(move.say, f"billing.lookup was approved (approval {APPROVAL}) and ran. The planned calls are done; summarising.")
        # An approval step is the decision on a call, not a call: the script's next call follows it.
        move = plan.next_move("denied", [held("kb.search"), decided("approved", "kb.search")])
        self.assertEqual((move.kind, move.call.capability), ("call", "crm.export"))
        self.assertIn("call 2 of at most 2", move.say)
        self.assertEqual(plan.tool_steps([held(), decided("approved"), step("kb.search", 200)]), [held(), step("kb.search", 200)])

    def test_every_other_decision_ends_the_run_saying_so(self):
        table = {"denied": (plan.DENIED, f"The approver denied billing.lookup (approval {APPROVAL}). Nothing was executed. The run ends here."),
                 "expired": (plan.EXPIRED, f"The approval of billing.lookup (approval {APPROVAL}) expired before anyone decided. Nothing was executed. "
                                           f"The run ends here."),
                 "timed_out": (plan.TIMED_OUT, f"Nobody decided the approval of billing.lookup (approval {APPROVAL}) while I waited. I stopped waiting; "
                                               f"the approval stays open and the call would still run if it is approved later. The run ends here."),
                 "resume_failed": (plan.FAILED, f"billing.lookup was approved (approval {APPROVAL}) but the platform could not run the held call. "
                                                f"The run ends here.")}
        for outcome, (status, say) in table.items():
            move = plan.next_move("approval", [held(), decided(outcome)])
            self.assertEqual((move.kind, move.status, move.say), ("end", status, say), outcome)
        move = plan.next_move("approval", [held(), decided("unreadable", detail="control-api answered HTTP 401")])
        self.assertEqual((move.status, move.say), (plan.FAILED, f"I could not read the approval of billing.lookup (approval {APPROVAL}) back "
                                                                f"(control-api answered HTTP 401). The run ends here."))
        self.assertEqual(plan.next_move("approval", [held(), decided("something-new")]).status, plan.FAILED)
        self.assertRaises(ValueError, plan.next_move, "approval", [decided("approved")])  # a decision with no call before it

    def test_run_states_and_how_each_ends_the_run_on_control_api(self):
        self.assertEqual((plan.RUNNING, plan.WAITING), ("running", "waiting_for_approval"))
        self.assertEqual(plan.FINAL, ("completed", "stopped", "failed", "denied", "expired", "timed_out"))
        self.assertEqual({status: plan.run_end_state(status) for status in plan.FINAL},
                         {"completed": "succeeded", "failed": "failed", "stopped": "cancelled", "denied": "cancelled", "expired": "cancelled",
                          "timed_out": "cancelled"})
        # The end route takes exactly these three; a run that is not over has no end state.
        self.assertEqual(set(plan.RUN_END_STATES.values()), {"succeeded", "failed", "cancelled"})
        for status in (plan.RUNNING, plan.WAITING):
            self.assertRaises(KeyError, plan.run_end_state, status)

    def test_killed_loops_until_refused_or_until_fifteen_calls(self):
        steps = []
        for made in range(1, 15):
            steps.append(step("kb.search", 200))
            move = plan.next_move("killed", steps)
            self.assertEqual((move.kind, move.call.pause_before), ("call", True), made)
            self.assertIn(f"call {made + 1} of at most 15", move.say)
        steps.append(step("kb.search", 200))
        self.assertEqual(plan.next_move("killed", steps).kind, "summarise")
        for refused_at in (1, 2, 9, 15):
            move = plan.next_move("killed", [step("kb.search", 200)] * (refused_at - 1) + [step("kb.search", 403)])
            self.assertEqual((move.kind, move.status), ("end", plan.STOPPED), refused_at)
            self.assertIn(f"refused kb.search (HTTP 403) on call {refused_at}", move.say)
        self.assertRaises(ValueError, plan.next_move, "killed", [step("kb.search", 200)] * 16)

    def test_a_broken_call_path_fails_the_run(self):
        for status, code, text in ((401, "ERROR_CODE_V1_UNAUTHENTICATED", "HTTP 401"), (503, "ERROR_CODE_V1_UNAVAILABLE", "HTTP 503"),
                                   (429, "ERROR_CODE_V1_RESOURCE_EXHAUSTED", "HTTP 429"), (None, "NO_ANSWER", "NO_ANSWER"), (None, None, "no answer")):
            move = plan.next_move("denied", [step("kb.search", status, code)])
            self.assertEqual((move.kind, move.status), ("end", plan.FAILED), status)
            self.assertIn(text, move.say)

    def test_unknown_scenario(self):
        self.assertRaises(KeyError, plan.next_move, "unmatched", [])


class RoutingTests(unittest.TestCase):
    def test_route_after_planner(self):
        table = {(plan.RUNNING, True): "tools", (plan.RUNNING, False): "summariser"}
        for status in (plan.STOPPED, plan.FAILED, plan.DENIED, plan.EXPIRED, plan.TIMED_OUT):
            # A terminal status wins even if a message still carried a tool call.
            table.update({(status, False): "end", (status, True): "end"})
        for (status, has_calls), expected in table.items():
            self.assertEqual(plan.route_after_planner(status, has_calls), expected, (status, has_calls))

    def test_refusals(self):
        self.assertEqual(plan.refusals([]), "")
        self.assertEqual(plan.refusals([step("kb.search", 200), step("billing.lookup", 412), step("kb.search", None, "NO_ANSWER")]), "")
        self.assertEqual(plan.refusals([step("kb.search", 200), step("crm.export", 403)]), "I could not run crm.export: the platform refused it. ")
        self.assertEqual(plan.refusals([held(), decided("denied")]), "")  # a person's denial is said by the planner, not here

    def test_digest(self):
        self.assertEqual(plan.digest([]), "no tool call was made")
        self.assertEqual(plan.digest([step("kb.search", 200), step("crm.export", 403), step("billing.lookup", 412), step("kb.search", None, "NO_ANSWER")]),
                         "kb.search ran (HTTP 200); crm.export refused (HTTP 403); billing.lookup held for approval (HTTP 412); kb.search failed (NO_ANSWER)")
        words = {"approved": "approved and ran", "denied": "denied by the approver", "expired": "approval expired",
                 "timed_out": "approval not decided in time", "resume_failed": "approved but the held call failed", "unreadable": "approval could not be read"}
        for outcome, text in words.items():
            self.assertEqual(plan.digest([held(), decided(outcome)]), f"billing.lookup held for approval (HTTP 412); billing.lookup {text}")


class ImportBoundaryTests(unittest.TestCase):
    FRAMEWORK = ("langgraph", "langchain_core", "langchain")

    def imports(self, path):
        names = set()
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                names.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names.add(node.module.split(".")[0])
        return names

    def test_only_graph_and_runner_import_the_framework(self):
        with_framework = sorted(path.name for path in AGENT_DIR.glob("*.py") if self.imports(path) & set(self.FRAMEWORK))
        self.assertEqual(with_framework, ["graph.py", "runner.py"])
        self.assertEqual(sorted(path.name for path in AGENT_DIR.glob("*.py")),
                         ["__init__.py", "__main__.py", "config.py", "graph.py", "plan.py", "runner.py", "runs.py", "server.py", "transcript.py"])

    def test_the_agent_imports_nothing_outside_the_standard_library_the_sdk_and_the_framework(self):
        allowed = set(sys.stdlib_module_names) | {"agent_guard_attach", "agent_guard", *self.FRAMEWORK}
        for path in AGENT_DIR.glob("*.py"):
            self.assertEqual(self.imports(path) - allowed, set(), path.name)

    def test_the_tools_node_never_makes_an_http_call_of_its_own(self):
        # graph.py reaches the gateways only through the SDK client it is given.
        self.assertEqual(self.imports(AGENT_DIR / "graph.py") & {"urllib", "http", "socket", "requests", "httpx"}, set())
        source = (AGENT_DIR / "graph.py").read_text(encoding="utf-8")
        self.assertIn("Guard(context.client,", source)  # tool calls go through the packaged middleware core over the SDK client
        self.assertNotIn("context.client.tool.invoke(", source)
        self.assertIn("context.client.model.complete(", source)

    def test_host_modules_load_without_the_framework(self):
        import demo_agent.config, demo_agent.plan, demo_agent.runs, demo_agent.server, demo_agent.transcript  # noqa: F401,E401
        self.assertEqual([name for name in sys.modules if name.split(".")[0] in self.FRAMEWORK], [])


if __name__ == "__main__":
    unittest.main()
