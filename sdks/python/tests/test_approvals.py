"""the approval of a held tool call (`ApprovalRequired` details, `client.approvals`) and the
model client's defaults. Stdlib unittest; no network (a scripted transport)."""

from __future__ import annotations

import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
ROOT = TESTS_DIR.parents[2]
sys.path.insert(0, str(TESTS_DIR.parent / "src"))

from agent_guard_attach import (  # noqa: E402
    AgentGuardClient, ApprovalOutcome, ApprovalRequired, ApprovalsClient, AttachContext, ErrorV1, InvalidIDError,
    PermissionDenied, Policy, Principal, Unavailable, is_valid_uuid_v7,
)

TENANT = "01999999-0000-7000-8000-000000000001"
AGENT = "01999999-0000-7000-8000-0000000000b1"
RUN = "01999999-0000-7000-8000-0000000000b3"
ACTION = "01999999-0000-7000-8000-0000000000c1"
APPROVAL = "01999999-0000-7000-8000-0000000000e1"
RES = {"type": "tool", "id": "01999999-0000-7000-8000-0000000000d1"}
TOOL, MODEL, CONTROL = "http://tool.invalid", "http://model.invalid", "http://control.invalid"
TOOL_TOKEN, CONTROL_TOKEN = "tool-gw-bearer-value", "control-api-bearer-value"

BREAKDOWN = [{"factor": "base_risk", "points": 36}, {"factor": "environment", "points": 0}, {"factor": "blast_radius", "points": 24},
             {"factor": "reversibility", "points": 0}, {"factor": "trust", "points": 3}, {"factor": "chain_depth", "points": 16},
             {"factor": "labels", "points": 0}]
# The gateway's 412 for the demo's billing.lookup (task-d15ca report, section 4).
HOLD_DETAILS = ["reason=hitl_required", "risk_score=79", "risk_breakdown=" + json.dumps(BREAKDOWN, separators=(",", ":"))]


def ctx(**kw) -> AttachContext:
    values = dict(tenant_id=TENANT, principal=Principal(id=AGENT), agent_id=AGENT, agent_version_id="01999999-0000-7000-8000-0000000000b2",
                  agent_run_id=RUN, pack_id="agp.tools", purpose="support.agent", environment="local",
                  policy=Policy("demo", "demo-authz-v1", "sha256:" + "0" * 64))
    values.update(kw)
    return AttachContext(**values)


def error_body(code, message="failed precondition", details=None, request_id="req-1"):
    doc = {"code": code, "message": message, "request_id": request_id}
    if details is not None:
        doc["details"] = details
    return json.dumps(doc).encode()


def approval(state="pending", resume="waiting", **extra):
    return {"id": APPROVAL, "tenant_id": TENANT, "kind": "tool_invocation", "agent_run_id": RUN, "capability": "billing.lookup", "tool_version": 1,
            "risk_score": 79, "state": state, "requester_principal_id": AGENT, "token_state": "none", "resume_state": resume, **extra}


class Script:
    """A transport that answers from a list of (status, document-or-bytes), in order, and records every request."""

    def __init__(self, *replies):
        self.replies, self.calls = list(replies), []

    def __call__(self, method, url, headers, body):
        self.calls.append({"method": method, "url": url, "headers": dict(headers), "body": body})
        status, doc = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
        return status, {}, doc if isinstance(doc, bytes) else json.dumps(doc).encode()

    def sent(self, i=-1):
        return json.loads(self.calls[i]["body"])


def client(transport, **kw):
    kw.setdefault("token", TOOL_TOKEN)
    kw.setdefault("control_base_url", CONTROL)
    if "control_token_file" not in kw:
        kw.setdefault("control_token", CONTROL_TOKEN)
    return AgentGuardClient(tool_base_url=TOOL, model_base_url=MODEL, ctx=kw.pop("ctx", ctx()), transport=transport, **kw)


def held(c, **kw):
    """Invoke billing.lookup and return the ApprovalRequired the gateway's 412 raises."""
    try:
        c.tool.invoke("billing.lookup", 1, {"account": "acme-4521"}, resource=RES, action_id=ACTION, **kw)
    except ApprovalRequired as hold:
        return hold
    raise AssertionError("the call was not held")


HOLD_412 = (412, error_body("ERROR_CODE_V1_FAILED_PRECONDITION", details=HOLD_DETAILS))


class HoldDetailsTest(unittest.TestCase):
    def test_reason_score_and_breakdown_are_parsed_from_the_412_details(self):
        hold = held(client(Script(HOLD_412)))
        self.assertEqual((hold.status, hold.code, hold.request_id), (412, "ERROR_CODE_V1_FAILED_PRECONDITION", "req-1"))
        self.assertEqual((hold.reason, hold.risk_score, hold.risk_breakdown), ("hitl_required", 79, BREAKDOWN))
        self.assertEqual(hold.details, HOLD_DETAILS)  # the raw list is kept
        self.assertEqual(sum(line["points"] for line in hold.risk_breakdown), hold.risk_score)

    def test_absent_details_leave_them_none(self):
        for details in (None, [], "reason=hitl_required", {"reason": "hitl_required"}):
            with self.subTest(details=details):
                hold = held(client(Script((412, error_body("ERROR_CODE_V1_FAILED_PRECONDITION", details=details)))))
                self.assertEqual((hold.reason, hold.risk_score, hold.risk_breakdown), (None, None, None))

    def test_a_hold_without_a_score_has_only_its_reason(self):
        for reason in ("step_up_required", "delegation_depth_exceeded"):
            hold = held(client(Script((412, error_body("ERROR_CODE_V1_FAILED_PRECONDITION", details=["reason=" + reason])))))
            self.assertEqual((hold.reason, hold.risk_score, hold.risk_breakdown), (reason, None, None))

    def test_malformed_entries_are_none_and_never_raise(self):
        cases = {
            "risk_score=101": (None, None), "risk_score=-1": (None, None), "risk_score=7.5": (None, None), "risk_score=": (None, None),
            "risk_score=0079": (None, None), "risk_score=79\n": (None, None), "risk_score=100": (100, None),
            "risk_breakdown=not json": (None, None), "risk_breakdown={}": (None, None), "risk_breakdown=[1]": (None, None),
            'risk_breakdown=[{"factor":"a"}]': (None, None), 'risk_breakdown=[{"factor":"a","points":"3"}]': (None, None),
            'risk_breakdown=[{"factor":"a","points":true}]': (None, None), 'risk_breakdown=[{"factor":"a","points":1,"x":2}]': (None, None),
            "risk_breakdown=" + json.dumps([{"factor": "f", "points": 1}] * 17): (None, None),
            'risk_breakdown=[{"factor":"a","points":3}]': (None, [{"factor": "a", "points": 3}]),
            "risk_breakdown=[]": (None, []),
        }
        for entry, (score, breakdown) in cases.items():
            with self.subTest(entry=entry):
                hold = ApprovalRequired(412, "ERROR_CODE_V1_FAILED_PRECONDITION", "m", "r", [entry, 7, None, "no-equals", "=x"])
                self.assertEqual((hold.reason, hold.risk_score, hold.risk_breakdown), (None, score, breakdown))

    def test_the_first_of_a_repeated_key_wins_and_a_value_may_hold_equals_signs(self):
        hold = ApprovalRequired(412, "c", "m", "r", ["reason=a=b", "reason=second", "risk_score=5", "risk_score=9"])
        self.assertEqual((hold.reason, hold.risk_score), ("a=b", 5))

    def test_other_typed_errors_are_unchanged(self):
        rec = Script((403, error_body("ERROR_CODE_V1_PERMISSION_DENIED", "forbidden", details=["reason=policy_risk_high", "risk_score=90"])))
        with self.assertRaises(PermissionDenied) as caught:
            client(rec).tool.invoke("crm.export", 1, {}, resource=RES)
        error = caught.exception
        self.assertIsNone(error.reason)  # only a 412 says why
        self.assertFalse(hasattr(error, "risk_score") or hasattr(error, "risk_breakdown") or hasattr(error, "invocation"))
        self.assertEqual(error.details, ["reason=policy_risk_high", "risk_score=90"])


class InvocationTest(unittest.TestCase):
    def test_the_hold_carries_what_was_sent(self):
        rec = Script(HOLD_412)
        hold = held(client(rec))
        sent = rec.sent()
        self.assertEqual(hold.invocation, {"envelope": sent["envelope"], "tool_version": 1, "arguments": {"account": "acme-4521"}})
        self.assertEqual(set(hold.invocation), {"envelope", "tool_version", "arguments"})  # no dry_run: control-api refuses unknown fields
        self.assertEqual(hold.invocation["envelope"]["principal"], {"id": AGENT, "type": "PRINCIPAL_TYPE_V1_AGENT"})

    def test_a_dry_run_hold_carries_no_invocation(self):
        self.assertIsNone(held(client(Script(HOLD_412)), dry_run=True).invocation)

    def test_the_after_hook_sees_the_invocation_and_later_argument_changes_do_not_reach_it(self):
        seen, arguments = [], {"account": "acme-4521"}
        c = client(Script(HOLD_412), on_after_tool=lambda call, outcome: seen.append(outcome.invocation["arguments"]))
        with self.assertRaises(ApprovalRequired) as caught:
            c.tool.invoke("billing.lookup", 1, arguments, resource=RES)
        arguments["account"] = "changed"
        self.assertEqual(seen, [{"account": "acme-4521"}])
        self.assertEqual(caught.exception.invocation["arguments"], {"account": "acme-4521"})


class RequestTest(unittest.TestCase):
    def test_the_filed_request_is_pinned(self):
        rec = Script(HOLD_412, (201, approval()))
        c = client(rec)
        hold = held(c)
        filed = c.approvals.request(hold)
        self.assertEqual((filed["id"], filed["state"]), (APPROVAL, "pending"))
        tool, post = rec.calls
        self.assertEqual((post["method"], post["url"]), ("POST", CONTROL + "/v1/approvals"))
        self.assertEqual(post["headers"], {"Accept": "application/json", "Content-Type": "application/json",
                                           "Authorization": "Bearer " + CONTROL_TOKEN, "Idempotency-Key": "approval." + ACTION})
        # Exactly the envelope the gateway refused, and exactly the gateway's score and breakdown.
        self.assertEqual(json.loads(post["body"]), {
            "invocation": {"envelope": json.loads(tool["body"])["envelope"], "tool_version": 1, "arguments": {"account": "acme-4521"}},
            "risk_score": 79, "risk_breakdown": BREAKDOWN})

    def test_each_token_goes_to_its_own_service_only(self):
        rec = Script(HOLD_412, (201, approval()), (200, approval()), (200, {"model": "m", "output": "x"}))
        c = client(rec, model_headers={"X-Ent-Local-Role": "agent-owner"})
        filed = c.approvals.request(held(c))
        c.approvals.get(filed["id"])
        c.model.complete("m", "prompts/p.txt")
        tool, post, get, model = rec.calls
        self.assertEqual(tool["headers"]["Authorization"], "Bearer " + TOOL_TOKEN)
        for request in (post, get):
            self.assertEqual(request["headers"]["Authorization"], "Bearer " + CONTROL_TOKEN)
            # A bearer with an identity header is 401 at control-api: nothing but the bearer names the caller.
            self.assertEqual([name for name in request["headers"] if name.lower().startswith("x-ent-") or name.lower() == "cookie"], [])
            self.assertNotIn(TOOL_TOKEN, str(request))
        self.assertNotIn("Authorization", model["headers"])
        self.assertNotIn(CONTROL_TOKEN, str(tool) + str(model))
        self.assertNotIn(TOOL_TOKEN, str(model))

    def test_the_control_token_file_is_read_on_every_call(self):
        with tempfile.TemporaryDirectory() as directory:
            token_file = Path(directory) / "control-api-token"
            token_file.write_text("first\n", encoding="ascii")
            rec = Script((200, approval()))
            c = client(rec, control_token_file=str(token_file))
            c.approvals.get(APPROVAL)
            token_file.write_text("second\n", encoding="ascii")
            c.approvals.get(APPROVAL)
            self.assertEqual([call["headers"]["Authorization"] for call in rec.calls], ["Bearer first", "Bearer second"])
            token_file.write_text("", encoding="ascii")
            self.assertRaises(ValueError, c.approvals.get, APPROVAL)
            self.assertEqual(len(rec.calls), 2)
        self.assertRaises(ValueError, client, rec, control_token="a", control_token_file="b")

    def test_an_explicit_invocation_and_key_are_used(self):
        rec = Script(HOLD_412, (201, approval()))
        c = client(rec)
        hold = held(c)
        other = {"envelope": dict(hold.invocation["envelope"]), "tool_version": 2, "arguments": {"account": "other"}}
        c.approvals.request(hold, other, idempotency_key="my/key:1")
        self.assertEqual(rec.calls[-1]["headers"]["Idempotency-Key"], "my/key:1")
        self.assertEqual((rec.sent()["invocation"]["tool_version"], rec.sent()["invocation"]["arguments"]), (2, {"account": "other"}))

    def test_a_breakdown_the_gateway_dropped_is_filed_empty(self):
        rec = Script((412, error_body("ERROR_CODE_V1_FAILED_PRECONDITION", details=["reason=hitl_required", "risk_score=79"])), (201, approval()))
        c = client(rec)
        c.approvals.request(held(c))
        self.assertEqual((rec.sent()["risk_score"], rec.sent()["risk_breakdown"]), (79, []))

    def test_what_cannot_be_filed_is_refused_before_the_network(self):
        rec = Script(HOLD_412)
        c = client(rec)
        hold = held(c)
        step_up = ApprovalRequired(412, "ERROR_CODE_V1_FAILED_PRECONDITION", "m", "r", ["reason=step_up_required"])
        step_up.invocation = hold.invocation
        bare = ApprovalRequired(412, "c", "m", "r", HOLD_DETAILS)  # not raised by invoke: no invocation
        no_run = {**hold.invocation, "envelope": {**hold.invocation["envelope"], "labels": {"agent_run_id": "run-7"}}}
        no_action = {**hold.invocation, "envelope": {**hold.invocation["envelope"], "action_id": "x"}}
        cases = [
            (lambda: c.approvals.request(ErrorV1(412, "c", "m")), ValueError, "only an ApprovalRequired"),
            (lambda: c.approvals.request(step_up), ValueError, "step_up_required"),
            (lambda: c.approvals.request(bare), ValueError, "exactly"),
            (lambda: c.approvals.request(hold, {**hold.invocation, "dry_run": False}), ValueError, "exactly"),
            (lambda: c.approvals.request(hold, {"envelope": [], "tool_version": 1, "arguments": {}}), ValueError, "objects"),
            (lambda: c.approvals.request(hold, no_run), InvalidIDError, "agent_run_id"),
            (lambda: c.approvals.request(hold, no_action), InvalidIDError, "action_id"),
            (lambda: c.approvals.request(hold, idempotency_key="hitl-1"), ValueError, "idempotency_key"),
            (lambda: c.approvals.request(hold, idempotency_key="has space"), ValueError, "idempotency_key"),
            (lambda: c.approvals.request(hold, idempotency_key="k" * 257), ValueError, "idempotency_key"),
            (lambda: c.approvals.get("../v1/agents"), InvalidIDError, "approval_id"),
            (lambda: c.approvals.result(APPROVAL + "/x"), InvalidIDError, "approval_id"),
            (lambda: client(rec, control_token=None).approvals.request(hold), ValueError, "control-api token"),
            (lambda: client(rec, control_base_url=None).approvals.request(hold), ValueError, "base URL"),
        ]
        for call, kind, text in cases:
            with self.subTest(text=text):
                with self.assertRaises(kind) as caught:
                    call()
                self.assertIn(text, str(caught.exception))
                self.assertNotIn(CONTROL_TOKEN, str(caught.exception))
        self.assertEqual(len(rec.calls), 1)  # only the tool call was ever sent

    def test_a_refusal_at_filing_is_a_typed_error(self):
        for status, code, message, kind in ((400, "ERROR_CODE_V1_INVALID_ARGUMENT", "risk_score_understated", ErrorV1),
                                            (403, "ERROR_CODE_V1_PERMISSION_DENIED", "forbidden", PermissionDenied),
                                            (409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict", ErrorV1)):
            rec = Script(HOLD_412, (status, error_body(code, message)))
            c = client(rec)
            with self.assertRaises(kind) as caught:
                c.approvals.request(held(c))
            self.assertEqual((caught.exception.status, caught.exception.message), (status, message))


class ReadTest(unittest.TestCase):
    def test_get_and_result_are_bodiless_gets(self):
        result = {"schema_version": "approval-result.v1", "approval_id": APPROVAL, "state": "available", "output": {"balance": 0}}
        rec = Script((200, approval("approved", "resumed")), (200, result))
        c = client(rec)
        self.assertEqual(c.approvals.get(APPROVAL)["resume_state"], "resumed")
        self.assertEqual(c.approvals.result(APPROVAL), result)
        self.assertEqual([(call["method"], call["url"], call["body"]) for call in rec.calls],
                         [("GET", f"{CONTROL}/v1/approvals/{APPROVAL}", None), ("GET", f"{CONTROL}/v1/approvals/{APPROVAL}/result", None)])
        for call in rec.calls:
            self.assertEqual(call["headers"], {"Accept": "application/json", "Authorization": "Bearer " + CONTROL_TOKEN})

    def test_a_trailing_slash_on_the_base_url_is_dropped(self):
        rec = Script((200, approval()))
        client(rec, control_base_url=CONTROL + "/").approvals.get(APPROVAL)
        self.assertEqual(rec.calls[0]["url"], f"{CONTROL}/v1/approvals/{APPROVAL}")


class WaitTest(unittest.TestCase):
    AVAILABLE = {"schema_version": "approval-result.v1", "approval_id": APPROVAL, "state": "available", "output": {"balance": 1250}, "withheld_reason": None}

    def waiter(self, *replies):
        self.rec, self.sleeps, self.now = Script(*replies), [], 0.0

        def sleep(seconds):
            self.sleeps.append(seconds)
            self.now += seconds

        approvals = ApprovalsClient(CONTROL, ctx(), self.rec, CONTROL_TOKEN, sleep=sleep, clock=lambda: self.now)
        return approvals

    def conflict(self, reason):
        return 409, error_body("ERROR_CODE_V1_ALREADY_EXISTS", reason, details=["reason=" + reason])

    def test_approved_and_resumed_returns_the_output(self):
        approvals = self.waiter((200, approval()), (200, approval("approved", "waiting")), (200, approval("approved", "resumed")), (200, self.AVAILABLE))
        outcome = approvals.wait(APPROVAL, timeout=60, poll=2)
        self.assertIsInstance(outcome, ApprovalOutcome)
        self.assertEqual((outcome.state, outcome.output, outcome.withheld_reason), ("approved", {"balance": 1250}, None))
        self.assertEqual((outcome.approval["resume_state"], outcome.result), ("resumed", self.AVAILABLE))
        self.assertEqual(self.sleeps, [2, 2])
        self.assertEqual([call["url"].rsplit("/", 1)[-1] for call in self.rec.calls], [APPROVAL, APPROVAL, APPROVAL, "result"])

    def test_denied_and_expired_end_the_wait_without_reading_a_result(self):
        for state in ("denied", "expired"):
            approvals = self.waiter((200, approval()), (200, approval(state)))
            outcome = approvals.wait(APPROVAL, timeout=60)
            self.assertEqual((outcome.state, outcome.output, outcome.approval["state"]), (state, None, state))
            self.assertEqual(len(self.rec.calls), 2)

    def test_a_failed_resume_is_resume_failed(self):
        approvals = self.waiter((200, approval("approved", "failed")))
        self.assertEqual(approvals.wait(APPROVAL, timeout=60).state, "resume_failed")
        self.assertEqual(self.sleeps, [])

    def test_the_result_routes_typed_409_decides_the_outcome(self):
        for reason, state, withheld in (("resume_failed", "resume_failed", None), ("approval_denied", "denied", None),
                                        ("approval_expired", "expired", None), ("result_unavailable", "approved", "result_unavailable")):
            approvals = self.waiter((200, approval("approved", "resumed")), self.conflict(reason))
            outcome = approvals.wait(APPROVAL, timeout=60)
            self.assertEqual((outcome.state, outcome.output, outcome.withheld_reason), (state, None, withheld), reason)

    def test_a_withheld_result_is_approved_without_output(self):
        withheld = {**self.AVAILABLE, "state": "withheld", "output": None, "withheld_reason": "too_large"}
        outcome = self.waiter((200, approval("approved", "resumed")), (200, withheld)).wait(APPROVAL, timeout=60)
        self.assertEqual((outcome.state, outcome.output, outcome.withheld_reason, outcome.result), ("approved", None, "too_large", withheld))

    def test_a_result_that_is_not_readable_yet_is_polled_again(self):
        approvals = self.waiter((200, approval("approved", "resumed")), (404, error_body("ERROR_CODE_V1_NOT_FOUND", "not found")),
                                (200, approval("approved", "resumed")), (200, self.AVAILABLE))
        self.assertEqual(approvals.wait(APPROVAL, timeout=60, poll=1).output, {"balance": 1250})
        self.assertEqual(self.sleeps, [1])

    def test_times_out_with_the_last_approval_read(self):
        approvals = self.waiter((200, approval()))
        outcome = approvals.wait(APPROVAL, timeout=5, poll=2)
        self.assertEqual((outcome.state, outcome.approval["state"], outcome.output), ("timed_out", "pending", None))
        self.assertEqual(self.sleeps, [2, 2])  # reads at 0, 2 and 4 s; a fourth would be past the 5 s
        self.assertEqual(len(self.rec.calls), 3)
        approvals = self.waiter((200, approval()))
        self.assertEqual(approvals.wait(APPROVAL, timeout=0).state, "timed_out")
        self.assertEqual((len(self.rec.calls), self.sleeps), (1, []))  # read once even with no time

    def test_a_503_is_tried_again_and_any_other_refusal_is_raised(self):
        unavailable = (503, error_body("ERROR_CODE_V1_UNAVAILABLE", "unavailable"))
        approvals = self.waiter(unavailable, (200, approval("approved", "resumed")), unavailable, (200, approval("denied")))
        self.assertEqual(approvals.wait(APPROVAL, timeout=60, poll=1).state, "denied")
        self.assertEqual(self.sleeps, [1, 1])
        approvals = self.waiter(unavailable)
        outcome = approvals.wait(APPROVAL, timeout=2, poll=1)
        self.assertEqual((outcome.state, outcome.approval), ("timed_out", None))
        for status, code in ((404, "ERROR_CODE_V1_NOT_FOUND"), (401, "ERROR_CODE_V1_UNAUTHENTICATED"), (403, "ERROR_CODE_V1_PERMISSION_DENIED")):
            approvals = self.waiter((status, error_body(code, "refused")))
            with self.assertRaises(ErrorV1) as caught:
                approvals.wait(APPROVAL, timeout=60)
            self.assertEqual(caught.exception.status, status)
        approvals = self.waiter((200, approval("approved", "resumed")), (400, error_body("ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")))
        self.assertRaises(ErrorV1, approvals.wait, APPROVAL, timeout=60)

    def test_bad_arguments_are_refused_before_the_network(self):
        approvals = self.waiter((200, approval()))
        for kw in ({"timeout": -1}, {"timeout": 5, "poll": 0}, {"timeout": 5, "poll": -2}):
            self.assertRaises(ValueError, approvals.wait, APPROVAL, **kw)
        self.assertRaises(InvalidIDError, approvals.wait, "not-an-id", timeout=5)
        self.assertRaises(Unavailable, ApprovalsClient(CONTROL, ctx(), Script((503, b"")), CONTROL_TOKEN).get, APPROVAL)
        self.assertEqual(self.rec.calls, [])


class ModelDefaultsTest(unittest.TestCase):
    """The model gateway refuses an upper-case classification token and an idempotency key with a `/`
    (internal/exec/modelgw/proxy.go `validate`); the SDK's defaults must be ones it accepts."""

    def gateway_patterns(self):
        source = (ROOT / "internal/exec/modelgw/proxy.go").read_text(encoding="utf-8")
        token = re.search(r"token\s+= regexp\.MustCompile\(`([^`]+)`\)", source)[1]
        key = re.search(r"idempotencyKey = regexp\.MustCompile\(`([^`]+)`\)", source)[1]
        self.assertEqual((token, key), (r"^[a-z][a-z0-9._-]{0,63}$", r"^[A-Za-z0-9._:-]{1,128}$"))
        return re.compile(token[1:-1]), re.compile(key[1:-1])

    def test_the_default_request_is_one_the_gateway_accepts(self):
        token, key = self.gateway_patterns()
        rec = Script((200, {"model": "mock-echo", "output": "x"}))
        c = client(rec, ctx=ctx(classification=("INTERNAL", "PII")))
        c.model.complete("mock-echo", "demo/agent/support-copilot-summary.txt")
        sent = rec.sent()
        self.assertEqual(set(sent), {"purpose", "classification", "model", "prompt_ref", "idempotency_key", "agent_id", "agent_run_id"})
        self.assertEqual((sent["purpose"], sent["classification"], sent["model"], sent["prompt_ref"], sent["agent_id"], sent["agent_run_id"]),
                         ("support.agent", ["internal", "pii"], "mock-echo", "demo/agent/support-copilot-summary.txt", AGENT, RUN))
        self.assertTrue(is_valid_uuid_v7(sent["idempotency_key"]))
        self.assertIsNotNone(token.fullmatch(sent["purpose"]))
        self.assertTrue(all(token.fullmatch(label) for label in sent["classification"]))
        self.assertIsNotNone(key.fullmatch(sent["idempotency_key"]))
        # What the defaults used to be, and why the gateway answered 400.
        self.assertIsNone(token.fullmatch("INTERNAL"))
        self.assertIsNone(key.fullmatch("demo/agent/support-copilot-summary.txt"))

    def test_each_call_gets_its_own_key_and_an_empty_classification_stays_empty(self):
        rec = Script((200, {"output": "x"}))
        c = client(rec)
        c.model.complete("m", "prompts/p.txt")
        c.model.complete("m", "prompts/p.txt")
        first, second = rec.sent(0), rec.sent(1)
        self.assertNotEqual(first["idempotency_key"], second["idempotency_key"])
        self.assertEqual(first["classification"], [])

    def test_explicit_values_are_sent_as_given(self):
        rec = Script((200, {"output": "x"}))
        client(rec, ctx=ctx(classification=("INTERNAL",))).model.complete("m", "p", classification=["Mixed"], idempotency_key="turn-7")
        self.assertEqual((rec.sent()["classification"], rec.sent()["idempotency_key"]), (["Mixed"], "turn-7"))


if __name__ == "__main__":
    unittest.main()
