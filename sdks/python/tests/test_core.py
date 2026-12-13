import unittest

import fakes
from fakes import FakeClient, denied, hold, steer

from agent_guard_attach import ApprovalOutcome, ErrorV1
from agent_guard import Guard


class GuardTest(unittest.TestCase):
    def test_allow_returns_the_output_and_sends_envelope_inputs(self):
        client = FakeClient({"kb.search": [{"output": {"hits": 2}}]})
        v = Guard(client).call("kb.search", {"q": "x"})
        self.assertEqual((v.kind, v.output, v.capability), ("allow", {"hits": 2}, "kb.search"))
        cap, version, args, resource, trace = client.calls[0]
        self.assertEqual((cap, version, args, resource["type"]), ("kb.search", 1, {"q": "x"}, "tool"))
        self.assertEqual(len(trace["trace_id"]), 32)
        self.assertEqual(len(trace["span_id"]), 16)

    def test_deny(self):
        v = Guard(FakeClient({"crm.export": [denied("risk_high")]})).call("crm.export", {})
        self.assertEqual((v.kind, v.message), ("deny", "risk_high"))
        self.assertIn("risk_high", v.text())

    def test_steer_is_returned_when_not_followed(self):
        client = FakeClient({"crm.export": [steer()]})
        v = Guard(client).call("crm.export", {"limit": 5000})
        self.assertEqual((v.kind, v.tool, v.arguments, v.reason), ("steer", "crm.export_summary", {"limit": 100}, "Export the summary."))
        self.assertEqual(len(client.calls), 1)
        self.assertIn("crm.export_summary", v.text())

    def test_follow_steer_calls_the_alternative_with_its_arguments(self):
        client = FakeClient({"crm.export": [steer()], "crm.export_summary": [{"output": "ok"}]})
        v = Guard(client, follow_steer=True).call("crm.export", {"limit": 5000})
        self.assertEqual((v.kind, v.output, v.capability, v.steered_from), ("allow", "ok", "crm.export_summary", "crm.export"))
        self.assertEqual(client.calls[1][:3], ("crm.export_summary", 1, {"limit": 100}))

    def test_follow_steer_without_arguments_keeps_the_original(self):
        client = FakeClient({"a": [steer(tool="b", args=None)], "b": [{"output": 1}]})
        Guard(client, follow_steer=True).call("a", {"x": 1})
        self.assertEqual(client.calls[1][2], {"x": 1})

    def test_follow_steer_is_followed_once_and_alternative_can_be_denied(self):
        client = FakeClient({"a": [steer(tool="b")], "b": [steer(tool="c")]})
        v = Guard(client, follow_steer=True).call("a", {})
        self.assertEqual((v.kind, v.tool, v.steered_from), ("steer", "c", "a"))
        self.assertEqual(len(client.calls), 2)
        client = FakeClient({"a": [steer(tool="b")], "b": [denied()]})
        self.assertEqual(Guard(client, follow_steer=True).call("a", {}).kind, "deny")

    def test_steer_without_a_tool_is_not_followed(self):
        client = FakeClient({"a": [steer(tool=None)]})
        self.assertEqual(Guard(client, follow_steer=True).call("a", {}).kind, "steer")
        self.assertEqual(len(client.calls), 1)

    def test_approval_is_filed_by_default(self):
        client = FakeClient({"billing.lookup": [hold()]})
        v = Guard(client).call("billing.lookup", {})
        self.assertEqual((v.kind, v.approval_id), ("approval", "01999999-0000-7000-8000-0000000000a1"))
        self.assertEqual(len(client.filed), 1)
        self.assertEqual(client.waited, [])

    def test_approval_not_filed_when_timeout_is_none(self):
        client = FakeClient({"billing.lookup": [hold()]})
        v = Guard(client, approval_timeout=None).call("billing.lookup", {})
        self.assertEqual((v.kind, v.approval_id, client.filed), ("approval", None, []))
        self.assertIs(v.error.__class__.__name__, "ApprovalRequired")

    def test_approval_waits_and_returns_the_real_output(self):
        client = FakeClient({"billing.lookup": [hold()]}, ApprovalOutcome("approved", output={"balance": 3}))
        v = Guard(client, approval_timeout=30).call("billing.lookup", {})
        self.assertEqual((v.kind, v.output, v.approval_state), ("allow", {"balance": 3}, "approved"))
        self.assertEqual(client.waited[0][1], 30)

    def test_approval_denied_or_timed_out_is_not_an_allow(self):
        for state in ("denied", "expired", "timed_out"):
            client = FakeClient({"billing.lookup": [hold()]}, ApprovalOutcome(state))
            v = Guard(client, approval_timeout=1).call("billing.lookup", {})
            self.assertEqual((v.kind, v.approval_state), ("approval", state))
            self.assertIn("did not run", v.text())

    def test_hold_that_cannot_be_filed_is_reported(self):
        client = FakeClient({"a": [hold()]})
        client.approvals.request = lambda e: (_ for _ in ()).throw(ValueError("no risk score"))
        v = Guard(client).call("a", {})
        self.assertEqual((v.kind, v.approval_id, v.message), ("approval", None, "no risk score"))

    def test_other_refusals_propagate(self):
        client = FakeClient({"a": [ErrorV1(503, "ERROR_CODE_V1_UNAVAILABLE", "down")]})
        with self.assertRaises(ErrorV1):
            Guard(client).call("a", {})


if __name__ == "__main__":
    unittest.main()
