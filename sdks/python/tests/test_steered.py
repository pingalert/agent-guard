""" steer verdict: the gateway's 412 FAILED_PRECONDITION whose details carry
`reason=steer`, `tool=`, `steer_reason=` and `args_json=` is raised as a typed
Steered error carrying the alternative, before the 412 -> ApprovalRequired
mapping. Stdlib unittest; no network (a recording transport)."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS_DIR.parent / "src"))
sys.path.insert(0, str(TESTS_DIR))

from agent_guard_attach import ApprovalRequired, ErrorV1, PermissionDenied, Steered  # noqa: E402
from test_attach_fixes import RES, Recorder, client  # noqa: E402

REQUEST_ID = "01999999-0000-7000-8000-0000000000e1"


FP = "ERROR_CODE_V1_FAILED_PRECONDITION"


def steer_body(details, code=FP):
    return json.dumps({"code": code, "message": "steered", "request_id": REQUEST_ID, "details": details}).encode()


def invoke(c):
    return c.tool.invoke("crm.export", 1, {"limit": 5000}, resource=RES)


class SteeredTest(unittest.TestCase):
    def test_steer_carries_the_alternative(self):
        details = ["reason=steer", "tool=crm.export_summary", "steer_reason=Export the summary, not the raw records.",
                   'args_json={"limit":100}']
        with self.assertRaises(Steered) as cm:
            invoke(client(Recorder(412, {}, steer_body(details))))
        e = cm.exception
        self.assertIsInstance(e, ErrorV1)
        self.assertNotIsInstance(e, (PermissionDenied, ApprovalRequired))
        self.assertEqual((e.status, e.code, e.request_id), (412, FP, REQUEST_ID))
        self.assertEqual((e.tool, e.reason, e.arguments), ("crm.export_summary", "Export the summary, not the raw records.", {"limit": 100}))
        self.assertEqual(e.details, details)

    def test_values_split_on_the_first_equals(self):
        details = ["reason=steer", "tool=kb.search", "steer_reason=a=b means c", 'args_json={"q":"x=y"}']
        with self.assertRaises(Steered) as cm:
            invoke(client(Recorder(412, {}, steer_body(details))))
        self.assertEqual((cm.exception.reason, cm.exception.arguments), ("a=b means c", {"q": "x=y"}))

    def test_hex_encoded_tool_and_args_are_decoded(self):
        # the gateway hex-encodes a tool or args JSON holding a word the ErrorV1
        # checks reject; the plain key wins when both are present, bad hex is ignored.
        tool, args = "auth.token_refresh", '{"max_tokens":100}'
        details = ["reason=steer", "tool_hex=" + tool.encode().hex(), "args_json_hex=" + args.encode().hex()]
        with self.assertRaises(Steered) as cm:
            invoke(client(Recorder(412, {}, steer_body(details))))
        self.assertEqual((cm.exception.tool, cm.exception.arguments), (tool, {"max_tokens": 100}))
        with self.assertRaises(Steered) as cm:
            invoke(client(Recorder(412, {}, steer_body(["reason=steer", "tool=kb.search", "tool_hex=" + tool.encode().hex()]))))
        self.assertEqual(cm.exception.tool, "kb.search")
        for bad in ("zz", "abc", "ABCD", "ff", ""):
            with self.assertRaises(Steered) as cm:
                invoke(client(Recorder(412, {}, steer_body(["reason=steer", "tool_hex=" + bad, "args_json_hex=" + bad]))))
            self.assertEqual((cm.exception.tool, cm.exception.arguments), (None, None))

    def test_steer_without_args_or_reason(self):
        with self.assertRaises(Steered) as cm:
            invoke(client(Recorder(412, {}, steer_body(["reason=steer", "tool=crm.export_summary"]))))
        self.assertEqual((cm.exception.tool, cm.exception.reason, cm.exception.arguments), ("crm.export_summary", "", None))

    def test_malformed_details_never_raise_while_parsing(self):
        for details in (["reason=steer"], ["reason=steer", "tool=", "args_json=[1]"], ["reason=steer", "args_json=not json"],
                        ["reason=steer", 'args_json="x"', 7, None, "noequals"]):
            with self.subTest(details=details):
                with self.assertRaises(Steered) as cm:
                    invoke(client(Recorder(412, {}, steer_body(details))))
                self.assertEqual((cm.exception.tool, cm.exception.reason, cm.exception.arguments), (None, "", None))

    def test_only_a_412_with_reason_steer_is_steered(self):
        steer = ["reason=steer", "tool=crm.export_summary"]
        for status, code, details in ((412, FP, ["reason=hitl_required", "risk_score=80"]), (412, FP, []),
                                      (412, FP, ["tool=crm.export_summary", "steer_reason=reason=steer"]),
                                      (412, "ERROR_CODE_V1_PERMISSION_DENIED", steer), (403, FP, steer), (422, FP, steer),
                                      (422, "steer", {"tool": "crm.export_summary"})):
            with self.subTest(status=status, code=code, details=details):
                with self.assertRaises(ErrorV1) as cm:
                    invoke(client(Recorder(status, {}, steer_body(details, code))))
                self.assertNotIsInstance(cm.exception, Steered)
        with self.assertRaises(ApprovalRequired) as cm:
            invoke(client(Recorder(412, {}, steer_body(["reason=hitl_required"]))))
        self.assertEqual(cm.exception.reason, "hitl_required")


if __name__ == "__main__":
    unittest.main(verbosity=2)
