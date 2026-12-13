"""the gateway's error body names a reason_class and a decision_id; the SDK raises a
class per reason, exposes both fields and a fixed remediation hint, and treats a body without them (an
older gateway) or with a value it does not know as the generic class. Stdlib unittest; no network."""

from __future__ import annotations

import hashlib
import json
import sys
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS_DIR.parent / "src"))
sys.path.insert(0, str(TESTS_DIR))

import agent_guard_attach  # noqa: E402
from agent_guard_attach import (  # noqa: E402
    GENERIC_REMEDIATION, REASON_CLASSES, REMEDIATION, ApprovalDenied, ApprovalRequired, EnvironmentMismatch,
    ErrorV1, IdentityMismatch, KillEngaged, PermissionDenied, PolicyDenied, RateLimited, Steered,
    TenantSuspended, Unauthenticated, Unavailable,
)
from agent_guard.core import DENY, Verdict  # noqa: E402
from test_attach_fixes import Recorder, client  # noqa: E402
from test_steered import invoke  # noqa: E402

DECISION = "01999999-0000-7000-8000-0000000000f1"
REQUEST_ID = "01999999-0000-7000-8000-0000000000e1"
CODES = {401: "ERROR_CODE_V1_UNAUTHENTICATED", 403: "ERROR_CODE_V1_PERMISSION_DENIED",
         412: "ERROR_CODE_V1_FAILED_PRECONDITION", 429: "ERROR_CODE_V1_RESOURCE_EXHAUSTED",
         503: "ERROR_CODE_V1_UNAVAILABLE", 400: "ERROR_CODE_V1_INVALID_ARGUMENT"}
# The hint texts are the same in the TypeScript SDK (sdks/typescript/tests/error-classes.test.ts pins the same digest).
HINTS_SHA256 = "9d1c2435cc4152e26fb148a5ea0f2ca5453783b61b21a7d112caf7aaa5af78f1"


def raised(status, headers=None, **fields):
    body = {"code": CODES[status], "message": "refused", "request_id": REQUEST_ID, "details": []}
    body.update(fields)
    try:
        invoke(client(Recorder(status, headers or {}, json.dumps(body).encode())))
    except ErrorV1 as error:
        return error
    raise AssertionError(f"status {status} did not raise")


class ErrorClassesTest(unittest.TestCase):
    def test_a_403_is_the_class_of_its_reason(self):
        expected = {"policy_denied": PolicyDenied, "kill_engaged": KillEngaged, "identity": IdentityMismatch,
                    "environment": EnvironmentMismatch, "approval_required": ApprovalDenied,
                    "tenant_suspended": TenantSuspended}
        for reason_class, cls in expected.items():
            with self.subTest(reason_class):
                e = raised(403, reason_class=reason_class, decision_id=DECISION)
                self.assertIs(type(e), cls)
                self.assertIsInstance(e, PermissionDenied)
                self.assertEqual((e.status, e.reason_class, e.decision_id, e.request_id), (403, reason_class, DECISION, REQUEST_ID))
                self.assertEqual(e.remediation, REMEDIATION[reason_class])
        for reason_class in set(REASON_CLASSES) - set(expected):  # quota, steered, dependency on a 403: still a PermissionDenied
            with self.subTest("403 " + reason_class):
                e = raised(403, reason_class=reason_class)
                self.assertIs(type(e), PermissionDenied)
                self.assertEqual((e.reason_class, e.decision_id), (reason_class, None))

    def test_other_statuses_keep_their_class_and_gain_the_fields(self):
        e = raised(401, reason_class="identity")
        self.assertIs(type(e), Unauthenticated)
        self.assertEqual((e.reason_class, e.decision_id, e.remediation), ("identity", None, REMEDIATION["identity"]))
        e = raised(412, reason_class="approval_required", decision_id=DECISION, details=["reason=hitl_required", "risk_score=79"])
        self.assertIs(type(e), ApprovalRequired)
        self.assertEqual((e.reason_class, e.decision_id, e.reason, e.risk_score), ("approval_required", DECISION, "hitl_required", 79))
        e = raised(412, reason_class="identity", details=["reason=step_up_required"])
        self.assertIs(type(e), ApprovalRequired)
        self.assertEqual((e.reason_class, e.reason), ("identity", "step_up_required"))
        e = raised(412, reason_class="steered", decision_id=DECISION, details=["reason=steer", "tool=kb.search"])
        self.assertIs(type(e), Steered)
        self.assertEqual((e.reason_class, e.decision_id, e.tool, e.remediation), ("steered", DECISION, "kb.search", REMEDIATION["steered"]))
        e = raised(429, reason_class="quota", decision_id=DECISION, headers={"Retry-After": "7"})
        self.assertIs(type(e), RateLimited)
        self.assertEqual((e.reason_class, e.decision_id, e.retry_after), ("quota", DECISION, 7.0))
        e = raised(503, reason_class="dependency", decision_id=DECISION)
        self.assertIs(type(e), Unavailable)
        self.assertEqual((e.reason_class, e.remediation), ("dependency", REMEDIATION["dependency"]))

    def test_a_body_without_the_fields_is_the_generic_class(self):
        for status, cls in ((403, PermissionDenied), (401, Unauthenticated), (412, ApprovalRequired), (429, RateLimited),
                            (503, Unavailable), (400, ErrorV1)):
            with self.subTest(status):
                e = raised(status)  # what a gateway older than sends
                self.assertIs(type(e), cls)
                self.assertEqual((e.reason_class, e.decision_id, e.remediation), (None, None, GENERIC_REMEDIATION))
        with self.assertRaises(Steered) as cm:  # an older gateway's steer
            invoke(client(Recorder(412, {}, json.dumps({"code": CODES[412], "message": "m", "details": ["reason=steer", "tool=kb.search"]}).encode())))
        self.assertEqual((cm.exception.reason_class, cm.exception.decision_id, cm.exception.tool), (None, None, "kb.search"))
        by_hand = PermissionDenied(403, CODES[403], "m")  # built by hand, as the fakes do
        self.assertEqual((by_hand.reason_class, by_hand.decision_id, by_hand.remediation), (None, None, GENERIC_REMEDIATION))

    def test_an_unknown_or_malformed_value_is_ignored(self):
        for bad in ("quota ", "POLICY_DENIED", "future_class", "", 7, None, ["policy_denied"], {"a": 1}, True):
            with self.subTest(repr(bad)):
                e = raised(403, reason_class=bad)
                self.assertIs(type(e), PermissionDenied)
                self.assertEqual((e.reason_class, e.remediation), (None, GENERIC_REMEDIATION))
        for bad in ("not-a-uuid", "01999999-0000-4000-8000-0000000000f1", DECISION.upper(), "", 5, None, [DECISION], {"a": 1}):
            with self.subTest(repr(bad)):
                e = raised(403, reason_class="policy_denied", decision_id=bad)
                self.assertIs(type(e), PolicyDenied)
                self.assertIsNone(e.decision_id)

    def test_a_hint_is_fixed_text_never_the_servers(self):
        leak = "LEAK-the-server-said-this"
        e = raised(403, reason_class="kill_engaged", decision_id=DECISION, message=leak, details=[leak])
        self.assertNotIn(leak, e.remediation)
        self.assertEqual(e.remediation, REMEDIATION["kill_engaged"])
        e = raised(403, reason_class=leak)
        self.assertEqual((e.reason_class, e.remediation), (None, GENERIC_REMEDIATION))
        self.assertEqual(set(REMEDIATION), set(REASON_CLASSES))
        for reason_class in REASON_CLASSES:
            self.assertTrue(REMEDIATION[reason_class].strip(), reason_class)
        digest = hashlib.sha256(("\n".join(f"{k}={REMEDIATION[k]}" for k in REASON_CLASSES) + "\ngeneric=" + GENERIC_REMEDIATION).encode()).hexdigest()
        self.assertEqual(digest, HINTS_SHA256)

    def test_the_reason_classes_are_the_gateways(self):
        self.assertEqual(REASON_CLASSES, ("policy_denied", "kill_engaged", "quota", "identity", "environment", "approval_required",
                                          "steered", "dependency", "tenant_suspended"))
        for name in ("PolicyDenied", "KillEngaged", "IdentityMismatch", "EnvironmentMismatch", "ApprovalDenied", "TenantSuspended"):
            self.assertIn(name, agent_guard_attach.__all__)
            self.assertTrue(issubclass(getattr(agent_guard_attach, name), PermissionDenied))

    def test_the_message_and_str_are_unchanged(self):
        e = raised(403, reason_class="policy_denied", decision_id=DECISION)
        self.assertEqual(str(e), f"{CODES[403]}: refused (status=403, request_id={REQUEST_ID})")


class DenyVerdictTextTest(unittest.TestCase):
    def test_a_named_class_adds_the_hint_and_the_decision_id(self):
        e = PolicyDenied(403, CODES[403], "risk_high", "r3")
        e.reason_class, e.decision_id = "policy_denied", DECISION
        text = Verdict(DENY, "a", message="risk_high", error=e).text()
        self.assertEqual(text, f"Denied by policy: risk_high. {REMEDIATION['policy_denied']} Decision id: {DECISION}.")
        e.decision_id = None
        self.assertEqual(Verdict(DENY, "a", message="risk_high", error=e).text(), f"Denied by policy: risk_high. {REMEDIATION['policy_denied']}")

    def test_no_class_leaves_the_text_as_it_was(self):
        e = PermissionDenied(403, CODES[403], "risk_high", "r3")
        self.assertEqual(Verdict(DENY, "a", message="risk_high", error=e).text(), "Denied by policy: risk_high.")
        self.assertEqual(Verdict(DENY, "a").text(), "Denied by policy: not permitted.")


if __name__ == "__main__":
    unittest.main()
