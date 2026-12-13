"""A scripted stand-in for AgentGuardClient and for the framework objects the adapters touch."""

import sys
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from agent_guard_attach import ApprovalOutcome, ApprovalRequired, PermissionDenied, Steered  # noqa: E402

FP = "ERROR_CODE_V1_FAILED_PRECONDITION"
HOLD = ["reason=hitl_required", "risk_score=79"]


def steer(tool="crm.export_summary", args='{"limit":100}', reason="Export the summary."):
    details = ["reason=steer"] + ([f"tool={tool}"] if tool else []) + ([f"steer_reason={reason}"] if reason else []) + ([f"args_json={args}"] if args else [])
    return Steered(412, FP, "steered", "r1", details)


def hold():
    return ApprovalRequired(412, FP, "held", "r2", list(HOLD))


def denied(message="risk_high"):
    return PermissionDenied(403, "ERROR_CODE_V1_PERMISSION_DENIED", message, "r3")


class FakeClient:
    """`script` maps a capability to a list of answers, consumed in order: a dict is the response, an exception is raised."""

    def __init__(self, script, outcome=None):
        self.script, self.calls, self.filed, self.waited = {k: list(v) for k, v in script.items()}, [], [], []
        self.tool = SimpleNamespace(invoke=self._invoke)
        self.approvals = SimpleNamespace(request=self._request, wait=self._wait)
        self.outcome = outcome

    def _invoke(self, capability, version, arguments, *, resource, trace=None, **kw):
        self.calls.append((capability, version, arguments, resource, trace))
        answer = self.script[capability].pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    def _request(self, error):
        self.filed.append(error)
        return {"id": "01999999-0000-7000-8000-0000000000a1", "state": "pending"}

    def _wait(self, approval_id, *, timeout, poll=2.0):
        self.waited.append((approval_id, timeout))
        return self.outcome or ApprovalOutcome("timed_out")
