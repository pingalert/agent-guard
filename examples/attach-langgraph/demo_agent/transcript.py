"""What one run leaves behind: the steps the SDK hooks recorded and the transcript the service
returns. Standard library only; the message objects of the graph are read by attribute, so this
module does not import `langgraph` or `langchain_core`.

Nothing here keeps, prints or returns the agent's token. `credential_expiry` reads the token file
only to report the `exp` claim of the token that is current when a call starts.
"""

from __future__ import annotations

import base64
import json
import time
from datetime import datetime, timezone

from agent_guard_attach import Steered

OUTPUT_LIMIT = 400


def iso(seconds: float) -> str:
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def short(value, limit: int = OUTPUT_LIMIT) -> str:
    """A tool output as one bounded line."""
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, separators=(",", ":"))
    return text if len(text) <= limit else text[: limit - 3] + "..."


def credential_expiry(token_file: str):
    """The expiry (RFC 3339, UTC) of the token now in the file, or None when it cannot be read.
    Only the claims segment is decoded and only `exp` leaves this function."""
    try:
        with open(token_file, encoding="ascii") as file:
            segments = file.read(8192).strip().split(".")
        if len(segments) != 3:
            return None
        claims = json.loads(base64.urlsafe_b64decode(segments[1] + "=" * (-len(segments[1]) % 4)))
        return iso(float(claims["exp"]))
    except (OSError, ValueError, KeyError, TypeError):
        return None


class StepRecorder:
    """The SDK's `on_before_tool` / `on_after_tool` hooks. Each tool call the SDK makes becomes one
    step: `before` opens it (capability, action id, the expiry of the token in use), `after` closes
    it with the gateway's answer (the response, or the typed error with its HTTP status and code).
    The SDK does not call `after` when the request never got an answer: `abandon` closes the step then.
    """

    def __init__(self, clock=time.time, expiry=lambda: None):
        self.steps = []
        self._clock, self._expiry, self._open = clock, expiry, None

    def before(self, call) -> None:
        self._open = {
            "n": len(self.steps) + 1, "kind": "tool", "capability": call.capability, "tool_version": call.tool_version,
            "arguments": call.arguments, "action_id": call.action_id, "started_at": iso(self._clock()),
            "credential_expires_at": self._expiry(),
            "http_status": None, "error_code": None, "request_id": "", "output": None,
        }

    def after(self, call, outcome) -> None:
        step = self._take(call)
        if isinstance(outcome, dict):
            step.update(http_status=200, request_id=str(outcome.get("request_id", "")), output=short(outcome.get("output")))
        else:  # an agent_guard_attach.ErrorV1: the gateway refused, and says only this much
            step.update(http_status=outcome.status, error_code=outcome.code or None, request_id=outcome.request_id or "")
            if isinstance(outcome, Steered):
                # A steer is a 412 too, but not a hold: the call did not run and the gateway names an
                # approved alternative. `steered` tells the two apart for the plan.
                step.update(steered=True, steered_to=outcome.tool, steer_reason=outcome.reason, steer_arguments=outcome.arguments)
            elif outcome.status == 412:
                # A hold says why (agent_guard_attach.ApprovalRequired), and the graph files its approval:
                # `approval_id` once filed, or `approval_error` when it could not be.
                step.update(hold_reason=getattr(outcome, "reason", None), risk_score=getattr(outcome, "risk_score", None),
                            approval_id=None, approval_error=None)
        self._close(step)

    def abandon(self, error_code: str) -> dict:
        """Close the open step for a call that got no answer (or open and close one, when the SDK
        failed before its first hook). Returns the step."""
        step = self._open or {
            "n": len(self.steps) + 1, "kind": "tool", "capability": "", "tool_version": None, "arguments": {}, "action_id": "",
            "started_at": iso(self._clock()), "credential_expires_at": None, "http_status": None, "request_id": "", "output": None}
        step["error_code"] = error_code
        return self._close(step)

    def fold_steer(self, first: int) -> None:
        """One governed call that followed a steer left two steps from index `first`: the steered one
        and the alternative's. Fold them into the alternative's, numbered as the call was and
        carrying `steered_from`; any other shape is left as it is."""
        if len(self.steps) - first != 2 or not self.steps[first].get("steered"):
            return
        origin = self.steps.pop(first)
        self.steps[-1]["n"] = origin["n"]
        self.steps[-1]["steered_from"] = {"capability": origin["capability"], "reason": origin.get("steer_reason") or "",
                                          "request_id": origin["request_id"], "arguments": origin["arguments"]}

    def _take(self, call) -> dict:
        if self._open is None or self._open["action_id"] != call.action_id:
            raise RuntimeError("the after hook ran for a call the before hook did not open")
        return self._open

    def _close(self, step) -> dict:
        step["ended_at"] = iso(self._clock())
        self.steps.append(step)
        self._open = None
        return step


def message_view(message) -> dict:
    """One graph message as plain data: role, text, and the tool calls or the tool call it answers."""
    view = {"role": getattr(message, "type", "unknown"), "content": message.content if isinstance(message.content, str) else short(message.content)}
    calls = getattr(message, "tool_calls", None)
    if calls:
        view["tool_calls"] = [{"id": call.get("id"), "name": call.get("name"), "args": call.get("args")} for call in calls]
    if getattr(message, "tool_call_id", None):
        view["tool_call_id"] = message.tool_call_id
        view["status"] = getattr(message, "status", None)
    return view


def approval_step(n: int, held: dict, decision: dict, now: float) -> dict:
    """The step that records what became of a held call: `outcome` is approved, denied, expired,
    resume_failed, timed_out or unreadable; `output` is the held call's real output once it ran."""
    output = decision.get("output")
    return {
        "n": n, "kind": "approval", "capability": held.get("capability"), "tool_version": held.get("tool_version"),
        "approval_id": held.get("approval_id"), "outcome": decision.get("state"), "output": None if output is None else short(output),
        "withheld_reason": decision.get("withheld_reason"), "detail": decision.get("detail"),
        "started_at": held.get("ended_at"), "ended_at": iso(now),
    }


def build(*, scenario: str, shows: str, run: dict, identity: dict, trace_id: str, status: str, steps: list, summary,
          messages: list, started: float, ended: float, waiting: dict | None = None, run_end: dict | None = None) -> dict:
    """The transcript: everything a driver needs to show the run and to find what the platform
    recorded for it (the trace id, and each step's gateway request id). While the run is paused on
    a held call, `status` is waiting_for_approval, `waiting` names the approval and `ended_at` is
    None; once it is over, `run_end` says how the agent ended its run on control-api."""
    return {
        "scenario": scenario, "shows": shows, "status": status,
        "run_id": run["id"], "run_note": run["note"], "trace_id": trace_id,
        "agent_id": identity["agent_id"], "agent_version_id": run["version_id"], "tenant_id": identity["tenant_id"],
        "purpose": identity["purpose"], "environment": identity["environment"],
        "started_at": iso(started), "ended_at": None if waiting else iso(ended), "seconds": round(ended - started, 3),
        "steps": steps, "summary": summary, "messages": [message_view(m) for m in messages],
        "waiting": waiting, "run_end": run_end,
    }
