"""The framework-neutral core: one governed tool call and what the gateway answered.

The gateway both decides and executes: `Guard.call` invokes the tool through the attach client
and returns a `Verdict`:

    allow     the call ran; `output` is the tool's output
    deny      403, nothing ran; `message` is the gateway's reason
    steer     412 steer, nothing ran; `tool` / `arguments` / `reason` name the approved alternative.
              With `follow_steer=True` the Guard calls the alternative itself (once, decided afresh by
              the gateway) and returns that call's verdict, with `steered_from` set to the original
    approval  412 hold, nothing ran; `approval_id` is the approval filed (see `approval_timeout`)

Any other refusal (401, 429, 5xx) is not a policy answer and propagates as the client's `ErrorV1`.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field, replace as _replace_fields
from typing import Any, Callable

from agent_guard_attach import ApprovalRequired, ChildRun, ErrorV1, PermissionDenied, Steered, new_uuid_v7

# the intent the gateway accepts names a dotted tool of at most 128 bytes (internal/exec/toolgw/instruction.go
# `instructionValid`, policy.MaxSteerToolBytes). The client checks the same; a capability that does not fit goes out
# with its segments and no intent, so the client's check cannot raise for a call the adapters can make.
_INTENT_TOOL_RE = re.compile(r"[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+")
_INTENT_TOOL_MAX_BYTES = 128

ALLOW, DENY, STEER, APPROVAL = "allow", "deny", "steer", "approval"

# what the platform answered to a child run's start (`Guard.start_child`). The refusal texts are fixed per
# status: nothing the platform wrote reaches them. The TypeScript Guard holds the same texts; a test in each pins
# them. A 401, 429, 5xx or a bad answer is not an answer about the child and propagates, as for a tool call.
OPENED, REFUSED = "opened", "refused"
CHILD_REFUSALS = {
    400: "The child run was not opened: the request was not valid. Check the parent run, the peer call and "
         "the purpose; do not repeat it unchanged.",
    403: "The child run was not opened: this agent is not allowed to start it. Tell the user; do not try "
         "another way.",
    404: "The child run was not opened: the parent run or the peer call was not found for this agent. "
         "Do not repeat it unchanged.",
    409: "The child run was not opened: the idempotency key was already used for a different request. "
         "Use a new key for a new request.",
    412: "The child run was not opened: a rule about the parent run, this agent or the peer call refused it. "
         "Do not repeat it unchanged; tell the user.",
}


@dataclass(frozen=True)
class ChildVerdict:
    kind: str                      # opened or refused
    run: ChildRun | None = None    # opened: the child run
    status: int = 0                # refused: the HTTP status (a key of CHILD_REFUSALS)
    error: ErrorV1 | None = field(default=None, repr=False)

    @property
    def opened(self) -> bool:
        return self.kind == OPENED

    def text(self) -> str:
        """What a framework shows the model: ids the SDK validated, or the fixed refusal text of the status."""
        if self.kind == OPENED and self.run is not None:
            return f"Child run {self.run.id} opened under run {self.run.parent_run_id}."
        return CHILD_REFUSALS.get(self.status, "")


@dataclass(frozen=True)
class Verdict:
    kind: str
    capability: str = ""          # the tool this verdict is about (the alternative's, once a steer was followed)
    output: Any = None
    message: str = ""
    reason: str = ""              # steer: the policy's explanation; approval: the hold reason
    tool: str | None = None       # steer: the alternative tool
    arguments: dict | None = None  # steer: replacement arguments (None: the caller chooses)
    approval_id: str | None = None
    approval_state: str | None = None  # approved / denied / expired / resume_failed / timed_out, once waited on
    steered_from: str | None = None
    error: ErrorV1 | None = field(default=None, repr=False)

    @property
    def allowed(self) -> bool:
        return self.kind == ALLOW

    def text(self) -> str:
        """The error text a framework shows the model for a call that did not run."""
        if self.kind == DENY:
            text = f"Denied by policy: {self.message or 'not permitted'}."
            if self.error is not None and self.error.reason_class:  # a gateway that names the class
                text += f" {self.error.remediation}"
                if self.error.decision_id:
                    text += f" Decision id: {self.error.decision_id}."
            return text
        if self.kind == STEER:
            alt = f"Use {self.tool}" + (f" with arguments {json.dumps(self.arguments, sort_keys=True)}" if self.arguments is not None else "")
            return f"Steered by policy: {self.reason or 'an approved alternative exists'}. {alt if self.tool else 'No alternative was named.'}"
        if self.kind == APPROVAL:
            where = f" (approval {self.approval_id})" if self.approval_id else ""
            outcome = {"denied": "was denied", "expired": "expired", "resume_failed": "was approved but the held call failed",
                       "timed_out": "is still waiting for a decision"}.get(self.approval_state or "", "needs a person's approval")
            return f"{self.capability} {outcome}{where}; it did not run."
        return ""


class Guard:
    """One governed tool call at a time over `client` (an `agent_guard_attach.AgentGuardClient`).

    tool_version      the tool version sent (default 1)
    follow_steer      call the steered alternative instead of returning the steer (default False)
    approval_timeout  None: do not file the approval (the verdict carries the `ApprovalRequired`
                      error in `.error`, for a caller that files it itself); 0 (default): file it and
                      return at once; > 0: file it and wait up to that many seconds, and an approved
                      call that ran returns as an allow with the real output
    resource          the call's resource, `{"type", "id"}`; default a fresh `tool` resource per call
    trace             a function returning `{"trace_id", "span_id"}`; default fresh random ids
    """

    def __init__(self, client, *, tool_version: int = 1, follow_steer: bool = False, approval_timeout: float | None = 0.0,
                 resource: Callable[[], dict] | None = None, trace: Callable[[], dict] | None = None, poll: float = 2.0):
        self.client, self.tool_version, self.follow_steer = client, tool_version, follow_steer
        self.approval_timeout, self.poll = approval_timeout, poll
        self._resource, self._trace = resource, trace

    def call(self, capability: str, arguments: dict, *, segments: list[dict] | None = None) -> Verdict:
        """`segments` (an adapter reads them from the framework's history, `agent_guard.segments`) go to the gateway with
        the call, with the call itself as `intent`; a followed steer sends the same segments with the alternative.
        A hold filed for approval carries none."""
        verdict = self._once(capability, arguments, segments)
        if verdict.kind == STEER and self.follow_steer and verdict.tool:
            alternative = verdict.arguments if verdict.arguments is not None else arguments
            followed = self._once(verdict.tool, alternative, segments)  # decided afresh; a second steer is not followed
            return _replace(followed, steered_from=capability)
        return verdict

    def start_child(self, parent_run_id: str, *, peer_call_id: str | None = None, agent_version_id: str | None = None,
                    purpose: str | None = None, environment: str | None = None,
                    idempotency_key: str | None = None) -> ChildVerdict:
        """Open a child run of `parent_run_id` through `client.runs` (a subagent or handoff hook calls this).
        A 400, 403, 404, 409 or 412 is the platform's answer about the child and returns as `refused`; any other
        refusal, and an argument that is not in the server's format, propagates."""
        try:
            run = self.client.runs.start_child(parent_run_id, peer_call_id=peer_call_id, agent_version_id=agent_version_id,
                                               purpose=purpose, environment=environment, idempotency_key=idempotency_key)
        except ErrorV1 as error:
            if error.status not in CHILD_REFUSALS:
                raise
            return ChildVerdict(REFUSED, status=error.status, error=error)
        return ChildVerdict(OPENED, run=run)

    def _once(self, capability: str, arguments: dict, segments: list[dict] | None = None) -> Verdict:
        resource = self._resource() if self._resource else {"type": "tool", "id": new_uuid_v7()}
        trace = self._trace() if self._trace else {"trace_id": os.urandom(16).hex(), "span_id": os.urandom(8).hex()}
        extra: dict = {}  # empty without segments: the invoke call is exactly what it is without segments
        if segments:
            extra["segments"] = segments
            if _INTENT_TOOL_RE.fullmatch(capability) and len(capability.encode("utf-8")) <= _INTENT_TOOL_MAX_BYTES:
                extra["intent"] = {"tool": capability, "arguments": arguments}  # the call being made (the alternative's after a steer)
        try:
            out = self.client.tool.invoke(capability, self.tool_version, arguments, resource=resource, trace=trace, **extra)
        except Steered as error:  # before ApprovalRequired: both are 412
            return Verdict(STEER, capability, message=error.message, reason=error.reason, tool=error.tool, arguments=error.arguments, error=error)
        except ApprovalRequired as error:
            return self._approval(capability, error)
        except PermissionDenied as error:
            return Verdict(DENY, capability, message=error.message, error=error)
        return Verdict(ALLOW, capability, output=out.get("output"))

    def _approval(self, capability: str, error: ApprovalRequired) -> Verdict:
        held = Verdict(APPROVAL, capability, message=error.message, reason=error.reason or "", error=error)
        if self.approval_timeout is None:
            return held
        approvals = self.client.approvals
        try:
            approval_id = approvals.request(error).get("id")
        except ValueError as problem:  # a hold no approval releases (step_up_required, ...)
            return _replace(held, message=str(problem))
        held = _replace(held, approval_id=approval_id)
        if self.approval_timeout <= 0:
            return held
        outcome = approvals.wait(approval_id, timeout=self.approval_timeout, poll=self.poll)
        if outcome.state == "approved" and outcome.withheld_reason is None:
            return Verdict(ALLOW, capability, output=outcome.output, approval_id=approval_id, approval_state=outcome.state)
        return _replace(held, approval_state=outcome.state, message=outcome.withheld_reason or held.message)


def _replace(verdict: Verdict, **changes) -> Verdict:
    return _replace_fields(verdict, **changes)
