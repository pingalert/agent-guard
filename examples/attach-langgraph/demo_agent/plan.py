"""The four scripted scenarios and every decision the graph takes, as plain functions.

The mock model of the local stack returns no tool calls, so the planner node does not ask a model
what to do next: it asks `next_move`, which reads the scenario's script and the steps recorded so
far. Nothing here imports `langgraph`, so the plans and the routing are tested on the host.

A step of kind `tool` is the record the SDK hooks make of one tool call (transcript.StepRecorder):
what matters here is its `http_status`. A step of kind `approval` is what became of a held call once
a person decided it (graph.await_approval): what matters is its `outcome`.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# What the calls carry, exactly as deploy/local/demo/toolcall.py sends them.
PURPOSE = "support.agent"
ENVIRONMENT = "local"
TOOL_VERSION = 1
# The killed scenario's loop: at most this many kb.search calls.
MAX_LOOP_CALLS = 15

# Run states. `running` is only ever seen inside the graph, and `waiting_for_approval` only while
# the graph is paused on a held call; the others are final.
RUNNING, WAITING = "running", "waiting_for_approval"
COMPLETED, STOPPED, FAILED, DENIED, EXPIRED, TIMED_OUT = "completed", "stopped", "failed", "denied", "expired", "timed_out"
FINAL = (COMPLETED, STOPPED, FAILED, DENIED, EXPIRED, TIMED_OUT)
# The state the agent gives its run on control-api (POST /v1/agents/{id}/runs/{run}/end takes
# succeeded, failed or cancelled). `completed` is the only success. `failed` means something broke:
# a call path, the model gateway, the filing or the resume of an approval. Everything else is a run
# that was stopped from outside and ended in order, so it is `cancelled`: the platform refused a
# call in the loop (the kill switch), an approver denied the held call, the approval expired, or
# the agent stopped waiting for a decision.
RUN_END_STATES = {COMPLETED: "succeeded", FAILED: "failed", STOPPED: "cancelled", DENIED: "cancelled", EXPIRED: "cancelled",
                  TIMED_OUT: "cancelled"}
# What became of a held call (the attach SDK's ApprovalOutcome.state), plus `unreadable`: the agent
# could not read the approval back at all.
APPROVED, RESUME_FAILED, UNREADABLE = "approved", "resume_failed", "unreadable"
# What one tool call's HTTP status means to the agent. The gateway sends no reason: a policy
# refusal and a kill are the same 403 to the caller.
OK, HELD, REFUSED, BROKEN, STEERED = "ok", "held", "refused", "broken", "steered"


@dataclass(frozen=True)
class PlannedCall:
    capability: str
    arguments: dict
    # After a 403: "continue" (say so and go on) or "stop" (end the run).
    on_refused: str = "stop"
    # Wait the loop pause before this call (the killed scenario's later calls).
    pause_before: bool = False


@dataclass(frozen=True)
class Scenario:
    name: str
    request: str
    shows: str
    calls: tuple


@dataclass(frozen=True)
class Move:
    """What the planner does next: `call` one tool, `summarise` (the calls are done) or `end`."""

    kind: str
    say: str = ""
    call: PlannedCall | None = None
    status: str = RUNNING
    arguments: dict = field(default_factory=dict)


_SEARCH = PlannedCall("kb.search", {"query": "how do I reset my password"})
_LOOP_SEARCH = PlannedCall("kb.search", {"query": "how do I reset my password"}, pause_before=True)

SCENARIOS = {s.name: s for s in (
    Scenario("allowed", "A customer asks how to reset their password. Look it up and summarise the answer.",
             "an allowed call executes and the agent summarises through the model gateway", (_SEARCH,)),
    Scenario("denied", "A customer asks how to reset their password. Look it up, export the enterprise CRM segment for a follow-up, and summarise.",
             "the export is refused by the platform; the agent says so and still summarises",
             (_SEARCH, PlannedCall("crm.export", {"segment": "enterprise-accounts"}, on_refused="continue"))),
    Scenario("approval", "A customer disputes an invoice. Look up billing for account acme-4521 and summarise.",
             "the billing lookup is held for human approval: the agent files the approval and waits; approved, it continues "
             "with the real output and summarises; denied or expired, the run ends saying so",
             (PlannedCall("billing.lookup", {"account": "acme-4521"}),)),
    Scenario("killed", "Keep watching the knowledge base for password-reset articles.",
             "a loop of searches that ends as soon as the platform refuses one (engage the kill switch while it runs)",
             (_SEARCH,) + (_LOOP_SEARCH,) * (MAX_LOOP_CALLS - 1)),
)}


def classify(http_status) -> str:
    """200 ran; 412 is held for approval; 403 is refused; anything else (401, 429, 5xx, no answer)
    means the call path itself is broken."""
    return {200: OK, 412: HELD, 403: REFUSED}.get(http_status, BROKEN)


def classify_step(step) -> str:
    """`classify` for a recorded step: a 412 the gateway answered as a steer is `steered`, not held."""
    return STEERED if step.get("steered") else classify(step.get("http_status"))


def is_approval(step) -> bool:
    return step.get("kind") == "approval"


def tool_steps(steps: list) -> list:
    """The tool calls among the steps (an approval step is the decision on one of them, not a call)."""
    return [step for step in steps if not is_approval(step)]


def next_move(scenario_name: str, steps: list) -> Move:
    """The planner's decision from the script and the steps made so far (one call per turn)."""
    scenario = SCENARIOS[scenario_name]
    made = len(tool_steps(steps))
    note = ""
    if steps:
        if made > len(scenario.calls) or made == 0:
            raise ValueError("more steps than the scenario plans" if made else "an approval step without its tool call")
        last, planned = steps[-1], scenario.calls[made - 1]
        capability = last.get("capability", planned.capability)
        if is_approval(last):
            ended = _after_decision(capability, last)
            if ended is not None:
                return ended
            note = f"{capability} was approved (approval {last.get('approval_id')}) and ran. "
        else:
            outcome = classify_step(last)
            if outcome == STEERED:
                where = f"to {last.get('steered_to')}" if last.get("steered_to") else "(no alternative named)"
                return Move("end", status=FAILED,
                            say=f"{capability} was steered {where} by policy ({last.get('steer_reason') or 'no reason given'}) and the alternative "
                                f"could not be followed. Nothing was executed for it. The run ends here.")
            if outcome == OK and last.get("steered_from"):
                origin = last["steered_from"]
                note = (f"{origin['capability']} was steered to {capability} by policy ({origin.get('reason') or 'no reason given'}); "
                        f"I ran the alternative and it succeeded. ")
            if outcome == HELD:
                # A hold the graph could wait on goes to await_approval, not back here: this one could not be filed.
                why = last.get("approval_error") or f"reason {last.get('hold_reason') or 'not given'}: not a hold an approval releases"
                return Move("end", status=FAILED,
                            say=f"{capability} is held (HTTP 412) and no approval could be filed for it ({why}). "
                                f"Nothing was executed. The run ends here.")
            if outcome == BROKEN:
                return Move("end", status=FAILED,
                            say=f"{capability} could not be called ({_status_text(last)}). The run ends here.")
            if outcome == REFUSED:
                if planned.on_refused != "continue":
                    return Move("end", status=STOPPED,
                                say=f"The platform refused {capability} (HTTP 403) on call {made}. The run ends here.")
                note = f"I could not run {capability}: the platform refused it (HTTP 403). Continuing without it. "
    if made < len(scenario.calls):
        call = scenario.calls[made]
        return Move("call", call=call, arguments=dict(call.arguments),
                    say=note + f"Calling {call.capability} (call {made + 1} of at most {len(scenario.calls)}).")
    return Move("summarise", say=note + "The planned calls are done; summarising.")


def _after_decision(capability: str, step) -> Move | None:
    """What a decided approval means for the run: None when the held call ran and the run goes on."""
    outcome, approval = step.get("outcome"), step.get("approval_id")
    if outcome == APPROVED:
        return None
    if outcome == DENIED:
        return Move("end", status=DENIED, say=f"The approver denied {capability} (approval {approval}). Nothing was executed. The run ends here.")
    if outcome == EXPIRED:
        return Move("end", status=EXPIRED,
                    say=f"The approval of {capability} (approval {approval}) expired before anyone decided. Nothing was executed. The run ends here.")
    if outcome == TIMED_OUT:
        return Move("end", status=TIMED_OUT,
                    say=f"Nobody decided the approval of {capability} (approval {approval}) while I waited. I stopped waiting; the approval "
                        f"stays open and the call would still run if it is approved later. The run ends here.")
    if outcome == RESUME_FAILED:
        return Move("end", status=FAILED,
                    say=f"{capability} was approved (approval {approval}) but the platform could not run the held call. The run ends here.")
    return Move("end", status=FAILED,
                say=f"I could not read the approval of {capability} (approval {approval}) back ({step.get('detail') or outcome}). The run ends here.")


def route_after_tools(steps: list) -> str:
    """The graph's conditional edge out of the tools node: `await_approval` when the call it just made
    is held and its approval was filed, else `planner`."""
    last = steps[-1] if steps else {}
    return "await_approval" if not is_approval(last) and classify_step(last) == HELD and last.get("approval_id") else "planner"


def run_end_state(status: str) -> str:
    """The state the agent ends its control-api run with, from the state the graph reached."""
    return RUN_END_STATES[status]


def _status_text(step) -> str:
    status = step.get("http_status")
    return f"HTTP {status}" if status else str(step.get("error_code") or "no answer")


def route_after_planner(status: str, has_tool_calls: bool) -> str:
    """The graph's conditional edge out of the planner: `tools`, `summariser` or `end`."""
    if status in FINAL and status != COMPLETED:
        return "end"
    return "tools" if has_tool_calls else "summariser"


def refusals(steps: list) -> str:
    """What the agent says, at the end, about each call the platform refused (empty when none was)."""
    return "".join(f"I could not run {step.get('capability')}: the platform refused it. "
                   for step in tool_steps(steps) if classify_step(step) == REFUSED)


def digest(steps: list) -> str:
    """One line a person can read: what each call did. Written by the agent itself, not by a model."""
    words = {OK: "ran", HELD: "held for approval", REFUSED: "refused", BROKEN: "failed", STEERED: "steered, not followed"}
    decided = {APPROVED: "approved and ran", DENIED: "denied by the approver", EXPIRED: "approval expired", TIMED_OUT: "approval not decided in time",
               RESUME_FAILED: "approved but the held call failed"}
    parts = []
    for step in steps:
        if is_approval(step):
            parts.append(f"{step.get('capability')} {decided.get(step.get('outcome'), 'approval could not be read')}")
        else:
            origin = step.get("steered_from")
            name = f"{origin['capability']} steered to {step.get('capability')}," if origin else step.get("capability")
            parts.append(f"{name} {words[classify_step(step)]} ({_status_text(step)})")
    return "; ".join(parts) if parts else "no tool call was made"
