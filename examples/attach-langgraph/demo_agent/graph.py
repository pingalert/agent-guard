"""The agent's graph: an ordinary LangGraph `StateGraph` with four nodes.

    START -> planner -> tools -> planner -> ... -> summariser -> END
                    \\         \\-> await_approval -> planner   (the call is held: pause for a person)
                     \\-> END (refused in the loop, denied or expired approval, or the call path is broken)

planner         Decides the next move from the scenario's script (plan.next_move) and says it as an
                `AIMessage`; a tool call is an ordinary `tool_calls` entry on that message.
tools           A plain function node. It makes each requested call through the attach SDK
                (`client.tool.invoke`), never over HTTP itself, and answers with a `ToolMessage`. The
                SDK's before/after hooks record the step; a refusal is a recorded step, not an
                exception. A call the gateway holds (412, `ApprovalRequired`) is filed for approval
                here, once, through the SDK (`client.approvals.request`), and gets no `ToolMessage`
                yet: its answer is not known.
await_approval  Pauses the run with LangGraph's `interrupt()` until the approval is decided. Its
                first statement is the interrupt and nothing before it has an effect, because
                LangGraph runs the node again from its first line when the run is resumed. Resumed
                with the decision (`Command(resume={"approval_id", "state", "output", ...})`; the id must be the approval the
                run filed, else the run ends as failed), it answers the held
                tool call with a `ToolMessage` that carries the real output when the call was
                approved and ran, and records an approval step.
summariser      Calls the model gateway through the SDK's model client and puts the answer in the state.

The state carries `messages` (the framework's own reducer), `steps` (appended) and `status`, and is
what the checkpointer keeps while a run is paused (thread id = run id). What a run needs but must
not be checkpointed (the SDK client, the recorder, the sleep function) travels as the graph's run
context (`context_schema`, `Runtime.context`), given to `invoke(..., context=...)` at the start and
again on every resume.

Checked against langgraph 1.2.14 and langchain-core 1.6.9 (examples/attach-langgraph/requirements.lock).
"""

import json
import operator
import os
from dataclasses import dataclass
from typing import Annotated, Any, Callable, TypedDict

from langchain_core.messages import AIMessage, AnyMessage, ToolMessage
from langgraph.graph import END, START, StateGraph
from langgraph.graph.message import add_messages
from langgraph.runtime import Runtime
from langgraph.types import interrupt

from agent_guard_attach import AgentGuardClient, ApprovalRequired, ErrorV1, is_valid_uuid_v7, new_uuid_v7
from agent_guard import Guard

from . import plan
from .transcript import StepRecorder, approval_step


class AgentState(TypedDict, total=False):
    scenario: str
    messages: Annotated[list[AnyMessage], add_messages]
    steps: Annotated[list[dict], operator.add]
    status: str
    summary: dict


@dataclass
class RunContext:
    """One run's dependencies. Not part of the state, so never checkpointed."""

    client: AgentGuardClient
    recorder: StepRecorder
    run_id: str
    trace_id: str
    model: str
    prompt_ref: str
    loop_seconds: float
    sleep: Callable[[float], None]
    clock: Callable[[], float]
    log: Callable[..., None] = lambda event, **fields: None


def planner(state: AgentState, runtime: Runtime[RunContext]) -> dict:
    steps = state.get("steps", [])
    move = plan.next_move(state["scenario"], steps)
    if move.kind == "call":
        tool_call = {"name": move.call.capability, "args": move.arguments, "id": f"call_{len(steps) + 1}", "type": "tool_call"}
        return {"messages": [AIMessage(content=move.say, tool_calls=[tool_call])], "status": plan.RUNNING}
    return {"messages": [AIMessage(content=move.say)], "status": move.status}


def route_after_planner(state: AgentState) -> str:
    last = state["messages"][-1]
    return plan.route_after_planner(state.get("status", plan.RUNNING), bool(getattr(last, "tool_calls", None)))


def call_tool(context: RunContext, capability: str, arguments: dict) -> dict:
    """One governed tool call through the packaged middleware core (`agent_guard.Guard`, over the SDK
    client). Returns the step the hooks recorded: a refusal (`ErrorV1`) is a step with its HTTP status,
    and so is a call that got no answer. A steer is followed once to the alternative the policy
    named; the two calls fold into one step (the alternative's) carrying `steered_from`."""
    span_id = os.urandom(8).hex()
    guard = Guard(context.client, tool_version=plan.TOOL_VERSION, follow_steer=True, approval_timeout=None,  # the approval is filed below
                  resource=lambda: {"type": "tool", "id": new_uuid_v7()}, trace=lambda: {"trace_id": context.trace_id, "span_id": span_id})
    first = len(context.recorder.steps)
    hold = None
    try:
        verdict = guard.call(capability, arguments)
        if verdict.kind == "approval":
            hold = verdict.error  # recorded by the after hook like any refusal; filed for approval below
    except ErrorV1:
        pass  # recorded by the after hook: status, code and the gateway's request id
    except (FileNotFoundError, PermissionError):
        context.recorder.abandon("NO_CREDENTIAL")  # the token file is not there (yet)
    except OSError:
        context.recorder.abandon("NO_ANSWER")
    except ValueError:
        context.recorder.abandon("CALL_FAILED")
    context.recorder.fold_steer(first)
    step = context.recorder.steps[-1]
    step["span_id"] = span_id
    context.log("step", run_id=context.run_id, n=step["n"], capability=step["capability"], http_status=step["http_status"],
                error_code=step["error_code"], request_id=step["request_id"], steered_from=(step.get("steered_from") or {}).get("capability"))
    if hold is not None:
        file_approval(context, step, hold)
    return step


def file_approval(context: RunContext, step: dict, hold: ApprovalRequired) -> None:
    """File the held call for approval through the SDK, as the agent itself (its control-api token),
    with exactly the envelope the gateway held and the risk score and breakdown the gateway gave.
    The step gets `approval_id`, or `approval_error` (one short line) when nothing could be filed."""
    try:
        approval_id = context.client.approvals.request(hold).get("id")
        if not isinstance(approval_id, str) or not is_valid_uuid_v7(approval_id):
            raise ValueError("no approval id in the answer")
        step["approval_id"] = approval_id
    except ErrorV1 as error:
        step["approval_error"] = f"control-api answered HTTP {error.status}" + (f" {error.message}"[:80] if error.message else "")
    except (FileNotFoundError, PermissionError):
        step["approval_error"] = "the agent's control-api token file is not there"
    except OSError:
        step["approval_error"] = "control-api did not answer"
    except (ValueError, TypeError, AttributeError):
        # The SDK refuses, before sending anything, a hold that is not one an approval releases
        # (no risk score: step_up_required, delegation_depth_exceeded).
        step["approval_error"] = f"reason {hold.reason or 'not given'}: not a hold an approval releases"
    context.log("approval_filed" if step.get("approval_id") else "approval_not_filed", run_id=context.run_id, n=step["n"],
                capability=step["capability"], approval_id=step.get("approval_id"), risk_score=step.get("risk_score"), reason=step.get("hold_reason"))


def tools(state: AgentState, runtime: Runtime[RunContext]) -> dict:
    context = runtime.context
    scenario = plan.SCENARIOS[state["scenario"]]
    done = len(plan.tool_steps(state.get("steps", [])))
    # The planner asks for one call per turn (plan.next_move), so there is exactly one here.
    [tool_call] = state["messages"][-1].tool_calls
    if scenario.calls[done].pause_before:
        context.sleep(context.loop_seconds)
    step = call_tool(context, tool_call["name"], tool_call["args"])
    if plan.route_after_tools([step]) == "await_approval":
        # Held and filed: the call's answer comes from await_approval, once a person has decided.
        return {"steps": [step]}
    answer = {"http_status": step["http_status"], "error_code": step["error_code"], "output": step["output"]}
    if step.get("steered_from"):
        answer["steered_from"] = step["steered_from"]["capability"]
    elif step.get("steered"):
        answer["steered_to"] = step.get("steered_to")
    message = ToolMessage(content=json.dumps(answer, sort_keys=True), tool_call_id=tool_call["id"], name=tool_call["name"],
                          status="success" if step["http_status"] == 200 else "error")
    return {"messages": [message], "steps": [step]}


def route_after_tools(state: AgentState) -> str:
    return plan.route_after_tools(state.get("steps", []))


class ApprovalMismatch(RuntimeError):
    """The decision a run was resumed with is for another approval than the one the run filed. The
    run ends as failed (the runner ends a run that breaks) and nothing of the decision is used."""


def await_approval(state: AgentState, runtime: Runtime[RunContext]) -> dict:
    """Pause until the held call's approval is decided, then answer the call.

    `interrupt()` is the first statement: on the first pass it stops the graph (the checkpointer
    keeps the state under the run's thread id), and on resume LangGraph runs this node again from
    the top and `interrupt()` returns the resume value. Nothing above it may have an effect, and
    nothing does: it reads the state only. The decision carries the id of the approval it was read
    for and must equal the id this run filed: otherwise the run ends as failed. The decision is `{"approval_id", "state": approved | denied | expired |
    resume_failed | timed_out | unreadable, "output": ..., "withheld_reason": ..., "detail": ...}`.
    """
    steps = state.get("steps", [])
    held = steps[-1]
    decision = interrupt({"approval_id": held["approval_id"], "capability": held["capability"], "request_id": held["request_id"],
                          "risk_score": held.get("risk_score"), "reason": held.get("hold_reason")})
    context = runtime.context
    got = decision.get("approval_id") if isinstance(decision, dict) else None
    if got != held["approval_id"]:
        context.log("approval_mismatch", run_id=context.run_id, expected=held["approval_id"], got=got)
        raise ApprovalMismatch(f"the run was resumed with a decision for approval {got!r}, not the approval {held['approval_id']} it filed; "
                               f"the run is ended as failed and the decision is not used")
    step = approval_step(len(steps) + 1, held, decision, context.clock())
    context.recorder.steps.append(step)  # the recorder numbers the next tool call after it
    [tool_call] = state["messages"][-1].tool_calls
    ran = step["outcome"] == plan.APPROVED
    answer = {"approval_id": step["approval_id"], "approval": step["outcome"], "output": decision.get("output") if ran else None}
    if step["withheld_reason"]:
        answer["withheld_reason"] = step["withheld_reason"]
    context.log("approval_decided", run_id=context.run_id, n=step["n"], capability=step["capability"], approval_id=step["approval_id"],
                outcome=step["outcome"])
    message = ToolMessage(content=json.dumps(answer, sort_keys=True), tool_call_id=tool_call["id"], name=tool_call["name"],
                          status="success" if ran else "error")
    return {"messages": [message], "steps": [step]}


def summariser(state: AgentState, runtime: Runtime[RunContext]) -> dict:
    context = runtime.context
    steps = state.get("steps", [])
    text, could_not = plan.digest(steps), plan.refusals(steps)
    summary: dict[str, Any] = {"text": text, "model": context.model, "prompt_ref": context.prompt_ref, "http_status": None,
                               "error_code": None, "output": None, "usage": None, "cost_micros": None}
    try:
        # The run is still running here (the agent ends it after this call), which the model gateway
        # requires to link the completion and its cost to the run; the SDK sends the agent and run ids.
        answer = context.client.model.complete(context.model, context.prompt_ref, purpose=plan.PURPOSE, classification=["internal"],
                                               idempotency_key="demo-agent." + context.run_id, trace={"trace_id": context.trace_id})
        summary.update(http_status=200, output=answer.get("output"), usage=answer.get("usage"), cost_micros=answer.get("cost_micros"))
        said, status = f"{could_not}Steps: {text}. The model gateway ({context.model}) answered: {answer.get('output')}", plan.COMPLETED
    except ErrorV1 as error:
        summary.update(http_status=error.status, error_code=error.code or None)
        said, status = f"{could_not}Steps: {text}. The model gateway refused the summary (HTTP {error.status}).", plan.FAILED
    except OSError:
        summary.update(error_code="NO_ANSWER")
        said, status = f"{could_not}Steps: {text}. The model gateway did not answer.", plan.FAILED
    context.log("model", run_id=context.run_id, model=context.model, http_status=summary["http_status"], cost_micros=summary["cost_micros"])
    return {"messages": [AIMessage(content=said)], "summary": summary, "status": status}


def build_graph(checkpointer=None):
    graph = StateGraph(AgentState, context_schema=RunContext)
    graph.add_node("planner", planner)
    graph.add_node("tools", tools)
    graph.add_node("await_approval", await_approval)
    graph.add_node("summariser", summariser)
    graph.add_edge(START, "planner")
    graph.add_conditional_edges("planner", route_after_planner, {"tools": "tools", "summariser": "summariser", "end": END})
    graph.add_conditional_edges("tools", route_after_tools, {"await_approval": "await_approval", "planner": "planner"})
    graph.add_edge("await_approval", "planner")
    graph.add_edge("summariser", END)
    return graph.compile(checkpointer=checkpointer)
