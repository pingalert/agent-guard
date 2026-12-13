"""Attach SDK clients: wrap the Tool Gateway
(POST /v1/tool-gateway/invoke) and Model Gateway
(POST /api/v1/model-gateway/completions) base URLs, inject ActionEnvelopeV1,
and emit the required OTel attributes before every call.

Standard library only: transport defaults to `urllib.request`. A caller may
pass any `transport` callable of shape `(method, url, headers, body) ->
(status, headers, body)` -- this is how sdks/python/tests/test_recorded_server.py
substitutes an in-process httprr replay transport that never touches the
network, and how a LangGraph node (examples/attach-langgraph/main.py) can
attach the SDK without either package importing the other.
"""

from __future__ import annotations

import copy
import inspect
import json
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field, replace as _replace_fields
from pathlib import Path
from typing import Any, Callable, Sequence

from .envelope import AttachContext, Principal, Risk, build_envelope, is_valid_uuid_v7, new_uuid_v7, require_uuid_v7
from .otel import emit

# The body is None for a GET (the approvals client's reads); every POST sends bytes.
Transport = Callable[[str, str, dict, "bytes | None"], tuple[int, dict, bytes]]


class ErrorV1(Exception):
    """Mirrors the P0 ErrorV1 contract (api/openapi/platform-v1.yaml)."""

    def __init__(self, status: int, code: str, message: str, request_id: str = "", details: list | None = None,
                 reason: str | None = None):
        self.status = status
        # The gateway sends no deny reason (it is only in the audit row), so
        # this is None for every error but a 412 (ApprovalRequired, which
        # reads it from `details`); callers must not parse `message` for one.
        self.reason = reason
        self.code = code
        self.message = message
        self.request_id = request_id
        self.details = details or []
        super().__init__(f"{code}: {message} (status={status}, request_id={request_id})")

    # the two optional fields the tool gateway adds to an error body. Both are None
    # for a body without them (an older gateway), for a value outside the closed set and for a
    # decision_id that is not a UUIDv7; the SDK never keeps server text it did not validate.
    decision_id: str | None = None
    reason_class: str | None = None

    @property
    def remediation(self) -> str:
        """A fixed hint for the caller (and the model) on what to do next, chosen by `reason_class`
        from `REMEDIATION`; the generic hint when there is none. It never carries server text."""
        return REMEDIATION.get(self.reason_class or "", GENERIC_REMEDIATION)


# The reason classes the gateway names on an error (api/openapi/platform-v1.yaml ErrorV1.reason_class).
REASON_CLASSES = ("policy_denied", "kill_engaged", "quota", "identity", "environment", "approval_required",
                  "steered", "dependency", "tenant_suspended")

# What to do next, per class. Fixed texts: the gateway's own words never reach a hint. The TypeScript SDK
# (sdks/typescript/src/client.ts) holds the same texts; a test in each pins them.
REMEDIATION = {
    "policy_denied": "Policy refused this call. Do not retry it or try to reach the same result another way; "
                     "tell the user, and ask an operator to review the decision if it looks wrong.",
    "kill_engaged": "A kill switch is engaged for this agent, tool or tenant. Stop calling this tool and tell "
                    "the user; an operator must lift the kill.",
    "quota": "A rate or budget limit was reached. Wait before retrying (honour Retry-After when it is given) "
             "and lower the call rate.",
    "identity": "The caller's identity was not accepted for this call. Re-authenticate as the agent itself; "
                "do not retry as another principal.",
    "environment": "This tool is not granted in this environment. Do not retry it here; tell the user, "
                   "and an operator can grant it if it is needed.",
    "approval_required": "A person's approval is needed before this call can run. File it for approval and "
                         "wait; do not repeat the call.",
    "steered": "Policy redirected this call to an approved alternative tool. Call the alternative instead; "
               "the original tool did not run.",
    "dependency": "A service the gateway depends on is unavailable. Retry later with backoff; if it persists, "
                  "tell an operator.",
    "tenant_suspended": "This tenant is suspended. Stop calling tools and contact the tenant's administrator.",
}
GENERIC_REMEDIATION = ("The gateway refused this call. Do not repeat it unchanged; give the request_id and the "
                       "decision_id (when there is one) to an operator.")
assert set(REMEDIATION) == set(REASON_CLASSES)


_RISK_SCORE_RE = re.compile(r"[0-9]{1,3}")
MAX_RISK_FACTORS = 16


def _detail_map(details) -> dict:
    """A 412's `details` (`key=value` strings) as a dict, each entry split on
    the first `=`; the first entry of a key wins and anything else is
    skipped."""
    found = {}
    for entry in details if isinstance(details, list) else []:
        if isinstance(entry, str) and "=" in entry:
            key, _, value = entry.partition("=")
            found.setdefault(key, value)
    return found


_HEX_RE = re.compile(r"(?:[0-9a-f]{2})+")


def _steer_value(found: dict, key: str):
    """A steer detail: the plain `key=` value, else the `<key>_hex=` form
    the gateway uses when the plain value holds a word the ErrorV1 checks
    reject (lowercase hex of UTF-8); None when neither decodes."""
    if key in found:
        return found[key]
    encoded = found.get(key + "_hex")
    if encoded is None or not _HEX_RE.fullmatch(encoded):
        return None
    try:
        return bytes.fromhex(encoded).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None


def _hold_details(details) -> tuple:
    """(reason, risk_score, risk_breakdown) from a 412's `details`: a list of
    `key=value` strings split on the first `=` (reason, risk_score,
    risk_breakdown). An absent or malformed entry is None; nothing raises."""
    found = _detail_map(details)
    reason = found.get("reason") or None
    score = None
    if _RISK_SCORE_RE.fullmatch(found.get("risk_score", "")) and int(found["risk_score"]) <= 100:
        score = int(found["risk_score"])
    breakdown = None
    try:
        parsed = json.loads(found["risk_breakdown"])
        if isinstance(parsed, list) and len(parsed) <= MAX_RISK_FACTORS and all(
                isinstance(line, dict) and set(line) == {"factor", "points"} and isinstance(line["factor"], str)
                and isinstance(line["points"], int) and not isinstance(line["points"], bool) for line in parsed):
            breakdown = parsed
    except (KeyError, ValueError, TypeError):
        pass
    return reason, score, breakdown


class ApprovalRequired(ErrorV1):
    """412 FAILED_PRECONDITION: the call is held. The gateway says why in
    `details`, and this error carries it parsed:

    `.reason`          `hitl_required`, `step_up_required` or
                       `delegation_depth_exceeded` (None when the gateway sent
                       no details)
    `.risk_score`      0..100, for `hitl_required` only
    `.risk_breakdown`  a list of `{"factor", "points"}`, for `hitl_required` only
    `.invocation`      what `ToolGatewayClient.invoke` sent (`{"envelope",
                       "tool_version", "arguments"}`), so the held call can be
                       filed for approval with `client.approvals.request(error)`;
                       None for a dry run and for an error not raised by `invoke`
    """

    def __init__(self, status: int, code: str, message: str, request_id: str = "", details: list | None = None,
                 reason: str | None = None):
        super().__init__(status, code, message, request_id, details, reason)
        parsed_reason, self.risk_score, self.risk_breakdown = _hold_details(self.details)
        self.reason = reason or parsed_reason
        self.invocation: dict | None = None


class Steered(ErrorV1):
    """412 FAILED_PRECONDITION with a `reason=steer` detail: the gateway's
    policy steered the call to an approved alternative tool, and the original
    tool was NOT invoked. The gateway names the alternative in `details`
    (`key=value` strings, split on the first `=`, like every 412):
    `reason=steer`, `tool=<capability>`, `steer_reason=<text>` (absent when the
    policy gave none) and `args_json=<JSON object>` (absent when it named
    none). A tool or args JSON holding a word the ErrorV1 checks reject (a
    registered tool such as auth.token_refresh, an argument max_tokens) comes
    as `tool_hex=` / `args_json_hex=` (lowercase hex of the same text)
    instead and is decoded here. This error carries them parsed:

    `.tool`       the alternative tool (a capability name); None if the
                  gateway sent none
    `.reason`     the policy's explanation ('' when it gave none)
    `.arguments`  replacement arguments for the alternative (a dict), or None
                  when the policy named none (or `args_json` is not a JSON
                  object) and the caller chooses them. Not `.args`: that is
                  the exception's own tuple.
    `.details`    the raw list

    The alternative is advice, not permission: invoke it through the gateway
    like any other call, where it is decided afresh. A steer to a tool the
    caller is not entitled to never reaches the caller; it is a 403."""

    def __init__(self, status: int, code: str, message: str, request_id: str = "", details: list | None = None,
                 reason: str | None = None):
        super().__init__(status, code, message, request_id, details if isinstance(details, list) else None, None)
        found = _detail_map(self.details)
        tool = _steer_value(found, "tool")
        self.tool: str | None = tool or None
        self.reason = reason if reason is not None else found.get("steer_reason", "")
        arguments = None
        try:
            parsed = json.loads(_steer_value(found, "args_json"))
            arguments = parsed if isinstance(parsed, dict) else None
        except (KeyError, ValueError, TypeError):
            pass
        self.arguments: dict | None = arguments


class PermissionDenied(ErrorV1):
    """403 PERMISSION_DENIED. A gateway that names a `reason_class` raises the matching subclass below
    (a PermissionDenied still); without one, or with a class this SDK does not know, it is this class."""


class PolicyDenied(PermissionDenied):
    """403, `reason_class` policy_denied: the policy refused the call."""


class KillEngaged(PermissionDenied):
    """403, `reason_class` kill_engaged: a kill switch (agent, tool, tenant or upstream) stopped it."""


class IdentityMismatch(PermissionDenied):
    """403, `reason_class` identity: the caller's principal, tenant or workload identity was not accepted."""


class EnvironmentMismatch(PermissionDenied):
    """403, `reason_class` environment: the tool is not allowed in this environment."""


class ApprovalDenied(PermissionDenied):
    """403, `reason_class` approval_required: the call needs an approval it does not hold (a 412 hold is
    `ApprovalRequired`)."""


class TenantSuspended(PermissionDenied):
    """403, `reason_class` tenant_suspended."""


class Unauthenticated(ErrorV1):
    """401 UNAUTHENTICATED."""


class Unavailable(ErrorV1):
    """503 UNAVAILABLE."""


class RateLimited(ErrorV1):
    """429 RESOURCE_EXHAUSTED. `.retry_after` is the Retry-After header in
    seconds, or None when it is absent or not a number."""

    retry_after: float | None = None


# The gateway's steer answer: a 412 with this code and a `reason=steer` detail.
STEER_CODE = "ERROR_CODE_V1_FAILED_PRECONDITION"
STEER_REASON = "steer"

_ERRORS_BY_STATUS = {412: ApprovalRequired, 403: PermissionDenied, 401: Unauthenticated, 503: Unavailable, 429: RateLimited}
# A 403's class, by reason_class. Every other status keeps its own class above and gains the fields.
_DENIED_BY_CLASS = {
    "policy_denied": PolicyDenied, "kill_engaged": KillEngaged, "identity": IdentityMismatch,
    "environment": EnvironmentMismatch, "approval_required": ApprovalDenied, "tenant_suspended": TenantSuspended,
}
_ERRORS_BY_CODE = {
    "ERROR_CODE_V1_FAILED_PRECONDITION": ApprovalRequired,
    "ERROR_CODE_V1_PERMISSION_DENIED": PermissionDenied,
    "ERROR_CODE_V1_UNAUTHENTICATED": Unauthenticated,
    "ERROR_CODE_V1_UNAVAILABLE": Unavailable,
    "ERROR_CODE_V1_RESOURCE_EXHAUSTED": RateLimited,
}


class ReplayMismatchError(RuntimeError):
    """Raised only by a test/example replay transport -- never by production
    code -- when a request does not match the next recorded exchange."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect: a 3xx comes back as its own status (and is raised as an ErrorV1 like
    any non-2xx), and no request is sent to the target, so a bearer token or a model header can
    never reach another origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def urllib_transport(method: str, url: str, headers: dict, body: bytes) -> tuple[int, dict, bytes]:
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with _OPENER.open(req) as resp:  # noqa: S310 (loopback/gateway URL only)
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as e:
        with e:
            return e.code, dict(e.headers.items()) if e.headers else {}, e.read()


def _retry_after(headers: dict) -> float | None:
    for k, v in (headers or {}).items():
        if k.lower() == "retry-after":
            try:
                return float(v)
            except (TypeError, ValueError):
                return None
    return None


def _raise_for_error(status: int, body: bytes, headers: dict | None = None) -> None:
    if 200 <= status < 300:
        return
    try:
        doc = json.loads(body)
        if not isinstance(doc, dict):
            raise TypeError
    except (json.JSONDecodeError, TypeError):
        doc = {"message": "unparseable error response"}
    supplied = doc.get("code")
    code = supplied if isinstance(supplied, str) and supplied else ""
    # Status first; the code table only when the body really supplied a code,
    # so a 400/404/500 with an unparseable body stays a plain ErrorV1.
    details = doc.get("details")
    reason_class, decision_id = doc.get("reason_class"), doc.get("decision_id")
    if not (isinstance(reason_class, str) and reason_class in REASON_CLASSES):
        reason_class = None
    if not (isinstance(decision_id, str) and is_valid_uuid_v7(decision_id)):
        decision_id = None
    # A steer is a 412 too: tell it from a hold before the status table does.
    if status == 412 and supplied == STEER_CODE and _detail_map(details).get("reason") == STEER_REASON:
        steer = Steered(status, code, doc.get("message", ""), doc.get("request_id", ""), details)
        steer.decision_id, steer.reason_class = decision_id, reason_class
        raise steer
    cls = _ERRORS_BY_STATUS.get(status) or (_ERRORS_BY_CODE.get(supplied) if code is supplied else None) or ErrorV1
    if cls is PermissionDenied:
        cls = _DENIED_BY_CLASS.get(reason_class, PermissionDenied)
    err = cls(status, code, doc.get("message", ""), doc.get("request_id", ""), details if isinstance(details, list) else None)
    err.reason_class, err.decision_id = reason_class, decision_id
    if cls is RateLimited:
        err.retry_after = _retry_after(headers or {})
    raise err


@dataclass
class _BaseClient:
    base_url: str
    ctx: AttachContext
    transport: Transport
    token: str | None = field(default=None, repr=False)
    token_file: str | None = None
    extra_headers: dict = field(default_factory=dict, repr=False)

    def __post_init__(self):
        if self.token and self.token_file:
            raise ValueError("token and token_file are mutually exclusive")

    def _bearer(self) -> str | None:
        if self.token_file:
            # Read on every call so a rotated token is picked up.
            tok = Path(self.token_file).read_text(encoding="utf-8").strip()
            if not tok:
                raise ValueError("token_file is empty")
            return tok
        return self.token or None

    def _headers(self) -> dict:
        h = {"Accept": "application/json", "Content-Type": "application/json"}
        h.update(self.extra_headers)
        tok = self._bearer()
        if tok:
            h["Authorization"] = f"Bearer {tok}"
        return h

    def _post(self, path: str, payload: dict, headers: dict | None = None) -> dict:
        body = json.dumps(payload).encode("utf-8")
        status, resp_headers, resp_body = self.transport("POST", f"{self.base_url}{path}", {**self._headers(), **(headers or {})}, body)
        _raise_for_error(status, resp_body, resp_headers)
        return json.loads(resp_body)


@dataclass(frozen=True)
class ToolCall:
    """What a hook sees about one tool call (a copy: changing `arguments` or
    `resource` here does not change what is sent)."""

    capability: str
    tool_version: int
    arguments: dict
    resource: dict
    dry_run: bool
    action_id: str
    idempotency_key: str


# what the gateway accepts as declared segments and intent. Kept here, not imported from `agent_guard`, so this
# package stays standalone. Source: internal/exec/toolgw/instruction.go `instructionValid` (at most 16 segments, the
# five origins, `intent.tool` pattern) and policy.MaxSteerToolBytes = 128 (internal/shared/policy/steer.go).
_MAX_SEGMENTS = 16
_SEGMENT_ORIGINS = frozenset({"user", "system", "tool_output", "web", "file"})
_INTENT_TOOL_RE = re.compile(r"[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+")
_INTENT_TOOL_MAX_BYTES = 128


def _check_segments(segments, intent) -> list[dict]:
    """Validate declared segments (and the intent that goes with them) before anything is built or sent. The errors
    name the field and the index, never the text: a segment is the agent's conversation history."""
    if not isinstance(segments, (list, tuple)):
        raise ValueError("segments must be a list")
    if len(segments) > _MAX_SEGMENTS:
        raise ValueError(f"segments must hold at most {_MAX_SEGMENTS} entries")
    for i, seg in enumerate(segments):
        if not isinstance(seg, dict) or set(seg) != {"origin", "text"}:
            raise ValueError(f"segments[{i}] must be a mapping with exactly origin and text")
        if not isinstance(seg["origin"], str) or seg["origin"] not in _SEGMENT_ORIGINS:
            raise ValueError(f"segments[{i}].origin must be one of {', '.join(sorted(_SEGMENT_ORIGINS))}")
        if not isinstance(seg["text"], str):
            raise ValueError(f"segments[{i}].text must be a string")
    if intent is not None:
        if not isinstance(intent, dict) or set(intent) != {"tool", "arguments"}:
            raise ValueError("intent must be a mapping with exactly tool and arguments")
        tool = intent["tool"]
        if not isinstance(tool, str) or not _INTENT_TOOL_RE.fullmatch(tool) or len(tool.encode("utf-8")) > _INTENT_TOOL_MAX_BYTES:
            raise ValueError(f"intent.tool must be a dotted tool name of at most {_INTENT_TOOL_MAX_BYTES} bytes")
        if not isinstance(intent["arguments"], dict):
            raise ValueError("intent.arguments must be a mapping")
    return [{"origin": seg["origin"], "text": seg["text"]} for seg in segments]


BeforeToolHook = Callable[[ToolCall], None]
AfterToolHook = Callable[[ToolCall, "dict | ErrorV1"], None]


class ToolGatewayClient(_BaseClient):
    """Wraps the Tool Gateway base URL.

    Hooks (plain functions only: an `async def` hook raises TypeError at
    construction because this client is synchronous and would never await it):
    `on_before_tool(call)` runs after the envelope is validated and before
    anything is sent; raising vetoes the call. `on_after_tool(call, outcome)`
    gets the response dict or the raised ErrorV1. If `on_after_tool` raises
    while an ErrorV1 is being handled, the hook's exception propagates and the
    original ErrorV1 is kept as its `__cause__`. It is not called for
    transport failures or vetoed calls.
    """

    INVOKE_PATH = "/v1/tool-gateway/invoke"

    def __init__(self, base_url: str, ctx: AttachContext, transport: Transport, token: str | None = None,
                 token_file: str | None = None, extra_headers: dict | None = None, *,
                 on_before_tool: BeforeToolHook | None = None, on_after_tool: AfterToolHook | None = None):
        for name, hook in (("on_before_tool", on_before_tool), ("on_after_tool", on_after_tool)):
            if hook is not None and inspect.iscoroutinefunction(hook):
                raise TypeError(f"{name} must be a plain function: this client is synchronous and would never await it")
        super().__init__(base_url, ctx, transport, token, token_file, dict(extra_headers or {}))
        self.on_before_tool = on_before_tool
        self.on_after_tool = on_after_tool

    def invoke(
        self,
        capability: str,
        tool_version: int,
        arguments: dict,
        *,
        resource: dict,
        dry_run: bool = False,
        action_id: str | None = None,
        idempotency_key: str | None = None,
        risk: Risk | None = None,
        occurred_at: str | None = None,
        trace: dict | None = None,
        span=None,
        delegation_chain: Sequence[Principal] | None = None,
        segments: Sequence[dict] | None = None,
        intent: dict | None = None,
    ) -> dict:
        # `delegation_chain` None uses ctx.delegation_chain; an explicit empty
        # sequence sends no chain.
        # `segments` are `{"origin", "text"}` pieces of the agent's own history and `intent` is the call
        # `{"tool", "arguments"}`; both go in the posted body (after dry_run) only when there are segments, and an
        # intent alone is ignored. A held call's `err.invocation` and the `ToolCall` hooks see carry neither.
        declared = _check_segments(segments, intent) if segments else []  # before the envelope and any hook
        # Fail closed before any network call: build (and validate) the
        # envelope, then require every OTel attribute to be present.
        envelope = build_envelope(
            self.ctx, capability, resource,
            action_id=action_id, idempotency_key=idempotency_key, risk=risk,
            occurred_at=occurred_at, trace=trace, delegation_chain=delegation_chain,
        )
        emit(span, self.ctx, capability)
        call = ToolCall(
            capability, tool_version, copy.deepcopy(arguments), copy.deepcopy(resource), bool(dry_run),
            envelope["action_id"], envelope["idempotency_key"],
        )
        if self.on_before_tool is not None:
            self.on_before_tool(call)  # may raise to veto: nothing is sent
        try:
            posted = {
                "envelope": envelope,
                "tool_version": tool_version,
                "arguments": arguments,
                "dry_run": dry_run,
            }
            if declared:
                posted["segments"] = declared
            if declared and intent is not None:
                posted["intent"] = {"tool": intent["tool"], "arguments": intent["arguments"]}
            out = self._post(self.INVOKE_PATH, posted)
        except ErrorV1 as err:
            if isinstance(err, ApprovalRequired) and not dry_run:
                # What was sent, so the hold can be filed for approval as it is.
                err.invocation = {"envelope": envelope, "tool_version": tool_version, "arguments": copy.deepcopy(arguments)}
            if self.on_after_tool is not None:
                try:
                    self.on_after_tool(call, err)
                except Exception as hook_err:
                    if hook_err is err:
                        raise  # the hook rethrew the gateway error itself
                    # The hook's exception propagates, but the gateway error
                    # stays reachable as __cause__ (and in __context__).
                    raise hook_err from err
            raise
        if self.on_after_tool is not None:
            self.on_after_tool(call, out)
        return out


class ModelGatewayClient(_BaseClient):
    """Wraps the Model Gateway base URL."""

    COMPLETIONS_PATH = "/api/v1/model-gateway/completions"
    CAPABILITY = "model.completions"

    def complete(
        self,
        model: str,
        prompt_ref: str,
        *,
        purpose: str | None = None,
        classification: list | None = None,
        idempotency_key: str | None = None,
        span=None,
        trace: dict | None = None,
    ) -> dict:
        """`trace` is optional and has the shape `invoke` takes
        (`{"trace_id": 32 lowercase hex, ...}`); only its trace id is sent.

        Defaults the gateway accepts: `classification` is the context's,
        lower-cased (the gateway takes lower-case tokens; the envelope's are
        upper-case), and `idempotency_key` is a new UUIDv7 per call (the
        gateway takes `[A-Za-z0-9._:-]{1,128}`, so a prompt ref with a `/` is
        not a key). The gateway does not deduplicate on the key: a retry with
        the same key is a second completion.

        The call is attributed to the attach context's agent and run
        (`agent_id`, `agent_run_id`), so the model gateway links its audit row
        and its cost to the run. Each id is sent only when it is a canonical
        UUIDv7: the gateway refuses any other value, and a context that names
        its agent or run some other way keeps working unattributed. The
        gateway answers 404, and completes nothing, unless the run is
        `running` and the caller is the run's agent or holds `agent.manage`."""
        emit(span, self.ctx, self.CAPABILITY)
        payload = {
            "purpose": purpose or self.ctx.purpose,
            "classification": classification if classification is not None else [str(c).lower() for c in self.ctx.classification],
            "model": model,
            "prompt_ref": prompt_ref,
            "idempotency_key": idempotency_key or new_uuid_v7(),
        }
        if is_valid_uuid_v7(self.ctx.agent_id):
            payload["agent_id"] = self.ctx.agent_id
        if is_valid_uuid_v7(self.ctx.agent_run_id):
            payload["agent_run_id"] = self.ctx.agent_run_id
        if trace is not None:
            trace_id = trace.get("trace_id", "")
            if not isinstance(trace_id, str) or not re.fullmatch(r"[0-9a-f]{32}", trace_id) or not trace_id.strip("0"):
                raise ValueError("trace.trace_id must be 32 lowercase hex characters and not all zero")
            payload["trace_id"] = trace_id
        return self._post(self.COMPLETIONS_PATH, payload)


APPROVED, DENIED, EXPIRED, RESUME_FAILED, TIMED_OUT = "approved", "denied", "expired", "resume_failed", "timed_out"
_IDEMPOTENCY_KEY_RE = re.compile(r"[a-zA-Z0-9._:/-]{1,256}")


@dataclass(frozen=True)
class ApprovalOutcome:
    """What `ApprovalsClient.wait` returns.

    `state`            `approved` (decided and the held call was resumed),
                       `denied`, `expired`, `resume_failed` (approved, but the
                       resumed call did not succeed) or `timed_out` (still
                       undecided, or approved and not yet resumed, when the
                       wait ended)
    `approval`         the last approval document read
    `output`           the resumed call's output (`approved` only; None when it
                       is withheld)
    `withheld_reason`  why an approved call has no output here (`too_large`,
                       `invalid_response`, `result_unavailable`, ...)
    `result`           the `approval-result.v1` document, when one was read
    """

    state: str
    approval: dict | None = None
    output: Any = None
    withheld_reason: str | None = None
    result: dict | None = None


class ApprovalsClient(_BaseClient):
    """The approval of a held tool call, at control-api, as the agent itself.

    The bearer is the agent's token for audience `control-api`: a different
    token from the Tool Gateway's (a token has one audience, and each service
    refuses the other's). It is the request's only identity: control-api
    answers 401 to a bearer sent with a cookie or an identity header, so this
    client sends no extra header.

        try:
            client.tool.invoke("billing.lookup", 1, arguments, resource=resource)
        except ApprovalRequired as hold:
            approval = client.approvals.request(hold)
            outcome = client.approvals.wait(approval["id"], timeout=600)
            if outcome.state == "approved":
                use(outcome.output)   # the held call ran once, on approval
    """

    APPROVALS_PATH = "/v1/approvals"

    def __init__(self, base_url: str, ctx: AttachContext, transport: Transport, token: str | None = None,
                 token_file: str | None = None, *, sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic):
        super().__init__(base_url, ctx, transport, token, token_file, {})
        self.sleep, self.clock = sleep, clock

    def _headers(self) -> dict:
        if not self.base_url:
            raise ValueError("approvals need the control-api base URL (control_base_url)")
        headers = super()._headers()
        if "Authorization" not in headers:
            raise ValueError("approvals need the agent's control-api token (control_token or control_token_file)")
        return headers

    def _get(self, path: str) -> dict:
        headers = self._headers()
        del headers["Content-Type"]
        status, resp_headers, resp_body = self.transport("GET", f"{self.base_url}{path}", headers, None)
        _raise_for_error(status, resp_body, resp_headers)
        return json.loads(resp_body)

    def request(self, error: ApprovalRequired, invocation: dict | None = None, *, idempotency_key: str | None = None) -> dict:
        """File the held call for approval; returns the approval (`id`,
        `state: "pending"`, ...). `invocation` is `{"envelope", "tool_version",
        "arguments"}` exactly as sent to the gateway and defaults to
        `error.invocation`. The risk score and breakdown filed are the ones the
        gateway put in the 412, unchanged: control-api refuses a score lower
        than its own (400 `risk_score_understated`; invoke the tool again for a
        fresh 412). `idempotency_key` defaults to one derived from the
        envelope's action id, so filing the same hold twice returns the same
        approval. Raises ValueError, before anything is sent, for a hold that
        cannot be filed."""
        if not isinstance(error, ApprovalRequired):
            raise ValueError("only an ApprovalRequired error can be filed for approval")
        if error.risk_score is None:
            raise ValueError(f"this hold carries no risk score (reason {error.reason or 'not given'}): "
                             f"only a hitl_required hold can be filed for approval")
        invocation = invocation if invocation is not None else error.invocation
        if not isinstance(invocation, dict) or set(invocation) != {"envelope", "tool_version", "arguments"}:
            raise ValueError("invocation must be exactly {envelope, tool_version, arguments} as sent to the gateway")
        envelope = invocation["envelope"]
        if not isinstance(envelope, dict) or not isinstance(invocation["arguments"], dict) or not isinstance(invocation["tool_version"], int):
            raise ValueError("invocation.envelope and .arguments must be objects and .tool_version a number")
        require_uuid_v7(envelope.get("action_id", ""), "envelope.action_id")
        labels = envelope.get("labels")
        require_uuid_v7(labels.get("agent_run_id", "") if isinstance(labels, dict) else "", "envelope.labels.agent_run_id")
        key = idempotency_key or "approval." + envelope["action_id"]
        if not _IDEMPOTENCY_KEY_RE.fullmatch(key) or key.startswith("hitl-"):
            raise ValueError("idempotency_key must be 1..256 of [a-zA-Z0-9._:/-] and must not start with hitl-")
        return self._post(self.APPROVALS_PATH, {
            "invocation": {"envelope": envelope, "tool_version": invocation["tool_version"], "arguments": invocation["arguments"]},
            "risk_score": error.risk_score,
            "risk_breakdown": error.risk_breakdown if error.risk_breakdown is not None else [],
        }, {"Idempotency-Key": key})

    def get(self, approval_id: str) -> dict:
        """The approval (404 `ErrorV1` unless this agent filed it)."""
        return self._get(f"{self.APPROVALS_PATH}/{require_uuid_v7(approval_id, 'approval_id')}")

    def result(self, approval_id: str) -> dict:
        """The `approval-result.v1` document of the resumed call: `state` is
        `available` (with `output`) or `withheld` (with `withheld_reason`).
        Raises `ErrorV1` 404 until the call was resumed, and 409 with the
        reason as `.message` and as the `details` entry `reason=` when there
        will never be a result (`resume_failed`, `approval_denied`,
        `approval_expired`, `result_unavailable`)."""
        return self._get(f"{self.APPROVALS_PATH}/{require_uuid_v7(approval_id, 'approval_id')}/result")

    def wait(self, approval_id: str, *, timeout: float, poll: float = 2.0) -> ApprovalOutcome:
        """Poll the approval every `poll` seconds until it is decided and, when
        approved, resumed; at most `timeout` seconds (it is always read at
        least once). A 503 while polling is tried again; any other refusal is
        raised."""
        if poll <= 0 or timeout < 0:
            raise ValueError("poll must be positive and timeout not negative")
        deadline = self.clock() + timeout
        approval = None
        while True:
            try:
                approval = self.get(approval_id)
                outcome = self._outcome(approval_id, approval)
                if outcome is not None:
                    return outcome
            except Unavailable:
                pass
            if self.clock() + poll > deadline:
                return ApprovalOutcome(TIMED_OUT, approval)
            self.sleep(poll)

    def _outcome(self, approval_id: str, approval: dict) -> ApprovalOutcome | None:
        state, resume = approval.get("state"), approval.get("resume_state")
        if state in (DENIED, EXPIRED):
            return ApprovalOutcome(state, approval)
        if resume == "failed":
            return ApprovalOutcome(RESUME_FAILED, approval)
        if resume != "resumed":
            return None  # pending, or approved and waiting for the worker
        try:
            result = self.result(approval_id)
        except Unavailable:
            raise
        except ErrorV1 as error:
            if error.status == 404:
                return None  # resumed a moment ago; the result is not readable yet
            if error.status != 409:
                raise
            reason = _hold_details(error.details)[0] or error.message or "result_unavailable"
            never = {"resume_failed": RESUME_FAILED, "approval_denied": DENIED, "approval_expired": EXPIRED}.get(reason)
            return ApprovalOutcome(never, approval) if never else ApprovalOutcome(APPROVED, approval, withheld_reason=reason)
        if result.get("state") == "available":
            return ApprovalOutcome(APPROVED, approval, output=result.get("output"), result=result)
        return ApprovalOutcome(APPROVED, approval, withheld_reason=result.get("withheld_reason") or "withheld", result=result)


# child runs. The run-start route is control-api's POST /v1/agents/{agent}/runs; an agent
# principal starts a run of its own agent only, always attached, with an Idempotency-Key. The environments and
# the purpose pattern are the OpenAPI schema's.
RUN_ENVIRONMENTS = ("local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap")
_RUN_PURPOSE_RE = re.compile(r"[a-z][a-z0-9_.-]{0,63}")
# The only text an unusable answer to a run start carries: the server's body is never kept.
BAD_RUN_ANSWER = "the run answer was not a valid child run"


@dataclass(frozen=True)
class ChildRun:
    """A child run the platform started: its id and lineage, as the platform recorded them.
    `peer_call_id` is None for a child of a run of the same agent."""

    id: str
    parent_run_id: str
    root_run_id: str
    peer_call_id: str | None
    agent_version_id: str
    purpose: str
    environment: str

    def context(self, ctx: AttachContext) -> AttachContext:
        """A copy of `ctx` for the child's own calls: this run and this version, everything else as it was."""
        return _replace_fields(ctx, agent_run_id=self.id, agent_version_id=self.agent_version_id)


def _child_run(status: int, answer, parent: str, peer: str | None, version: str, purpose: str, environment: str) -> ChildRun:
    """The platform's answer, kept only when it is the run that was asked for (see `start_child`)."""
    if not (status == 201 and isinstance(answer, dict)
            and isinstance(answer.get("id"), str) and is_valid_uuid_v7(answer["id"])
            and answer.get("parent_run_id") == parent
            and isinstance(answer.get("root_run_id"), str) and is_valid_uuid_v7(answer["root_run_id"])
            and answer.get("peer_call_id") == peer
            and answer.get("agent_version_id") == version
            and answer.get("purpose") == purpose and answer.get("environment") == environment
            and answer.get("state") == "running"):
        raise ErrorV1(status, "", BAD_RUN_ANSWER)
    return ChildRun(answer["id"], parent, answer["root_run_id"], peer, version, purpose, environment)


class RunsClient(_BaseClient):
    """Child runs, at control-api, as the agent itself.

    The bearer is the agent's token for audience `control-api` (the same one `.approvals` uses; never the Tool
    Gateway's). It is the request's only identity, so this client sends no extra header.

        run = client.runs.start_child(parent_run_id)                      # a child of a run of this agent
        run = client.runs.start_child(parent_run_id, peer_call_id=peer)   # a child of another agent's run
        child_ctx = run.context(ctx)                                      # the child's calls use this context
    """

    def __init__(self, base_url: str, ctx: AttachContext, transport: Transport, token: str | None = None,
                 token_file: str | None = None):
        super().__init__(base_url, ctx, transport, token, token_file, {})

    def _headers(self) -> dict:
        if not self.base_url:
            raise ValueError("runs need the control-api base URL (control_base_url)")
        headers = super()._headers()
        if "Authorization" not in headers:
            raise ValueError("runs need the agent's control-api token (control_token or control_token_file)")
        return headers

    def start_child(self, parent_run_id: str, *, peer_call_id: str | None = None, agent_version_id: str | None = None,
                    purpose: str | None = None, environment: str | None = None,
                    idempotency_key: str | None = None) -> ChildRun:
        """Start a run of this agent as a child of `parent_run_id` (a running run of the tenant, in the same
        environment). `peer_call_id` is required when the parent is another agent's run and refused for a
        same-agent parent. `agent_version_id`, `purpose` and `environment` default to the context's.
        `idempotency_key` defaults to a fresh one; pass the same key to retry, and the retry returns the same
        run. Raises ValueError (InvalidIDError is one), before anything is sent, for an argument that is not in
        the server's format. A refusal raises the client's error classes; an answer that is not the run asked
        for raises `ErrorV1` with `BAD_RUN_ANSWER`."""
        agent_id = require_uuid_v7(self.ctx.agent_id, "agent_id")
        parent = require_uuid_v7(parent_run_id, "parent_run_id")
        peer = require_uuid_v7(peer_call_id, "peer_call_id") if peer_call_id is not None else None
        version = require_uuid_v7(agent_version_id if agent_version_id is not None else self.ctx.agent_version_id, "agent_version_id")
        purpose = purpose if purpose is not None else self.ctx.purpose
        environment = environment if environment is not None else self.ctx.environment
        if not _RUN_PURPOSE_RE.fullmatch(purpose):
            raise ValueError("purpose must match [a-z][a-z0-9_.-]{0,63}")
        if environment not in RUN_ENVIRONMENTS:
            raise ValueError("environment must be one of " + ", ".join(RUN_ENVIRONMENTS))
        key = idempotency_key if idempotency_key is not None else "child-run." + new_uuid_v7()
        if not _IDEMPOTENCY_KEY_RE.fullmatch(key):
            raise ValueError("idempotency_key must be 1..256 of [a-zA-Z0-9._:/-]")
        payload = {"agent_version_id": version, "purpose": purpose, "environment": environment, "attached": True,
                   "parent_run_id": parent}
        if peer:
            payload["peer_call_id"] = peer
        headers = {**self._headers(), "Idempotency-Key": key}
        status, resp_headers, resp_body = self.transport("POST", f"{self.base_url}/v1/agents/{agent_id}/runs", headers,
                                                         json.dumps(payload).encode("utf-8"))
        _raise_for_error(status, resp_body, resp_headers)
        try:
            answer = json.loads(resp_body)
        except ValueError:
            answer = None
        return _child_run(status, answer, parent, peer, version, purpose, environment)


class AgentGuardClient:
    """The single attach entry point: wraps the tool and model gateway base
    URLs, and control-api's approvals and child runs, under one AttachContext.
    `.tool`, `.model`, `.approvals` and `.runs` are the wrapped clients."""

    def __init__(
        self,
        *,
        tool_base_url: str,
        model_base_url: str,
        ctx: AttachContext,
        transport: Transport | None = None,
        token: str | None = None,
        token_file: str | None = None,
        model_headers: dict | None = None,
        on_before_tool: BeforeToolHook | None = None,
        on_after_tool: AfterToolHook | None = None,
        control_base_url: str | None = None,
        control_token: str | None = None,
        control_token_file: str | None = None,
    ):
        """`token` / `token_file` (mutually exclusive) are the agent bearer
        token for the TOOL client only (audience `tool-gw`); the model client
        never sends it. Headers for the model gateway go in `model_headers`.

        `control_base_url` with `control_token` / `control_token_file`
        (mutually exclusive) is control-api and the agent's token for audience
        `control-api`, used by `.approvals` and `.runs` only: never sent to the Tool
        Gateway or the model gateway, as the tool token is never sent to
        control-api. Without them `.approvals` raises ValueError when used."""
        transport = transport or urllib_transport
        self.tool = ToolGatewayClient(tool_base_url, ctx, transport, token, token_file,
                                      on_before_tool=on_before_tool, on_after_tool=on_after_tool)
        self.model = ModelGatewayClient(model_base_url, ctx, transport, extra_headers=dict(model_headers or {}))
        self.approvals = ApprovalsClient((control_base_url or "").rstrip("/"), ctx, transport, control_token, control_token_file)
        self.runs = RunsClient((control_base_url or "").rstrip("/"), ctx, transport, control_token, control_token_file)
