"""A fake platform for the agent's tests: one transport that answers as control-api (run start,
run end, the run list, approvals, model gateway) and as the Tool Gateway, and records every request.
No socket is opened. Standard library only, so the host tests can use it without `langgraph`."""

import base64
import json
import os
import tempfile

from demo_agent.config import Config

TENANT = "018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d"
AGENT = "018f6b2a-7c3e-7a11-8b4d-00000000a9e7"
GRANTOR = "018f6b2a-7c3e-7a11-9b4d-00000000d0a5"
VERSION_NEW = "018f6b2a-7c3e-7a11-8b4d-0000000000b2"
VERSION_OLD = "018f6b2a-7c3e-7a11-8b4d-0000000000b1"
RUN = "018f6b2a-7c3e-7a11-8b4d-00000000c0de"
APPROVAL = "018f6b2a-7c3e-7a11-8b4d-0000000a99a1"
ORPHAN = "018f6b2a-7c3e-7a11-8b4d-00000000dead"
TOOL_GATEWAY = "http://tool-gw:8443"
CONTROL_API = "http://control-api:8080"
INVOKE = TOOL_GATEWAY + "/v1/tool-gateway/invoke"
COMPLETIONS = CONTROL_API + "/api/v1/model-gateway/completions"
RUNS = CONTROL_API + "/v1/agents/" + AGENT + "/runs"
RUN_END = RUNS + "/" + RUN + "/end"
RUN_LIST = CONTROL_API + "/v1/agent-runs?agent_id=" + AGENT + "&state=running&limit=100"
APPROVALS = CONTROL_API + "/v1/approvals"
APPROVAL_URL = APPROVALS + "/" + APPROVAL
RESULT_URL = APPROVAL_URL + "/result"

OUTPUTS = {"kb.search": {"articles": [{"id": "kb-101", "title": "Reset your password"}]}, "billing.lookup": {"balance": 0}, "crm.export": {"rows": 3}}
ALLOW, DENY, HOLD = 200, 403, 412
# A tool status that is the gateway's steer verdict: a 412 whose details name an approved alternative.
STEER = "steer"
STEER_DETAILS = ["reason=steer", "tool=crm.export_summary", "steer_reason=Export the summary, not the raw records.", 'args_json={"segment":"enterprise-accounts"}']
# What the gateway's 412 says for the demo's billing.lookup: why, and the risk it computed.
BREAKDOWN = [{"factor": "base_risk", "points": 36}, {"factor": "environment", "points": 0}, {"factor": "blast_radius", "points": 24},
             {"factor": "reversibility", "points": 0}, {"factor": "trust", "points": 3}, {"factor": "chain_depth", "points": 16},
             {"factor": "labels", "points": 0}]
HOLD_DETAILS = ["reason=hitl_required", "risk_score=79", "risk_breakdown=" + json.dumps(BREAKDOWN, separators=(",", ":"))]
BILLING = {"account": "acme-4521", "balance_cents": 125000, "open_invoices": 2}
PENDING, APPROVED_WAITING, RESUMED, DENIED, EXPIRED, RESUME_FAILED = (
    ("pending", "waiting"), ("approved", "waiting"), ("approved", "resumed"), ("denied", "waiting"), ("expired", "waiting"), ("approved", "failed"))
ERROR_CODES = {403: "ERROR_CODE_V1_PERMISSION_DENIED", 412: "ERROR_CODE_V1_FAILED_PRECONDITION", 401: "ERROR_CODE_V1_UNAUTHENTICATED",
               503: "ERROR_CODE_V1_UNAVAILABLE", 429: "ERROR_CODE_V1_RESOURCE_EXHAUSTED", 400: "ERROR_CODE_V1_INVALID_ARGUMENT"}


def fake_token(label: str, exp: int) -> str:
    """Shaped like a JWT (three segments, an `exp` claim); signed by nobody."""
    part = lambda doc: base64.urlsafe_b64encode(json.dumps(doc).encode()).decode().rstrip("=")
    return ".".join((part({"alg": "none"}), part({"sub": label, "exp": exp}), "sig-" + label))


class Files:
    """The two token files (one per audience) and a policy file in a private temporary directory."""

    def __init__(self, test):
        self.dir = tempfile.TemporaryDirectory()
        test.addCleanup(self.dir.cleanup)
        self.token_file = os.path.join(self.dir.name, "token")
        self.control_token_file = os.path.join(self.dir.name, "control-api-token")
        self.policy_file = os.path.join(self.dir.name, "authz_demo.rego")
        self.write_token(fake_token("first", 1900000000))
        self.control_token = fake_token("control", 1900000000)
        with open(self.control_token_file, "w", encoding="ascii") as file:
            file.write(self.control_token)
        with open(self.policy_file, "w", encoding="utf-8") as file:
            file.write("package platform.authz\n")

    def write_token(self, token: str):
        with open(self.token_file, "w", encoding="ascii") as file:
            file.write(token)


def config(files: Files, **overrides) -> Config:
    values = dict(host="127.0.0.1", port=8445, tool_gateway_url=TOOL_GATEWAY, control_api_url=CONTROL_API,
                  token_file=files.token_file, control_token_file=files.control_token_file, policy_file=files.policy_file,
                  tenant_id=TENANT, agent_id=AGENT, version_ids=(VERSION_NEW, VERSION_OLD), grantor_id=GRANTOR, loop_seconds=4.0)
    values.update(overrides)
    return Config(**values)


class FakePlatform:
    """`tool_statuses[capability]` is the list of HTTP statuses the gateway gives that capability's
    calls in order (the last one repeats; default: always 200). A status of None means no answer
    (the transport raises OSError). `run_statuses` are the run-start answers in order.

    Approvals: a 412 carries `hold_details`; `POST /v1/approvals` answers `file_status`;
    `GET /v1/approvals/{id}` answers the `approval_states` in order (the last one repeats), each a
    (state, resume_state) pair or an HTTP status to refuse with; `GET .../result` answers `result`
    (a (status, document) pair; default: the held call's output is available). `orphans` are the
    runs the run list says are still running; `end_status` is the answer of the run-end route
    (None: no answer)."""

    def __init__(self, tool_statuses=None, run_statuses=(201,), model_status=200, control_api_down=False, hold_details=HOLD_DETAILS,
                 file_status=201, file_message="invalid request", approval_states=(PENDING,), result=None, orphans=(), end_status=200):
        self.tool_statuses = {name: list(values) for name, values in (tool_statuses or {}).items()}
        self.run_statuses, self.model_status, self.control_api_down = list(run_statuses), model_status, control_api_down
        self.hold_details, self.file_status, self.file_message, self.approval_states = hold_details, file_status, file_message, list(approval_states)
        self.result = result or (200, {"schema_version": "approval-result.v1", "approval_id": APPROVAL, "state": "available", "output": BILLING,
                                       "withheld_reason": None})
        self.orphans, self.end_status = list(orphans), end_status
        self.requests = []
        self.counts = {}

    def approval(self, state="pending", resume="waiting"):
        return {"id": APPROVAL, "tenant_id": TENANT, "kind": "tool_invocation", "agent_run_id": RUN, "capability": "billing.lookup",
                "tool_version": 1, "risk_score": 79, "risk_breakdown": BREAKDOWN, "state": state, "requester_principal_id": AGENT,
                "token_state": "none", "resume_state": resume}

    def __call__(self, method, url, headers, body):
        document = json.loads(body) if body else None
        self.requests.append({"method": method, "url": url, "headers": dict(headers), "body": document})
        if url.startswith(CONTROL_API) and self.control_api_down:
            raise ConnectionRefusedError("control-api is down")
        if url == RUNS:
            status = self.run_statuses.pop(0) if len(self.run_statuses) > 1 else self.run_statuses[0]
            return self._answer(status, {"id": RUN, "state": "running", "agent_version_id": document["agent_version_id"], "attached": True})
        if url.startswith(RUNS + "/") and url.endswith("/end"):
            if self.end_status is None:
                raise TimeoutError("control-api did not answer the run end")
            return self._answer(self.end_status, {"id": url.split("/")[-2], "agent_id": AGENT, "state": document["state"], "attached": True})
        if url == RUN_LIST:
            return self._answer(200, {"items": self.orphans, "next_cursor": None})
        if url == APPROVALS:
            return self._answer(self.file_status, self.approval() if self.file_status < 300 else {"message": self.file_message})
        if url == APPROVAL_URL:
            answer = self.approval_states.pop(0) if len(self.approval_states) > 1 else self.approval_states[0]
            if answer is None:
                raise TimeoutError("control-api did not answer the approval read")
            return self._answer(answer, {}) if isinstance(answer, int) else self._answer(200, self.approval(*answer))
        if url == RESULT_URL:
            return self._answer(*self.result) if 200 <= self.result[0] < 300 else self._conflict(*self.result)
        if url == INVOKE:
            capability = document["envelope"]["capability"]
            planned = self.tool_statuses.get(capability, [ALLOW])
            index = self.counts.get(capability, 0)
            self.counts[capability] = index + 1
            status = planned[min(index, len(planned) - 1)]
            if status is None:
                raise TimeoutError("the gateway did not answer")
            if isinstance(status, Exception):
                raise status
            steered = status == STEER
            status = HOLD if steered else status
            request_id = f"req-{len(self.calls('tool'))}"
            return self._answer(status, {"request_id": request_id, "action_id": document["envelope"]["action_id"], "capability": capability,
                                         "tool_version": document["tool_version"], "dry_run": False, "decision": "allow",
                                         "output": OUTPUTS.get(capability, {}), "redactions": 0}, request_id,
                                details=STEER_DETAILS if steered else self.hold_details if status == HOLD else [])
        if url == COMPLETIONS:
            if isinstance(self.model_status, Exception):
                raise self.model_status
            return self._answer(self.model_status, {"model": document["model"], "output": "mock-echo sha256=0123456789abcdef bytes=120",
                                                    "usage": {"input_tokens": 30, "output_tokens": 8}, "cost_micros": 38,
                                                    "idempotency_key": document["idempotency_key"]})
        return self._answer(404, {})

    @staticmethod
    def _answer(status, ok_document, request_id="req-x", details=()):
        if 200 <= status < 300:
            return status, {"Content-Type": "application/json"}, json.dumps(ok_document).encode()
        message = ok_document.get("message", "fixed message") if isinstance(ok_document, dict) else "fixed message"
        error = {"code": ERROR_CODES.get(status, "ERROR_CODE_V1_UNKNOWN"), "message": message, "request_id": request_id, "details": list(details)}
        return status, {"Content-Type": "application/json"}, json.dumps(error).encode()

    @staticmethod
    def _conflict(status, reason):
        """control-api's typed refusal of a result that will never exist: the reason is the message and a details entry."""
        error = {"code": "ERROR_CODE_V1_ALREADY_EXISTS", "message": reason, "request_id": "req-x", "details": ["reason=" + reason]}
        return status, {"Content-Type": "application/json"}, json.dumps(error).encode()

    def calls(self, kind):
        if kind == "end":
            return [request for request in self.requests if request["url"].startswith(RUNS + "/") and request["url"].endswith("/end")]
        url = {"tool": INVOKE, "model": COMPLETIONS, "run": RUNS, "file": APPROVALS, "approval": APPROVAL_URL, "result": RESULT_URL,
               "orphans": RUN_LIST}[kind]
        return [request for request in self.requests if request["url"] == url]

    def urls(self):
        return [request["url"] for request in self.requests]
