"""The agent's run on control-api (start, end, and the runs an earlier process left open), and the
HTTP transport every call of the agent uses.

Starting a run is not a tool call: it is the agent telling the platform that a run exists, so the
run id it sends with each tool call and each model call is a real `agent_runs` row. The run is
started **attached** (`"attached": true`): no runtime of the platform drives it, so it stays
`running` until the agent ends it, and the run timeline shows it while the agent works. The agent
ends it (`POST /v1/agents/{id}/runs/{run}/end`) only after its last call, because the model gateway
links a completion only to a run that is still running.

In local, an agent's own control-api token may now start and end its own attached run (that
is how agent-guard-hook starts its runs). This demo keeps starting and ending its run as its owner (the grantor
of its delegation) with the local mock identity headers. Neither of the agent's tokens is sent on these.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request

from agent_guard_attach import is_valid_uuid_v7, new_uuid_v7

RUN_ROLE = "agent-owner"
TIMEOUT_SECONDS = 30


class RunError(Exception):
    """A run could not be made at all. The message is one line with no header or token value; the
    service answers 503 with it."""


class PlatformUnreachable(RunError):
    """control-api did not answer at all (not started, wrong address)."""


def user_headers(tenant_id: str, principal_id: str, role: str = RUN_ROLE) -> dict:
    """The local stack's mock identity headers (control-api, CONTROL_API_MOCK_AUTH=enabled)."""
    return {"X-Ent-Local-Tenant": tenant_id, "X-Ent-Local-Principal": principal_id, "X-Ent-Local-Role": role}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect: a 3xx is the answer (its status), and nothing is sent to the target."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def http_transport(timeout: float = TIMEOUT_SECONDS):
    """The attach SDK's transport shape, `(method, url, headers, body) -> (status, headers, body)`,
    with a timeout, no proxy and no redirect. A refusal with a body is an answer; no answer raises OSError."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)

    def transport(method: str, url: str, headers: dict, body: bytes):
        request = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with opener.open(request, timeout=timeout) as response:
                return response.status, dict(response.headers.items()), response.read()
        except urllib.error.HTTPError as error:
            with error:
                return error.code, dict(error.headers.items()) if error.headers else {}, error.read()

    return transport


class ControlApi:
    def __init__(self, base_url: str, headers: dict, transport):
        self.base_url, self.headers, self.transport = base_url.rstrip("/"), dict(headers), transport

    def _send(self, method: str, path: str, document=None, key: str = ""):
        """(status, parsed JSON or None). A refusal is an answer; no answer raises OSError."""
        headers = {"Accept": "application/json", **self.headers}
        body = None
        if document is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(document).encode("utf-8")
        if key:
            headers["Idempotency-Key"] = key
        status, _, raw = self.transport(method, self.base_url + path, headers, body)
        try:
            return status, json.loads(raw)
        except (ValueError, TypeError):
            return status, None

    def start_run(self, agent_id: str, version_ids, purpose: str, environment: str) -> dict:
        """POST /v1/agents/{id}/runs, attached, for the newest version first, then the older ones
        (the run-start guard refuses a version that is not qualified). Returns {id, version_id,
        note}. When every version is refused there is no run, and so nothing to make calls under:
        a model call that names a run the platform does not have is refused, and a tool call under
        it reaches no timeline. That is a RunError, not a made-up id."""
        refused = None
        for position, version_id in enumerate(version_ids, start=1):
            document = {"agent_version_id": version_id, "purpose": purpose, "environment": environment, "attached": True}
            try:
                status, run = self._send("POST", f"/v1/agents/{agent_id}/runs", document, "demo-agent.run." + new_uuid_v7())
            except OSError:
                raise PlatformUnreachable("control-api did not answer the run start") from None
            if status in (200, 201):
                run_id = run.get("id") if isinstance(run, dict) else None
                if isinstance(run_id, str) and is_valid_uuid_v7(run_id):
                    which = "its newest version" if position == 1 else (
                        f"an older version (number {position} of {len(version_ids)}, newest first; the run-start route answered {refused} for each newer one)")
                    return {"id": run_id, "version_id": version_id, "note": f"attached agent run started through control-api on {which}"}
            refused = status
        raise RunError(f"control-api started no run for the agent: the run-start route answered {refused} for every version, "
                       f"so there is no run to make the calls under")

    def end_run(self, agent_id: str, run_id: str, state: str) -> dict:
        """POST /v1/agents/{id}/runs/{run}/end. Returns {state, http_status}: what the agent asked
        for and what control-api answered (None when it did not answer). It never raises: the run
        the agent made is over either way, and the transcript shows whether the platform knows.
        The key is the run's own, so a repeat is the same request."""
        try:
            status, _ = self._send("POST", f"/v1/agents/{agent_id}/runs/{run_id}/end", {"state": state}, "demo-agent.run-end." + run_id)
        except OSError:
            status = None
        return {"state": state, "http_status": status}

    def end_orphans(self, agent_id: str, state: str = "cancelled") -> list:
        """End the attached runs of this agent that are still `running`: the agent makes one run at
        a time and keeps a paused run in memory only, so a run that is open when a new one starts
        was left behind by an earlier process (a restart while it waited for an approval), and
        nothing else would ever end it. Returns the run ids it ended. Best effort: any failure to
        list or to end is skipped."""
        try:
            status, page = self._send("GET", f"/v1/agent-runs?agent_id={agent_id}&state=running&limit=100")
        except OSError:
            return []
        items = page.get("items") if status == 200 and isinstance(page, dict) else None
        ended = []
        for item in items if isinstance(items, list) else []:
            run_id = item.get("id") if isinstance(item, dict) else None
            if isinstance(run_id, str) and is_valid_uuid_v7(run_id) and item.get("attached") is True and item.get("agent_id") == agent_id:
                if self.end_run(agent_id, run_id, state)["http_status"] == 200:
                    ended.append(run_id)
        return ended
