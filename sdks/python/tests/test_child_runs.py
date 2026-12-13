"""the SDK opens a child run through control-api as the agent itself: the right route, body and
headers, arguments checked in the server's formats before anything is sent, an answer kept only when it is the run
asked for, and the Guard's `start_child` that answers the model in fixed text. Stdlib unittest; no network."""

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
import agent_guard  # noqa: E402
from agent_guard_attach import (  # noqa: E402
    BAD_RUN_ANSWER, RUN_ENVIRONMENTS, AgentGuardClient, ChildRun, ErrorV1, PermissionDenied, RateLimited, RunsClient,
    Unauthenticated, Unavailable,
)
from agent_guard import CHILD_REFUSALS, ChildVerdict, Guard  # noqa: E402
from test_attach_fixes import CTX_KW, Recorder, ctx  # noqa: E402

CONTROL = "http://control.invalid"
CONTROL_TOKEN = "control-api-bearer-value"
TOOL_TOKEN = "tool-gw-bearer-value"
PARENT = "01999999-0000-7000-8000-0000000000c1"
PEER = "01999999-0000-7000-8000-0000000000c2"
CHILD = "01999999-0000-7000-8000-0000000000c3"
ROOT = "01999999-0000-7000-8000-0000000000c4"
OTHER = "01999999-0000-7000-8000-0000000000c5"
DECISION = "01999999-0000-7000-8000-0000000000f1"
REQUEST_ID = "01999999-0000-7000-8000-0000000000e1"
KEY = "child-run.test-1"
CODES = {400: "ERROR_CODE_V1_INVALID_ARGUMENT", 401: "ERROR_CODE_V1_UNAUTHENTICATED", 403: "ERROR_CODE_V1_PERMISSION_DENIED",
         404: "ERROR_CODE_V1_NOT_FOUND", 409: "ERROR_CODE_V1_ALREADY_EXISTS", 412: "ERROR_CODE_V1_FAILED_PRECONDITION",
         429: "ERROR_CODE_V1_RESOURCE_EXHAUSTED", 500: "ERROR_CODE_V1_INTERNAL", 503: "ERROR_CODE_V1_UNAVAILABLE"}
# The refusal texts are the same in the TypeScript SDK (sdks/typescript/middleware/tests/child.test.ts pins the same digest).
REFUSALS_SHA256 = "73e2e5f2c0831aee9155e03e6e3e7c1aa551ec70fd9bf849caf6a6801e5f6142"
LEAK = "LEAK-the-server-said-this"


def answer(drop=(), **over):
    """The platform's 201 body for a child of PARENT, with `over` changed and `drop` removed."""
    doc = {"id": CHILD, "tenant_id": CTX_KW["tenant_id"], "agent_version_id": CTX_KW["agent_version_id"],
           "purpose": "support.triage", "environment": "local", "state": "running", "started_at": "2026-11-29T00:00:03Z",
           "ended_at": None, "attached": True, "parent_run_id": PARENT, "root_run_id": ROOT}
    doc.update(over)
    return {k: v for k, v in doc.items() if k not in drop}


def reply(status, body) -> Recorder:
    return Recorder(status, {}, body if isinstance(body, bytes) else json.dumps(body).encode())


def refusal(status, **fields) -> Recorder:
    body = {"code": CODES[status], "message": LEAK, "request_id": REQUEST_ID, "details": [LEAK]}
    body.update(fields)
    return reply(status, body)


def attach(rec, **kw) -> AgentGuardClient:
    kw.setdefault("control_base_url", CONTROL)
    if "control_token_file" not in kw:
        kw.setdefault("control_token", CONTROL_TOKEN)
    return AgentGuardClient(tool_base_url="http://tool.invalid", model_base_url="http://model.invalid", ctx=kw.pop("ctx", ctx()),
                           transport=rec, token=TOOL_TOKEN, **kw)


class ChildRunsTest(unittest.TestCase):
    def test_it_posts_the_child_run_to_the_agents_runs_route(self):
        rec = reply(201, answer())
        base = ctx()
        run = attach(rec, ctx=base).runs.start_child(PARENT, idempotency_key=KEY)
        self.assertEqual(len(rec.calls), 1)
        method, url, headers, body = rec.calls[0]
        self.assertEqual((method, url), ("POST", f"{CONTROL}/v1/agents/{CTX_KW['agent_id']}/runs"))
        self.assertEqual(headers["Authorization"], f"Bearer {CONTROL_TOKEN}")  # control-api's token, never the tool gateway's
        self.assertEqual(headers["Idempotency-Key"], KEY)
        self.assertNotIn("Cookie", headers)
        self.assertEqual(json.loads(body), {"agent_version_id": CTX_KW["agent_version_id"], "purpose": "support.triage",
                                            "environment": "local", "attached": True, "parent_run_id": PARENT})
        self.assertEqual(run, ChildRun(CHILD, PARENT, ROOT, None, CTX_KW["agent_version_id"], "support.triage", "local"))
        child = run.context(base)
        self.assertEqual((child.agent_run_id, child.agent_version_id, child.agent_id, child.tenant_id, child.purpose),
                         (CHILD, CTX_KW["agent_version_id"], CTX_KW["agent_id"], CTX_KW["tenant_id"], "support.triage"))
        self.assertEqual(base.agent_run_id, CTX_KW["agent_run_id"])  # the parent's context is not changed

    def test_a_child_of_another_agents_run_carries_the_peer_call(self):
        rec = reply(201, answer(peer_call_id=PEER, agent_version_id=OTHER, purpose="evaluate", environment="ci"))
        run = attach(rec).runs.start_child(PARENT, peer_call_id=PEER, agent_version_id=OTHER, purpose="evaluate",
                                           environment="ci", idempotency_key=KEY)
        self.assertEqual(json.loads(rec.calls[0][3]), {"agent_version_id": OTHER, "purpose": "evaluate", "environment": "ci",
                                                       "attached": True, "parent_run_id": PARENT, "peer_call_id": PEER})
        self.assertEqual((run.peer_call_id, run.agent_version_id, run.purpose, run.environment), (PEER, OTHER, "evaluate", "ci"))
        self.assertEqual(run.context(ctx()).agent_version_id, OTHER)

    def test_defaults_come_from_the_context_and_a_key_is_made(self):
        rec = reply(201, answer())
        runs = attach(rec, ctx=ctx(purpose="support.triage", environment="local")).runs
        runs.start_child(PARENT)
        runs.start_child(PARENT)
        keys = [call[2]["Idempotency-Key"] for call in rec.calls]
        self.assertNotEqual(keys[0], keys[1])
        for key in keys:
            self.assertRegex(key, r"\Achild-run\.[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z")
        sent = json.loads(rec.calls[0][3])
        self.assertEqual((sent["agent_version_id"], sent["purpose"], sent["environment"]),
                         (CTX_KW["agent_version_id"], "support.triage", "local"))

    def test_bad_input_is_refused_before_anything_is_sent(self):
        rec = reply(201, answer())
        runs = attach(rec).runs
        refused = [
            lambda: runs.start_child("not-a-uuid"),
            lambda: runs.start_child(PARENT.upper()),
            lambda: runs.start_child("01999999-0000-4000-8000-0000000000c1"),
            lambda: runs.start_child(""),
            lambda: runs.start_child(PARENT, peer_call_id="nope"),
            lambda: runs.start_child(PARENT, peer_call_id=PEER.upper()),
            lambda: runs.start_child(PARENT, agent_version_id="nope"),
            lambda: runs.start_child(PARENT, purpose="Not A Purpose"),
            lambda: runs.start_child(PARENT, purpose=""),
            lambda: runs.start_child(PARENT, purpose="a" * 65),
            lambda: runs.start_child(PARENT, environment="mars"),
            lambda: runs.start_child(PARENT, environment=""),
            lambda: runs.start_child(PARENT, idempotency_key="has space"),
            lambda: runs.start_child(PARENT, idempotency_key="x" * 257),
            lambda: runs.start_child(PARENT, idempotency_key=""),
            lambda: attach(rec, ctx=ctx(agent_id="nope")).runs.start_child(PARENT),
            lambda: attach(rec, control_base_url="").runs.start_child(PARENT),  # no control-api base URL
            lambda: attach(rec, control_token=None).runs.start_child(PARENT),  # no control-api token
        ]
        for index, call in enumerate(refused):
            with self.subTest(index):
                with self.assertRaises(ValueError):
                    call()
        self.assertEqual(rec.calls, [])
        self.assertEqual(len(RUN_ENVIRONMENTS), 8)
        for environment in RUN_ENVIRONMENTS:  # the eight of the OpenAPI enum are all accepted, with the widest key
            run = attach(reply(201, answer(environment=environment))).runs.start_child(PARENT, environment=environment,
                                                                                         idempotency_key="a:b/c.d_e-f")
            self.assertEqual(run.environment, environment)

    def test_the_answer_is_kept_only_when_it_is_the_run_asked_for(self):
        bad = [
            answer(parent_run_id=OTHER), answer(drop=("parent_run_id",)), answer(id="nope"), answer(id=CHILD.upper()),
            answer(id=7), answer(drop=("id",)), answer(root_run_id="nope"), answer(root_run_id=7), answer(drop=("root_run_id",)),
            answer(peer_call_id=PEER),  # none was sent
            answer(state="failed"), answer(drop=("state",)), answer(purpose="other"), answer(environment="ci"),
            answer(agent_version_id=OTHER), [answer()], "text", None, {"id": LEAK},
        ]
        for index, doc in enumerate(bad):
            with self.subTest(index):
                with self.assertRaises(ErrorV1) as cm:
                    attach(reply(201, doc)).runs.start_child(PARENT, idempotency_key=KEY)
                e = cm.exception
                self.assertIs(type(e), ErrorV1)
                self.assertEqual((e.status, e.message), (201, BAD_RUN_ANSWER))
        with self.assertRaises(ErrorV1) as cm:  # a peer call was sent and the platform did not record it
            attach(reply(201, answer())).runs.start_child(PARENT, peer_call_id=PEER, idempotency_key=KEY)
        self.assertEqual(cm.exception.message, BAD_RUN_ANSWER)
        for status in (200, 202):  # a start answers 201 only
            with self.assertRaises(ErrorV1) as cm:
                attach(reply(status, answer())).runs.start_child(PARENT, idempotency_key=KEY)
            self.assertEqual((cm.exception.status, cm.exception.message), (status, BAD_RUN_ANSWER))
        with self.assertRaises(ErrorV1) as cm:  # not JSON: the body is not kept
            attach(reply(201, ("<html>" + LEAK + "</html>").encode())).runs.start_child(PARENT, idempotency_key=KEY)
        self.assertNotIn(LEAK, str(cm.exception))
        self.assertEqual(cm.exception.message, BAD_RUN_ANSWER)

    def test_a_refusal_is_the_clients_error_class(self):
        for status, cls in ((400, ErrorV1), (401, Unauthenticated), (403, PermissionDenied), (404, ErrorV1), (409, ErrorV1),
                            (429, RateLimited), (503, Unavailable)):
            with self.subTest(status):
                with self.assertRaises(ErrorV1) as cm:
                    attach(refusal(status)).runs.start_child(PARENT, idempotency_key=KEY)
                self.assertIs(type(cm.exception), cls)
                self.assertEqual(cm.exception.status, status)
        with self.assertRaises(ErrorV1) as cm:  # the fields added are kept
            attach(refusal(403, reason_class="policy_denied", decision_id=DECISION)).runs.start_child(PARENT, idempotency_key=KEY)
        self.assertEqual((cm.exception.reason_class, cm.exception.decision_id), ("policy_denied", DECISION))

    def test_the_names_are_exported(self):
        for name in ("RunsClient", "ChildRun", "RUN_ENVIRONMENTS", "BAD_RUN_ANSWER"):
            self.assertIn(name, agent_guard_attach.__all__)
            self.assertTrue(hasattr(agent_guard_attach, name), name)
        for name in ("Guard", "Verdict", "ChildVerdict", "CHILD_REFUSALS"):
            self.assertIn(name, agent_guard.__all__)
        self.assertEqual(RUN_ENVIRONMENTS, ("local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap"))
        self.assertIsInstance(attach(Recorder()).runs, RunsClient)


class GuardChildTest(unittest.TestCase):
    def test_an_opened_child_reads_back_with_ids_only(self):
        verdict = Guard(attach(reply(201, answer()))).start_child(PARENT, idempotency_key=KEY)
        self.assertEqual((verdict.kind, verdict.opened, verdict.status, verdict.error), ("opened", True, 0, None))
        self.assertEqual(verdict.run, ChildRun(CHILD, PARENT, ROOT, None, CTX_KW["agent_version_id"], "support.triage", "local"))
        self.assertEqual(verdict.text(), f"Child run {CHILD} opened under run {PARENT}.")

    def test_a_refusal_reads_back_as_fixed_text_never_the_servers(self):
        for status in (400, 403, 404, 409, 412):
            with self.subTest(status):
                verdict = Guard(attach(refusal(status, reason_class="policy_denied", decision_id=DECISION))).start_child(PARENT)
                self.assertEqual((verdict.kind, verdict.opened, verdict.status, verdict.run), ("refused", False, status, None))
                self.assertEqual(verdict.error.status, status)
                self.assertEqual(verdict.text(), CHILD_REFUSALS[status])
                for server_text in (LEAK, DECISION, REQUEST_ID):
                    self.assertNotIn(server_text, verdict.text())

    def test_other_refusals_propagate(self):
        for status in (401, 429, 500, 503):
            with self.subTest(status):
                with self.assertRaises(ErrorV1) as cm:
                    Guard(attach(refusal(status))).start_child(PARENT)
                self.assertEqual(cm.exception.status, status)
        with self.assertRaises(ErrorV1) as cm:  # a bad answer is not an answer about the child
            Guard(attach(reply(201, {}))).start_child(PARENT)
        self.assertEqual(cm.exception.message, BAD_RUN_ANSWER)
        rec = reply(201, answer())
        with self.assertRaises(ValueError):  # a bad argument is the caller's, and nothing is sent
            Guard(attach(rec)).start_child("not-a-uuid")
        self.assertEqual(rec.calls, [])

    def test_the_refusal_texts_are_pinned(self):
        self.assertEqual(sorted(CHILD_REFUSALS), [400, 403, 404, 409, 412])
        for status, text in CHILD_REFUSALS.items():
            self.assertTrue(text.startswith("The child run was not opened: "), status)
        digest = hashlib.sha256("\n".join(f"{status}={CHILD_REFUSALS[status]}" for status in sorted(CHILD_REFUSALS)).encode()).hexdigest()
        self.assertEqual(digest, REFUSALS_SHA256)
        self.assertEqual(ChildVerdict("refused", status=500).text(), "")  # no text for a status that is not an answer
        self.assertEqual(ChildVerdict("refused", status=404).text(), CHILD_REFUSALS[404])


if __name__ == "__main__":
    unittest.main()
