"""The step recorder (the SDK's hooks) and the transcript shape (demo_agent/transcript.py)."""

import json
import os
import tempfile
import types
import unittest

import tests  # noqa: F401 -- puts the in-repo SDK on the path
from agent_guard_attach import AgentGuardClient, AttachContext, ErrorV1, Policy, Principal
from demo_agent import transcript
from image_tests import fakes
from image_tests.fakes import FakePlatform


class Clock:
    def __init__(self, start=1760000000.0):
        self.now = start

    def __call__(self):
        self.now += 0.25
        return self.now


class RecorderTests(unittest.TestCase):
    def client(self, platform, recorder, token="tok"):
        ctx = AttachContext(tenant_id=fakes.TENANT, principal=Principal(fakes.AGENT), agent_id=fakes.AGENT, agent_version_id=fakes.VERSION_NEW,
                            agent_run_id=fakes.RUN, pack_id="agp.tools", purpose="support.agent", environment="local",
                            policy=Policy("demo", "demo-authz-v1", "sha256:" + "0" * 64),
                            delegation_chain=(Principal(fakes.GRANTOR, "PRINCIPAL_TYPE_V1_USER"),))
        return AgentGuardClient(tool_base_url=fakes.TOOL_GATEWAY, model_base_url=fakes.CONTROL_API, ctx=ctx, transport=platform, token=token,
                               on_before_tool=recorder.before, on_after_tool=recorder.after)

    def invoke(self, client, capability, arguments):
        return client.tool.invoke(capability, 1, arguments, resource={"type": "tool", "id": fakes.RUN})

    def test_the_sdk_hooks_record_an_allowed_call(self):
        recorder = transcript.StepRecorder(Clock(), lambda: "2030-01-01T00:00:00.000Z")
        client = self.client(FakePlatform(), recorder)
        self.invoke(client, "kb.search", {"query": "q"})
        [step] = recorder.steps
        self.assertEqual(sorted(step), ["action_id", "arguments", "capability", "credential_expires_at", "ended_at", "error_code", "http_status",
                                        "kind", "n", "output", "request_id", "started_at", "tool_version"])
        self.assertEqual((step["n"], step["kind"], step["capability"], step["tool_version"], step["arguments"]), (1, "tool", "kb.search", 1, {"query": "q"}))
        self.assertEqual((step["http_status"], step["error_code"], step["request_id"]), (200, None, "req-1"))
        self.assertEqual(json.loads(step["output"]), fakes.OUTPUTS["kb.search"])
        self.assertEqual(step["credential_expires_at"], "2030-01-01T00:00:00.000Z")
        self.assertRegex(step["action_id"], r"^[0-9a-f-]{36}$")
        self.assertEqual((step["started_at"], step["ended_at"]), ("2025-10-09T08:53:20.250Z", "2025-10-09T08:53:20.500Z"))

    def test_a_refusal_is_a_step_with_the_status_code_and_request_id(self):
        recorder = transcript.StepRecorder()
        client = self.client(FakePlatform({"crm.export": [403], "billing.lookup": [412]}), recorder)
        for capability, arguments in (("kb.search", {"query": "q"}), ("crm.export", {"segment": "s"}), ("billing.lookup", {"account": "a"})):
            try:
                self.invoke(client, capability, arguments)
            except ErrorV1:
                pass
        self.assertEqual([(s["n"], s["capability"], s["http_status"], s["error_code"], s["request_id"], s["output"]) for s in recorder.steps[1:]],
                         [(2, "crm.export", 403, "ERROR_CODE_V1_PERMISSION_DENIED", "req-2", None),
                          (3, "billing.lookup", 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "req-3", None)])
        # Only a hold says why, and only a hold has an approval to file: the 403 step has none of these keys.
        held = recorder.steps[2]
        self.assertEqual((held["hold_reason"], held["risk_score"], held["approval_id"], held["approval_error"]), ("hitl_required", 79, None, None))
        self.assertEqual({"hold_reason", "risk_score", "approval_id", "approval_error"} & set(recorder.steps[1]), set())
        self.assertIsNone(recorder.steps[0]["credential_expires_at"])  # the default expiry reader knows nothing

    def test_a_steer_is_recorded_as_a_steer_not_a_hold_and_folds_into_the_alternative(self):
        from agent_guard import Guard
        recorder = transcript.StepRecorder()
        client = self.client(FakePlatform({"crm.export": [fakes.STEER]}), recorder)
        verdict = Guard(client, follow_steer=True, approval_timeout=None).call("crm.export", {"segment": "s"})
        self.assertEqual((verdict.kind, verdict.capability, verdict.steered_from), ("allow", "crm.export_summary", "crm.export"))
        first, second = recorder.steps
        self.assertEqual((first["http_status"], first["steered"], first["steered_to"], first["steer_reason"]),
                         (412, True, "crm.export_summary", "Export the summary, not the raw records."))
        self.assertEqual(first["steer_arguments"], {"segment": "enterprise-accounts"})
        self.assertNotIn("hold_reason", first)
        recorder.fold_steer(0)
        [step] = recorder.steps
        self.assertEqual((step["n"], step["capability"], step["http_status"]), (1, "crm.export_summary", 200))
        self.assertEqual((step["steered_from"]["capability"], step["steered_from"]["request_id"]), ("crm.export", "req-1"))
        recorder.fold_steer(0)  # nothing to fold: unchanged
        self.assertEqual(len(recorder.steps), 1)

    def test_abandon_closes_a_call_that_got_no_answer(self):
        recorder = transcript.StepRecorder()
        client = self.client(FakePlatform({"kb.search": [None]}), recorder)
        self.assertRaises(OSError, self.invoke, client, "kb.search", {"query": "q"})
        self.assertEqual(recorder.steps, [])  # the SDK does not call the after hook for a transport failure
        step = recorder.abandon("NO_ANSWER")
        self.assertEqual((step["capability"], step["http_status"], step["error_code"], step["n"]), ("kb.search", None, "NO_ANSWER", 1))
        self.assertEqual(recorder.steps, [step])
        # With nothing open (the SDK failed before its first hook) a step is still recorded.
        orphan = recorder.abandon("CALL_FAILED")
        self.assertEqual((orphan["n"], orphan["capability"], orphan["error_code"], orphan["http_status"]), (2, "", "CALL_FAILED", None))
        # The next call opens a fresh step.
        self.invoke(self.client(FakePlatform(), recorder), "kb.search", {"query": "q"})
        self.assertEqual([s["n"] for s in recorder.steps], [1, 2, 3])

    def test_an_after_hook_without_its_before_hook_is_a_bug(self):
        recorder = transcript.StepRecorder()
        call = types.SimpleNamespace(capability="kb.search", tool_version=1, arguments={}, action_id="a-1")
        self.assertRaises(RuntimeError, recorder.after, call, {})
        recorder.before(call)
        other = types.SimpleNamespace(capability="kb.search", tool_version=1, arguments={}, action_id="a-2")
        self.assertRaises(RuntimeError, recorder.after, other, {})

    def test_recorded_arguments_are_a_copy(self):
        recorder = transcript.StepRecorder()
        arguments = {"query": "q"}
        self.invoke(self.client(FakePlatform(), recorder), "kb.search", arguments)
        arguments["query"] = "changed"
        self.assertEqual(recorder.steps[0]["arguments"], {"query": "q"})


class CredentialExpiryTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = os.path.join(self.dir.name, "token")

    def write(self, text):
        with open(self.path, "w", encoding="ascii") as file:
            file.write(text)

    def test_reads_only_the_expiry(self):
        token = fakes.fake_token("secret-label", 1900000000)
        self.write(token)
        self.assertEqual(transcript.credential_expiry(self.path), "2030-03-17T17:46:40.000Z")
        self.write(token + "\n")  # a trailing newline is tolerated
        self.assertEqual(transcript.credential_expiry(self.path), "2030-03-17T17:46:40.000Z")

    def test_unreadable_or_malformed_is_none(self):
        self.assertIsNone(transcript.credential_expiry(self.path))  # missing
        for text in ("", "one.two", "a.b.c.d", "a.!!!.c", "a." + "e30" + ".c", fakes.fake_token("x", 1).replace(".", "..", 1)):
            self.write(text)
            self.assertIsNone(transcript.credential_expiry(self.path), text)
        self.write(".".join(("h", "eyJleHAiOiAibm90LWEtbnVtYmVyIn0", "s")))  # {"exp": "not-a-number"}
        self.assertIsNone(transcript.credential_expiry(self.path))


class ShapeTests(unittest.TestCase):
    def test_short(self):
        self.assertEqual(transcript.short({"b": 1, "a": [1, 2]}), '{"a":[1,2],"b":1}')
        self.assertEqual(transcript.short("text"), "text")
        long = transcript.short({"k": "x" * 1000})
        self.assertEqual((len(long), long[-3:]), (transcript.OUTPUT_LIMIT, "..."))
        self.assertEqual(transcript.short(None), "null")

    def test_message_view(self):
        human = types.SimpleNamespace(type="human", content="hello")
        ai = types.SimpleNamespace(type="ai", content="calling", tool_calls=[{"id": "call_1", "name": "kb.search", "args": {"q": 1}, "type": "tool_call"}])
        plain = types.SimpleNamespace(type="ai", content="done", tool_calls=[])
        tool = types.SimpleNamespace(type="tool", content="{}", tool_call_id="call_1", status="error")
        blocks = types.SimpleNamespace(type="ai", content=[{"type": "text", "text": "x"}])
        self.assertEqual(transcript.message_view(human), {"role": "human", "content": "hello"})
        self.assertEqual(transcript.message_view(ai), {"role": "ai", "content": "calling", "tool_calls": [{"id": "call_1", "name": "kb.search", "args": {"q": 1}}]})
        self.assertEqual(transcript.message_view(plain), {"role": "ai", "content": "done"})
        self.assertEqual(transcript.message_view(tool), {"role": "tool", "content": "{}", "tool_call_id": "call_1", "status": "error"})
        self.assertEqual(transcript.message_view(blocks), {"role": "ai", "content": '[{"text":"x","type":"text"}]'})

    def test_build(self):
        doc = transcript.build(
            scenario="allowed", shows="what it shows", run={"id": fakes.RUN, "version_id": fakes.VERSION_OLD, "note": "started"},
            identity={"agent_id": fakes.AGENT, "tenant_id": fakes.TENANT, "purpose": "support.agent", "environment": "local"},
            trace_id="ab" * 16, status="completed", steps=[{"n": 1}], summary={"text": "t"},
            messages=[types.SimpleNamespace(type="human", content="hi")], started=1760000000.0, ended=1760000001.5)
        self.assertEqual(doc, {
            "scenario": "allowed", "shows": "what it shows", "status": "completed", "run_id": fakes.RUN, "run_note": "started",
            "trace_id": "ab" * 16, "agent_id": fakes.AGENT, "agent_version_id": fakes.VERSION_OLD, "tenant_id": fakes.TENANT,
            "purpose": "support.agent", "environment": "local", "started_at": "2025-10-09T08:53:20.000Z", "ended_at": "2025-10-09T08:53:21.500Z",
            "seconds": 1.5, "steps": [{"n": 1}], "summary": {"text": "t"}, "messages": [{"role": "human", "content": "hi"}],
            "waiting": None, "run_end": None})
        json.dumps(doc)  # plain data

    def test_build_for_a_run_that_waits_and_for_one_that_ended(self):
        common = dict(scenario="approval", shows="s", run={"id": fakes.RUN, "version_id": fakes.VERSION_OLD, "note": "started"},
                      identity={"agent_id": fakes.AGENT, "tenant_id": fakes.TENANT, "purpose": "support.agent", "environment": "local"},
                      trace_id="ab" * 16, steps=[], summary=None, messages=[], started=1760000000.0, ended=1760000004.0)
        waiting = {"approval_id": fakes.APPROVAL, "capability": "billing.lookup"}
        doc = transcript.build(status="waiting_for_approval", waiting=waiting, **common)
        # A paused run is not over: it has no end time yet, and `seconds` is the time so far.
        self.assertEqual((doc["status"], doc["waiting"], doc["ended_at"], doc["seconds"], doc["run_end"]), ("waiting_for_approval", waiting, None, 4.0, None))
        doc = transcript.build(status="denied", run_end={"state": "cancelled", "http_status": 200}, **common)
        self.assertEqual((doc["waiting"], doc["ended_at"], doc["run_end"]), (None, "2025-10-09T08:53:24.000Z", {"state": "cancelled", "http_status": 200}))

    def test_approval_step(self):
        held = {"n": 1, "kind": "tool", "capability": "billing.lookup", "tool_version": 1, "approval_id": fakes.APPROVAL, "ended_at": "2025-10-09T08:53:20.000Z"}
        step = transcript.approval_step(2, held, {"state": "approved", "output": {"balance": 1}, "withheld_reason": None}, 1760000009.0)
        self.assertEqual(step, {"n": 2, "kind": "approval", "capability": "billing.lookup", "tool_version": 1, "approval_id": fakes.APPROVAL,
                                "outcome": "approved", "output": '{"balance":1}', "withheld_reason": None, "detail": None,
                                "started_at": "2025-10-09T08:53:20.000Z", "ended_at": "2025-10-09T08:53:29.000Z"})
        # The output is bounded like a tool step's, and a call that did not run has none.
        long = transcript.approval_step(2, held, {"state": "approved", "output": {"k": "x" * 1000}}, 1760000009.0)
        self.assertEqual(len(long["output"]), transcript.OUTPUT_LIMIT)
        denied = transcript.approval_step(2, held, {"state": "denied"}, 1760000009.0)
        self.assertEqual((denied["outcome"], denied["output"], denied["withheld_reason"]), ("denied", None, None))
        unreadable = transcript.approval_step(2, held, {"state": "unreadable", "detail": "control-api answered HTTP 401"}, 1760000009.0)
        self.assertEqual((unreadable["outcome"], unreadable["detail"]), ("unreadable", "control-api answered HTTP 401"))
        json.dumps(step)


if __name__ == "__main__":
    unittest.main()
