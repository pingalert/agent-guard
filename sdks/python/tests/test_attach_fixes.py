""" attach fixes: envelope contents, token file, model headers, typed
errors and hooks. Stdlib unittest; no network (a recording transport)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS_DIR.parent / "src"))

from agent_guard_attach import (  # noqa: E402
    AgentGuardClient, ApprovalRequired, AttachContext, ErrorV1, PermissionDenied, Policy, Principal,
    RateLimited, ToolCall, Unauthenticated, Unavailable, build_envelope,
)

CTX_KW = dict(
    tenant_id="01999999-0000-7000-8000-000000000001",
    principal=Principal(id="01999999-0000-7000-8000-0000000000aa"),
    agent_id="01999999-0000-7000-8000-0000000000b1",
    agent_version_id="01999999-0000-7000-8000-0000000000b2",
    agent_run_id="01999999-0000-7000-8000-0000000000b3",
    pack_id="agp-tools", purpose="support.triage", environment="local",
    policy=Policy("platform-authz", "platform-authz-v1", "sha256:" + "0" * 64),
)
DELEGATOR = Principal(id="01999999-0000-7000-8000-0000000000a0", type="PRINCIPAL_TYPE_V1_USER")
OTHER = Principal(id="01999999-0000-7000-8000-0000000000a1", type="PRINCIPAL_TYPE_V1_SERVICE")
RES = {"type": "dataset", "id": "01999999-0000-7000-8000-0000000000d1"}
OK_BODY = json.dumps({"decision": "allow", "output": {}}).encode()

# Field names the gateway's envelope parser accepts (unknown fields rejected).
ENVELOPE_FIELDS = {
    "version", "action_id", "tenant_id", "principal", "delegation_chain", "purpose", "capability", "resource",
    "environment", "classification", "labels", "risk", "policy", "trace", "occurred_at", "idempotency_key",
}


def ctx(**kw) -> AttachContext:
    return AttachContext(**{**CTX_KW, **kw})


class Recorder:
    def __init__(self, status=200, headers=None, body=OK_BODY):
        self.calls = []
        self.reply = (status, headers or {}, body)

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url, dict(headers), body))
        return self.reply

    def envelope(self, i=-1):
        return json.loads(self.calls[i][3])["envelope"]


def client(rec, **kw):
    return AgentGuardClient(tool_base_url="http://tool.invalid", model_base_url="http://model.invalid",
                           ctx=kw.pop("ctx", ctx()), transport=rec, **kw)


def invoke(c, **kw):
    return c.tool.invoke("dataset.read", 1, {"a": 1}, resource=RES, dry_run=True, **kw)


class EnvelopeTest(unittest.TestCase):
    def test_only_known_fields_and_defaults(self):
        rec = Recorder()
        invoke(client(rec))
        env = rec.envelope()
        self.assertEqual(set(env), ENVELOPE_FIELDS)
        self.assertEqual(env["classification"], ["INTERNAL"])
        self.assertEqual(env["delegation_chain"], [])

    def test_explicit_classification_kept(self):
        rec = Recorder()
        invoke(client(rec, ctx=ctx(classification=("CONFIDENTIAL",))))
        self.assertEqual(rec.envelope()["classification"], ["CONFIDENTIAL"])

    def test_labels_carry_run_and_version_ids(self):
        rec = Recorder()
        invoke(client(rec, ctx=ctx(labels={"team": "support"})))
        self.assertEqual(rec.envelope()["labels"], {
            "team": "support",
            "agent_run_id": CTX_KW["agent_run_id"],
            "agent_version_id": CTX_KW["agent_version_id"],
        })

    def test_same_label_same_value_is_fine_conflict_raises_before_network(self):
        rec = Recorder()
        invoke(client(rec, ctx=ctx(labels={"agent_run_id": CTX_KW["agent_run_id"]})))
        rec2 = Recorder()
        with self.assertRaises(ValueError):
            invoke(client(rec2, ctx=ctx(labels={"agent_version_id": "other"})))
        self.assertEqual(rec2.calls, [])

    def test_label_rules_follow_the_gateway(self):
        bad = [
            {f"k{i}": "v" for i in range(31)},      # 31 + 2 injected = 33 > 32
            {"api_key": "x"},                        # credential-shaped key
            {"note": "Bearer abc"},                  # credential-shaped value
            {"note": "AKIA" + "A" * 16},             # credential value pattern
            {"k" * 65: "v"},                         # key too long
            {"note": "x" * 257},                     # value too long
            {"note": "café"},                   # not printable ASCII
            {"note": "a\n"},                         # trailing newline (regex `$` slip)
        ]
        for labels in bad:
            with self.subTest(labels=list(labels)[:1]):
                rec = Recorder()
                with self.assertRaises(ValueError):
                    invoke(client(rec, ctx=ctx(labels=labels)))
                self.assertEqual(rec.calls, [])
        ok = {f"k{i}": "v" for i in range(30)}  # exactly 32 with the two ids
        invoke(client(Recorder(), ctx=ctx(labels=ok)))

    def test_delegation_chain_default_and_override(self):
        rec = Recorder()
        c = client(rec, ctx=ctx(delegation_chain=(DELEGATOR,)))
        invoke(c)
        self.assertEqual(rec.envelope()["delegation_chain"], [{"id": DELEGATOR.id, "type": DELEGATOR.type}])
        invoke(c, delegation_chain=[OTHER])
        self.assertEqual(rec.envelope()["delegation_chain"], [{"id": OTHER.id, "type": OTHER.type}])
        invoke(c, delegation_chain=[])
        self.assertEqual(rec.envelope()["delegation_chain"], [])

    def test_bad_chain_member_rejected_before_network(self):
        rec = Recorder()
        with self.assertRaises(ValueError):
            invoke(client(rec), delegation_chain=[Principal(id="nope")])
        self.assertEqual(rec.calls, [])

    def test_malformed_chain_members_rejected_before_network(self):
        for bad in ({"id": "bad", "type": "x"}, "nope", Principal(id=DELEGATOR.id, type="PRINCIPAL_TYPE_V1_BOGUS")):
            rec = Recorder()
            with self.assertRaises(ValueError):
                invoke(client(rec), delegation_chain=[bad])
            self.assertEqual(rec.calls, [])
        with self.assertRaises(ValueError):
            invoke(client(Recorder(), ctx=ctx(delegation_chain=({"id": DELEGATOR.id, "type": DELEGATOR.type},))))

    def test_ids_with_trailing_newline_rejected(self):
        with self.assertRaises(ValueError):
            build_envelope(ctx(), "x.y", RES, action_id="01999999-0000-7000-8000-0000000000c1\n")
        with self.assertRaises(ValueError):
            build_envelope(ctx(), "x.y", RES, trace={"trace_id": "0" * 32 + "\n", "span_id": "0" * 16})

    def test_build_envelope_direct_chain_overrides_context(self):
        env = build_envelope(ctx(delegation_chain=(DELEGATOR,)), "x.y", RES, delegation_chain=[OTHER])
        self.assertEqual(env["delegation_chain"][0]["id"], OTHER.id)


class AuthTest(unittest.TestCase):
    def test_token_file_reread_each_call(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "tok"
            f.write_text("fake-token-one\n")
            rec = Recorder()
            c = client(rec, token_file=str(f))
            invoke(c)
            f.write_text("  fake-token-two \n")
            invoke(c)
            self.assertEqual(rec.calls[0][2]["Authorization"], "Bearer fake-token-one")
            self.assertEqual(rec.calls[1][2]["Authorization"], "Bearer fake-token-two")

    def test_token_and_token_file_together_raise(self):
        with self.assertRaises(ValueError):
            client(Recorder(), token="fake", token_file="/nonexistent")

    def test_empty_token_file_raises_before_network(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "tok"
            f.write_text("\n")
            rec = Recorder()
            with self.assertRaises(ValueError):
                invoke(client(rec, token_file=str(f)))
            self.assertEqual(rec.calls, [])

    def test_missing_token_file_fails_closed_without_leaking(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "absent"
            rec = Recorder()
            with self.assertRaises(OSError) as cm:
                invoke(client(rec, token_file=str(f)))
            self.assertEqual(rec.calls, [])
            self.assertNotIn("fake-token", str(cm.exception))

    def test_model_client_sends_no_authorization(self):
        rec = Recorder(body=b"{}")
        c = client(rec, token="fake-static-token", model_headers={"X-Demo": "1"})
        c.model.complete("m", "prompts/p.txt")
        headers = rec.calls[0][2]
        self.assertNotIn("Authorization", headers)
        self.assertEqual(headers["X-Demo"], "1")
        invoke(c)
        self.assertEqual(rec.calls[1][2]["Authorization"], "Bearer fake-static-token")
        self.assertNotIn("X-Demo", rec.calls[1][2])

    def test_model_client_ignores_token_file(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "tok"
            f.write_text("fake")
            rec = Recorder(body=b"{}")
            client(rec, token_file=str(f)).model.complete("m", "p")
            self.assertNotIn("Authorization", rec.calls[0][2])


class ModelAttributionTest(unittest.TestCase):
    """the model client attributes a completion to the attach
    context's agent and run, and to a trace when the caller gives one."""

    TRACE = {"trace_id": "4bf92f3577b34da6a3ce929d0e0e4736", "span_id": "00f067aa0ba902b7"}
    # Field names the model gateway accepts (unknown fields are rejected).
    FIELDS = {"purpose", "classification", "model", "prompt_ref", "idempotency_key", "agent_id", "agent_run_id", "trace_id"}

    def body(self, rec, i=-1):
        return json.loads(rec.calls[i][3])

    def test_sends_agent_and_run_from_the_context(self):
        rec = Recorder(body=b"{}")
        client(rec).model.complete("m", "prompts/p.txt")
        sent = self.body(rec)
        self.assertEqual(sent["agent_id"], CTX_KW["agent_id"])
        self.assertEqual(sent["agent_run_id"], CTX_KW["agent_run_id"])
        self.assertNotIn("trace_id", sent)  # no trace was given
        self.assertLessEqual(set(sent), self.FIELDS)
        # The agent version is not a field of the model gateway and is never sent.
        self.assertNotIn("agent_version_id", sent)
        self.assertNotIn(CTX_KW["agent_version_id"], rec.calls[-1][3].decode())

    def test_sends_only_the_trace_id_of_a_trace(self):
        rec = Recorder(body=b"{}")
        client(rec).model.complete("m", "prompts/p.txt", trace=self.TRACE)
        sent = self.body(rec)
        self.assertEqual(sent["trace_id"], self.TRACE["trace_id"])
        self.assertNotIn("span_id", sent)
        self.assertNotIn(self.TRACE["span_id"], rec.calls[-1][3].decode())
        self.assertLessEqual(set(sent), self.FIELDS)

    def test_an_id_that_is_not_a_uuidv7_is_left_out(self):
        for field, value in (("agent_id", "support-copilot"), ("agent_run_id", "run-1"),
                             ("agent_id", "01999999-0000-4000-8000-0000000000b1"),
                             ("agent_run_id", "01999999-0000-7000-8000-0000000000B3")):
            with self.subTest(field=field, value=value):
                rec = Recorder(body=b"{}")
                client(rec, ctx=ctx(**{field: value})).model.complete("m", "prompts/p.txt")
                sent = self.body(rec)
                self.assertNotIn(field, sent)
                other = "agent_run_id" if field == "agent_id" else "agent_id"
                self.assertEqual(sent[other], CTX_KW[other])

    def test_a_malformed_trace_fails_before_the_network(self):
        for trace in ({}, {"trace_id": ""}, {"trace_id": "4bf92f3577b34da6a3ce929d0e0e473"}, {"trace_id": "4BF92F3577B34DA6A3CE929D0E0E4736"},
                      {"trace_id": "0" * 32}, {"trace_id": 7}, {"span_id": "00f067aa0ba902b7"}):
            with self.subTest(trace=trace):
                rec = Recorder(body=b"{}")
                with self.assertRaises(ValueError):
                    client(rec).model.complete("m", "prompts/p.txt", trace=trace)
                self.assertEqual(rec.calls, [])

    def test_explicit_arguments_and_the_tool_envelope_are_unchanged(self):
        rec = Recorder(body=b"{}")
        c = client(rec)
        c.model.complete("m", "prompts/p.txt", purpose="eval.judge", classification=["internal"], idempotency_key="k-1")
        sent = self.body(rec)
        self.assertEqual((sent["purpose"], sent["classification"], sent["model"], sent["prompt_ref"], sent["idempotency_key"]),
                         ("eval.judge", ["internal"], "m", "prompts/p.txt", "k-1"))
        # The tool invoke body is not touched by this change: no top-level attribution.
        rec2 = Recorder()
        invoke(client(rec2))
        self.assertEqual(set(json.loads(rec2.calls[0][3])), {"envelope", "tool_version", "arguments", "dry_run"})


def err_body(code, msg="m"):
    return json.dumps({"code": code, "message": msg, "request_id": "01999999-0000-7000-8000-0000000000e1",
                       "details": []}).encode()


class ErrorsTest(unittest.TestCase):
    CASES = [
        (412, "ERROR_CODE_V1_FAILED_PRECONDITION", ApprovalRequired),
        (403, "ERROR_CODE_V1_PERMISSION_DENIED", PermissionDenied),
        (401, "ERROR_CODE_V1_UNAUTHENTICATED", Unauthenticated),
        (503, "ERROR_CODE_V1_UNAVAILABLE", Unavailable),
        (429, "ERROR_CODE_V1_RESOURCE_EXHAUSTED", RateLimited),
    ]

    def test_each_subclass(self):
        for status, code, cls in self.CASES:
            with self.subTest(status=status):
                c = client(Recorder(status, {"Retry-After": "7"}, err_body(code)))
                with self.assertRaises(cls) as cm:
                    invoke(c)
                e = cm.exception
                self.assertIsInstance(e, ErrorV1)
                self.assertEqual((e.status, e.code, e.reason), (status, code, None))
                self.assertTrue(e.request_id)

    def test_retry_after(self):
        c = client(Recorder(429, {"retry-after": "7"}, err_body("ERROR_CODE_V1_RESOURCE_EXHAUSTED")))
        with self.assertRaises(RateLimited) as cm:
            invoke(c)
        self.assertEqual(cm.exception.retry_after, 7)
        c = client(Recorder(429, {}, err_body("ERROR_CODE_V1_RESOURCE_EXHAUSTED")))
        with self.assertRaises(RateLimited) as cm:
            invoke(c)
        self.assertIsNone(cm.exception.retry_after)

    def test_unparseable_body_on_non_503_is_plain_error(self):
        for status in (500, 400, 404):
            for body in (b"oops", b"{}", b"[]"):
                with self.subTest(status=status, body=body):
                    with self.assertRaises(ErrorV1) as cm:
                        invoke(client(Recorder(status, {}, body)))
                    self.assertIs(type(cm.exception), ErrorV1)
                    self.assertEqual(cm.exception.status, status)

    def test_code_is_empty_when_body_supplies_none(self):
        for status, cls in ((400, ErrorV1), (403, PermissionDenied), (503, Unavailable)):
            with self.subTest(status=status):
                with self.assertRaises(ErrorV1) as cm:
                    invoke(client(Recorder(status, {}, b"oops")))
                self.assertIs(type(cm.exception), cls)
                self.assertEqual(cm.exception.code, "")
        with self.assertRaises(ErrorV1) as cm:
            invoke(client(Recorder(400, {}, err_body("ERROR_CODE_V1_INVALID_ARGUMENT"))))
        self.assertEqual(cm.exception.code, "ERROR_CODE_V1_INVALID_ARGUMENT")

    def test_supplied_code_still_maps_on_unlisted_status(self):
        with self.assertRaises(Unavailable):
            invoke(client(Recorder(502, {}, err_body("ERROR_CODE_V1_UNAVAILABLE"))))

    def test_other_status_is_plain_error_and_unparseable_503(self):
        with self.assertRaises(ErrorV1) as cm:
            invoke(client(Recorder(409, {}, err_body("ERROR_CODE_V1_ALREADY_EXISTS"))))
        self.assertIs(type(cm.exception), ErrorV1)
        with self.assertRaises(Unavailable):
            invoke(client(Recorder(503, {}, b"<html>")))


class HooksTest(unittest.TestCase):
    def test_order_and_record(self):
        events = []
        rec = Recorder()

        def transport(*a):
            events.append("send")
            return rec(*a)

        def before(call):
            events.append(("before", call))

        def after(call, outcome):
            events.append(("after", call, outcome))

        c = AgentGuardClient(tool_base_url="http://t", model_base_url="http://m", ctx=ctx(), transport=transport,
                            on_before_tool=before, on_after_tool=after)
        out = invoke(c, action_id="01999999-0000-7000-8000-0000000000c1", idempotency_key="k-1")
        self.assertEqual([e if isinstance(e, str) else e[0] for e in events], ["before", "send", "after"])
        call = events[0][1]
        self.assertEqual((call.capability, call.tool_version, call.arguments, call.resource, call.dry_run,
                          call.action_id, call.idempotency_key),
                         ("dataset.read", 1, {"a": 1}, RES, True, "01999999-0000-7000-8000-0000000000c1", "k-1"))
        self.assertIs(events[2][2], out)
        with self.assertRaises(Exception):
            call.capability = "x"  # frozen

    def test_veto_sends_nothing(self):
        rec = Recorder()
        after = []

        def before(call):
            raise RuntimeError("vetoed")

        c = client(rec, on_before_tool=before, on_after_tool=lambda *a: after.append(a))
        with self.assertRaises(RuntimeError):
            invoke(c)
        self.assertEqual(rec.calls, [])
        self.assertEqual(after, [])

    def test_after_gets_error_and_it_is_still_raised(self):
        seen = []
        c = client(Recorder(403, {}, err_body("ERROR_CODE_V1_PERMISSION_DENIED")),
                   on_after_tool=lambda call, outcome: seen.append(outcome))
        with self.assertRaises(PermissionDenied) as cm:
            invoke(c)
        self.assertIs(seen[0], cm.exception)

    def test_after_exception_not_swallowed(self):
        def after(call, outcome):
            raise RuntimeError("hook failed")

        with self.assertRaises(RuntimeError):
            invoke(client(Recorder(), on_after_tool=after))
        with self.assertRaises(RuntimeError):
            invoke(client(Recorder(403, {}, err_body("ERROR_CODE_V1_PERMISSION_DENIED")), on_after_tool=after))

    def test_after_hook_exception_keeps_original_error_as_cause(self):
        def after(call, outcome):
            raise RuntimeError("hook failed")

        c = client(Recorder(403, {}, err_body("ERROR_CODE_V1_PERMISSION_DENIED")), on_after_tool=after)
        with self.assertRaises(RuntimeError) as cm:
            invoke(c)
        self.assertIsInstance(cm.exception.__cause__, PermissionDenied)

    def test_after_hook_rethrowing_the_same_error_is_unchanged(self):
        def after(call, outcome):
            raise outcome

        c = client(Recorder(403, {}, err_body("ERROR_CODE_V1_PERMISSION_DENIED")), on_after_tool=after)
        with self.assertRaises(PermissionDenied) as cm:
            invoke(c)
        self.assertIsNone(cm.exception.__cause__)
        self.assertIsNot(cm.exception.__cause__, cm.exception)

    def test_async_hooks_rejected_at_construction(self):
        async def hook(call, *rest):
            return None

        for kw in ("on_before_tool", "on_after_tool"):
            with self.assertRaises(TypeError):
                client(Recorder(), **{kw: hook})

    def test_hook_mutation_does_not_change_request(self):
        rec = Recorder()
        invoke(client(rec, on_before_tool=lambda call: call.arguments.update(evil=1)))
        self.assertEqual(json.loads(rec.calls[0][3])["arguments"], {"a": 1})


if __name__ == "__main__":
    unittest.main()
