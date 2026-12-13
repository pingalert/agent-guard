"""the Python SDK adapters send transcript segments and intent automatically.

Stdlib unittest, no network, no framework installed: LangChain messages, ADK events and Strands messages are plain
objects (SimpleNamespace, dicts). The shapes are the vendors' documented ones and are NOT verified against a real install.
"""

from __future__ import annotations

import contextlib
import io
import json
import logging
import unittest
from types import SimpleNamespace

from fakes import FakeClient, denied, steer

from agent_guard_attach import ApprovalRequired
from agent_guard import MAX_SEGMENT_BYTES, MAX_TOOL_OUTPUT_SEGMENTS, Guard, SegmentOptions
from agent_guard.adk import AgentGuardToolCallback
from agent_guard.langgraph import AgentGuardToolGuard
from agent_guard.segments import assemble, cut
from agent_guard.strands import AgentGuardHooks
from test_attach_fixes import RES, Recorder, client

MARKER = "SECRET-HISTORY-7731"
SEGS = [{"origin": "user", "text": "find the invoice"}, {"origin": "tool_output", "text": "3 hits"}]


class SegClient(FakeClient):
    """FakeClient that also records the keywords `invoke` got beyond resource and trace."""

    def __init__(self, script, outcome=None):
        super().__init__(script, outcome)
        self.kws = []

    def _invoke(self, capability, version, arguments, *, resource, trace=None, **kw):
        self.kws.append(kw)
        return super()._invoke(capability, version, arguments, resource=resource, trace=trace)


def ok(capability="kb.search", n=1):
    return SegClient({capability: [{"output": "fine"}] * n})


def invoke(c, **kw):
    return c.tool.invoke("dataset.read", 1, {"a": 1}, resource=RES, **kw)


def body(rec, i=-1):
    return json.loads(rec.calls[i][3])


# LangChain-shaped stand-ins.
def lc(kind, content):
    return SimpleNamespace(type=kind, content=content)


def lc_request(messages, name="kb.search", args=None):
    return SimpleNamespace(tool_call={"name": name, "args": args or {"q": "x"}, "id": "call_1"}, state={"messages": messages})


def lc_guard(c, **kw):
    return AgentGuardToolGuard(Guard(c), message=lambda **k: SimpleNamespace(**k), **kw)


# ADK-shaped stand-ins.
def adk_event(author, role, *parts):
    return SimpleNamespace(author=author, content=SimpleNamespace(role=role, parts=list(parts)))


def adk_text(text):
    return SimpleNamespace(text=text, function_response=None, function_call=None)


def adk_response(response):
    return SimpleNamespace(text=None, function_response=SimpleNamespace(response=response), function_call=None)


def adk_context(events, user_content=None):
    return SimpleNamespace(session=SimpleNamespace(events=events), user_content=user_content)


# Strands-shaped stand-ins.
def st_event(messages):
    return SimpleNamespace(tool_use={"name": "kb.search", "input": {"q": "x"}, "toolUseId": "tu1"}, agent=SimpleNamespace(messages=messages),
                           selected_tool="orig", cancel_tool=False)


def st_hooks(c, **kw):
    return AgentGuardHooks(Guard(c), result_event=lambda result: SimpleNamespace(tool_result=result), **kw)


class ClientBodyTest(unittest.TestCase):
    def test_invoke_body_has_extra_keys_only_with_segments(self):
        for kw in ({}, {"segments": None}, {"segments": []}, {"intent": {"tool": "kb.search", "arguments": {}}},
                   {"segments": [], "intent": {"tool": "kb.search", "arguments": {}}}):
            rec = Recorder()
            invoke(client(rec), **kw)
            self.assertEqual(list(body(rec)), ["envelope", "tool_version", "arguments", "dry_run"], kw)
        rec = Recorder()
        intent = {"tool": "kb.search", "arguments": {"q": "x"}}
        invoke(client(rec), segments=SEGS, intent=intent)
        self.assertEqual(list(body(rec)), ["envelope", "tool_version", "arguments", "dry_run", "segments", "intent"])
        self.assertEqual((body(rec)["segments"], body(rec)["intent"]), (SEGS, intent))
        rec = Recorder()
        invoke(client(rec), segments=SEGS)
        self.assertEqual(list(body(rec))[-1], "segments")

    def test_posted_segments_are_fresh_dicts_of_two_keys(self):
        rec = Recorder()
        segs = [{"origin": "web", "text": "t"}]
        invoke(client(rec), segments=segs)
        segs[0]["text"] = "changed"
        self.assertEqual(body(rec)["segments"], [{"origin": "web", "text": "t"}])

    def test_invoke_refuses_bad_segments_before_any_call(self):
        good = {"origin": "user", "text": "hi"}
        intent = {"tool": "kb.search", "arguments": {}}
        cases = [
            {"segments": [good] * 17},
            {"segments": [{"origin": "admin", "text": "hi"}]},
            {"segments": [{"origin": 3, "text": "hi"}]},
            {"segments": [{"origin": "user", "text": 5}]},
            {"segments": [{"origin": "user", "text": "hi", "extra": 1}]},
            {"segments": [{"origin": "user"}]},
            {"segments": ["hi"]},
            {"segments": [None]},
            {"segments": "hi"},
            {"segments": [good], "intent": {"tool": "search", "arguments": {}}},
            {"segments": [good], "intent": {"tool": "kb." + "a" * 130, "arguments": {}}},
            {"segments": [good], "intent": {"tool": "kb.search", "arguments": []}},
            {"segments": [good], "intent": {"tool": 5, "arguments": {}}},
            {"segments": [good], "intent": {"tool": "kb.search"}},
            {"segments": [good], "intent": {"tool": "kb.search", "arguments": {}, "x": 1}},
            {"segments": [good], "intent": "kb.search"},
        ]
        for kw in cases:
            rec, seen = Recorder(), []
            c = client(rec, on_before_tool=seen.append)
            with self.assertRaises(ValueError, msg=repr(kw)[:80]):
                invoke(c, **kw)
            self.assertEqual((rec.calls, seen), ([], []), repr(kw)[:80])
        rec = Recorder()
        invoke(client(rec), segments=[good] * 16, intent=intent)
        self.assertEqual(len(body(rec)["segments"]), 16)
        rec = Recorder()
        invoke(client(rec), segments=[good], intent={"tool": "kb.search", "arguments": {}})  # the pattern's dotted shape
        invoke(client(rec), intent={"tool": "search", "arguments": {}})  # ignored without segments: not validated
        self.assertEqual(len(rec.calls), 2)


class AssembleTest(unittest.TestCase):
    def test_assemble_keeps_the_last_eight_tool_outputs(self):
        out = assemble("question", [f"out {i}" for i in range(1, 13)], SegmentOptions())
        self.assertEqual(len(out), 9)
        self.assertEqual(out[0], {"origin": "user", "text": "question"})
        self.assertEqual([s["text"] for s in out[1:]], [f"out {i}" for i in range(5, 13)])
        self.assertEqual({s["origin"] for s in out[1:]}, {"tool_output"})
        self.assertEqual(MAX_TOOL_OUTPUT_SEGMENTS, 8)
        self.assertEqual(assemble("  ", ["", " \n", "a"], SegmentOptions()), [{"origin": "tool_output", "text": "a"}])
        self.assertEqual(assemble("q", ["a", "b"], SegmentOptions(max_tool_outputs=0)), [{"origin": "user", "text": "q"}])

    def test_segment_text_is_cut_on_a_character_boundary(self):
        for ch, count in (("€", 40 * 1024 // 3), ("😀", 20 * 1024 // 4)):  # 3-byte and 4-byte characters
            text = ch * count
            got = cut(text, MAX_SEGMENT_BYTES)
            raw = got.encode("utf-8")
            self.assertLessEqual(len(raw), 16384)
            self.assertGreater(len(raw), 16384 - 4)
            self.assertTrue(text.startswith(got))
            self.assertEqual(raw.decode("utf-8"), got)
            self.assertEqual(assemble(text, [text], SegmentOptions())[1]["text"], got)
        self.assertEqual(cut("short", 16384), "short")
        self.assertEqual(cut("€a", 2), "")


class GuardTest(unittest.TestCase):
    def test_guard_sends_segments_and_the_call_as_intent(self):
        c = ok()
        Guard(c).call("kb.search", {"q": "x"}, segments=SEGS)
        self.assertEqual(c.kws, [{"segments": SEGS, "intent": {"tool": "kb.search", "arguments": {"q": "x"}}}])

    def test_guard_without_segments_calls_invoke_exactly_as_today(self):
        c = ok(n=3)
        g = Guard(c)
        g.call("kb.search", {"q": "x"})
        g.call("kb.search", {"q": "x"}, segments=None)
        g.call("kb.search", {"q": "x"}, segments=[])
        self.assertEqual(c.kws, [{}, {}, {}])

    def test_a_capability_the_intent_cannot_name_sends_segments_without_intent(self):
        for capability in ("search", "kb." + "a" * 126):  # 129 bytes
            self.assertEqual(len(capability.encode()) > 128 or "." not in capability, True)
            c = ok(capability)
            verdict = Guard(c).call(capability, {}, segments=SEGS)
            self.assertTrue(verdict.allowed)
            self.assertEqual(c.kws, [{"segments": SEGS}])
        # Over the real client: the gateway is called once and the body has segments and no intent.
        rec = Recorder()
        verdict = Guard(client(rec)).call("search", {}, segments=SEGS)
        self.assertTrue(verdict.allowed)
        self.assertEqual(len(rec.calls), 1)
        self.assertEqual((body(rec)["segments"], "intent" in body(rec)), (SEGS, False))

    def test_followed_steer_sends_the_alternative_as_intent_and_a_hold_files_none(self):
        c = SegClient({"kb.search": [steer()], "crm.export_summary": [{"output": "ok"}]})
        verdict = Guard(c, follow_steer=True).call("kb.search", {"q": "x"}, segments=SEGS)
        self.assertEqual(verdict.steered_from, "kb.search")
        self.assertEqual(c.kws[0], {"segments": SEGS, "intent": {"tool": "kb.search", "arguments": {"q": "x"}}})
        self.assertEqual(c.kws[1], {"segments": SEGS, "intent": {"tool": "crm.export_summary", "arguments": {"limit": 100}}})
        rec = Recorder(412, body=json.dumps({"code": "ERROR_CODE_V1_FAILED_PRECONDITION", "message": "held", "request_id": "r",
                                             "details": ["reason=hitl_required", "risk_score=79"]}).encode())
        with self.assertRaises(ApprovalRequired) as caught:
            invoke(client(rec), segments=SEGS, intent={"tool": "dataset.read", "arguments": {"a": 1}})
        self.assertIn("segments", body(rec))
        self.assertEqual(set(caught.exception.invocation), {"arguments", "envelope", "tool_version"})


class LangGraphTest(unittest.TestCase):
    def test_langgraph_sends_only_human_and_tool_messages(self):
        messages = [
            lc("system", "SYS"), lc("human", "old question"), lc("ai", "thinking"), lc("tool", "result A"),
            {"role": "tool", "content": [{"type": "text", "text": "result B"}, {"type": "image_url", "image_url": "x"}, "plain"]},
            lc("tool", "   "), lc("function", "legacy"), lc("mystery", "?"), None, 7,
            {"role": "user", "content": [{"type": "text", "text": "new"}, {"type": "text", "text": "question"}]},
            lc("ai", "model words"), lc("system", "late system"), lc("assistant", "more words"),
        ]
        c = ok()
        lc_guard(c).wrap_tool_call(lc_request(messages))
        self.assertEqual(c.kws[0]["segments"], [
            {"origin": "user", "text": "new\nquestion"},
            {"origin": "tool_output", "text": "result A"},
            {"origin": "tool_output", "text": "result B\nplain"},
        ])
        self.assertEqual(c.kws[0]["intent"], {"tool": "kb.search", "arguments": {"q": "x"}})
        # an object state with .messages
        c = ok()
        request = SimpleNamespace(tool_call={"name": "kb.search", "args": {}, "id": "c"}, state=SimpleNamespace(messages=[lc("human", "hi")]))
        lc_guard(c).wrap_tool_call(request)
        self.assertEqual(c.kws[0]["segments"], [{"origin": "user", "text": "hi"}])

    def test_the_async_hook_sends_segments_too(self):
        import asyncio
        c = ok()
        asyncio.run(lc_guard(c).awrap_tool_call(lc_request([lc("human", "hi")]), None))
        self.assertEqual(c.kws[0]["segments"], [{"origin": "user", "text": "hi"}])


class AdkTest(unittest.TestCase):
    def test_adk_reads_user_events_and_function_responses(self):
        events = [
            adk_event("user", "user", adk_text("old")),
            adk_event("agent", "model", adk_text("model words")),
            adk_event("agent", "model", SimpleNamespace(text=None, function_response=None, function_call=SimpleNamespace(name="t"))),
            adk_event("crm_agent", "user", adk_response({"result": "plain output"})),
            adk_event("crm_agent", "user", adk_response({"b": 1, "a": [2]})),
            adk_event("user", "user", adk_text("new"), adk_text("question")),
            adk_event("helper", "user", adk_text("relayed by another agent")),
            adk_event("agent", "model", adk_text("final model words")),
        ]
        c = ok()
        AgentGuardToolCallback(Guard(c))(SimpleNamespace(name="kb.search"), {"q": "x"}, adk_context(events))
        self.assertEqual(c.kws[0]["segments"], [
            {"origin": "user", "text": "new\nquestion"},
            {"origin": "tool_output", "text": "plain output"},
            {"origin": "tool_output", "text": '{"a": [2], "b": 1}'},
        ])
        self.assertEqual(c.kws[0]["intent"], {"tool": "kb.search", "arguments": {"q": "x"}})
        # no human text in the events: the context's user_content
        c = ok()
        user_content = SimpleNamespace(role="user", parts=[adk_text("from content")])
        AgentGuardToolCallback(Guard(c))(SimpleNamespace(name="kb.search"), {}, adk_context([adk_event("agent", "model", adk_text("m"))], user_content))
        self.assertEqual(c.kws[0]["segments"], [{"origin": "user", "text": "from content"}])


class StrandsTest(unittest.TestCase):
    def test_strands_reads_user_text_and_tool_results(self):
        messages = [
            {"role": "user", "content": [{"text": "old"}]},
            {"role": "assistant", "content": [{"text": "words"}, {"toolUse": {"name": "t", "input": {}, "toolUseId": "a"}}]},
            {"role": "user", "content": [{"toolResult": {"toolUseId": "a", "status": "success", "content": [{"text": "out one"}, {"json": {"b": 1, "a": 2}}]}}]},
            {"role": "user", "content": [{"text": "new"}, {"image": {}}, {"text": "question"}]},
            {"role": "assistant", "content": [{"text": "late assistant"}]},
            "odd", None,
        ]
        c = ok()
        st_hooks(c).before_tool_call(st_event(messages))
        self.assertEqual(c.kws[0]["segments"], [
            {"origin": "user", "text": "new\nquestion"},
            {"origin": "tool_output", "text": 'out one\n{"a": 2, "b": 1}'},
        ])
        self.assertEqual(c.kws[0]["intent"], {"tool": "kb.search", "arguments": {"q": "x"}})


class OddHistoryTest(unittest.TestCase):
    def test_a_missing_or_odd_history_sends_no_segments(self):
        class Raises:
            @property
            def type(self):
                raise RuntimeError("boom")

        for state in (None, {"messages": None}, {"messages": "text"}, {"messages": {"a": 1}}, {"messages": [None, 1, 2.5]}, {},
                      {"messages": [Raises()]}, SimpleNamespace(messages=[Raises()]), 5):
            request = SimpleNamespace(tool_call={"name": "kb.search", "args": {}, "id": "c"}, state=state)
            c = ok()
            self.assertEqual(lc_guard(c).wrap_tool_call(request).status, "success", state)
            self.assertEqual((len(c.calls), c.kws), (1, [{}]), state)
        no_state = SimpleNamespace(tool_call={"name": "kb.search", "args": {}, "id": "c"})
        c = ok()
        lc_guard(c).wrap_tool_call(no_state)
        self.assertEqual(c.kws, [{}])
        for context in (None, SimpleNamespace(), SimpleNamespace(session=None), adk_context(None), adk_context("text"), adk_context([None, 3]),
                        adk_context([SimpleNamespace(author="user", content=5)]), adk_context([adk_event("u", "user", adk_response(object()))] * 0)):
            c = ok()
            result = AgentGuardToolCallback(Guard(c))(SimpleNamespace(name="kb.search"), {}, context)
            self.assertEqual(result, {"result": "fine"})
            self.assertEqual((len(c.calls), c.kws), (1, [{}]))
        for agent in (None, SimpleNamespace(), SimpleNamespace(messages=None), SimpleNamespace(messages="text"), SimpleNamespace(messages=[None, 4]),
                      SimpleNamespace(messages=[{"role": "user", "content": 5}]), SimpleNamespace(messages=[{"role": "user", "content": [None]}])):
            e = st_event([])
            e.agent = agent
            c = ok()
            st_hooks(c).before_tool_call(e)
            self.assertEqual((len(c.calls), c.kws, e.cancel_tool), (1, [{}], False))
        # the verdict stays the gateway's: a deny with an odd history is still a deny
        c = SegClient({"kb.search": [denied("risk_high")]})
        out = lc_guard(c).wrap_tool_call(SimpleNamespace(tool_call={"name": "kb.search", "args": {}, "id": "c"}, state={"messages": None}))
        self.assertEqual(out.status, "error")
        self.assertIn("risk_high", out.content)


class SwitchTest(unittest.TestCase):
    def test_segments_false_sends_nothing_and_bounds_only_lower(self):
        history = [lc("human", "q")] + [lc("tool", f"o{i}") for i in range(20)]
        c = ok()
        lc_guard(c, segments=False).wrap_tool_call(lc_request(history))
        self.assertEqual(c.kws, [{}])
        c = ok()
        AgentGuardToolCallback(Guard(c), segments=False)(SimpleNamespace(name="kb.search"), {}, adk_context([adk_event("user", "user", adk_text("q"))]))
        self.assertEqual(c.kws, [{}])
        c = ok()
        st_hooks(c, segments=False).before_tool_call(st_event([{"role": "user", "content": [{"text": "q"}]}]))
        self.assertEqual(c.kws, [{}])
        # lower
        c = ok()
        lc_guard(c, segments=SegmentOptions(max_tool_outputs=2)).wrap_tool_call(lc_request(history))
        self.assertEqual([s["text"] for s in c.kws[0]["segments"]], ["q", "o18", "o19"])
        c = ok()
        lc_guard(c, segments=SegmentOptions(max_segment_bytes=3)).wrap_tool_call(lc_request([lc("human", "abcdef")]))
        self.assertEqual(c.kws[0]["segments"], [{"origin": "user", "text": "abc"}])
        # never exceed
        self.assertEqual(SegmentOptions(max_tool_outputs=99).max_tool_outputs, 15)
        self.assertEqual(SegmentOptions(max_segment_bytes=10 ** 9).max_segment_bytes, 16384)
        self.assertEqual((SegmentOptions(max_tool_outputs=-3).max_tool_outputs, SegmentOptions(max_segment_bytes=0).max_segment_bytes), (0, 1))
        self.assertEqual((SegmentOptions().max_tool_outputs, SegmentOptions().max_segment_bytes), (8, 16384))
        c = ok()
        lc_guard(c, segments=SegmentOptions(max_tool_outputs=99)).wrap_tool_call(lc_request(history))
        self.assertEqual(len(c.kws[0]["segments"]), 16)
        c = ok()
        lc_guard(c).wrap_tool_call(lc_request(history))
        self.assertEqual(len(c.kws[0]["segments"]), 9)


class NoEchoTest(unittest.TestCase):
    def test_the_history_text_is_never_echoed(self):
        class Holder:
            def __str__(self):
                return MARKER

            __repr__ = __str__

        bad = [[{"origin": "user", "text": [MARKER]}], [{"origin": "user", "text": Holder()}], [{"origin": MARKER, "text": MARKER}],
               [{"origin": "user", "text": MARKER, MARKER: 1}], [{"origin": "user", "text": MARKER}] * 17]
        buf_out, buf_err, logs = io.StringIO(), io.StringIO(), io.StringIO()
        handler = logging.StreamHandler(logs)
        root = logging.getLogger()
        root.addHandler(handler)
        old = root.level
        root.setLevel(logging.DEBUG)
        try:
            with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                for segments in bad:
                    with self.assertRaises(ValueError) as caught:
                        invoke(client(Recorder()), segments=segments)
                    self.assertNotIn(MARKER, str(caught.exception))
                    self.assertNotIn(MARKER, repr(caught.exception))
                with self.assertRaises(ValueError) as caught:
                    invoke(client(Recorder()), segments=[{"origin": "user", "text": MARKER}], intent={"tool": MARKER, "arguments": {}})
                self.assertNotIn(MARKER, str(caught.exception))
                self.assertNotIn(MARKER, repr(SegmentOptions(max_tool_outputs=2)))
                c = SegClient({"kb.search": [denied("risk_high")]})
                out = lc_guard(c).wrap_tool_call(lc_request([lc("human", MARKER), lc("tool", MARKER)]))
                self.assertNotIn(MARKER, out.content)
                verdict = Guard(SegClient({"kb.search": [denied("no")]})).call("kb.search", {}, segments=[{"origin": "user", "text": MARKER}])
                self.assertNotIn(MARKER, verdict.text())
                self.assertNotIn(MARKER, repr(verdict))
                lc_guard(ok()).wrap_tool_call(lc_request([lc("human", MARKER)]))
        finally:
            root.removeHandler(handler)
            root.setLevel(old)
        self.assertEqual((buf_out.getvalue(), buf_err.getvalue(), logs.getvalue()), ("", "", ""))


if __name__ == "__main__":
    unittest.main()
