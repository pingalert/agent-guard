import asyncio
import unittest
from types import SimpleNamespace

from fakes import FakeClient, denied, hold, steer

from agent_guard import Guard
from agent_guard.adk import AgentGuardToolCallback
from agent_guard.langgraph import AgentGuardToolGuard
from agent_guard.strands import AgentGuardHooks


def fake_message(**kw):
    return SimpleNamespace(**kw)


class LangGraphTest(unittest.TestCase):
    def middleware(self, script, **kw):
        return AgentGuardToolGuard(Guard(FakeClient(script), **kw), message=fake_message)

    def request(self, name="kb.search", args=None):
        return SimpleNamespace(tool_call={"name": name, "args": args or {"q": "x"}, "id": "call_1"})

    def test_allow_is_a_success_message_and_the_handler_is_not_called(self):
        m = self.middleware({"kb.search": [{"output": {"hits": 1}}]})
        out = m.wrap_tool_call(self.request(), lambda r: self.fail("the framework ran the tool"))
        self.assertEqual((out.status, out.tool_call_id, out.name, out.content), ("success", "call_1", "kb.search", '{"hits": 1}'))

    def test_the_async_hook_governs_too(self):
        import asyncio
        m = self.middleware({"kb.search": [{"output": 5}], "x": [denied("nope")]})
        out = asyncio.run(m.awrap_tool_call(self.request(), None))
        self.assertEqual((out.status, out.content), ("success", "5"))
        out = asyncio.run(self.middleware({"x": [denied("nope")]}).awrap_tool_call(self.request("x"), None))
        self.assertEqual(out.status, "error")
        self.assertIn("nope", out.content)

    def test_deny_is_an_error_message(self):
        out = self.middleware({"kb.search": [denied("risk_high")]}).wrap_tool_call(self.request())
        self.assertEqual(out.status, "error")
        self.assertIn("risk_high", out.content)

    def test_steer_carries_the_alternative(self):
        out = self.middleware({"kb.search": [steer()]}).wrap_tool_call(self.request())
        self.assertEqual(out.status, "error")
        self.assertIn("crm.export_summary", out.content)

    def test_follow_steer_answers_with_the_alternative_output(self):
        out = self.middleware({"kb.search": [steer()], "crm.export_summary": [{"output": "done"}]}, follow_steer=True).wrap_tool_call(self.request())
        self.assertEqual((out.status, out.name, out.content), ("success", "crm.export_summary", "done"))

    def test_approval_is_an_error_message_naming_the_approval(self):
        out = self.middleware({"kb.search": [hold()]}).wrap_tool_call(self.request())
        self.assertEqual(out.status, "error")
        self.assertIn("01999999-0000-7000-8000-0000000000a1", out.content)


class AdkTest(unittest.TestCase):
    def callback(self, script, **kw):
        return AgentGuardToolCallback(Guard(FakeClient(script), **kw))

    def test_allow_short_circuits_with_the_output(self):
        self.assertEqual(self.callback({"kb.search": [{"output": 5}]})(SimpleNamespace(name="kb.search"), {"q": 1}, None), {"result": 5})

    def test_deny_steer_and_approval_are_error_dicts(self):
        tool = SimpleNamespace(name="t")
        d = self.callback({"t": [denied("nope")]})(tool, {}, None)
        self.assertEqual(d["verdict"], "deny")
        self.assertIn("nope", d["error"])
        s = self.callback({"t": [steer()]})(tool, {}, None)
        self.assertEqual((s["verdict"], s["steer_tool"], s["steer_arguments"]), ("steer", "crm.export_summary", {"limit": 100}))
        a = self.callback({"t": [hold()]})(tool, {}, None)
        self.assertEqual((a["verdict"], a["approval_id"]), ("approval", "01999999-0000-7000-8000-0000000000a1"))

    def test_follow_steer(self):
        r = self.callback({"t": [steer()], "crm.export_summary": [{"output": "ok"}]}, follow_steer=True)(SimpleNamespace(name="t"), {}, None)
        self.assertEqual(r, {"result": "ok"})


class StrandsTest(unittest.TestCase):
    def event(self):
        return SimpleNamespace(tool_use={"name": "kb.search", "input": {"q": "x"}, "toolUseId": "tu1"}, selected_tool="orig", cancel_tool=False)

    def hooks(self, script, **kw):
        return AgentGuardHooks(Guard(FakeClient(script), **kw), result_event=lambda result: SimpleNamespace(tool_result=result))

    def test_allow_replaces_the_selected_tool_with_the_gateway_result(self):
        e = self.event()
        self.hooks({"kb.search": [{"output": {"a": 1}}]}).before_tool_call(e)
        self.assertFalse(e.cancel_tool)
        got = asyncio.run(_first(e.selected_tool.stream(e.tool_use, {})))
        self.assertEqual(got.tool_result, {"toolUseId": "tu1", "status": "success", "content": [{"text": '{"a": 1}'}]})
        self.assertEqual((e.selected_tool.tool_name, e.selected_tool.tool_spec["name"]), ("kb.search", "kb.search"))

    def test_deny_steer_approval_cancel_the_tool_with_the_reason(self):
        for err, needle in ((denied("risk_high"), "risk_high"), (steer(), "crm.export_summary"), (hold(), "approval")):
            e = self.event()
            self.hooks({"kb.search": [err]}).before_tool_call(e)
            self.assertEqual(e.selected_tool, "orig")
            self.assertIn(needle, e.cancel_tool)

    def test_register_hooks_adds_one_callback_for_before_tool_call(self):
        import sys, types
        mod = types.ModuleType("strands.hooks")
        mod.BeforeToolCallEvent = type("BeforeToolCallEvent", (), {})
        sys.modules.update({"strands": types.ModuleType("strands"), "strands.hooks": mod})
        try:
            added = []
            h = self.hooks({})
            h.register_hooks(SimpleNamespace(add_callback=lambda ev, cb: added.append((ev, cb))))
            self.assertEqual(added, [(mod.BeforeToolCallEvent, h.before_tool_call)])
        finally:
            sys.modules.pop("strands.hooks"), sys.modules.pop("strands")


async def _first(gen):
    async for item in gen:
        return item


if __name__ == "__main__":
    unittest.main()
