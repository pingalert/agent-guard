"""PingAlert Agent Guard naming: the modules, the dist and the adapter classes carry the product name."""

import importlib
import importlib.util
import re
import unittest
from pathlib import Path

from fakes import HERE  # noqa: F401  (puts sdks/python/src on sys.path)

PYPROJECT = HERE.parent / "pyproject.toml"


class NamingTest(unittest.TestCase):
    def test_new_modules_import(self):
        for name in ("agent_guard", "agent_guard_attach"):
            self.assertIsNotNone(importlib.import_module(name), name)
        from agent_guard import Guard
        from agent_guard_attach import AgentGuardClient
        self.assertTrue(Guard and AgentGuardClient)

    def test_no_public_export_starts_with_agp(self):
        import agent_guard
        import agent_guard_attach
        for mod in (agent_guard, agent_guard_attach):
            self.assertEqual([n for n in dir(mod) if n.startswith("Agp")], [], mod.__name__)
            self.assertEqual([n for n in getattr(mod, "__all__", []) if n.startswith("Agp")], [], mod.__name__)
        self.assertTrue(hasattr(agent_guard_attach, "AgentGuardClient"))

    def test_old_modules_are_not_importable(self):
        for name in ("agp_attach", "ent" + "harness"):  # the old names, written so that no old name ships
            self.assertIsNone(importlib.util.find_spec(name), name)

    def test_pyproject_name_is_pingalert_agent_guard(self):
        self.assertRegex(PYPROJECT.read_text(), r'(?m)^name = "pingalert-agent-guard"$')

    def test_adapter_classes_are_agent_guard(self):
        from agent_guard import adk, langgraph, strands
        self.assertIn("class AgentGuardMiddleware(AgentGuardToolGuard", Path(langgraph.__file__).read_text())
        self.assertTrue(hasattr(adk, "AgentGuardToolCallback"))
        self.assertTrue(hasattr(strands, "AgentGuardHooks"))
        self.assertTrue(hasattr(langgraph, "AgentGuardToolGuard"))
        for mod in (langgraph, adk, strands):
            self.assertFalse([n for n in dir(mod) if n.startswith("Ent" + "Harness")], mod.__name__)

    def test_strands_stand_in_tool_type(self):
        from agent_guard import strands
        self.assertEqual(strands._GatewayResult.tool_type, "agent-guard-gateway")


if __name__ == "__main__":
    unittest.main()
