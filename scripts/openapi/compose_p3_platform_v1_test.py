#!/usr/bin/env python3
"""Tests for scripts/openapi/compose_p3_platform_v1.py."""

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/openapi/compose_p3_platform_v1.py"
MODULE_SPEC = importlib.util.spec_from_file_location("compose_p3_platform_v1", SCRIPT)
compose = importlib.util.module_from_spec(MODULE_SPEC)
MODULE_SPEC.loader.exec_module(compose)

SOURCE = """openapi: 3.1.0
info:
  title: t
  version: 1.0.0
paths:
  /v1/agents:
    get:
      responses:
        '404': &notfound
          description: hidden
components:
  schemas:
    ErrorV1:
      type: object
"""

GRAPH = """# fragment comment
paths:
  /v1/agents/capability-graph:
    get:
      summary: graph
      responses:
        '200': {description: ok}
components:
  responses:
    CapabilityGraphV1:
      description: graph
"""

TOOLS = """paths:
  /v1/tools:
    get:
      responses:
        '200': {description: ok}
components:
  schemas:
    ToolRefV1:
      type: object
"""


class ComposeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)

    def frag(self, name, body):
        path = self.dir / name
        path.write_text(body)
        return path

    def test_all_fragments_missing_is_byte_identical(self):
        missing = [self.dir / name for name in compose.EXPECTED_FRAGMENTS]
        self.assertEqual(compose.compose(SOURCE, missing), SOURCE)

    def test_present_fragments_merge_and_parse(self):
        out = compose.compose(SOURCE, [self.frag("p3-capability-graph.yaml", GRAPH), self.dir / "p3-kill.yaml", self.frag("p3-tool-registry.yaml", TOOLS)])
        doc = yaml.safe_load(out)
        self.assertIn("/v1/agents", doc["paths"])
        self.assertIn("/v1/agents/capability-graph", doc["paths"])
        self.assertIn("/v1/tools", doc["paths"])
        self.assertIn("ToolRefV1", doc["components"]["schemas"])
        self.assertIn("ErrorV1", doc["components"]["schemas"])
        self.assertEqual(doc["components"]["responses"]["CapabilityGraphV1"]["description"], "graph")
        self.assertIn("# BEGIN p3-fragment p3-capability-graph.yaml", out)
        self.assertNotIn("fragment comment", out)

    def test_compose_is_idempotent_and_removes_vanished_fragments(self):
        fragments = [self.frag("p3-capability-graph.yaml", GRAPH), self.frag("p3-tool-registry.yaml", TOOLS)]
        once = compose.compose(SOURCE, fragments)
        self.assertEqual(compose.compose(once, fragments), once)
        (self.dir / "p3-tool-registry.yaml").unlink()
        without_tools = compose.compose(once, fragments)
        self.assertNotIn("/v1/tools", without_tools)
        self.assertEqual(compose.compose(without_tools, []), SOURCE)

    def test_conflicts_fail(self):
        duplicate_path = "paths:\n  /v1/agents:\n    post:\n      responses: {}\n"
        with self.assertRaisesRegex(compose.ComposeError, "/v1/agents"):
            compose.compose(SOURCE, [self.frag("p3-capability-graph.yaml", duplicate_path)])
        duplicate_schema = "components:\n  schemas:\n    ErrorV1:\n      type: object\n"
        with self.assertRaisesRegex(compose.ComposeError, "ErrorV1"):
            compose.compose(SOURCE, [self.frag("p3-kill.yaml", duplicate_schema)])
        with self.assertRaisesRegex(compose.ComposeError, "/v1/tools"):
            compose.compose(SOURCE, [self.frag("p3-tool-registry.yaml", TOOLS), self.frag("p3-tool-gateway.yaml", TOOLS)])
        anchor = "paths:\n  /v1/kill:\n    get:\n      responses:\n        '404': &notfound {description: x}\n"
        with self.assertRaisesRegex(compose.ComposeError, "anchor"):
            compose.compose(SOURCE, [self.frag("p3-kill.yaml", anchor)])

    def test_malformed_fragments_fail(self):
        for body in ["openapi: 3.1.0\npaths: {}\n", "paths:\n/v1/x: {}\n", "paths:\n  v1/x:\n    get: {}\n", "\tpaths:\n", "paths: [1\n", ""]:
            with self.assertRaises(compose.ComposeError, msg=body):
                compose.compose(SOURCE, [self.frag("p3-kill-recovery.yaml", body)])

    def test_cli_flags(self):
        source = self.dir / "platform-v1.yaml"
        source.write_text(SOURCE)
        fragment = self.frag("p3-capability-graph.yaml", GRAPH)
        base = [sys.executable, str(SCRIPT), "--source", str(source), "--fragments", str(fragment), "--fragments", str(self.dir / "p3-kill.yaml")]
        both = subprocess.run(base + ["--output", str(source), "--check-only"], capture_output=True, text=True)
        self.assertNotEqual(both.returncode, 0)
        neither = subprocess.run(base, capture_output=True, text=True)
        self.assertNotEqual(neither.returncode, 0)
        stale = subprocess.run(base + ["--check-only"], capture_output=True, text=True)
        self.assertEqual(stale.returncode, 1, stale.stdout + stale.stderr)
        written = subprocess.run(base + ["--output", str(source)], capture_output=True, text=True)
        self.assertEqual(written.returncode, 0, written.stderr)
        self.assertIn("/v1/agents/capability-graph", source.read_text())
        self.assertIn("skipped missing fragment", written.stdout)
        fresh = subprocess.run(base + ["--check-only"], capture_output=True, text=True)
        self.assertEqual(fresh.returncode, 0, fresh.stdout + fresh.stderr)
        # p3-invoke.yaml (the break-glass route) left with the run-start gate; it is unexpected like any other name.
        for name in ("p3-other.yaml", "p3-invoke.yaml"):
            self.frag(name, GRAPH)
            unexpected = subprocess.run([sys.executable, str(SCRIPT), "--source", str(source), "--fragments", str(self.dir / name), "--check-only"], capture_output=True, text=True)
            self.assertNotEqual(unexpected.returncode, 0)
            self.assertIn("unexpected fragment", unexpected.stderr)

    def test_r27c_p3_inserts_before_p5_fragment_blocks(self):
        # a p5-fragment block is a later composer's;
        # P3 path blocks go before it, with or without P4/P6 blocks present.
        p5_block = "  # >>> p5-fragment api/openapi/fragments/p5-context-fw.yaml\n  /v1/context/retrievals:\n    post: {}\n  # <<< p5-fragment api/openapi/fragments/p5-context-fw.yaml\n"
        with_p5 = SOURCE.replace("components:", p5_block + "components:")
        out = compose.compose(with_p5, [self.frag("p3-tool-registry.yaml", TOOLS)])
        self.assertLess(out.index("# BEGIN p3-fragment"), out.index("# >>> p5-fragment"))
        self.assertEqual(compose.compose(out, [self.dir / "p3-tool-registry.yaml"]), out)
        self.assertIn("/v1/context/retrievals", yaml.safe_load(out)["paths"])

    def test_repository_contract_is_current(self):
        fragments = [ROOT / "api/openapi/fragments" / name for name in compose.EXPECTED_FRAGMENTS]
        source = (ROOT / "api/openapi/platform-v1.yaml").read_text()
        self.assertEqual(compose.compose(source, fragments), source)
        self.assertTrue("/v1/agents" in yaml.safe_load(source)["paths"], "agent paths missing from platform-v1.yaml")


if __name__ == "__main__":
    unittest.main(verbosity=2)
