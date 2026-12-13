#!/usr/bin/env python3
"""Tests for scripts/openapi/compose_p6_platform_v1.py.

Includes the ordering proof: the CX, P3 and P6 composers produce one
byte-identical platform-v1.yaml in any run order (CX < P3 < P6 managed blocks).
"""
from __future__ import annotations

import contextlib
import glob as globlib
import io
import itertools
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_cx_platform_v1 as cx  # noqa: E402
import compose_p3_platform_v1 as p3  # noqa: E402
import compose_p6_platform_v1 as p6  # noqa: E402

SCRIPT = ROOT / "scripts/openapi/compose_p6_platform_v1.py"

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

MARKET = """# P6 marketplace fragment comment
paths:
  /v1/marketplace/listings:
    get:
      responses:
        '200': &mktOk
          description: ok
        '404': *mktOk
"""

LATER = """paths:
  /v1/later/runs:
    post:
      responses:
        '202': {description: accepted}
"""

CX_FRAGMENT = """paths:
  /v1/cx/limits:
    get:
      responses:
        '200': {description: ok}
"""

P3_FRAGMENT = """paths:
  /v1/tools:
    get:
      responses:
        '200': {description: ok}
"""


class ComposeP6Test(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "api/openapi/fragments").mkdir(parents=True)

    def frag(self, name: str, body: str) -> Path:
        path = self.root / "api/openapi/fragments" / name
        path.write_text(body, encoding="utf-8")
        return path

    def resolve(self, pattern: str = "api/openapi/fragments/p6-*.yaml") -> list:
        with contextlib.redirect_stdout(io.StringIO()):
            return p6.resolve_fragments(self.root, [pattern], [])

    # --- skip-if-absent, merge, idempotency ---------------------------------------------

    def test_absent_glob_is_byte_identical(self):
        self.assertEqual(p6.compose(SOURCE, self.resolve()), SOURCE)

    def test_fragment_appends_at_end_of_paths_and_parses(self):
        self.frag("p6-marketplace.yaml", MARKET)
        out = p6.compose(SOURCE, self.resolve())
        doc = yaml.safe_load(out)
        self.assertIn("/v1/marketplace/listings", doc["paths"])
        self.assertIn("/v1/agents", doc["paths"])
        lines = out.splitlines()
        self.assertEqual(lines[lines.index("components:") - 1], "  # <<< p6-fragment api/openapi/fragments/p6-marketplace.yaml")
        self.assertNotIn("fragment comment", out)

    def test_idempotent_and_vanished_fragment_drops_out(self):
        self.frag("p6-marketplace.yaml", MARKET)
        once = p6.compose(SOURCE, self.resolve())
        self.assertEqual(p6.compose(once, self.resolve()), once)
        (self.root / "api/openapi/fragments/p6-marketplace.yaml").unlink()
        self.assertEqual(p6.compose(once, self.resolve()), SOURCE)

    def test_glob_contract_merges_wave_a_fragments_without_code_change(self):
        """A closed fragment list would drop later files; the glob must merge them."""
        self.frag("p6-marketplace.yaml", MARKET)
        self.frag("p6-later.yaml", LATER)
        self.frag("p6-a2a.yaml", "paths:\n  /v1/a2a/peers:\n    get:\n      responses:\n        '200': {description: ok}\n")
        self.frag("p6-other.yaml", "paths:\n  /v1/other/items:\n    get:\n      responses:\n        '200': {description: ok}\n")
        out = p6.compose(SOURCE, self.resolve())
        paths = yaml.safe_load(out)["paths"]
        for path in ("/v1/marketplace/listings", "/v1/later/runs", "/v1/a2a/peers", "/v1/other/items"):
            self.assertIn(path, paths)
        order = [line.split()[-1] for line in out.splitlines() if line.startswith(p6.BEGIN)]
        self.assertEqual(order, sorted(order))
        self.assertFalse(hasattr(p6, "EXPECTED_FRAGMENTS"), "P6 composer must not bake a closed fragment list")

    # --- rejection -----------------------------------------------------------------------

    def test_conflicts_and_malformed_fragments_fail(self):
        cases = {
            "source path": "paths:\n  /v1/agents:\n    post:\n      responses: {}\n",
            "source anchor": "paths:\n  /v1/x:\n    get:\n      responses:\n        '404': &notfound {description: x}\n",
            "components": "components:\n  responses:\n    X:\n      description: x\n",
            "paths and components": MARKET + "components:\n  responses:\n    X:\n      description: x\n",
            "remote ref": "paths:\n  /v1/x:\n    get:\n      responses:\n        '200': {$ref: 'https://evil.example/x.yaml'}\n",
            "foreign alias": "paths:\n  /v1/x:\n    get:\n      responses:\n        '404': *notfound\n",
            "guarded substring": "paths:\n  /v1/x:\n    get:\n      responses:\n        '200':\n          description: x\n          x-schema: {additionalProperties: false}\n",
            "marker": "paths:\n  # >>> p6-fragment other\n  /v1/x:\n    get: {}\n",
            "p3 marker": "paths:\n  # BEGIN p3-fragment p3-kill.yaml\n  /v1/x:\n    get: {}\n",
            "other top key": "openapi: 3.1.0\npaths:\n  /v1/x:\n    get: {}\n",
            "tabs": "paths:\n\t/v1/x: {}\n",
            "bad indent": "paths:\n/v1/x: {}\n",
            "not a path": "paths:\n  v1/x:\n    get: {}\n",
            "empty": "",
            "invalid yaml": "paths:\n  /v1/x:\n    get: [1\n",
        }
        for name, body in cases.items():
            with self.subTest(name):
                for old in (self.root / "api/openapi/fragments").glob("*"):
                    old.unlink()
                self.frag("p6-bad.yaml", body)
                with self.assertRaises(p6.ComposeError):
                    p6.compose(SOURCE, self.resolve())

    def test_cross_fragment_collisions_fail(self):
        self.frag("p6-a.yaml", MARKET)
        self.frag("p6-b.yaml", MARKET.replace("mktOk", "other"))
        with self.assertRaisesRegex(p6.ComposeError, "collides"):
            p6.compose(SOURCE, self.resolve())
        (self.root / "api/openapi/fragments/p6-b.yaml").unlink()
        self.frag("p6-c.yaml", MARKET.replace("/v1/marketplace/listings", "/v1/other"))
        with self.assertRaisesRegex(p6.ComposeError, "anchor"):
            p6.compose(SOURCE, self.resolve())

    def test_names_and_explicit_fragments(self):
        self.frag("cx-x.yaml", CX_FRAGMENT)
        with self.assertRaisesRegex(p6.ComposeError, "p6-<name>"):
            with contextlib.redirect_stdout(io.StringIO()):
                p6.resolve_fragments(self.root, ["api/openapi/fragments/*.yaml"], [])
        with self.assertRaisesRegex(p6.ComposeError, "does not exist"):
            p6.resolve_fragments(self.root, [], ["api/openapi/fragments/p6-missing.yaml"])

    def test_source_markers_must_balance(self):
        for text in (SOURCE.replace("components:", "  # >>> p6-fragment x\ncomponents:"),
                     SOURCE.replace("components:", "  # <<< p6-fragment x\ncomponents:"),
                     SOURCE + "  # >>> p6-fragment x\n  # <<< p6-fragment x\n"):
            with self.assertRaises(p6.ComposeError):
                p6.compose(text, [])

    # ---: CX < P3 < P6 in any run order -----------------------------------------

    def run_composer(self, name: str, text: str, root: Path, p3_fragments: list[Path]) -> str:
        with contextlib.redirect_stdout(io.StringIO()):
            if name == "cx":
                return cx.compose(text, cx.resolve_fragments(root, ["api/openapi/fragments/cx-*.yaml"], []))
            if name == "p3":
                return p3.compose(text, p3_fragments)
            return p6.compose(text, p6.resolve_fragments(root, ["api/openapi/fragments/p6-*.yaml"], []))

    def assert_any_order_fixed_point(self, start: str, root: Path, p3_fragments: list[Path]) -> str:
        results = {}
        for order in itertools.permutations(("cx", "p3", "p6")):
            text = start
            for name in order:
                text = self.run_composer(name, text, root, p3_fragments)
            results[order] = text
            # A second pass in any order changes nothing (every --check-only passes).
            for name in ("cx", "p3", "p6"):
                self.assertEqual(self.run_composer(name, text, root, p3_fragments), text, f"{order} then {name} is not a fixed point")
        outputs = set(results.values())
        self.assertEqual(len(outputs), 1, "run order changed the composed file")
        return outputs.pop()

    def test_r27_synthetic_any_run_order_is_byte_identical(self):
        self.frag("cx-limits.yaml", CX_FRAGMENT)
        self.frag("p6-marketplace.yaml", MARKET)
        tools = self.frag("p3-tool-registry.yaml", P3_FRAGMENT)
        p3_fragments = [tools, self.root / "api/openapi/fragments/p3-kill.yaml"]
        # Start from a source that already carries the P3 blocks (as the repository does).
        start = p3.compose(SOURCE, p3_fragments)
        out = self.assert_any_order_fixed_point(start, self.root, p3_fragments)
        markers = [line for line in out.splitlines() if line.startswith(("  # >>> cx-fragment", "  # BEGIN p3-fragment", "  # >>> p6-fragment"))]
        self.assertEqual([m.split()[1] for m in markers], [">>>", "BEGIN", ">>>"])
        self.assertIn("cx-fragment", markers[0])
        self.assertIn("p3-fragment", markers[1])
        self.assertIn("p6-fragment", markers[2])
        self.assertEqual(set(yaml.safe_load(out)["paths"]), {"/v1/agents", "/v1/cx/limits", "/v1/tools", "/v1/marketplace/listings"})

    def test_r27_p3_inserts_before_p6_blocks(self):
        self.frag("p6-marketplace.yaml", MARKET)
        with_p6 = p6.compose(SOURCE, self.resolve())
        tools = self.frag("p3-tool-registry.yaml", P3_FRAGMENT)
        out = p3.compose(with_p6, [tools])
        self.assertLess(out.index("# BEGIN p3-fragment"), out.index("# >>> p6-fragment"))
        self.assertEqual(p6.compose(out, self.resolve()), out)

    def test_r27_repository_any_run_order_is_byte_identical(self):
        committed = (ROOT / "api/openapi/platform-v1.yaml").read_text(encoding="utf-8")
        p3_fragments = [Path(p) for p in sorted(globlib.glob(str(ROOT / "api/openapi/fragments/p3-*.yaml")))]
        self.assertTrue(p3_fragments, "the repository carries P3 fragments")
        # Strip the CX and P6 blocks, keep P3's, then compose in every order.
        stripped = cx.compose(p6.compose(committed, []), [])
        self.assertNotIn("p6-fragment", stripped)
        cwd = os.getcwd()
        os.chdir(ROOT)
        try:
            out = self.assert_any_order_fixed_point(stripped, ROOT, p3_fragments)
        finally:
            os.chdir(cwd)
        self.assertEqual(out, committed)

    # --- CLI --------------------------------------------------------------------------------

    def cli(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, str(SCRIPT), *args], cwd=self.root, capture_output=True, text=True)

    def test_cli_flags_and_check_only(self):
        source = self.root / "platform-v1.yaml"
        source.write_text(SOURCE, encoding="utf-8")
        glob_args = ["--source", "platform-v1.yaml", "--glob", "api/openapi/fragments/p6-*.yaml"]
        self.assertNotEqual(self.cli(*glob_args).returncode, 0)
        self.assertNotEqual(self.cli(*glob_args, "--output", "platform-v1.yaml", "--check-only").returncode, 0)
        absent = self.cli(*glob_args, "--check-only")
        self.assertEqual(absent.returncode, 0, absent.stderr)
        self.assertIn("skip-if-absent", absent.stdout)
        self.frag("p6-marketplace.yaml", MARKET)
        stale = self.cli(*glob_args, "--check-only")
        self.assertEqual(stale.returncode, 1, stale.stdout + stale.stderr)
        written = self.cli(*glob_args, "--output", "platform-v1.yaml")
        self.assertEqual(written.returncode, 0, written.stderr)
        fresh = self.cli(*glob_args, "--check-only")
        self.assertEqual(fresh.returncode, 0, fresh.stderr)
        again = self.cli(*glob_args, "--output", "platform-v1.yaml")
        self.assertIn("unchanged", again.stdout)
        # A shell-expanded glob (several paths after one --glob) is accepted.
        self.frag("p6-later.yaml", LATER)
        expanded = self.cli("--source", "platform-v1.yaml", "--glob", "api/openapi/fragments/p6-marketplace.yaml", "api/openapi/fragments/p6-later.yaml", "--output", "platform-v1.yaml")
        self.assertEqual(expanded.returncode, 0, expanded.stderr)
        self.assertIn("/v1/later/runs", source.read_text(encoding="utf-8"))
        broken = self.frag("p6-broken.yaml", "components:\n  schemas:\n    X: {}\n")
        failed = self.cli(*glob_args, "--check-only")
        self.assertEqual(failed.returncode, 1)
        self.assertIn("p6-broken.yaml", failed.stderr)
        broken.unlink()
        missing = self.cli("--source", "missing.yaml", "--check-only")
        self.assertEqual(missing.returncode, 1)

    def test_repository_contract_is_current(self):
        source = (ROOT / "api/openapi/platform-v1.yaml").read_text(encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            fragments = p6.resolve_fragments(ROOT, ["api/openapi/fragments/p6-*.yaml"], [])
        self.assertIn("api/openapi/fragments/p6-marketplace.yaml", [name for name, _ in fragments])
        self.assertEqual(p6.compose(source, fragments), source)
        paths = yaml.safe_load(source)["paths"]
        for path in ("/v1/marketplace/listings", "/v1/marketplace/listings/{id}", "/v1/marketplace/listings/{id}/approve",
                     "/v1/marketplace/listings/{id}/clone", "/v1/marketplace/compositions"):
            self.assertIn(path, paths)


if __name__ == "__main__":
    unittest.main(verbosity=2)
