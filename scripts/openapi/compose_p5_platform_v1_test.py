#!/usr/bin/env python3
"""Tests for scripts/openapi/compose_p5_platform_v1.py.

Includes the ordering proof: the CX, P3, P4, P5 and P6 composers produce one
byte-identical platform-v1.yaml in every run order (CX < P3 < P4 < P5 < P6 managed
blocks), for a synthetic source and for the repository's own platform-v1.yaml.
"""
from __future__ import annotations

import contextlib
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
import compose_p4_platform_v1 as p4  # noqa: E402
import compose_p5_platform_v1 as p5  # noqa: E402
import compose_p6_platform_v1 as p6  # noqa: E402

SCRIPT = ROOT / "scripts/openapi/compose_p5_platform_v1.py"
FRAGMENTS = [f"api/openapi/fragments/{name}" for name in p5.EXPECTED_FRAGMENTS]
P4_FRAGMENTS = [f"api/openapi/fragments/{name}" for name in p4.EXPECTED_FRAGMENTS]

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

CONTEXT = """# P5 context firewall fragment comment
paths:
  /v1/context/retrievals:
    post:
      responses:
        '201': &ctxOk
          description: ok
        '404': *ctxOk
"""

SRE = """paths:
  /v1/sre/incidents:
    get:
      responses:
        '200': {description: ok}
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

P4_FRAGMENT = """paths:
  /v1/delegations:
    get:
      responses:
        '200': {description: ok}
"""

P6_FRAGMENT = """paths:
  /v1/marketplace/listings:
    get:
      responses:
        '200': {description: ok}
"""

COMPOSERS = ("cx", "p3", "p4", "p5", "p6")


class ComposeP5Test(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "api/openapi/fragments").mkdir(parents=True)

    def frag(self, name: str, body: str) -> Path:
        path = self.root / "api/openapi/fragments" / name
        path.write_text(body, encoding="utf-8")
        return path

    def resolve(self, root: Path | None = None) -> list:
        return p5.resolve_fragments(root or self.root, FRAGMENTS)

    # --- skip-if-absent, merge, idempotency ---------------------------------------------

    def test_absent_fragments_are_skipped_and_byte_identical(self):
        report: list[str] = []
        self.assertEqual(p5.resolve_fragments(self.root, FRAGMENTS, report), [])
        self.assertEqual(len(report), 6)
        self.assertTrue(all(line.startswith("skip-if-absent: api/openapi/fragments/p5-") for line in report))
        self.assertEqual(p5.compose(SOURCE, []), SOURCE)

    def test_fragments_merge_in_canonical_order_and_parse(self):
        self.frag("p5-sre.yaml", SRE)
        self.frag("p5-context-fw.yaml", CONTEXT)
        reversed_args = p5.resolve_fragments(self.root, list(reversed(FRAGMENTS)))
        out = p5.compose(SOURCE, reversed_args)
        self.assertEqual(out, p5.compose(SOURCE, self.resolve()))
        paths = yaml.safe_load(out)["paths"]
        self.assertEqual(set(paths), {"/v1/agents", "/v1/context/retrievals", "/v1/sre/incidents"})
        order = [line.split()[-1] for line in out.splitlines() if line.startswith(p5.BEGIN)]
        self.assertEqual(order, ["api/openapi/fragments/p5-context-fw.yaml", "api/openapi/fragments/p5-sre.yaml"])
        lines = out.splitlines()
        self.assertEqual(lines[lines.index("components:") - 1], "  # <<< p5-fragment api/openapi/fragments/p5-sre.yaml")
        self.assertNotIn("fragment comment", out)

    def test_idempotent_and_vanished_fragment_drops_out(self):
        self.frag("p5-context-fw.yaml", CONTEXT)
        once = p5.compose(SOURCE, self.resolve())
        self.assertEqual(p5.compose(once, self.resolve()), once)
        (self.root / "api/openapi/fragments/p5-context-fw.yaml").unlink()
        self.assertEqual(p5.compose(once, self.resolve()), SOURCE)

    # --- rejection -----------------------------------------------------------------------

    def test_conflicts_and_malformed_fragments_fail(self):
        cases = {
            "source path": "paths:\n  /v1/agents:\n    post:\n      responses: {}\n",
            "source anchor": "paths:\n  /v1/x:\n    get:\n      responses:\n        '404': &notfound {description: x}\n",
            "components": "components:\n  responses:\n    X:\n      description: x\n",
            "remote ref": "paths:\n  /v1/x:\n    get:\n      responses:\n        '200': {$ref: 'https://evil.example/x.yaml'}\n",
            "foreign alias": "paths:\n  /v1/x:\n    get:\n      responses:\n        '404': *notfound\n",
            "guarded substring": "paths:\n  /v1/x:\n    get:\n      responses:\n        '200':\n          description: x\n          x-schema: {additionalProperties: false}\n",
            "p4 marker": "paths:\n  # >>> p4-fragment other\n  /v1/x:\n    get: {}\n",
            "p5 marker": "paths:\n  # >>> p5-fragment other\n  /v1/x:\n    get: {}\n",
            "p6 marker": "paths:\n  # >>> p6-fragment other\n  /v1/x:\n    get: {}\n",
            "other top key": "openapi: 3.1.0\npaths:\n  /v1/x:\n    get: {}\n",
            "tabs": "paths:\n\t/v1/x: {}\n",
            "not a path": "paths:\n  v1/x:\n    get: {}\n",
            "empty": "",
            "invalid yaml": "paths:\n  /v1/x:\n    get: [1\n",
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.frag("p5-context-fw.yaml", body)
                with self.assertRaises(p5.ComposeError):
                    p5.compose(SOURCE, self.resolve())

    def test_cross_fragment_collisions_fail(self):
        self.frag("p5-context-fw.yaml", CONTEXT)
        self.frag("p5-sre.yaml", CONTEXT.replace("ctxOk", "other"))
        with self.assertRaisesRegex(p5.ComposeError, "collides"):
            p5.compose(SOURCE, self.resolve())
        self.frag("p5-sre.yaml", CONTEXT.replace("/v1/context/retrievals", "/v1/other"))
        with self.assertRaisesRegex(p5.ComposeError, "anchor"):
            p5.compose(SOURCE, self.resolve())

    def test_only_the_six_p5_fragments_are_accepted(self):
        self.assertEqual(len(p5.EXPECTED_FRAGMENTS), 6)
        for bad in ("api/openapi/fragments/p5-other.yaml", "api/openapi/fragments/p4-delegation.yaml", "api/openapi/fragments/cx-audit-trail.yaml"):
            with self.assertRaisesRegex(p5.ComposeError, "unexpected fragment"):
                p5.resolve_fragments(self.root, [bad])
        with self.assertRaisesRegex(p5.ComposeError, "listed twice"):
            self.frag("p5-context-fw.yaml", CONTEXT)
            p5.resolve_fragments(self.root, [FRAGMENTS[0], FRAGMENTS[0]])
        with self.assertRaisesRegex(p5.ComposeError, "outside the repository"):
            p5.resolve_fragments(self.root, ["../p5-context-fw.yaml"])

    def test_source_markers_must_balance(self):
        for text in (SOURCE.replace("components:", "  # >>> p5-fragment x\ncomponents:"),
                     SOURCE.replace("components:", "  # <<< p5-fragment x\ncomponents:"),
                     SOURCE + "  # >>> p5-fragment x\n  # <<< p5-fragment x\n"):
            with self.assertRaises(p5.ComposeError):
                p5.compose(text, [])

    # ---: CX < P3 < P4 < P5 < P6 in every run order ---------------------------

    def run_composer(self, name: str, text: str, root: Path, p3_fragments: list[Path]) -> str:
        with contextlib.redirect_stdout(io.StringIO()):
            if name == "cx":
                return cx.compose(text, cx.resolve_fragments(root, ["api/openapi/fragments/cx-*.yaml"], []))
            if name == "p3":
                return p3.compose(text, p3_fragments)
            if name == "p4":
                return p4.compose(text, p4.resolve_fragments(root, P4_FRAGMENTS))
            if name == "p5":
                return p5.compose(text, p5.resolve_fragments(root, FRAGMENTS))
            return p6.compose(text, p6.resolve_fragments(root, ["api/openapi/fragments/p6-*.yaml"], []))

    def assert_any_order_fixed_point(self, start: str, root: Path, p3_fragments: list[Path]) -> str:
        results = {}
        for order in itertools.permutations(COMPOSERS):
            text = start
            for name in order:
                text = self.run_composer(name, text, root, p3_fragments)
            results[order] = text
            # A second pass in any order changes nothing (every --check-only passes).
            for name in COMPOSERS:
                self.assertEqual(self.run_composer(name, text, root, p3_fragments), text, f"{order} then {name} is not a fixed point")
        self.assertEqual(len(results), 120)
        outputs = set(results.values())
        self.assertEqual(len(outputs), 1, "run order changed the composed file")
        return outputs.pop()

    def test_r27c_synthetic_every_run_order_is_byte_identical(self):
        self.frag("cx-limits.yaml", CX_FRAGMENT)
        self.frag("p6-marketplace.yaml", P6_FRAGMENT)
        self.frag("p4-delegation.yaml", P4_FRAGMENT)
        self.frag("p5-context-fw.yaml", CONTEXT)
        self.frag("p5-sre.yaml", SRE)
        tools = self.frag("p3-tool-registry.yaml", P3_FRAGMENT)
        p3_fragments = [tools]
        start = p3.compose(SOURCE, p3_fragments)
        out = self.assert_any_order_fixed_point(start, self.root, p3_fragments)
        markers = [line for line in out.splitlines() if line.startswith(("  # >>> cx-fragment", "  # BEGIN p3-fragment", "  # >>> p4-fragment", "  # >>> p5-fragment", "  # >>> p6-fragment"))]
        self.assertEqual([m.split()[2] for m in markers], ["cx-fragment", "p3-fragment", "p4-fragment", "p5-fragment", "p5-fragment", "p6-fragment"])
        self.assertEqual(set(yaml.safe_load(out)["paths"]), {"/v1/agents", "/v1/cx/limits", "/v1/tools", "/v1/delegations", "/v1/context/retrievals", "/v1/sre/incidents", "/v1/marketplace/listings"})

    def test_r27c_p5_inserts_before_p6_and_after_p4(self):
        self.frag("p6-marketplace.yaml", P6_FRAGMENT)
        self.frag("p5-context-fw.yaml", CONTEXT)
        with_p6 = self.run_composer("p6", SOURCE, self.root, [])
        with_p5 = p5.compose(with_p6, self.resolve())
        self.assertLess(with_p5.index("# >>> p5-fragment"), with_p5.index("# >>> p6-fragment"))
        self.frag("p4-delegation.yaml", P4_FRAGMENT)
        out = self.run_composer("p4", with_p5, self.root, [])
        self.assertLess(out.index("# >>> p4-fragment"), out.index("# >>> p5-fragment"))
        self.assertEqual(p5.compose(out, self.resolve()), out)

    def test_r27c_repository_every_run_order_is_byte_identical(self):
        committed = (ROOT / "api/openapi/platform-v1.yaml").read_text(encoding="utf-8")
        p3_fragments = [ROOT / "api/openapi/fragments" / name for name in p3.EXPECTED_FRAGMENTS if (ROOT / "api/openapi/fragments" / name).is_file()]
        self.assertTrue(p3_fragments, "the repository carries P3 fragments")
        # Strip the CX, P4, P5 and P6 blocks, keep P3's, then compose in all 120 orders.
        stripped = cx.compose(p4.compose(p5.compose(p6.compose(committed, []), []), []), [])
        for marker in ("p6-fragment", "p5-fragment", "p4-fragment", "cx-fragment"):
            self.assertNotIn(marker, stripped)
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
        frag_args = ["--source", "platform-v1.yaml"] + [arg for f in FRAGMENTS for arg in ("--fragments", f)]
        self.assertNotEqual(self.cli(*frag_args).returncode, 0, "one of --output/--check-only is required")
        self.assertNotEqual(self.cli(*frag_args, "--output", "platform-v1.yaml", "--check-only").returncode, 0, "mutually exclusive")
        absent = self.cli(*frag_args, "--check-only")
        self.assertEqual(absent.returncode, 0, absent.stderr)
        self.assertEqual(absent.stdout.count("skip-if-absent"), 6)
        self.frag("p5-context-fw.yaml", CONTEXT)
        stale = self.cli(*frag_args, "--check-only")
        self.assertEqual(stale.returncode, 1, stale.stdout + stale.stderr)
        self.assertEqual(source.read_text(encoding="utf-8"), SOURCE, "--check-only never writes")
        written = self.cli(*frag_args, "--output", "platform-v1.yaml")
        self.assertEqual(written.returncode, 0, written.stderr)
        fresh = self.cli(*frag_args, "--check-only")
        self.assertEqual(fresh.returncode, 0, fresh.stderr)
        again = self.cli(*frag_args, "--output", "platform-v1.yaml")
        self.assertIn("unchanged", again.stdout)
        # A later fragment PR lands its file: the same --check-only fails until --output runs,
        # with no edit to this script.
        self.frag("p5-availability.yaml", "paths:\n  /v1/availability/slos:\n    get:\n      responses:\n        '200': {description: ok}\n")
        self.assertEqual(self.cli(*frag_args, "--check-only").returncode, 1)
        self.assertEqual(self.cli(*frag_args, "--output", "platform-v1.yaml").returncode, 0)
        self.assertEqual(self.cli(*frag_args, "--check-only").returncode, 0)
        broken = self.frag("p5-sre.yaml", "components:\n  schemas:\n    X: {}\n")
        failed = self.cli(*frag_args, "--check-only")
        self.assertEqual(failed.returncode, 1)
        self.assertIn("p5-sre.yaml", failed.stderr)
        broken.unlink()
        self.assertEqual(self.cli("--source", "missing.yaml", "--check-only").returncode, 1)
        self.assertEqual(self.cli("--source", "platform-v1.yaml", "--fragments", "api/openapi/fragments/p5-x.yaml", "--check-only").returncode, 1)

    def test_repository_contract_is_current(self):
        source = (ROOT / "api/openapi/platform-v1.yaml").read_text(encoding="utf-8")
        fragments = p5.resolve_fragments(ROOT, FRAGMENTS)
        self.assertIn("api/openapi/fragments/p5-context-fw.yaml", [name for name, _ in fragments])
        self.assertEqual(p5.compose(source, fragments), source)
        paths = yaml.safe_load(source)["paths"]
        for path in ("/v1/context/sources/{source_id}/acl", "/v1/context/retrievals"):
            self.assertIn(path, paths)
        self.assertEqual(set(paths["/v1/context/sources/{source_id}/acl"]), {"get", "put"})
        self.assertEqual(set(paths["/v1/context/retrievals"]), {"post"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
