#!/usr/bin/env python3
"""Tests for scripts/openapi/compose_p4_platform_v1.py.

Includes the (extended) ordering proof: the CX, P3, P4 and P6 composers produce
one byte-identical platform-v1.yaml in every run order (CX < P3 < P4 < P6 managed blocks),
for a synthetic source and for the repository's own platform-v1.yaml.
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
import compose_p6_platform_v1 as p6  # noqa: E402

SCRIPT = ROOT / "scripts/openapi/compose_p4_platform_v1.py"
FRAGMENTS = [f"api/openapi/fragments/{name}" for name in p4.EXPECTED_FRAGMENTS]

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

DELEGATION = """# P4 delegation fragment comment
paths:
  /v1/delegations:
    get:
      responses:
        '200': &dlgOk
          description: ok
        '404': *dlgOk
"""

RISK = """paths:
  /v1/risk/scores:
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

P6_FRAGMENT = """paths:
  /v1/marketplace/listings:
    get:
      responses:
        '200': {description: ok}
"""

COMPOSERS = ("cx", "p3", "p4", "p6")


class ComposeP4Test(unittest.TestCase):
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
        return p4.resolve_fragments(root or self.root, FRAGMENTS)

    # --- skip-if-absent, merge, idempotency ---------------------------------------------

    def test_absent_fragments_are_skipped_and_byte_identical(self):
        report: list[str] = []
        self.assertEqual(p4.resolve_fragments(self.root, FRAGMENTS, report), [])
        self.assertEqual(len(report), 6)
        self.assertTrue(all(line.startswith("skip-if-absent: api/openapi/fragments/p4-") for line in report))
        self.assertEqual(p4.compose(SOURCE, []), SOURCE)

    def test_fragments_merge_in_canonical_order_and_parse(self):
        self.frag("p4-risk.yaml", RISK)
        self.frag("p4-delegation.yaml", DELEGATION)
        reversed_args = p4.resolve_fragments(self.root, list(reversed(FRAGMENTS)))
        out = p4.compose(SOURCE, reversed_args)
        self.assertEqual(out, p4.compose(SOURCE, self.resolve()))
        paths = yaml.safe_load(out)["paths"]
        self.assertEqual(set(paths), {"/v1/agents", "/v1/delegations", "/v1/risk/scores"})
        order = [line.split()[-1] for line in out.splitlines() if line.startswith(p4.BEGIN)]
        self.assertEqual(order, ["api/openapi/fragments/p4-delegation.yaml", "api/openapi/fragments/p4-risk.yaml"])
        lines = out.splitlines()
        self.assertEqual(lines[lines.index("components:") - 1], "  # <<< p4-fragment api/openapi/fragments/p4-risk.yaml")
        self.assertNotIn("fragment comment", out)

    def test_idempotent_and_vanished_fragment_drops_out(self):
        self.frag("p4-delegation.yaml", DELEGATION)
        once = p4.compose(SOURCE, self.resolve())
        self.assertEqual(p4.compose(once, self.resolve()), once)
        (self.root / "api/openapi/fragments/p4-delegation.yaml").unlink()
        self.assertEqual(p4.compose(once, self.resolve()), SOURCE)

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
            "p6 marker": "paths:\n  # >>> p6-fragment other\n  /v1/x:\n    get: {}\n",
            "other top key": "openapi: 3.1.0\npaths:\n  /v1/x:\n    get: {}\n",
            "tabs": "paths:\n\t/v1/x: {}\n",
            "not a path": "paths:\n  v1/x:\n    get: {}\n",
            "empty": "",
            "invalid yaml": "paths:\n  /v1/x:\n    get: [1\n",
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.frag("p4-delegation.yaml", body)
                with self.assertRaises(p4.ComposeError):
                    p4.compose(SOURCE, self.resolve())

    def test_cross_fragment_collisions_fail(self):
        self.frag("p4-delegation.yaml", DELEGATION)
        self.frag("p4-risk.yaml", DELEGATION.replace("dlgOk", "other"))
        with self.assertRaisesRegex(p4.ComposeError, "collides"):
            p4.compose(SOURCE, self.resolve())
        self.frag("p4-risk.yaml", DELEGATION.replace("/v1/delegations", "/v1/other"))
        with self.assertRaisesRegex(p4.ComposeError, "anchor"):
            p4.compose(SOURCE, self.resolve())

    def test_only_the_six_p4_fragments_are_accepted(self):
        # p4-autonomy.yaml is appended last;: the four flywheel fragments left with the data plane.
        self.assertEqual(p4.EXPECTED_FRAGMENTS, ("p4-delegation.yaml", "p4-workload-identity.yaml", "p4-risk.yaml", "p4-hitl-approval.yaml",
                                                 "p4-maker-checker.yaml", "p4-autonomy.yaml"))
        for bad in ("api/openapi/fragments/p4-other.yaml", "api/openapi/fragments/p6-shadow.yaml", "api/openapi/fragments/cx-audit-trail.yaml",
                    "api/openapi/fragments/p4-mining-v1.yaml", "api/openapi/fragments/p4-routing.yaml",
                    "api/openapi/fragments/p4-quality.yaml", "api/openapi/fragments/p4-workforce.yaml"):
            with self.assertRaisesRegex(p4.ComposeError, "unexpected fragment"):
                p4.resolve_fragments(self.root, [bad])
        with self.assertRaisesRegex(p4.ComposeError, "listed twice"):
            self.frag("p4-delegation.yaml", DELEGATION)
            p4.resolve_fragments(self.root, [FRAGMENTS[0], FRAGMENTS[0]])
        with self.assertRaisesRegex(p4.ComposeError, "outside the repository"):
            p4.resolve_fragments(self.root, ["../p4-delegation.yaml"])

    def test_source_markers_must_balance(self):
        for text in (SOURCE.replace("components:", "  # >>> p4-fragment x\ncomponents:"),
                     SOURCE.replace("components:", "  # <<< p4-fragment x\ncomponents:"),
                     SOURCE + "  # >>> p4-fragment x\n  # <<< p4-fragment x\n"):
            with self.assertRaises(p4.ComposeError):
                p4.compose(text, [])

    # --- (extended): CX < P3 < P4 < P6 in every run order ----------------------

    def run_composer(self, name: str, text: str, root: Path, p3_fragments: list[Path]) -> str:
        with contextlib.redirect_stdout(io.StringIO()):
            if name == "cx":
                return cx.compose(text, cx.resolve_fragments(root, ["api/openapi/fragments/cx-*.yaml"], []))
            if name == "p3":
                return p3.compose(text, p3_fragments)
            if name == "p4":
                return p4.compose(text, p4.resolve_fragments(root, FRAGMENTS))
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
        self.assertEqual(len(results), 24)
        outputs = set(results.values())
        self.assertEqual(len(outputs), 1, "run order changed the composed file")
        return outputs.pop()

    def test_r27_synthetic_every_run_order_is_byte_identical(self):
        self.frag("cx-limits.yaml", CX_FRAGMENT)
        self.frag("p6-marketplace.yaml", P6_FRAGMENT)
        self.frag("p4-delegation.yaml", DELEGATION)
        self.frag("p4-risk.yaml", RISK)
        tools = self.frag("p3-tool-registry.yaml", P3_FRAGMENT)
        p3_fragments = [tools]
        # Start from a source that already carries the P3 blocks (as the repository does).
        start = p3.compose(SOURCE, p3_fragments)
        out = self.assert_any_order_fixed_point(start, self.root, p3_fragments)
        markers = [line for line in out.splitlines() if line.startswith(("  # >>> cx-fragment", "  # BEGIN p3-fragment", "  # >>> p4-fragment", "  # >>> p6-fragment"))]
        self.assertEqual([m.split()[2] for m in markers], ["cx-fragment", "p3-fragment", "p4-fragment", "p4-fragment", "p6-fragment"])
        self.assertEqual(set(yaml.safe_load(out)["paths"]), {"/v1/agents", "/v1/cx/limits", "/v1/tools", "/v1/delegations", "/v1/risk/scores", "/v1/marketplace/listings"})

    def test_r27_p3_inserts_before_p4_and_p4_before_p6(self):
        self.frag("p6-marketplace.yaml", P6_FRAGMENT)
        self.frag("p4-delegation.yaml", DELEGATION)
        with_p6 = self.run_composer("p6", SOURCE, self.root, [])
        with_p4 = p4.compose(with_p6, self.resolve())
        self.assertLess(with_p4.index("# >>> p4-fragment"), with_p4.index("# >>> p6-fragment"))
        tools = self.frag("p3-tool-registry.yaml", P3_FRAGMENT)
        out = p3.compose(with_p4, [tools])
        self.assertLess(out.index("# BEGIN p3-fragment"), out.index("# >>> p4-fragment"))
        # P3 with only P4 blocks present (no P6) still goes first.
        only_p4 = p4.compose(SOURCE, self.resolve())
        self.assertLess(p3.compose(only_p4, [tools]).index("# BEGIN p3-fragment"), p3.compose(only_p4, [tools]).index("# >>> p4-fragment"))

    def test_r27c_p4_inserts_before_p5_fragment_blocks(self):
        # a p5-fragment block is a later composer's;
        # P4 path blocks go before it (and before P6), and a re-run is a fixed point.
        p5_block = "  # >>> p5-fragment api/openapi/fragments/p5-context-fw.yaml\n  /v1/context/retrievals:\n    post: {}\n  # <<< p5-fragment api/openapi/fragments/p5-context-fw.yaml\n"
        with_p5 = SOURCE.replace("components:", p5_block + "components:")
        self.frag("p4-delegation.yaml", DELEGATION)
        out = p4.compose(with_p5, self.resolve())
        self.assertLess(out.index("# >>> p4-fragment"), out.index("# >>> p5-fragment"))
        self.assertEqual(p4.compose(out, self.resolve()), out)
        self.frag("p6-marketplace.yaml", P6_FRAGMENT)
        with_p6 = self.run_composer("p6", out, self.root, [])
        self.assertLess(with_p6.index("# >>> p5-fragment"), with_p6.index("# >>> p6-fragment"))
        self.assertEqual(p4.compose(with_p6, self.resolve()), with_p6)

    def test_r27_repository_every_run_order_is_byte_identical(self):
        committed = (ROOT / "api/openapi/platform-v1.yaml").read_text(encoding="utf-8")
        p3_fragments = [ROOT / "api/openapi/fragments" / name for name in p3.EXPECTED_FRAGMENTS if (ROOT / "api/openapi/fragments" / name).is_file()]
        self.assertTrue(p3_fragments, "the repository carries P3 fragments")
        # Strip the CX, P4 and P6 blocks, keep P3's, then compose in all 24 orders.
        stripped = cx.compose(p4.compose(p6.compose(committed, []), []), [])
        self.assertNotIn("p6-fragment", stripped)
        self.assertNotIn("p4-fragment", stripped)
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
        self.frag("p4-delegation.yaml", DELEGATION)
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
        self.frag("p4-maker-checker.yaml", "paths:\n  /v1/change-requests:\n    get:\n      responses:\n        '200': {description: ok}\n")
        self.assertEqual(self.cli(*frag_args, "--check-only").returncode, 1)
        self.assertEqual(self.cli(*frag_args, "--output", "platform-v1.yaml").returncode, 0)
        self.assertEqual(self.cli(*frag_args, "--check-only").returncode, 0)
        broken = self.frag("p4-risk.yaml", "components:\n  schemas:\n    X: {}\n")
        failed = self.cli(*frag_args, "--check-only")
        self.assertEqual(failed.returncode, 1)
        self.assertIn("p4-risk.yaml", failed.stderr)
        broken.unlink()
        self.assertEqual(self.cli("--source", "missing.yaml", "--check-only").returncode, 1)
        self.assertEqual(self.cli("--source", "platform-v1.yaml", "--fragments", "api/openapi/fragments/p4-x.yaml", "--check-only").returncode, 1)

    def test_repository_contract_is_current(self):
        source = (ROOT / "api/openapi/platform-v1.yaml").read_text(encoding="utf-8")
        fragments = p4.resolve_fragments(ROOT, FRAGMENTS)
        self.assertIn("api/openapi/fragments/p4-delegation.yaml", [name for name, _ in fragments])
        self.assertEqual(p4.compose(source, fragments), source)
        paths = yaml.safe_load(source)["paths"]
        for path in ("/v1/delegations", "/v1/delegations/{id}", "/v1/delegations/{id}/revoke"):
            self.assertIn(path, paths)
        self.assertNotIn("/v1/delegations/{id}/approve", paths)


if __name__ == "__main__":
    unittest.main(verbosity=2)
