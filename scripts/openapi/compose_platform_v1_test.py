#!/usr/bin/env python3
"""Tests for scripts/openapi/compose_platform_v1.py (the P2 composer).

Includes the ordering proof: P2 blocks sit before every other managed block
(P2 < CX < P3 < P4 < P5 < P6), and the six composers reach one byte-identical file in every
run order, for a synthetic source and for the repository's own platform-v1.yaml. Also the
data-plane guard: the committed document, the fragments and every composer's fragment set
carry nothing the data-plane split manifest (scripts/split/dataeval-paths.txt) lists.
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
sys.path.insert(0, str(ROOT / "scripts/split"))
import compose_cx_platform_v1 as cx  # noqa: E402
import compose_p3_platform_v1 as p3  # noqa: E402
import compose_p4_platform_v1 as p4  # noqa: E402
import compose_p5_platform_v1 as p5  # noqa: E402
import compose_p6_platform_v1 as p6  # noqa: E402
import compose_platform_v1 as p2  # noqa: E402
from check_manifest import covers, read_entries  # noqa: E402

SCRIPT = ROOT / "scripts/openapi/compose_platform_v1.py"
FRAGMENTS = [f"api/openapi/fragments/{name}" for name in p2.EXPECTED_FRAGMENTS]
COMPOSERS = ("p2", "cx", "p3", "p4", "p5", "p6")
GATEWAY_FRAGMENT = "api/openapi/fragments/p2-model-gateway.yaml"
# Path prefixes of the data plane: the routes left agent-guard with dataeval.
DATA_PREFIXES = ("/v1/datasets", "/v1/dataset-versions", "/v1/rubrics", "/v1/queues", "/v1/lineage", "/v1/records",
                 "/v1/mining-", "/v1/benchmarks", "/v1/intake", "/v1/support-link", "/v1/onboarding",
                 "/v1/evaluation-runs", "/v1/eval/", "/v1/gold-", "/v1/partners", "/v1/qualification",
                 "/v1/workforce", "/v1/tenant-gold")
# Unmounted with the run-start gate; its handler stays uncomposed in invoke.
BREAK_GLASS = "/v1/agents/{id}/runs/break-glass"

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

GATEWAY = """# model gateway fragment comment
paths:
  /api/v1/model-gateway/completions:
    post:
      responses:
        '200': {description: ok, content: {application/json: {schema: {$ref: '#/components/schemas/ErrorV1'}}}}
        '503': &gwDown
          description: unavailable
        '504': *gwDown
"""

CX_FRAGMENT = "paths:\n  /v1/cx/limits:\n    get:\n      responses:\n        '200': {description: ok}\n"
P3_FRAGMENT = "paths:\n  /v1/tools:\n    get:\n      responses:\n        '200': {description: ok}\n"
P4_FRAGMENT = "paths:\n  /v1/delegations:\n    get:\n      responses:\n        '200': {description: ok}\n"
P5_FRAGMENT = "paths:\n  /v1/sre/incidents:\n    get:\n      responses:\n        '200': {description: ok}\n"
P6_FRAGMENT = "paths:\n  /v1/marketplace/listings:\n    get:\n      responses:\n        '200': {description: ok}\n"


class ComposeP2Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "api/openapi/fragments").mkdir(parents=True)
        self.cwd = os.getcwd()
        os.chdir(self.root)
        self.addCleanup(os.chdir, self.cwd)

    def frag(self, name: str, text: str) -> Path:
        path = self.root / "api/openapi/fragments" / name
        path.write_text(text, encoding="utf-8")
        return path

    def resolve(self, items=None):
        return p2.resolve_fragments(self.root, list(FRAGMENTS if items is None else items))

    # --- behaviour --------------------------------------------------------------------------

    def test_absent_fragments_are_skipped_and_byte_identical(self):
        report: list[str] = []
        self.assertEqual(p2.resolve_fragments(self.root, FRAGMENTS, report), [])
        self.assertEqual(report, [f"skip-if-absent: {GATEWAY_FRAGMENT}"])
        self.assertTrue(all(line.startswith("skip-if-absent: ") for line in report))
        self.assertEqual(p2.compose(SOURCE, []), SOURCE)

    def test_fragment_merges_and_parses(self):
        self.frag("p2-model-gateway.yaml", GATEWAY)
        out = p2.compose(SOURCE, self.resolve())
        markers = [line.split()[-1] for line in out.splitlines() if line.startswith(p2.BEGIN)]
        self.assertEqual(markers, [GATEWAY_FRAGMENT])
        self.assertNotIn("model gateway fragment comment", out)
        loaded = yaml.safe_load(out)
        self.assertEqual(list(loaded["paths"]), ["/v1/agents", "/api/v1/model-gateway/completions"])
        self.assertTrue(out.startswith(SOURCE.split("components:")[0]))
        self.assertTrue(out.endswith("components:\n  schemas:\n    ErrorV1:\n      type: object\n"))

    def test_idempotent_and_vanished_fragment_drops_out(self):
        gateway = self.frag("p2-model-gateway.yaml", GATEWAY)
        once = p2.compose(SOURCE, self.resolve())
        self.assertNotEqual(once, SOURCE)
        self.assertEqual(p2.compose(once, self.resolve()), once)
        gateway.unlink()
        dropped = p2.compose(once, self.resolve())
        self.assertNotIn("model-gateway", dropped)
        self.assertEqual(dropped, SOURCE)
        self.assertEqual(p2.compose(once, []), SOURCE)

    def test_invalid_and_conflicting_fragments_fail(self):
        cases = {
            "invalid_yaml": "paths:\n  /v1/x:\n    get: {responses: [\n",
            "existing_path": "paths:\n  /v1/agents:\n    get: {}\n",
            "anchor_collision": "paths:\n  /v1/x:\n    get:\n      responses:\n        '404': &notfound\n          description: x\n",
            "foreign_alias": "paths:\n  /v1/x:\n    get:\n      responses:\n        '404': *notfound\n",
            "non_local_ref": "paths:\n  /v1/x:\n    get: {responses: {'200': {$ref: 'https://evil.example/x.yaml'}}}\n",
            "guarded_substring": "paths:\n  /v1/x:\n    post:\n      requestBody: {content: {application/json: {schema: {type: object, additionalProperties: false}}}}\n",
            "components": "components:\n  responses:\n    Nope:\n      description: x\n",
            "marker_inside": "paths:\n  # >>> p2-fragment x\n  /v1/x:\n    get: {}\n",
            "other_marker_inside": "paths:\n  # >>> p5-fragment x\n  /v1/x:\n    get: {}\n",
            "no_paths": "paths:\n",
            "tabs": "paths:\n  /v1/x:\n\tget: {}\n",
            "not_mapping": "paths:\n  - /v1/x\n",
        }
        for name, text in cases.items():
            with self.subTest(name):
                self.frag("p2-model-gateway.yaml", text)
                with self.assertRaises(p2.ComposeError):
                    p2.compose(SOURCE, self.resolve())

    def test_cross_fragment_collisions_fail(self):
        # One P2 fragment is left, so two colliding fragments reach compose() directly: the
        # second is the gateway fragment's copy in another directory.
        first = (GATEWAY_FRAGMENT, self.frag("p2-model-gateway.yaml", GATEWAY))
        (self.root / "copy").mkdir()
        copy = self.root / "copy/p2-model-gateway.yaml"
        copy.write_text(GATEWAY.replace("gwDown", "gwOther"), encoding="utf-8")
        with self.assertRaisesRegex(p2.ComposeError, "collides"):
            p2.compose(SOURCE, [first, ("copy/p2-model-gateway.yaml", copy)])
        copy.write_text(GATEWAY.replace("/api/v1/model-gateway/completions", "/api/v1/other"), encoding="utf-8")
        with self.assertRaisesRegex(p2.ComposeError, "anchor"):
            p2.compose(SOURCE, [first, ("copy/p2-model-gateway.yaml", copy)])

    def test_only_the_p2_fragment_is_accepted(self):
        self.assertEqual(p2.EXPECTED_FRAGMENTS, ("p2-model-gateway.yaml",))
        # The fragments that left with the data plane are unexpected, as is any other name.
        for name in ("p2-other.yaml", "p2-qualification.yaml", "p2-attestation.yaml", "p2-notifications.yaml", "p2-gold-export.yaml"):
            with self.subTest(name):
                self.frag(name, GATEWAY)
                with self.assertRaisesRegex(p2.ComposeError, "unexpected fragment"):
                    self.resolve([f"api/openapi/fragments/{name}"])
        (self.root / "api/openapi/fragments/p2-model-gateway.yaml").mkdir()
        with self.assertRaisesRegex(p2.ComposeError, "not a file"):
            self.resolve()
        (self.root / "api/openapi/fragments/p2-model-gateway.yaml").rmdir()
        self.frag("p2-model-gateway.yaml", GATEWAY)
        with self.assertRaisesRegex(p2.ComposeError, "listed twice"):
            self.resolve([GATEWAY_FRAGMENT, f"./{GATEWAY_FRAGMENT}"])
        (self.root / "outside").mkdir()
        (self.root / "outside/p2-model-gateway.yaml").write_text(GATEWAY)
        with self.assertRaisesRegex(p2.ComposeError, "outside the repository"):
            p2.resolve_fragments(self.root / "api", ["../outside/p2-model-gateway.yaml"])

    def test_source_markers_must_balance(self):
        for text in (SOURCE.replace("components:", "  # >>> p2-fragment x\ncomponents:"),
                     SOURCE.replace("components:", "  # <<< p2-fragment x\ncomponents:"),
                     SOURCE.replace("components:", "  # >>> p2-fragment x\n  # >>> p2-fragment y\n  # <<< p2-fragment y\n  # <<< p2-fragment x\ncomponents:"),
                     SOURCE + "  # >>> p2-fragment x\n  # <<< p2-fragment x\n"):
            with self.assertRaises(p2.ComposeError):
                p2.compose(text, [])

    def test_inserts_before_the_first_later_managed_block(self):
        self.frag("p2-model-gateway.yaml", GATEWAY)
        for marker in ("  # >>> cx-fragment a\n", "  # BEGIN p3-fragment a\n", "  # >>> p4-fragment a\n",
                       "  # >>> p5-fragment a\n", "  # >>> p6-fragment a\n"):
            with self.subTest(marker.strip()):
                end = marker.replace(">>>", "<<<").replace("BEGIN", "END")
                source = SOURCE.replace("components:", marker + "  /v1/later:\n    get: {}\n" + end + "components:")
                out = p2.compose(source, self.resolve())
                self.assertLess(out.index(p2.BEGIN), out.index(marker))
                self.assertLess(out.index("  /v1/agents:"), out.index(p2.BEGIN))

    # --- ordering proof: P2 < CX < P3 < P4 < P5 < P6 in every run order ---------------------

    def run_composer(self, name: str, text: str, root: Path, p3_fragments: list[Path]) -> str:
        with contextlib.redirect_stdout(io.StringIO()):
            if name == "p2":
                return p2.compose(text, p2.resolve_fragments(root, FRAGMENTS))
            if name == "cx":
                return cx.compose(text, cx.resolve_fragments(root, ["api/openapi/fragments/cx-*.yaml"], []))
            if name == "p3":
                return p3.compose(text, p3_fragments)
            if name == "p4":
                return p4.compose(text, p4.resolve_fragments(root, [f"api/openapi/fragments/{n}" for n in p4.EXPECTED_FRAGMENTS]))
            if name == "p5":
                return p5.compose(text, p5.resolve_fragments(root, [f"api/openapi/fragments/{n}" for n in p5.EXPECTED_FRAGMENTS]))
            return p6.compose(text, p6.resolve_fragments(root, ["api/openapi/fragments/p6-*.yaml"], []))

    def fixed_point(self, start: str, root: Path, p3_fragments: list[Path], orders) -> str:
        outputs = set()
        for order in orders:
            text = start
            for name in order:
                text = self.run_composer(name, text, root, p3_fragments)
            for name in COMPOSERS:
                self.assertEqual(self.run_composer(name, text, root, p3_fragments), text, f"{order} then {name} is not a fixed point")
            outputs.add(text)
        self.assertEqual(len(outputs), 1, "run order changed the composed file")
        return outputs.pop()

    def test_synthetic_every_run_order_is_byte_identical(self):
        self.frag("p2-model-gateway.yaml", GATEWAY)
        self.frag("cx-limits.yaml", CX_FRAGMENT)
        self.frag("p4-delegation.yaml", P4_FRAGMENT)
        self.frag("p5-sre.yaml", P5_FRAGMENT)
        self.frag("p6-marketplace.yaml", P6_FRAGMENT)
        p3_fragments = [self.frag("p3-tool-registry.yaml", P3_FRAGMENT)]
        start = p3.compose(SOURCE, p3_fragments)
        orders = list(itertools.permutations(COMPOSERS))
        self.assertEqual(len(orders), 720)
        out = self.fixed_point(start, self.root, p3_fragments, orders)
        kinds = [line.split()[2] for line in out.splitlines()
                 if line.startswith(("  # >>> p2-fragment", "  # >>> cx-fragment", "  # BEGIN p3-fragment", "  # >>> p4-fragment", "  # >>> p5-fragment", "  # >>> p6-fragment"))]
        self.assertEqual(kinds, ["p2-fragment", "cx-fragment", "p3-fragment", "p4-fragment", "p5-fragment", "p6-fragment"])

    def test_repository_run_orders_are_byte_identical(self):
        committed = (ROOT / "api/openapi/platform-v1.yaml").read_text(encoding="utf-8")
        p3_fragments = [ROOT / "api/openapi/fragments" / n for n in p3.EXPECTED_FRAGMENTS if (ROOT / "api/openapi/fragments" / n).is_file()]
        stripped = cx.compose(p2.compose(p4.compose(p5.compose(p6.compose(committed, []), []), []), []), [])
        for marker in ("p2-fragment", "cx-fragment", "p4-fragment", "p5-fragment", "p6-fragment"):
            self.assertNotIn(marker, stripped)
        # P2 at every position of the canonical order, plus the full reverse order.
        rest = list(COMPOSERS[1:])
        orders = [tuple(rest[:i] + ["p2"] + rest[i:]) for i in range(len(rest) + 1)] + [tuple(reversed(COMPOSERS))]
        os.chdir(ROOT)
        out = self.fixed_point(stripped, ROOT, p3_fragments, orders)
        self.assertEqual(out, committed)

    # --- CLI --------------------------------------------------------------------------------

    def cli(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, str(SCRIPT), *args], cwd=self.root, capture_output=True, text=True)

    def test_cli_flags_and_check_only(self):
        (self.root / "api/openapi/platform-v1.yaml").write_text(SOURCE, encoding="utf-8")
        gateway = self.frag("p2-model-gateway.yaml", GATEWAY)
        args = ["--source", "api/openapi/platform-v1.yaml", *itertools.chain.from_iterable(("--fragments", f) for f in FRAGMENTS)]
        stale = self.cli(*args, "--check-only")
        self.assertEqual(stale.returncode, 1)
        self.assertIn("out of date", stale.stderr)
        wrote = self.cli(*args, "--output", "api/openapi/platform-v1.yaml")
        self.assertEqual(wrote.returncode, 0, wrote.stderr)
        self.assertIn(f"wrote api/openapi/platform-v1.yaml with P2 fragments ({GATEWAY_FRAGMENT})", wrote.stdout)
        self.assertEqual(self.cli(*args, "--check-only").returncode, 0)
        unchanged = self.cli(*args, "--output", "api/openapi/platform-v1.yaml")
        self.assertIn("unchanged", unchanged.stdout)
        self.assertEqual(self.cli(*args).returncode, 2)  # one of --output / --check-only required
        self.assertEqual(self.cli(*args, "--check-only", "--output", "x").returncode, 2)
        self.frag("p2-model-gateway.yaml", "paths:\n  /v1/x:\n    get: {responses: [\n")
        bad = self.cli(*args, "--check-only")
        self.assertEqual(bad.returncode, 1)
        self.assertIn("invalid YAML", bad.stderr)
        self.assertEqual(self.cli("--source", "missing.yaml", "--check-only").returncode, 1)
        gateway.unlink()
        dropped = self.cli(*args, "--output", "api/openapi/platform-v1.yaml")
        self.assertEqual(dropped.returncode, 0, dropped.stderr)
        self.assertIn(f"skip-if-absent: {GATEWAY_FRAGMENT}", dropped.stdout)
        self.assertEqual((self.root / "api/openapi/platform-v1.yaml").read_text(encoding="utf-8"), SOURCE)

    def test_repository_contract_is_current(self):
        os.chdir(ROOT)
        committed = (ROOT / "api/openapi/platform-v1.yaml").read_text(encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            fragments = p2.resolve_fragments(ROOT, FRAGMENTS)
        self.assertEqual([rel for rel, _ in fragments], [GATEWAY_FRAGMENT])
        self.assertEqual(p2.compose(committed, fragments), committed)
        self.assertIn("/api/v1/model-gateway/completions", yaml.safe_load(committed)["paths"])

    def test_repository_documents_no_data_plane_path(self):
        """the data plane's routes, fragments and composer inputs left agent-guard."""
        manifest = read_entries((ROOT / "scripts/split/dataeval-paths.txt").read_text(encoding="utf-8"))
        self.assertIn("api/openapi/fragments/p6-synthetic.yaml", manifest)

        def data_plane(relative: str) -> list[str]:
            return [entry for entry in manifest if covers(entry, relative)]

        # (a) The committed document serves no data-plane path and no break-glass start.
        paths = yaml.safe_load((ROOT / "api/openapi/platform-v1.yaml").read_text(encoding="utf-8"))["paths"]
        self.assertIn("/v1/agents/{id}/runs", paths)
        self.assertEqual([p for p in paths if p.startswith(DATA_PREFIXES) or p == BREAK_GLASS], [])
        # (b) No fragment file is a data-plane file.
        fragments = sorted(f"api/openapi/fragments/{x.name}" for x in (ROOT / "api/openapi/fragments").iterdir())
        self.assertIn(GATEWAY_FRAGMENT, fragments)
        self.assertEqual({f: data_plane(f) for f in fragments if data_plane(f)}, {})
        # (c) No composer names one, and openapi-check-all.sh passes none: its derivation is
        # EXPECTED_FRAGMENTS when the composer defines it, else the sorted <prefix>-*.yaml glob.
        directory = ROOT / "api/openapi/fragments"
        for prefix, module in (("p2", p2), ("cx", cx), ("p3", p3), ("p4", p4), ("p5", p5), ("p6", p6)):
            with self.subTest(prefix):
                expected = getattr(module, "EXPECTED_FRAGMENTS", None)
                named = [f"api/openapi/fragments/{n}" for n in expected or ()]
                self.assertEqual([f for f in named if data_plane(f)], [])
                names = expected or sorted(x.name for x in directory.glob(f"{prefix}-*.yaml"))
                passed = [f"api/openapi/fragments/{n}" for n in names if (directory / n).exists()]
                self.assertTrue(passed)
                self.assertEqual([f for f in passed if data_plane(f)], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
