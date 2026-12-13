#!/usr/bin/env python3
"""Tests for scripts/helm/compose_p5_values.py.

Mutating cases run against a temporary copy of the real chart, so the repository's
values-fragments/ directory (partly owned by other tasks, most not started while this
task runs) is never written. The real hybrid-split.yaml fragment and the real template are
exercised read-only. The copy carries the real closed values.schema.json, which the
composer validates against; the former "blocked:" report is now a validated
composition.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_p5_values as compose  # noqa: E402

CHART = REPO / "deploy/helm/platform"
SCRIPT = REPO / "scripts/helm/compose_p5_values.py"
NAMES = compose.KNOWN_FRAGMENTS


class ComposeP5ValuesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.chart = self.tmp / "platform"
        shutil.copytree(CHART, self.chart, ignore=shutil.ignore_patterns("values-fragments"))
        (self.chart / "values-fragments").mkdir()
        self.base = self.chart / "values.yaml"
        self.base_before = self.base.read_bytes()

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp)

    def fragment(self, name: str) -> str:
        return str(self.chart / "values-fragments" / name)

    def write(self, name: str, text: str) -> None:
        Path(self.fragment(name)).write_text(text, encoding="utf-8")

    def run_compose(self, names=NAMES, check_keys=("agp.hybrid.enabled",)):
        return compose.compose(self.base, [self.fragment(n) for n in names], list(check_keys))

    def real_hybrid(self) -> None:
        shutil.copy(CHART / "values-fragments/hybrid-split.yaml", self.fragment("hybrid-split.yaml"))

    def test_real_fragment_defaults_off_and_others_skip(self):
        self.real_hybrid()
        composed, applied, report = self.run_compose()
        self.assertEqual(applied, ["hybrid-split.yaml"])
        self.assertIs(composed["agp"]["hybrid"]["enabled"], False)
        self.assertEqual(sum(line.startswith("skip-if-absent") for line in report), 6)
        self.assertIn("check-key agp.hybrid.enabled = false", report)
        self.assertIn("validated: composed values satisfy values.schema.json", report)
        self.assertTrue(any(line.startswith("note: agp.hybrid: ") for line in report), report)
        self.assertFalse(any(line.startswith("blocked:") for line in report), report)
        self.assertEqual(self.base.read_bytes(), self.base_before, "values.yaml is never written")

    def test_check_key_absent_is_an_error_never_a_default(self):
        with self.assertRaisesRegex(compose.ComposeError, "absent"):
            self.run_compose()
        self.write("hybrid-split.yaml", "agp:\n  hybrid:\n    enabled: \"false\"\n")
        with self.assertRaisesRegex(compose.ComposeError, "boolean"):
            self.run_compose()

    def test_hybrid_fragment_owns_only_agp_hybrid(self):
        for body in ("agp:\n  hybrid:\n    enabled: false\n  core:\n    enabled: true\n",
                     "agp:\n  hybrid:\n    enabled: false\nmodules:\n  governance:\n    enabled: true\n",
                     "agp:\n  hybrid: true\n",
                     "[]\n"):
            with self.subTest(body):
                self.write("hybrid-split.yaml", body)
                with self.assertRaises(compose.ComposeError):
                    self.run_compose()

    def test_other_fragments_cannot_touch_hybrid_collide_or_override_base(self):
        self.real_hybrid()
        cases = {
            "hybrid takeover": ("taint.yaml", "agp:\n  hybrid:\n    enabled: true\n", "owned by"),
            "base override": ("sre.yaml", "topology: local\n", "already set by the base"),
        }
        for name, (fragment, body, message) in cases.items():
            with self.subTest(name):
                self.write(fragment, body)
                with self.assertRaisesRegex(compose.ComposeError, message):
                    self.run_compose()
                Path(self.fragment(fragment)).unlink()
        self.write("taint.yaml", "agp:\n  context:\n    taint:\n      runTaintKeyPrefix: a\n")
        self.write("sre.yaml", "agp:\n  context:\n    taint:\n      runTaintKeyPrefix: b\n")
        with self.assertRaisesRegex(compose.ComposeError, "collides"):
            self.run_compose()
        Path(self.fragment("sre.yaml")).unlink()
        composed, applied, _ = self.run_compose()
        self.assertEqual(applied, ["taint.yaml", "hybrid-split.yaml"])
        self.assertEqual(composed["agp"]["context"]["taint"]["runTaintKeyPrefix"], "a")

    def test_policy_bundle_fragment_owns_only_agp_hybrid_bundles(self):
        """policy-bundle.yaml may set leaves under agp.hybrid.bundles.*
        only; agp.hybrid otherwise stays owned by hybrid-split.yaml, and no other fragment
        (hybrid-split.yaml included) may set agp.hybrid.bundles."""
        self.real_hybrid()
        self.write("policy-bundle.yaml", "agp:\n  hybrid:\n    bundles:\n      enabled: false\n")
        composed, applied, report = self.run_compose(check_keys=("agp.hybrid.enabled", "agp.hybrid.bundles.enabled"))
        self.assertEqual(applied, ["hybrid-split.yaml", "policy-bundle.yaml"])
        self.assertIs(composed["agp"]["hybrid"]["bundles"]["enabled"], False)
        self.assertIs(composed["agp"]["hybrid"]["enabled"], False)
        self.assertIn("check-key agp.hybrid.bundles.enabled = false", report)
        for name, body in {
            "another agp.hybrid leaf": "agp:\n  hybrid:\n    enabled: true\n",
            "a sibling of bundles": "agp:\n  hybrid:\n    bundles:\n      enabled: false\n    mtls:\n      enabled: true\n",
            "agp.hybrid.bundles as a leaf": "agp:\n  hybrid:\n    bundles: true\n",
        }.items():
            with self.subTest(name):
                self.write("policy-bundle.yaml", body)
                with self.assertRaisesRegex(compose.ComposeError, "owned by"):
                    self.run_compose()
        Path(self.fragment("policy-bundle.yaml")).unlink()
        for fragment, body in {
            "taint.yaml": "agp:\n  hybrid:\n    bundles:\n      enabled: true\n",
            "sre.yaml": "agp:\n  hybrid:\n    bundles:\n      keys: 2\n",
            "hybrid-split.yaml": "agp:\n  hybrid:\n    enabled: false\n    bundles:\n      enabled: true\n",
        }.items():
            with self.subTest(fragment):
                self.real_hybrid()
                self.write(fragment, body)
                with self.assertRaisesRegex(compose.ComposeError, "policy-bundle.yaml"):
                    self.run_compose()
                if fragment != "hybrid-split.yaml":
                    Path(self.fragment(fragment)).unlink()

    def test_cli_plan_command_4_policy_bundle_on_the_repository(self):
        """ plan command 4, as written, on the repository's fragments."""
        args = ["--base", "deploy/helm/platform/values.yaml"]
        for name in NAMES:
            args += ["--fragment", f"deploy/helm/platform/values-fragments/{name}"]
        result = self.cli(*args, "--check-key", "agp.hybrid.bundles.enabled", "--check-only")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("check-key agp.hybrid.bundles.enabled = false", result.stdout)

    def test_unknown_misplaced_and_duplicate_fragments_fail(self):
        self.real_hybrid()
        self.write("agp-core.yaml", "agp:\n  core:\n    enabled: false\n")
        with self.assertRaisesRegex(compose.ComposeError, "not a P5 fragment"):
            self.run_compose(names=("agp-core.yaml",))
        with self.assertRaisesRegex(compose.ComposeError, "listed twice"):
            self.run_compose(names=("hybrid-split.yaml", "hybrid-split.yaml"))
        outside = self.tmp / "hybrid-split.yaml"
        outside.write_text("agp:\n  hybrid:\n    enabled: false\n", encoding="utf-8")
        with self.assertRaisesRegex(compose.ComposeError, "values-fragments"):
            compose.compose(self.base, [str(outside)], [])

    def test_template_contract_and_closed_schema_base(self):
        self.real_hybrid()
        template = self.chart / compose.TEMPLATE
        template.write_text(template.read_text().replace('.Files.Get "values-fragments/clickhouse.yaml"', ""), encoding="utf-8")
        with self.assertRaisesRegex(compose.ComposeError, "clickhouse.yaml"):
            self.run_compose()
        shutil.copy(CHART / compose.TEMPLATE, template)
        # A base carrying a key the closed schema rejects fails the verify, with its path.
        self.base.write_text(self.base_before.decode() + "agp:\n  other:\n    enabled: false\n", encoding="utf-8")
        with self.assertRaisesRegex(compose.ComposeError, "agp.other: additional property not allowed"):
            self.run_compose()

    def test_composed_values_are_schema_checked(self):
        """unknown nested keys, wrong types and out-of-set values fail."""
        envoy = (CHART / "values-fragments/envoy-ai-gw.yaml").read_text(encoding="utf-8")
        cases = {
            "out-of-range port": ("envoy-ai-gw.yaml", envoy.replace("listenerPort: 10000", "listenerPort: 80"),
                                  "exec.models.envoy.listenerPort: 80 is below minimum 1024"),
            "unknown exec key": ("envoy-ai-gw.yaml", "exec:\n  other:\n    enabled: false\n",
                                 "exec.other: additional property not allowed"),
            "wrong type": ("sre.yaml", "agp:\n  sre:\n    enabled: 1\n", "agp.sre.enabled: expected boolean, got integer"),
            "out-of-set taint store": ("taint.yaml", "agp:\n  context:\n    taint:\n      runTaintStore: redis\n",
                                       "agp.context.taint.runTaintStore"),
            "unknown agp pack": ("sre.yaml", "agp:\n  unknown: true\n", "agp.unknown: additional property not allowed"),
        }
        for name, (fragment, body, message) in cases.items():
            with self.subTest(name):
                for other in NAMES:
                    Path(self.fragment(other)).unlink(missing_ok=True)
                self.real_hybrid()
                self.write(fragment, body)
                with self.assertRaises(compose.ComposeError) as ctx:
                    self.run_compose()
                self.assertIn("values.schema.json rejects the composed values", str(ctx.exception))
                self.assertIn(message, str(ctx.exception))
        self.assertEqual(self.base.read_bytes(), self.base_before, "values.yaml is never written")

    def test_real_template_loads_every_fragment(self):
        compose.template_contract(CHART)
        text = (CHART / compose.TEMPLATE).read_text(encoding="utf-8")
        self.assertIn("platform-p5-values", text)

    def cli(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, cwd=REPO)

    def test_cli_plan_commands_2_and_3_on_the_repository(self):
        args = ["--base", "deploy/helm/platform/values.yaml"]
        for name in NAMES:
            args += ["--fragment", f"deploy/helm/platform/values-fragments/{name}"]
        args += ["--check-key", "agp.hybrid.enabled"]
        before = (CHART / "values.yaml").read_bytes()
        for extra in ([], ["--check-only"]):
            result = self.cli(*args, *extra)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("check-key agp.hybrid.enabled = false", result.stdout)
            self.assertIn("validated: composed values satisfy values.schema.json", result.stdout)
            self.assertIn("note: exec: ", result.stdout)
            self.assertNotIn("blocked:", result.stdout)
        self.assertEqual((CHART / "values.yaml").read_bytes(), before)
        self.assertEqual(self.cli(*args[:2], "--check-key", "not a key").returncode, 2)
        self.assertEqual(self.cli("--base", "missing.yaml", "--check-only").returncode, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
