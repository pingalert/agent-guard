#!/usr/bin/env python3
"""Tests for scripts/helm/compose_p4_values.py.

Mutating cases run against a temporary copy of the real chart, so the repository's
values-fragments/ directory (partly owned by other tasks) is never written. The real
agp-identity.yaml fragment and the real template are exercised read-only. The copy carries the
real closed values.schema.json, which the composer validates against; the
former "blocked:" report for agp.* is now a validated composition.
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
import compose_p4_values as compose  # noqa: E402

CHART = REPO / "deploy/helm/platform"
SCRIPT = REPO / "scripts/helm/compose_p4_values.py"
NAMES = compose.KNOWN_FRAGMENTS


class ComposeP4ValuesTest(unittest.TestCase):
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

    def run_compose(self, names=NAMES, check_keys=("agp.identity.enabled",)):
        return compose.compose(self.base, [self.fragment(n) for n in names], list(check_keys))

    def real_identity(self) -> None:
        shutil.copy(CHART / "values-fragments/agp-identity.yaml", self.fragment("agp-identity.yaml"))

    def test_real_fragment_defaults_on_and_others_skip(self):
        self.real_identity()
        composed, applied, report = self.run_compose()
        self.assertEqual(applied, ["agp-identity.yaml"])
        self.assertIs(composed["agp"]["identity"]["enabled"], True)
        self.assertEqual(sum(line.startswith("skip-if-absent") for line in report), 4)
        self.assertIn("check-key agp.identity.enabled = true", report)
        self.assertIn("validated: composed values satisfy values.schema.json", report)
        self.assertTrue(any(line.startswith("note: agp.identity: ") for line in report), report)
        self.assertFalse(any(line.startswith("blocked:") for line in report), report)
        self.assertEqual(self.base.read_bytes(), self.base_before, "values.yaml is never written")

    def test_check_key_absent_is_an_error_never_a_default(self):
        with self.assertRaisesRegex(compose.ComposeError, "absent"):
            self.run_compose()
        self.write("agp-identity.yaml", "agp:\n  identity:\n    enabled: \"false\"\n")
        with self.assertRaisesRegex(compose.ComposeError, "boolean"):
            self.run_compose()

    def test_identity_fragment_owns_only_agp_identity(self):
        for body in ("agp:\n  identity:\n    enabled: false\n  core:\n    enabled: true\n",
                     "agp:\n  identity:\n    enabled: false\nmodules:\n  governance:\n    enabled: true\n",
                     "agp:\n  identity: true\n",
                     "[]\n"):
            with self.subTest(body):
                self.write("agp-identity.yaml", body)
                with self.assertRaises(compose.ComposeError):
                    self.run_compose()

    def test_other_fragments_cannot_touch_identity_collide_or_override_base(self):
        self.real_identity()
        cases = {
            "identity takeover": ("spire.yaml", "agp:\n  identity:\n    enabled: true\n", "owned by"),
            "base override": ("hitl.yaml", "modules:\n  governance:\n    enabled: true\n", "already set by the base"),
        }
        for name, (fragment, body, message) in cases.items():
            with self.subTest(name):
                self.write(fragment, body)
                with self.assertRaisesRegex(compose.ComposeError, message):
                    self.run_compose()
                Path(self.fragment(fragment)).unlink()
        cap = "agp:\n  makerChecker:\n    breakGlass:\n      maxRenewals: {}\n      maxTotalDays: 21\n      chainGapDays: 7\n"
        self.write("spire.yaml", cap.format(2))
        self.write("hitl.yaml", cap.format(3))
        with self.assertRaisesRegex(compose.ComposeError, "collides"):
            self.run_compose()
        Path(self.fragment("hitl.yaml")).unlink()
        composed, applied, _ = self.run_compose()
        self.assertEqual(applied, ["agp-identity.yaml", "spire.yaml"])
        self.assertEqual(composed["agp"]["makerChecker"]["breakGlass"]["maxRenewals"], 2)

    def test_spire_fragment_owns_only_agp_identity_spire(self):
        # spire.yaml may set leaves under
        # agp.identity.spire and nothing else under agp.identity; no other fragment may.
        self.real_identity()
        for fragment, body in (("spire.yaml", "agp:\n  identity:\n    enabled: true\n"),
                               ("spire.yaml", "agp:\n  identity:\n    other:\n      enabled: true\n"),
                               ("hitl.yaml", "agp:\n  identity:\n    spire:\n      enabled: true\n")):
            with self.subTest(fragment=fragment, body=body):
                self.write(fragment, body)
                with self.assertRaisesRegex(compose.ComposeError, "owned by"):
                    self.run_compose()
                Path(self.fragment(fragment)).unlink()
        shutil.copy(CHART / "values-fragments/spire.yaml", self.fragment("spire.yaml"))
        composed, applied, report = self.run_compose(check_keys=("agp.identity.enabled", "agp.identity.spire.enabled"))
        self.assertEqual(applied, ["agp-identity.yaml", "spire.yaml"])
        self.assertIs(composed["agp"]["identity"]["enabled"], True)
        self.assertIs(composed["agp"]["identity"]["spire"]["enabled"], True)
        self.assertIn("check-key agp.identity.spire.enabled = true", report)

    def test_hitl_fragment_owns_only_agp_identity_hitl(self):
        # hitl.yaml may set leaves under
        # agp.identity.hitl and nothing else under agp.identity; no other fragment may.
        self.real_identity()
        for fragment, body in (("hitl.yaml", "agp:\n  identity:\n    enabled: true\n"),
                               ("hitl.yaml", "agp:\n  identity:\n    other:\n      enabled: true\n"),
                               ("hitl.yaml", "agp:\n  identity:\n    spire:\n      enabled: true\n"),
                               ("spire.yaml", "agp:\n  identity:\n    hitl:\n      enabled: true\n"),
                               ("autonomy-l4.yaml", "agp:\n  identity:\n    hitl:\n      enabled: true\n")):
            with self.subTest(fragment=fragment, body=body):
                self.write(fragment, body)
                with self.assertRaisesRegex(compose.ComposeError, "owned by"):
                    self.run_compose()
                Path(self.fragment(fragment)).unlink()
        shutil.copy(CHART / "values-fragments/hitl.yaml", self.fragment("hitl.yaml"))
        shutil.copy(CHART / "values-fragments/spire.yaml", self.fragment("spire.yaml"))
        composed, applied, report = self.run_compose(check_keys=("agp.identity.enabled", "agp.identity.spire.enabled", "agp.identity.hitl.enabled"))
        self.assertEqual(applied, ["agp-identity.yaml", "spire.yaml", "hitl.yaml"])
        self.assertIs(composed["agp"]["identity"]["enabled"], True)
        self.assertIs(composed["agp"]["identity"]["hitl"]["enabled"], False)
        self.assertEqual(sorted(composed["agp"]), ["identity"], "hitl owns no agp key outside agp.identity.hitl")
        self.assertIn("check-key agp.identity.hitl.enabled = false", report)

    def test_autonomy_fragment_owns_only_agp_autonomy_l4(self):
        # autonomy-l4.yaml may set leaves
        # under agp.autonomy.l4 only; no other fragment may set agp.autonomy.l4.
        self.real_identity()
        for fragment, body, message in (
                ("autonomy-l4.yaml", "agp:\n  identity:\n    enabled: true\n", "owned by"),
                ("autonomy-l4.yaml", "agp:\n  autonomy:\n    l5:\n      enabled: true\n", "may only set leaves under agp.autonomy.l4"),
                ("autonomy-l4.yaml", "agp:\n  core:\n    enabled: false\n", "may only set leaves under agp.autonomy.l4"),
                ("hitl.yaml", "agp:\n  autonomy:\n    l4:\n      enabled: true\n", "agp.autonomy.l4 is owned by autonomy-l4.yaml"),
                ("spire.yaml", "agp:\n  autonomy:\n    l4:\n      enabled: false\n", "agp.autonomy.l4 is owned by autonomy-l4.yaml")):
            with self.subTest(fragment=fragment, body=body):
                self.write(fragment, body)
                with self.assertRaisesRegex(compose.ComposeError, message):
                    self.run_compose()
                Path(self.fragment(fragment)).unlink()
        shutil.copy(CHART / "values-fragments/autonomy-l4.yaml", self.fragment("autonomy-l4.yaml"))
        composed, applied, report = self.run_compose(check_keys=("agp.identity.enabled", "agp.autonomy.l4.enabled"))
        self.assertEqual(applied, ["agp-identity.yaml", "autonomy-l4.yaml"])
        self.assertIs(composed["agp"]["autonomy"]["l4"]["enabled"], False, "the pack defaults off until evidence passes")
        self.assertEqual(sorted(composed["agp"]["autonomy"]), ["l4"])
        self.assertIn("check-key agp.autonomy.l4.enabled = false", report)
        # The closed sub-schema rejects a wrong type and an unknown key.
        for body, message in (("agp:\n  autonomy:\n    l4:\n      enabled: \"yes\"\n", "agp.autonomy.l4.enabled: expected boolean, got string"),
                              ("agp:\n  autonomy:\n    l4:\n      enabled: false\n      threshold: 50\n", "agp.autonomy.l4.threshold: additional property not allowed")):
            with self.subTest(body=body):
                self.write("autonomy-l4.yaml", body)
                with self.assertRaises(compose.ComposeError) as ctx:
                    self.run_compose()
                self.assertIn(message, str(ctx.exception))
        # The template must load the fragment.
        shutil.copy(CHART / "values-fragments/autonomy-l4.yaml", self.fragment("autonomy-l4.yaml"))
        template = self.chart / compose.TEMPLATE
        template.write_text(template.read_text().replace('.Files.Get "values-fragments/autonomy-l4.yaml"', ""), encoding="utf-8")
        with self.assertRaisesRegex(compose.ComposeError, "autonomy-l4.yaml"):
            self.run_compose()

    def test_enabled_without_governance_is_inert(self):
        note = ("note: agp.identity.enabled is true but modules.governance.enabled is not: "
                "agp.identity is inert until governance is enabled")
        self.write("agp-identity.yaml", "agp:\n  identity:\n    enabled: true\n")
        composed, _, report = self.run_compose()
        self.assertIs(composed["agp"]["identity"]["enabled"], True)
        self.assertEqual(report.count(note), 1, report)
        self.base.write_text(self.base_before.decode().replace("  governance:\n    enabled: false", "  governance:\n    enabled: true"), encoding="utf-8")
        composed, _, report = self.run_compose()
        self.assertIs(composed["agp"]["identity"]["enabled"], True)
        self.assertNotIn(note, report)

    def test_unknown_misplaced_and_duplicate_fragments_fail(self):
        self.real_identity()
        self.write("agp-core.yaml", "agp:\n  core:\n    enabled: false\n")
        with self.assertRaisesRegex(compose.ComposeError, "not a P4 fragment"):
            self.run_compose(names=("agp-core.yaml",))
        with self.assertRaisesRegex(compose.ComposeError, "listed twice"):
            self.run_compose(names=("agp-identity.yaml", "agp-identity.yaml"))
        outside = self.tmp / "agp-identity.yaml"
        outside.write_text("agp:\n  identity:\n    enabled: false\n", encoding="utf-8")
        with self.assertRaisesRegex(compose.ComposeError, "values-fragments"):
            compose.compose(self.base, [str(outside)], [])

    def test_template_contract_and_closed_schema_base(self):
        self.real_identity()
        template = self.chart / compose.TEMPLATE
        template.write_text(template.read_text().replace('.Files.Get "values-fragments/hitl.yaml"', ""), encoding="utf-8")
        with self.assertRaisesRegex(compose.ComposeError, "hitl.yaml"):
            self.run_compose()
        shutil.copy(CHART / compose.TEMPLATE, template)
        # A base carrying a key the closed schema rejects fails the verify, with its path.
        self.base.write_text(self.base_before.decode() + "agp:\n  other:\n    enabled: false\n", encoding="utf-8")
        with self.assertRaisesRegex(compose.ComposeError, "agp.other: additional property not allowed"):
            self.run_compose()

    def test_composed_values_are_schema_checked(self):
        """unknown nested keys, wrong types and out-of-set values fail."""
        spire = (CHART / "values-fragments/spire.yaml").read_text(encoding="utf-8")
        cases = {
            "unknown nested key": ("spire.yaml", spire.replace('      gatewayAudience: "tool-gw"\n', '      gatewayAudience: "tool-gw"\n      bogus: 1\n'),
                                   "agp.identity.spire.bogus: additional property not allowed"),
            "unknown key two levels down": ("spire.yaml", "agp:\n  identity:\n    spire:\n      controllerManager:\n        bogus: 1\n",
                                            "agp.identity.spire.controllerManager.bogus: additional property not allowed"),
            "out-of-set class": ("spire.yaml", "agp:\n  identity:\n    spire:\n      controllerManager:\n        className: other\n",
                                 'agp.identity.spire.controllerManager.className: must be "agent-guard"'),
            "image without digest": ("spire.yaml", "agp:\n  identity:\n    spire:\n      serverImage: ghcr.io/spiffe/spire-server:1.15.3\n",
                                     "agp.identity.spire.serverImage"),
            "wrong type": ("hitl.yaml", "agp:\n  identity:\n    hitl:\n      enabled: \"yes\"\n",
                           "agp.identity.hitl.enabled: expected boolean, got string"),
            "unknown top-level key": ("hitl.yaml", "hitlPlus:\n  enabled: false\n",
                                      "hitlPlus: additional property not allowed"),
        }
        for name, (fragment, body, message) in cases.items():
            with self.subTest(name):
                for other in NAMES:
                    Path(self.fragment(other)).unlink(missing_ok=True)
                self.real_identity()
                self.write(fragment, body)
                with self.assertRaises(compose.ComposeError) as ctx:
                    self.run_compose()
                self.assertIn("values.schema.json rejects the composed values", str(ctx.exception))
                self.assertIn(message, str(ctx.exception))
        self.assertEqual(self.base.read_bytes(), self.base_before, "values.yaml is never written")

    def test_real_template_loads_every_fragment(self):
        compose.template_contract(CHART)
        text = (CHART / compose.TEMPLATE).read_text(encoding="utf-8")
        self.assertIn("platform-p4-values", text)

    def cli(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, cwd=REPO)

    def test_cli_plan_commands_7_and_8_on_the_repository(self):
        args = ["--base", "deploy/helm/platform/values.yaml"]
        for name in NAMES:
            args += ["--fragment", f"deploy/helm/platform/values-fragments/{name}"]
        args += ["--check-key", "agp.identity.enabled"]
        before = (CHART / "values.yaml").read_bytes()
        for extra in ([], ["--check-only"]):
            result = self.cli(*args, *extra)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("check-key agp.identity.enabled = true", result.stdout)
            self.assertIn("validated: composed values satisfy values.schema.json", result.stdout)
            self.assertIn("note: agp.identity: ", result.stdout)
            self.assertIn("note: agp.makerChecker: ", result.stdout)
            self.assertNotIn("blocked:", result.stdout)
        self.assertEqual((CHART / "values.yaml").read_bytes(), before)
        self.assertEqual(self.cli(*args[:2], "--check-key", "not a key").returncode, 2)
        self.assertEqual(self.cli("--base", "missing.yaml", "--check-only").returncode, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
