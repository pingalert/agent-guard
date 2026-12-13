#!/usr/bin/env python3
"""Tests for scripts/helm/compose_p6_values.py.

Every case runs against a temporary copy of the real chart, so the repository's
values-fragments/ (owned by other tasks) and values.yaml are never written. The copy carries
the real closed values.schema.json, which admits the P6 keys since; the
composer validates against it and never writes values.yaml (the former managed block and its
"blocked:" refusal are gone).
"""
from __future__ import annotations

import contextlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_p6_values as compose  # noqa: E402

CHART = REPO / "deploy/helm/platform"
MARKETPLACE = (CHART / "values-fragments/marketplace.yaml").read_text(encoding="utf-8")


class ComposeP6ValuesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.chart = self.tmp / "platform"
        shutil.copytree(CHART, self.chart, ignore=shutil.ignore_patterns("values-fragments"))
        (self.chart / "values-fragments").mkdir()
        self.base = self.chart / "values.yaml"
        self.original = self.base.read_text(encoding="utf-8")

    def path(self, name: str) -> str:
        return str(self.chart / "values-fragments" / name)

    def write(self, name: str, text: str) -> None:
        Path(self.path(name)).write_text(text, encoding="utf-8")

    def globs(self) -> list[str]:
        args = []
        for name in compose.KNOWN_FRAGMENTS:
            args += ["--glob", self.path(name)]
        return args

    def run_main(self, *args: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = compose.main(["--base", str(self.base), *args])
        return code, out.getvalue(), err.getvalue()

    def test_all_absent_is_skip_if_absent(self):
        code, out, err = self.run_main(*self.globs(), "--check-only")
        self.assertEqual(code, 0, err)
        self.assertEqual(out.count("skip-if-absent"), len(compose.KNOWN_FRAGMENTS))
        code, _, err = self.run_main(*self.globs(), "--check-key", "agp.marketplace.enabled", "--check-only")
        self.assertEqual(code, 1)
        self.assertIn("absent", err)

    def test_schema_rejects_composed_values_and_never_writes(self):
        """unknown nested keys, wrong types and unknown top-level keys fail both modes."""
        cases = {
            "unknown nested key": ("marketplace.yaml", "agp:\n  marketplace:\n    enabled: false\n    bogus: 1\n",
                                   "agp.marketplace.bogus: additional property not allowed"),
            "wrong type": ("a2a.yaml", "agp:\n  a2a:\n    enabled: \"no\"\n", "agp.a2a.enabled: expected boolean, got string"),
            "out of set": ("object-store-replication.yaml",
                           "objectStoreReplication:\n  enabled: false\n  quarterlyDrill:\n    environments: [airgap]\n",
                           "objectStoreReplication.quarterlyDrill.environments[0]"),
            "out of range": ("shadow.yaml", "agp:\n  shadow:\n    saas_inventory:\n      max_attempts: 9\n",
                             "agp.shadow.saas_inventory.max_attempts: 9 is above maximum 5"),
            "unknown top-level key": ("kafka.yaml", "kafka:\n  enabled: false\n", "kafka: additional property not allowed"),
        }
        for name, (fragment, body, message) in cases.items():
            for other in compose.KNOWN_FRAGMENTS:
                Path(self.path(other)).unlink(missing_ok=True)
            self.write(fragment, body)
            for extra in ([], ["--check-only"]):
                with self.subTest(case=name, mode=extra):
                    code, _, err = self.run_main(*self.globs(), *extra)
                    self.assertEqual(code, 1)
                    self.assertIn("values.schema.json rejects the composed values", err)
                    self.assertIn(message, err)
        self.assertEqual(self.base.read_text(encoding="utf-8"), self.original)

    def test_never_writes_values_yaml(self):
        self.write("marketplace.yaml", MARKETPLACE)
        for extra, verb in (([], "composed"), (["--check-only"], "verified")):
            code, out, err = self.run_main(*self.globs(), "--check-key", "agp.marketplace.enabled", *extra)
            self.assertEqual(code, 0, err)
            self.assertIn("check-key agp.marketplace.enabled = false", out)
            self.assertIn("validated: composed values satisfy values.schema.json", out)
            self.assertIn("note: agp.marketplace: ", out)
            self.assertIn(f"{verb}: {self.base} unchanged", out)
            self.assertNotIn("blocked:", out + err)
        self.assertEqual(self.base.read_text(encoding="utf-8"), self.original)
        # A base still carrying the former managed block fails instead of being rewritten.
        stale = self.original + compose.BEGIN + "\nagp:\n  marketplace:\n    enabled: false\n" + compose.END + "\n"
        self.base.write_text(stale, encoding="utf-8")
        for extra in ([], ["--check-only"]):
            code, _, err = self.run_main(*self.globs(), *extra)
            self.assertEqual(code, 1)
            self.assertIn("composers never write values.yaml", err)
        self.assertEqual(self.base.read_text(encoding="utf-8"), stale)

    def test_glob_contract_merges_wave_a_fragment(self):
        """the actual closed agp.a2a schema admits a Wave A fragment on a chart copy."""
        self.write("marketplace.yaml", MARKETPLACE)
        self.write("a2a.yaml", "agp:\n  a2a:\n    enabled: false\n")
        code, out, err = self.run_main(*self.globs(), "--check-key", "agp.a2a.enabled", "--check-key", "agp.marketplace.enabled")
        self.assertEqual(code, 0, err)
        self.assertIn("applied: values-fragments/a2a.yaml", out)
        report: list[str] = []
        composed = compose.compose(self.base, self.globs()[1::2], [], [], report)
        self.assertEqual(composed["agp"]["a2a"], {"enabled": False})
        self.assertEqual(composed["topology"], "staging", "base values are carried through")
        self.assertEqual(self.base.read_text(encoding="utf-8"), self.original)

    def test_invalid_fragments_fail(self):
        cases = {
            "marketplace.yaml": ["agp:\n  core:\n    enabled: true\n", "agp:\n  marketplace:\n    enabled: false\nextra: 1\n", "", "- a\n", "agp: [\n",
                                 "agp:\n\tmarketplace: {}\n"],
        }
        for name, bodies in cases.items():
            for body in bodies:
                with self.subTest(body=body):
                    self.write(name, body)
                    code, _, _ = self.run_main(*self.globs(), "--check-only")
                    self.assertEqual(code, 1)
        Path(self.path("marketplace.yaml")).unlink()
        # Two fragments may not set the same leaf; a fragment may not change a base value.
        self.write("a2a.yaml", "agp:\n  marketplace:\n    enabled: true\n")
        self.write("marketplace.yaml", MARKETPLACE)
        self.assertEqual(self.run_main(*self.globs())[0], 1)
        Path(self.path("a2a.yaml")).unlink()
        self.write("kafka.yaml", "postgres:\n  enabled: true\n")
        code, _, err = self.run_main(*self.globs())
        self.assertEqual(code, 1)
        self.assertIn("base value", err)
        Path(self.path("kafka.yaml")).unlink()
        # Non-P6 files, files outside values-fragments/ and missing explicit fragments fail.
        self.write("agp-core.yaml", "agp:\n  core:\n    enabled: false\n")
        self.assertEqual(self.run_main("--glob", self.path("*.yaml"))[0], 1)
        self.assertEqual(self.run_main("--fragment", self.path("shadow.yaml"))[0], 1)
        outside = self.tmp / "marketplace.yaml"
        outside.write_text(MARKETPLACE, encoding="utf-8")
        self.assertEqual(self.run_main("--fragment", str(outside))[0], 1)
        self.assertEqual(self.run_main(*self.globs(), "--check-key", "not a key")[0], 2)
        self.assertEqual(self.run_main(*self.globs(), "--check-key", "agp.marketplace")[0], 1)

    def test_marketplace_requires_governance_plane(self):
        self.write("marketplace.yaml", MARKETPLACE.replace("enabled: false", "enabled: true"))
        code, _, err = self.run_main(*self.globs(), "--check-only")
        self.assertEqual(code, 1)
        self.assertIn("modules.governance.enabled", err)

    def test_template_must_load_every_fragment(self):
        template = self.chart / "templates/p6-values-fragments.yaml"
        template.write_text(template.read_text(encoding="utf-8").replace('.Files.Get "values-fragments/kafka.yaml"', '""'), encoding="utf-8")
        code, _, err = self.run_main(*self.globs(), "--check-only")
        self.assertEqual(code, 1)
        self.assertIn("kafka.yaml", err)

    def test_unbalanced_markers_fail(self):
        self.base.write_text(self.original + compose.BEGIN + "\n", encoding="utf-8")
        self.assertEqual(self.run_main(*self.globs(), "--check-only")[0], 1)

    def test_repository_chart(self):
        """The real P6 fragments on main compose and validate against the real closed schema."""
        data = compose.parse_yaml(MARKETPLACE, "marketplace.yaml")
        self.assertEqual(data, {"agp": {"marketplace": {"enabled": False}}})
        compose.chart_contract(CHART)
        present = [str(CHART / "values-fragments" / name) for name in compose.KNOWN_FRAGMENTS
                   if (CHART / "values-fragments" / name).is_file()]
        report: list[str] = []
        composed = compose.compose(CHART / "values.yaml", [], present, ["agp.marketplace.enabled"], report)
        self.assertIn("validated: composed values satisfy values.schema.json", report)
        self.assertIs(composed["agp"]["marketplace"]["enabled"], False)
        self.assertNotIn(compose.BEGIN, (CHART / "values.yaml").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
