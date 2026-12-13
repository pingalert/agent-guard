#!/usr/bin/env python3
"""Tests for scripts/helm/compose_cx_values.py.

the composed CX keys are validated against the real closed
values.schema.json (copied into each temporary chart), so the fixtures use the real
fragment shapes instead of a synthetic top-level key the schema would reject.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_cx_values as compose  # noqa: E402

CHART = REPO / "deploy/helm/platform"
GLOBS = ["--glob", "deploy/helm/platform/values-fragments/limits.yaml", "--glob", "deploy/helm/platform/values-fragments/audit-archive.yaml"]

LIMITS = (CHART / "values-fragments/limits.yaml").read_text(encoding="utf-8")
ARCHIVE = (CHART / "values-fragments/audit-archive.yaml").read_text(encoding="utf-8")


class ComposeValuesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        chart = self.root / "deploy/helm/platform"
        (chart / "templates").mkdir(parents=True)
        (chart / "values-fragments").mkdir()
        shutil.copy(CHART / "values.yaml", chart / "values.yaml")
        shutil.copy(CHART / "values.schema.json", chart / "values.schema.json")
        shutil.copy(CHART / "templates/cx-values-fragments.yaml", chart / "templates/cx-values-fragments.yaml")
        self.chart = chart
        self.base_before = (chart / "values.yaml").read_bytes()
        self.cwd = os.getcwd()
        os.chdir(self.root)

    def tearDown(self) -> None:
        os.chdir(self.cwd)
        self.tmp.cleanup()

    def run_cli(self, *extra: str, key: str = "auditArchive.enabled") -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = compose.main(["--base", "deploy/helm/platform/values.yaml", *GLOBS, "--check-key", key, *extra])
        return code, out.getvalue()

    def write(self, name: str, text: str) -> None:
        (self.chart / "values-fragments" / name).write_text(text)

    def test_absent_fragments_are_skipped(self) -> None:
        for extra in ([], ["--check-only"]):
            code, out = self.run_cli(*extra)
            self.assertEqual(code, 0, out)
            self.assertEqual(out.count("skip-if-absent: no fragment matches"), 2)
            self.assertIn("not provided by any present fragment", out)
        self.assertEqual((self.chart / "values.yaml").read_bytes(), self.base_before, "values.yaml must never be rewritten")

    def test_both_fragments_compose_and_neither_is_dropped(self) -> None:
        self.write("limits.yaml", LIMITS)
        self.write("audit-archive.yaml", ARCHIVE)
        code, out = self.run_cli()
        self.assertEqual(code, 0, out)
        self.assertIn("check-key auditArchive.enabled = false", out)
        self.assertIn("validated: composed values satisfy values.schema.json", out)
        self.assertIn("note: auditArchive: ", out)
        self.assertIn("note: ratelimit: ", out)
        document = json.loads(out[out.index("\n{") + 1:])
        self.assertEqual(document["fragments"], ["audit-archive.yaml", "limits.yaml"])
        self.assertEqual(document["cx"]["ratelimit"]["editions"]["quality-starter"],
                         {"ingestPerMinute": 60, "evalPerMinute": 10, "gatewayPerMinute": 30})
        self.assertEqual(document["cx"]["auditArchive"]["objectStore"]["bucket"], "audit-archive")
        code, out = self.run_cli("--check-only")
        self.assertEqual(code, 0, out)
        self.assertIn("validated:", out)
        self.assertNotIn("\n{", out)
        self.assertEqual((self.chart / "values.yaml").read_bytes(), self.base_before)

    def test_only_archive_present_skips_limits_key(self) -> None:
        self.write("audit-archive.yaml", ARCHIVE)
        code, out = self.run_cli("--check-only", key="ratelimit.enabled")
        self.assertEqual(code, 0, out)
        self.assertIn("skip-if-absent", out)
        self.assertIn("validated:", out)

    def test_check_key_must_be_boolean_when_parent_present(self) -> None:
        self.write("audit-archive.yaml", "auditArchive:\n  trail:\n    maxItems: 10\n")
        self.assertEqual(self.run_cli("--check-only")[0], 1)
        self.write("audit-archive.yaml", "auditArchive:\n  enabled: \"yes\"\n")
        self.assertEqual(self.run_cli("--check-only")[0], 1)

    def test_rejections(self) -> None:
        cases = {
            "override_base": ("limits.yaml", "topology: prod\n"),
            "anchor": ("limits.yaml", "ratelimit:\n  fairness: &x\n    defaultWeight: 1\n"),
            "alias": ("limits.yaml", "ratelimit:\n  fairness:\n    defaultWeight: *x\n"),
            "block_scalar": ("limits.yaml", "ratelimit:\n  counterStore: |\n    valkey\n"),
            "duplicate": ("limits.yaml", "ratelimit:\n  counterStore: valkey\n  counterStore: valkey\n"),
            "multi_doc": ("limits.yaml", "ratelimit: {}\n---\nother: 1\n"),
            "not_mapping": ("limits.yaml", "- a\n"),
        }
        for name, (file, text) in cases.items():
            with self.subTest(name):
                self.write(file, text)
                code, out = self.run_cli("--check-only")
                self.assertEqual(code, 1, out)
        (self.chart / "values-fragments/limits.yaml").unlink()
        self.write("limits.yaml", "auditArchive:\n  enabled: true\n")
        self.write("audit-archive.yaml", "auditArchive:\n  enabled: false\n")
        code, out = self.run_cli("--check-only")
        self.assertEqual(code, 1, out)
        self.assertIn("auditArchive.enabled", out)

    def test_schema_rejects_composed_values(self) -> None:
        """C5: an unknown nested key, a wrong type or an out-of-set value fails both paths."""
        self.write("limits.yaml", LIMITS)
        cases = {
            "unknown nested key": (ARCHIVE.replace("  enabled: false\n", "  enabled: false\n  bogusKey: 1\n", 1),
                                   "auditArchive.bogusKey: additional property not allowed"),
            "wrong type": (ARCHIVE.replace("segmentSize: 500", 'segmentSize: "500"'),
                           "auditArchive.job.segmentSize: expected integer, got string"),
            "out of set": (ARCHIVE.replace("signature: hmac-sha256", "signature: md5"),
                           "auditArchive.siemExport.signature: must be \"hmac-sha256\""),
        }
        for name, (text, expected) in cases.items():
            self.write("audit-archive.yaml", text)
            for extra in ([], ["--check-only"]):
                with self.subTest(case=name, mode=extra):
                    code, out = self.run_cli(*extra)
                    self.assertEqual(code, 1, out)
                    self.assertIn("values.schema.json rejects the composed values", out)
                    self.assertIn(expected, out)
                    self.assertNotIn("\n{", out, "nothing is written when validation fails")
        self.assertEqual((self.chart / "values.yaml").read_bytes(), self.base_before)

    def test_repository_fragments_validate(self) -> None:
        os.chdir(REPO)
        code, out = self.run_cli("--check-only")
        self.assertEqual(code, 0, out)
        self.assertIn("fragments: audit-archive.yaml, limits.yaml", out)
        self.assertIn("validated: composed values satisfy values.schema.json", out)

    def test_unrendered_fragment_is_rejected(self) -> None:
        self.write("rogue.yaml", "auditArchive:\n  enabled: true\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = compose.main(["--base", "deploy/helm/platform/values.yaml", "--fragment", "deploy/helm/platform/values-fragments/rogue.yaml", "--check-key", "auditArchive.enabled", "--check-only"])
        self.assertEqual(code, 1)
        self.assertIn("would be dropped", out.getvalue())

    def test_explicit_missing_fragment_fails(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = compose.main(["--base", "deploy/helm/platform/values.yaml", "--fragment", "deploy/helm/platform/values-fragments/limits.yaml", "--check-key", "auditArchive.enabled"])
        self.assertEqual(code, 1)

    def test_template_must_render_known_fragments(self) -> None:
        (self.chart / "templates/cx-values-fragments.yaml").write_text("{{- /* empty */ -}}\n")
        code, out = self.run_cli("--check-only")
        self.assertEqual(code, 1, out)
        (self.chart / "templates/cx-values-fragments.yaml").unlink()
        self.assertEqual(self.run_cli("--check-only")[0], 1)

    def test_repository_base_parses(self) -> None:
        values = compose.parse_yaml((CHART / "values.yaml").read_text(), "values.yaml")
        self.assertEqual(values["kubeVersion"], "1.37")
        self.assertEqual(values["scim"]["entitlement"], "off")
        self.assertEqual(values["telemetry"]["allowedEgressHosts"], [])
        self.assertIs(values["modules"]["quality"]["enabled"], False)


if __name__ == "__main__":
    unittest.main(verbosity=2)
