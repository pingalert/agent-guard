#!/usr/bin/env python3
"""Tests for scripts/migrate/list_governance_sql.py."""

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/migrate/list_governance_sql.py"
MODULE_SPEC = importlib.util.spec_from_file_location("list_governance_sql", SCRIPT)
lister = importlib.util.module_from_spec(MODULE_SPEC)
MODULE_SPEC.loader.exec_module(lister)

MANIFEST_HEADER = "module: governance\nmigrations:\n"


class ListGovernanceSQLTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)
        self.manifest = self.dir / "manifest.yaml"

    def write(self, *names, manifest=None):
        for name in names:
            (self.dir / name).write_text("SELECT 1;\n")
        if manifest is not None:
            self.manifest.write_text(manifest)

    def entries(self, *pairs):
        return MANIFEST_HEADER + "".join(
            f"  - version: {v}\n    name: {n}\n    phase: {p}\n" for v, n, p in pairs
        )

    def test_enumerates_up_sql_in_lexicographic_order(self):
        self.write("0002_agp_tools.up.sql", "0002_agp_tools.down.sql", "0001_agp_core.up.sql", "0001_agp_core.down.sql",
                   "README.md", "0003_draft.sql", "x0004_bad.up.sql",
                   manifest=self.entries((1, "agp_core", "expand"), (2, "agp_tools", "expand")))
        self.assertEqual(lister.list_sql(self.dir, self.manifest), ["0001_agp_core.up.sql", "0002_agp_tools.up.sql"])

    def test_later_file_must_be_registered_in_runner_manifest(self):
        self.write("0001_agp_core.up.sql", "0001_agp_core.down.sql", "0002_agp_tools.up.sql", "0002_agp_tools.down.sql",
                   manifest=self.entries((1, "agp_core", "expand")))
        with self.assertRaisesRegex(lister.ListError, "0002_agp_tools.up.sql is not registered"):
            lister.list_sql(self.dir, self.manifest)

    def test_manifest_entry_without_file_fails(self):
        self.write("0001_agp_core.up.sql", "0001_agp_core.down.sql",
                   manifest=self.entries((1, "agp_core", "expand"), (2, "agp_tools", "expand")))
        with self.assertRaisesRegex(lister.ListError, "0002_agp_tools.up.sql is missing"):
            lister.list_sql(self.dir, self.manifest)

    def test_missing_down_sql_fails(self):
        self.write("0001_agp_core.up.sql", manifest=self.entries((1, "agp_core", "expand")))
        with self.assertRaisesRegex(lister.ListError, "0001_agp_core.down.sql"):
            lister.list_sql(self.dir, self.manifest)

    def test_rejects_invalid_manifests(self):
        self.write("0001_agp_core.up.sql", "0001_agp_core.down.sql")
        for bad in [
            "module: dataeval\nmigrations: []\n",
            MANIFEST_HEADER + "  - version: 2\n    name: agp_core\n    phase: expand\n",
            MANIFEST_HEADER + "  - version: 1\n    name: agp_core\n    phase: migrate\n",
            MANIFEST_HEADER + "  - version: 1\n    name: agp_core\n    phase: expand\nregistration: filename_sorted\n",
            MANIFEST_HEADER + "  - version: 1\n    name: agp_core\n    phase: contract\n  - version: 2\n    name: b\n    phase: expand\n",
        ]:
            self.manifest.write_text(bad)
            with self.assertRaises(lister.ListError, msg=bad):
                lister.list_sql(self.dir, self.manifest)

    def test_empty_directory_and_empty_manifest_is_valid(self):
        self.write(manifest="module: governance\nmigrations: []\n")
        self.assertEqual(lister.list_sql(self.dir, self.manifest), [])

    def test_cli_require_and_exit_codes(self):
        self.write("0001_agp_core.up.sql", "0001_agp_core.down.sql", manifest=self.entries((1, "agp_core", "expand")))
        base = [sys.executable, str(SCRIPT), "--directory", str(self.dir), "--manifest", str(self.manifest)]
        ok = subprocess.run(base + ["--require", "0001_agp_core.up.sql"], capture_output=True, text=True)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(ok.stdout.splitlines(), ["0001_agp_core.up.sql"])
        missing = subprocess.run(base + ["--require", "0002_agp_tools.up.sql"], capture_output=True, text=True)
        self.assertEqual(missing.returncode, 1)
        self.assertIn("0002_agp_tools.up.sql", missing.stderr)
        bad_name = subprocess.run(base + ["--require", "../0001_agp_core.up.sql"], capture_output=True, text=True)
        self.assertEqual(bad_name.returncode, 1)

    def test_repository_governance_manifest_registers_agp_core(self):
        directory = ROOT / "migrations/modules/governance"
        listed = lister.list_sql(directory, directory / "manifest.yaml")
        self.assertEqual(listed[0], "0001_agp_core.up.sql")
        self.assertEqual(listed[11], "0012_hybrid_dataplanes.up.sql")
        self.assertEqual(listed[12], "0013_risk_context.up.sql")
        self.assertEqual(listed[13], "0014_hybrid_work_production.up.sql")  # hybrid work production registered at governance 14
        self.assertEqual(listed[14], "0015_hybrid_work_results.up.sql")  # hybrid work results registered at governance 15
        self.assertIn("0016_maker_checker.up.sql", listed)
        self.assertEqual(listed[15], "0016_maker_checker.up.sql")  # maker-checker registered at governance 16
        self.assertEqual(listed[16], "0017_agent_version_runtime_digests.up.sql")  # agent-version runtime digests registered at governance 17
        self.assertEqual(listed[17], "0018_agent_run_attached.up.sql")  # attached agent runs registered at governance 18
        self.assertEqual(listed[18], "0019_policy_studio.up.sql")  # policy drafts and signed policy versions registered at governance 19
        self.assertEqual(listed[19], "0020_policy_advisor.up.sql")  # advisor proposals and run record registered at governance 20
        self.assertEqual(listed[20], "0021_policy_steer.up.sql")  # steered decisions and their alternative tool registered at governance 21
        embedded = ROOT / "internal/shared/migrate/manifests/governance.yaml"
        self.assertEqual((directory / "manifest.yaml").read_bytes(), embedded.read_bytes())


if __name__ == "__main__":
    unittest.main(verbosity=2)
