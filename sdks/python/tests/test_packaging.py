"""Packaging metadata of the pingalert-agent-guard distribution (standard library only)."""

import re
import tomllib
import unittest
from pathlib import Path

SDK = Path(__file__).resolve().parents[1]
ROOT = SDK.parents[1]
INTERNAL = re.compile(r"\b(AH-\d|AR-\d|F-0\d|KF-\d|R\d{2,})|ent-?harness", re.I)


def project() -> dict:
    return tomllib.loads((SDK / "pyproject.toml").read_text())


class PackagingTest(unittest.TestCase):
    def test_version_is_the_first_beta(self):
        self.assertEqual(project()["project"]["version"], "0.1.0b1")

    def test_name_licence_readme_and_no_dependencies(self):
        p = project()["project"]
        self.assertEqual(p["name"], "pingalert-agent-guard")
        self.assertEqual(p["license"], "Apache-2.0")
        self.assertEqual(p["license-files"], ["LICENSE"])
        self.assertEqual(p["readme"], "README.md")
        self.assertEqual(p["dependencies"], [])

    def test_setuptools_floor_supports_license_expressions(self):
        self.assertEqual(project()["build-system"]["requires"], ["setuptools>=77"])

    def test_include_list_names_both_import_packages(self):
        find = project()["tool"]["setuptools"]["packages"]["find"]
        self.assertEqual(find["where"], ["src"])
        self.assertEqual(find["include"], ["agent_guard", "agent_guard.*", "agent_guard_attach", "agent_guard_attach.*"])

    def test_licence_is_a_byte_copy_of_the_root_licence(self):
        self.assertEqual((SDK / "LICENSE").read_bytes(), (ROOT / "LICENSE").read_bytes())

    def test_readme_has_the_install_line(self):
        self.assertIn("pip install --pre pingalert-agent-guard", (SDK / "README.md").read_text())

    def test_readme_and_metadata_name_no_internal_identifier(self):
        for text in ((SDK / "README.md").read_text(), (SDK / "pyproject.toml").read_text()):
            self.assertIsNone(INTERNAL.search(text))


if __name__ == "__main__":
    unittest.main()
