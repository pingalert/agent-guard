#!/usr/bin/env python3
"""Unit/integration tests for scripts/runbooks/validate_runbooks.py.

Named by plan as
`python3 -m unittest scripts/runbooks/test_validate_runbooks.py -v`.

Covers the spec's named failure modes: missing runbook file, missing
alertname, invalid schema, and an alert fixture without a matching
runbook URL each return non-zero; and the "Link from alerts to runbook"
integration test using the real docs/runbooks/*.md RunbookV1 frontmatter,
docs/runbooks/index.yaml (P0-owned, consumed by reference), and this
task's own testdata fixtures.
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import validate_runbooks as vr  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = REPO_ROOT / "docs/runbooks/runbook.schema.json"
INDEX_PATH = REPO_ROOT / "docs/runbooks/index.yaml"
ALERTS_OK_PATH = REPO_ROOT / "docs/runbooks/testdata/alerts-with-runbooks.json"
ALERTS_MISSING_PATH = REPO_ROOT / "docs/runbooks/testdata/alert-missing-runbook.json"

VALID_FRONTMATTER = {
    "schema": "RunbookV1",
    "id": "paging",
    "title": "P0 Golden-Signal Paging",
    "owner": "on-call SRE",
    "trigger": "a P0 golden-signal alert crosses its threshold",
    "preconditions": "no Alertmanager receiver is wired yet",
    "recovery_steps": ["open the dashboard", "record the incident"],
    "verification": "the signal returns below threshold",
    "rollback": "revert any interim scaling change",
    "evidence_path": "records/runbooks/validation.json",
    "alertname": "P0GoldenSignalBreach",
    "url": "https://github.com/pingalert/agent-guard/blob/main/docs/runbooks/paging.md",
    "severity": "critical",
}


class SchemaFileTests(unittest.TestCase):
    def test_schema_file_declares_runbookv1(self) -> None:
        schema = vr.load_schema(SCHEMA_PATH)
        self.assertEqual(schema.get("title"), "RunbookV1")
        self.assertIn("alertname", schema["properties"])
        self.assertIn("url", schema["properties"])
        self.assertIn("severity", schema["properties"])

    def test_schema_id_enum_is_the_catalogued_ids(self) -> None:
        schema = vr.load_schema(SCHEMA_PATH)
        self.assertEqual(
            sorted(schema["properties"]["id"]["enum"]),
            sorted(e.id for e in vr.parse_index(INDEX_PATH.read_text(encoding="utf-8"))),
        )


class FrontmatterParsingTests(unittest.TestCase):
    def test_extract_and_parse_frontmatter_block(self) -> None:
        text = (
            "# Some Title\n\n"
            "---\n"
            'schema: "RunbookV1"\n'
            'id: "paging"\n'
            "recovery_steps:\n"
            '  - "step one"\n'
            '  - "step two"\n'
            "---\n\n"
            "**Runbook ID:** `paging`\n"
        )
        raw = vr.extract_frontmatter(text)
        self.assertIsNotNone(raw)
        parsed = vr.parse_frontmatter(raw)
        self.assertEqual(parsed["schema"], "RunbookV1")
        self.assertEqual(parsed["id"], "paging")
        self.assertEqual(parsed["recovery_steps"], ["step one", "step two"])

    def test_extract_frontmatter_missing_block_returns_none(self) -> None:
        self.assertIsNone(vr.extract_frontmatter("# Title\n\nno frontmatter here\n"))


class SchemaValidationTests(unittest.TestCase):
    def test_valid_instance_has_no_problems(self) -> None:
        schema = vr.load_schema(SCHEMA_PATH)
        problems = vr.validate_schema(VALID_FRONTMATTER, schema)
        self.assertEqual(problems, [])

    def test_missing_alertname_is_a_problem(self) -> None:
        schema = vr.load_schema(SCHEMA_PATH)
        instance = dict(VALID_FRONTMATTER)
        del instance["alertname"]
        problems = vr.validate_schema(instance, schema)
        self.assertTrue(any("alertname" in p for p in problems), problems)

    def test_recovery_steps_wrong_type_is_a_problem(self) -> None:
        schema = vr.load_schema(SCHEMA_PATH)
        instance = dict(VALID_FRONTMATTER)
        instance["recovery_steps"] = "not a list"
        problems = vr.validate_schema(instance, schema)
        self.assertTrue(any("recovery_steps" in p for p in problems), problems)

    def test_bad_severity_enum_is_a_problem(self) -> None:
        schema = vr.load_schema(SCHEMA_PATH)
        instance = dict(VALID_FRONTMATTER)
        instance["severity"] = "apocalyptic"
        problems = vr.validate_schema(instance, schema)
        self.assertTrue(any("severity" in p for p in problems), problems)

    def test_url_must_be_https(self) -> None:
        schema = vr.load_schema(SCHEMA_PATH)
        instance = dict(VALID_FRONTMATTER)
        instance["url"] = "http://insecure.example.invalid/paging.md"
        problems = vr.validate_schema(instance, schema)
        self.assertTrue(any("url" in p for p in problems), problems)

    def test_evidence_path_is_a_relative_path_without_dot_dot(self) -> None:
        schema = vr.load_schema(SCHEMA_PATH)
        for value, ok in (("docs/runbooks/x.md", True), ("/etc/x", False), ("a/../b", False), ("-x", False),
                          ("a\n", False), (".x", False), ("./x", False), ("a\\b", False)):
            with self.subTest(value=value):
                problems = vr.validate_schema(dict(VALID_FRONTMATTER, evidence_path=value), schema)
                if ok:
                    self.assertEqual(problems, [])
                else:
                    self.assertTrue(any("evidence_path" in p for p in problems), problems)


class RunbookFileChecksTests(unittest.TestCase):
    def test_missing_runbook_file_is_a_problem(self) -> None:
        schema = vr.load_schema(SCHEMA_PATH)
        entry = vr.RunbookEntry(id="paging", path="docs/runbooks/does-not-exist.md")
        check = vr.check_runbook_frontmatter(entry, schema, REPO_ROOT)
        self.assertFalse(check.ok)
        self.assertTrue(any("does not exist" in p for p in check.problems), check.problems)

    def test_frontmatter_id_must_match_index_id(self) -> None:
        schema = vr.load_schema(SCHEMA_PATH)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mismatched.md"
            body = VALID_FRONTMATTER.copy()
            body["id"] = "failed-migration"
            path.write_text(_render_stub("# Mismatched\n\n", body), encoding="utf-8")
            entry = vr.RunbookEntry(id="paging", path=str(path))
            check = vr.check_runbook_frontmatter(entry, schema, Path("/"))
            self.assertFalse(check.ok)
            self.assertTrue(any("does not match index id" in p for p in check.problems), check.problems)


class RealRunbookIntegrationTests(unittest.TestCase):
    """Exercises the actual committed docs/runbooks/*.md + index.yaml."""

    def test_every_catalogued_runbook_has_valid_runbookv1_frontmatter(self) -> None:
        schema = vr.load_schema(SCHEMA_PATH)
        entries = vr.parse_index(INDEX_PATH.read_text(encoding="utf-8"))
        self.assertEqual(
            {e.id for e in entries},
            {"paging", "failed-migration"},
        )
        for entry in entries:
            check = vr.check_runbook_frontmatter(entry, schema, REPO_ROOT)
            self.assertTrue(check.ok, f"{entry.id}: {check.problems}")


class AlertLinkTests(unittest.TestCase):
    """The named 'Link from alerts to runbook' integration test."""

    def test_success_fixture_links_every_alert_to_its_runbook(self) -> None:
        exit_code, evidence = vr.run(
            schema_path=SCHEMA_PATH,
            index_path=INDEX_PATH,
            alerts_path=ALERTS_OK_PATH,
            repo_root=REPO_ROOT,
        )
        self.assertEqual(exit_code, 0, evidence)
        self.assertEqual(evidence["alert_link_problems"], [])
        self.assertTrue(evidence["all_commands_passed"])

    def test_missing_runbook_fixture_returns_nonzero(self) -> None:
        exit_code, evidence = vr.run(
            schema_path=SCHEMA_PATH,
            index_path=INDEX_PATH,
            alerts_path=ALERTS_MISSING_PATH,
            repo_root=REPO_ROOT,
        )
        self.assertNotEqual(exit_code, 0)
        self.assertTrue(evidence["alert_link_problems"])
        self.assertFalse(evidence["all_commands_passed"])

    def test_alert_referencing_wrong_url_for_known_alertname_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp) / "alerts.json"
            fixture.write_text(
                json.dumps(
                    {
                        "alerts": [
                            {
                                "labels": {"alertname": "P0GoldenSignalBreach", "severity": "critical"},
                                "annotations": {
                                    "runbook_url": "https://github.com/pingalert/agent-guard/blob/main/docs/runbooks/wrong.md"
                                },
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            exit_code, evidence = vr.run(
                schema_path=SCHEMA_PATH,
                index_path=INDEX_PATH,
                alerts_path=fixture,
                repo_root=REPO_ROOT,
            )
            self.assertNotEqual(exit_code, 0)
            self.assertTrue(evidence["alert_link_problems"])


def _render_stub(header: str, fields: dict) -> str:
    lines = [header.rstrip("\n"), "", "---"]
    for key in (
        "schema",
        "id",
        "title",
        "owner",
        "trigger",
        "preconditions",
    ):
        lines.append(f'{key}: "{fields[key]}"')
    lines.append("recovery_steps:")
    for step in fields["recovery_steps"]:
        lines.append(f'  - "{step}"')
    for key in ("verification", "rollback", "evidence_path", "alertname", "url", "severity"):
        lines.append(f'{key}: "{fields[key]}"')
    lines.append("---")
    lines.append("")
    lines.append("**Runbook ID:** `" + fields["id"] + "`")
    lines.append("**Owner:** " + fields["owner"])
    lines.append("**Trigger:** " + fields["trigger"])
    lines.append("")
    lines.append("## Preconditions")
    lines.append(fields["preconditions"])
    lines.append("")
    lines.append("## Recovery Steps")
    for i, step in enumerate(fields["recovery_steps"], start=1):
        lines.append(f"{i}. {step}")
    lines.append("")
    lines.append("## Verification")
    lines.append(fields["verification"])
    lines.append("")
    lines.append("## Rollback")
    lines.append(fields["rollback"])
    lines.append("")
    lines.append("## Evidence")
    lines.append(f"`{fields['evidence_path']}`")
    lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    unittest.main()
