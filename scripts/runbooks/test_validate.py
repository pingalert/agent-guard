#!/usr/bin/env python3
""" unit tests for the unsafe-command scan of scripts/runbooks/validate.py: the one allowlisted line
(the backup login's provisioning in docs/runbooks/recovery.md) passes only as a whole line of a fenced block of that
runbook; every other span naming an unsafe pattern is still refused. Run:
  python3 -B scripts/runbooks/test_validate.py
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import validate  # noqa: E402

RECOVERY = "docs/runbooks/recovery.md"
LINE = "CREATE ROLE platform_backup LOGIN BYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;"
GRANT = "GRANT pg_read_all_data TO platform_backup;"


def fence(*lines: str) -> str:
    return "Provision:\n\n```sql\n" + "\n".join(lines) + "\n```\n"


class UnsafeCommandAllowlistTest(unittest.TestCase):
    def test_allowed_line_passes_in_a_fence_of_its_runbook(self) -> None:
        self.assertEqual(validate._unsafe_commands(fence(LINE, GRANT), RECOVERY), [])

    def test_allowed_line_refused_in_another_runbook(self) -> None:
        for path in ("docs/runbooks/paging.md", ""):
            with self.subTest(path=path):
                found = validate._unsafe_commands(fence(LINE, GRANT), path)
                self.assertEqual(len(found), 1)
                self.assertIn("'bypassrls'", found[0])

    def test_other_bypassrls_spans_refused(self) -> None:
        for text in (fence(LINE + " SUPERUSER"), fence("  " + LINE), fence(LINE.lower()),
                     fence(LINE, "ALTER ROLE platform_backup BYPASSRLS;"), fence(LINE.replace("platform_backup", "other")),
                     f"Run `{LINE}` first.\n", "Run `ALTER ROLE x BYPASSRLS` first.\n"):
            with self.subTest(text=text):
                found = validate._unsafe_commands(text, RECOVERY)
                self.assertEqual(len(found), 1, found)
                self.assertIn("'bypassrls'", found[0])

    def test_other_patterns_still_refused_beside_the_line(self) -> None:
        found = validate._unsafe_commands(fence(LINE, "rm -rf /var/lib/platform-backup"), RECOVERY)
        self.assertEqual(len(found), 1, found)
        self.assertIn("'rm -rf'", found[0])

    def test_recovery_runbook_holds_the_line_and_passes(self) -> None:
        text = (HERE.parents[1] / RECOVERY).read_text(encoding="utf-8")
        self.assertIn(fence(LINE, GRANT).split("\n\n", 1)[1], text)
        check = validate.check_runbook(validate.RunbookEntry(id="recovery", path=RECOVERY))
        self.assertTrue(check.ok, check.problems)


if __name__ == "__main__":
    unittest.main()
