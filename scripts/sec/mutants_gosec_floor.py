#!/usr/bin/env python3
"""Mutation check for the gosec floor in run_appsec.py.

Each mutant is applied to a temporary mirror of the repository (scripts/sec/ copied, every
other top-level entry, .git included, symlinked so tests that read git history can read
commits; the working tree is never modified), then
scripts/sec/test_run_appsec.py runs in that mirror. The unmutated mirror must pass first, and
every mutant must be killed (at least one test fails). Exit 0 only if both hold.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent

MUTANTS: dict[str, tuple[str, str]] = {
    "any verdict excuses a listed finding": (
        'if row["allowing"]:',
        'if True:',
    ),
    "LOW fails like MEDIUM": (
        'GOSEC_REPORT_ONLY = ("LOW",)',
        'GOSEC_REPORT_ONLY = ()',
    ),
    "MEDIUM is report-only": (
        'GOSEC_FLOOR = ("HIGH", "MEDIUM")',
        'GOSEC_FLOOR = ("HIGH",)',
    ),
    "unlisted findings do not fail": (
        "            if unlisted:\n",
        "            if False:\n",
    ),
    "listing match ignores the line": (
        'elif severity in GOSEC_FLOOR and location and (rule, location) in allowed:',
        'elif severity in GOSEC_FLOOR and location and any(r == rule and a.rsplit(":", 1)[0] == location.rsplit(":", 1)[0] for r, a in allowed):',
    ),
    "malformed triage rows are skipped": (
        'raise ValueError(f"gosec triage line {number}: need a file, a backticked fragment of its line and a verdict")',
        'continue',
    ),
    "triage rows are not checked against the source line": (
        '    _check_triage_row_line(lines[hits[0] - 1], row["rules"], row["claims_nosec"], f"{where} (line {hits[0]})")',
        '    pass',
    ),
    "ambiguous anchors resolve to the first line": (
        'if len(hits) > 1:',
        'if False:',
    ),
    "anchors match a part of the line": (
        'if _line_anchor(text) == want]',
        'if want in _squash(text)]',
    ),
    "row paths may leave the repository": (
        'if rel.startswith("/") or ".." in rel.split("/"):',
        'if False:',
    ),
    "a #nosec row may anchor off its annotation": (
        'if claims_nosec and "#nosec" not in fragment:',
        'if False:',
    ),
    "rows without a nosec claim are exempt": (
        '    for rule in missing:\n        pattern =',
        '    for rule in []:\n        pattern =',
    ),
    "missing -no-fail": (
        '"-quiet", "-no-fail", "-fmt"',
        '"-quiet", "-fmt"',
    ),
    "gosec exit status ignored": (
        'if problem is None and code != 0:\n            problem = f"scanner error (exit {code})"',
        'if False:\n            pass',
    ),
}


ROOT = HERE.parents[1]


def build_mirror(mirror: Path, root: Path = ROOT, here: Path = HERE) -> Path:
    """Populate ``mirror``: scripts/sec copied, every other entry (.git too) symlinked."""
    for entry in root.iterdir():
        if entry.name != "scripts":
            (mirror / entry.name).symlink_to(entry)
    sec = mirror / "scripts" / "sec"
    shutil.copytree(here, sec, ignore=shutil.ignore_patterns("__pycache__"))
    return sec


def run_tests(mutated_source: str) -> int:
    with tempfile.TemporaryDirectory() as tmp:
        sec = build_mirror(Path(tmp))
        (sec / "run_appsec.py").write_text(mutated_source, encoding="utf-8")
        result = subprocess.run(
            [sys.executable, "-m", "unittest", "test_run_appsec.py"],
            cwd=sec, capture_output=True, text=True, timeout=300,
        )
    return result.returncode


def main() -> int:
    source = (HERE / "run_appsec.py").read_text(encoding="utf-8")
    if run_tests(source) != 0:
        print("ERROR: unmutated baseline fails in the mirror", file=sys.stderr)
        return 2
    print("BASELINE: pass")
    survived = []
    for name, (old, new) in MUTANTS.items():
        if source.count(old) != 1:
            print(f"ERROR {name}: anchor not found exactly once", file=sys.stderr)
            return 2
        killed = run_tests(source.replace(old, new)) != 0
        print(f"{'KILLED' if killed else 'SURVIVED'}: {name}")
        if not killed:
            survived.append(name)
    return 1 if survived else 0


if __name__ == "__main__":
    raise SystemExit(main())
