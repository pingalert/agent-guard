#!/usr/bin/env python3
"""Fail CI if a P0 alert or migrate Job references a missing runbook path.

This scans the given alert-rule and migration-Job manifests for any
`docs/runbooks/<id>.md`-shaped reference (a bare relative path, or that
path embedded in an HTTPS repository URL such as
`https://.../blob/main/docs/runbooks/paging.md`) and fails if the
referenced file does not exist, or exists but is not catalogued in
docs/runbooks/index.yaml.

Neither input file is required to exist. An absent input file means there
is nothing to check: that is reported, not treated as a failure. A
*present* file with a dangling reference is always a failure — that is
what this check exists to catch.

Usage:
    python3 scripts/runbooks/check_links.py \
        --alerts deploy/monitoring/rules/p0.yaml \
        --migration deploy/helm/platform/templates/migrate-job.yaml \
        --index docs/runbooks/index.yaml
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from validate import IndexFormatError, parse_index  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
RUNBOOK_REF_RE = re.compile(r"docs/runbooks/[\w.-]+\.md")


def find_references(text: str) -> set[str]:
    return set(RUNBOOK_REF_RE.findall(text))


def check_file(label: str, path: Path, catalogued_paths: set[str]) -> tuple[list[str], list[str]]:
    """Returns (references_found, problems)."""
    if not path.is_file():
        return [], []

    text = path.read_text(encoding="utf-8")
    refs = sorted(find_references(text))
    problems = []
    for ref in refs:
        target = REPO_ROOT / ref
        if not target.is_file():
            problems.append(f"{label} ({path}) references missing runbook path: {ref}")
        elif ref not in catalogued_paths:
            problems.append(
                f"{label} ({path}) references {ref}, which exists but is not in docs/runbooks/index.yaml"
            )
    return refs, problems


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--alerts", required=True, type=Path)
    parser.add_argument("--migration", required=True, type=Path)
    parser.add_argument("--index", required=True, type=Path)
    args = parser.parse_args(argv)

    if not args.index.is_file():
        print(f"ERROR: index file not found: {args.index}", file=sys.stderr)
        return 1

    try:
        entries = parse_index(args.index.read_text(encoding="utf-8"))
    except IndexFormatError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    catalogued_paths = {e.path for e in entries}

    problems: list[str] = []
    any_input_present = False

    for label, path in (("P0 alert rules", args.alerts), ("migrate Job", args.migration)):
        if not path.is_file():
            print(f"[skip] {label} ({path}) does not exist yet; nothing to link-check.")
            continue
        any_input_present = True
        refs, file_problems = check_file(label, path, catalogued_paths)
        if refs:
            print(f"[checked] {label} ({path}) references: {sorted(refs)}")
        else:
            print(f"[checked] {label} ({path}) references no docs/runbooks/*.md path.")
        problems.extend(file_problems)

    if not any_input_present:
        print(
            "No alert or migrate-Job manifest exists yet to link-check; "
            "this passes vacuously until an alert-rule file "
            "or a migrate-Job runbook annotation exists."
        )

    if problems:
        print("FAIL:")
        for p in problems:
            print(f"  - {p}")
        return 1

    print("PASS: no dangling runbook references found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
