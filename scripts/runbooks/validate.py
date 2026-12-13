#!/usr/bin/env python3
"""Validate docs/runbooks/index.yaml and the runbook stubs it catalogs.

The index contains every required runbook id, and every catalogued
runbook has non-empty recovery steps. Missing or empty recovery steps,
an unsafe unbounded command, an absent owner, an Evidence section that
names no repository-relative path, or an absolute or escaping evidence
path each fail this validator.

The index format is a deliberately restricted subset of YAML (see
`parse_index` below) so this script has no third-party dependency.

Usage:
    python3 scripts/runbooks/validate.py \
        --index docs/runbooks/index.yaml \
        --require paging,failed-migration \
        --evidence .local/runbooks/validation.json
"""
from __future__ import annotations

import argparse
import datetime
import json
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

EXPECTED_SCHEMA = "RunbookIndexV1"

_SCHEMA_RE = re.compile(r"^schema:\s*(\S+)\s*$")
_LIST_HEADER_RE = re.compile(r"^runbooks:\s*$")
_ENTRY_ID_RE = re.compile(r"^-\s*id:\s*(\S+)\s*$")
_ENTRY_PATH_RE = re.compile(r"^path:\s*(\S+)\s*$")
_INDENT_RE = re.compile(r"^(\s*)")

REQUIRED_HEADINGS = ("Preconditions", "Recovery Steps", "Verification", "Rollback", "Evidence")
OWNER_RE = re.compile(r"^\*\*Owner:\*\*\s*(\S.*)$", re.MULTILINE)
TRIGGER_RE = re.compile(r"^\*\*Trigger:\*\*\s*(\S.*)$", re.MULTILINE)
RUNBOOK_ID_RE = re.compile(r"^\*\*Runbook ID:\*\*\s*`([a-z0-9-]+)`\s*$", re.MULTILINE)
HEADING_RE = re.compile(r"^##\s+(.+?)\s*$", re.MULTILINE)
NUMBERED_STEP_RE = re.compile(r"^\d+\.\s+\S")
EVIDENCE_PATH_RE = re.compile(r"`([^`\s]*/[^`\s]*)`")

# Code spans (fenced ``` blocks and inline `code`) are scanned for
# unsafe, unbounded commands. A runbook stub must never carry a raw
# destructive command; interim containment steps use bounded, reversible
# primitives (e.g. `kubectl scale --replicas=0`) instead.
CODE_FENCE_RE = re.compile(r"```.*?```", re.DOTALL)
INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")
UNSAFE_COMMAND_PATTERNS = (
    "rm -rf",
    "drop table",
    "drop database",
    "kubectl delete",
    "bypassrls",
    "disable rls",
    "git push --force",
    "force-push",
)

# One exact full line, per runbook, that may name an unsafe pattern inside a fenced block: the documented statement
# is the one a test runs (TestPostgresBackupJobRuns runs this provisioning line). Any other span that
# matches a pattern, this line in another runbook, or this line as inline code is still refused.
ALLOWED_UNSAFE_FENCE_LINES = {
    "docs/runbooks/recovery.md": (
        "CREATE ROLE platform_backup LOGIN BYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;",
    ),
}


class IndexFormatError(ValueError):
    pass


@dataclass(frozen=True)
class RunbookEntry:
    id: str
    path: str


@dataclass
class RunbookCheck:
    id: str
    path: str
    ok: bool
    problems: list[str] = field(default_factory=list)


def parse_index(text: str) -> list[RunbookEntry]:
    lines = text.splitlines()
    schema = None
    entries: list[RunbookEntry] = []
    i = 0
    n = len(lines)

    def strip_comment(line: str) -> str:
        return line.split(" #", 1)[0].rstrip()

    def is_skippable(line: str) -> bool:
        stripped = line.strip()
        return not stripped or stripped.startswith("#")

    while i < n:
        raw = lines[i]
        if is_skippable(raw):
            i += 1
            continue
        line = strip_comment(raw)
        m = _SCHEMA_RE.match(line)
        if m:
            schema = m.group(1)
            i += 1
            continue
        if _LIST_HEADER_RE.match(line):
            i += 1
            break
        raise IndexFormatError(f"unexpected line before 'runbooks:': {raw!r}")

    if schema != EXPECTED_SCHEMA:
        raise IndexFormatError(
            f"index.yaml must declare 'schema: {EXPECTED_SCHEMA}', got {schema!r}"
        )

    current_id = None
    while i < n:
        raw = lines[i]
        if is_skippable(raw):
            i += 1
            continue
        line = strip_comment(raw)
        stripped = line.strip()
        m = _ENTRY_ID_RE.match(stripped)
        if m:
            if current_id is not None:
                raise IndexFormatError(f"entry {current_id!r} is missing a 'path' field")
            current_id = m.group(1)
            i += 1
            continue
        m = _ENTRY_PATH_RE.match(stripped)
        if m and current_id is not None:
            entries.append(RunbookEntry(id=current_id, path=m.group(1)))
            current_id = None
            i += 1
            continue
        raise IndexFormatError(f"unrecognized index.yaml line: {raw!r}")

    if current_id is not None:
        raise IndexFormatError(f"entry {current_id!r} is missing a 'path' field")

    seen: set[str] = set()
    for e in entries:
        if e.id in seen:
            raise IndexFormatError(f"duplicate runbook id in index.yaml: {e.id!r}")
        seen.add(e.id)

    return entries


def _section_body(text: str, heading: str) -> str | None:
    """Return the body between '## <heading>' and the next '## ' heading."""
    headings = list(HEADING_RE.finditer(text))
    for idx, m in enumerate(headings):
        if m.group(1).strip() == heading:
            start = m.end()
            end = headings[idx + 1].start() if idx + 1 < len(headings) else len(text)
            return text[start:end]
    return None


def _unsafe_commands(text: str, path: str = "") -> list[str]:
    allowed = ALLOWED_UNSAFE_FENCE_LINES.get(path, ())
    spans: list[str] = ["\n".join(line for line in m.group(0).split("\n") if line not in allowed)
                        for m in CODE_FENCE_RE.finditer(text)]
    fenced_ranges = [m.span() for m in CODE_FENCE_RE.finditer(text)]

    def in_fenced(pos: int) -> bool:
        return any(start <= pos < end for start, end in fenced_ranges)

    for m in INLINE_CODE_RE.finditer(text):
        if in_fenced(m.start()):
            continue
        spans.append(m.group(1))

    found = []
    for span in spans:
        lowered = span.lower()
        for pattern in UNSAFE_COMMAND_PATTERNS:
            if pattern in lowered:
                found.append(f"unsafe unbounded command matched {pattern!r}: `{span.strip()[:80]}`")
    return found


def check_runbook(entry: RunbookEntry) -> RunbookCheck:
    problems: list[str] = []
    file_path = REPO_ROOT / entry.path

    if not entry.path.startswith("docs/runbooks/") or not entry.path.endswith(".md"):
        problems.append(f"index path must be under docs/runbooks/ and end in .md: {entry.path!r}")

    if not file_path.is_file():
        problems.append(f"runbook file does not exist: {entry.path}")
        return RunbookCheck(id=entry.id, path=entry.path, ok=False, problems=problems)

    text = file_path.read_text(encoding="utf-8")

    if not text.lstrip().startswith("# "):
        problems.append("missing H1 title on the first non-blank line")

    id_match = RUNBOOK_ID_RE.search(text)
    if not id_match:
        problems.append("missing '**Runbook ID:** `<id>`' line")
    elif id_match.group(1) != entry.id:
        problems.append(f"Runbook ID {id_match.group(1)!r} does not match index id {entry.id!r}")

    owner_match = OWNER_RE.search(text)
    if not owner_match or not owner_match.group(1).strip():
        problems.append("absent or empty Owner")

    if not TRIGGER_RE.search(text):
        problems.append("absent or empty Trigger")

    for heading in REQUIRED_HEADINGS:
        body = _section_body(text, heading)
        if body is None:
            problems.append(f"missing '## {heading}' section")
            continue
        if not body.strip():
            problems.append(f"'## {heading}' section is empty")

    recovery_body = _section_body(text, "Recovery Steps")
    if recovery_body is not None:
        steps = [
            line.strip()
            for line in recovery_body.splitlines()
            if NUMBERED_STEP_RE.match(line.strip())
        ]
        if not steps:
            problems.append("'## Recovery Steps' has no non-empty numbered step")

    evidence_body = _section_body(text, "Evidence")
    if evidence_body is not None:
        paths = EVIDENCE_PATH_RE.findall(evidence_body)
        if not paths:
            problems.append("'## Evidence' names no repository-relative path")
        else:
            for p in paths:
                if p.startswith("/") or ".." in p.split("/") or "://" in p:
                    problems.append(f"evidence path is absolute or leaves the repository: {p}")

    problems.extend(_unsafe_commands(text, entry.path))

    return RunbookCheck(id=entry.id, path=entry.path, ok=not problems, problems=problems)


def _git(*args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=REPO_ROOT, text=True).strip()


def build_evidence(index_path: Path, required: list[str], checks: list[RunbookCheck]) -> dict:
    try:
        commit = _git("rev-parse", "HEAD")
    except Exception:
        commit = "unknown"
    try:
        dirty = _git("status", "--porcelain") != ""
    except Exception:
        dirty = None

    ids_present = {c.id for c in checks}
    missing_required = [r for r in required if r not in ids_present]

    all_ok = not missing_required and all(c.ok for c in checks)

    return {
        "schema_version": 1,
        "source_commit": commit,
        "source_tree_dirty": dirty,
        "produced_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "environment": f"local {sys.platform}",
        "python": sys.version.split()[0],
        "index_path": str(index_path.relative_to(REPO_ROOT)) if index_path.is_absolute() else str(index_path),
        "required_runbook_ids": required,
        "missing_required_ids": missing_required,
        "checks": [
            {"id": c.id, "path": c.path, "ok": c.ok, "problems": c.problems}
            for c in checks
        ],
        "all_commands_passed": all_ok,
        "hosted_ci": "not_run",
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--index", required=True, type=Path)
    parser.add_argument("--require", required=True, help="comma-separated runbook ids")
    parser.add_argument("--evidence", required=True, type=Path)
    args = parser.parse_args(argv)

    required = [r.strip() for r in args.require.split(",") if r.strip()]

    index_path = args.index
    if not index_path.is_file():
        print(f"ERROR: index file not found: {index_path}", file=sys.stderr)
        return 1

    try:
        entries = parse_index(index_path.read_text(encoding="utf-8"))
    except IndexFormatError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    checks = [check_runbook(e) for e in entries]

    evidence = build_evidence(index_path, required, checks)

    evidence_path = args.evidence
    evidence_path.parent.mkdir(parents=True, exist_ok=True)
    evidence_path.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    ok = evidence["all_commands_passed"]
    for c in checks:
        status = "ok" if c.ok else "FAIL"
        print(f"[{status}] {c.id} ({c.path})")
        for p in c.problems:
            print(f"    - {p}")
    if evidence["missing_required_ids"]:
        print(f"FAIL: index.yaml is missing required runbook ids: {evidence['missing_required_ids']}")

    print(f"evidence written to {evidence_path}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
