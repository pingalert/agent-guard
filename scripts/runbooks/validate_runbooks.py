#!/usr/bin/env python3
"""Validate RunbookV1 frontmatter and alert-to-runbook links.

Each catalogued runbook carries `RunbookV1` YAML frontmatter mapped onto the `Runbook` object
(`{id,title,owner,trigger,preconditions,recovery_steps[],verification,
rollback,evidence_path}`) plus the CX-only extensions `{alertname,url,
severity}`; validate that frontmatter against `docs/runbooks/runbook.schema.json`;
and prove "Link from alerts to runbook" by cross-checking an Alertmanager-shaped
alert fixture's `(alertname, runbook_url)` pairs against the catalogued
runbooks' frontmatter.

Deliberate design choices, mirroring scripts/runbooks/validate.py so this
script needs no third-party dependency:

- No third-party YAML/JSON-Schema library. `parse_frontmatter` implements a
  small restricted-YAML subset (flat `key: value` scalars, quoted or not,
  plus one-level `key:` / `  - item` lists) and `validate_schema` implements
  the small subset of JSON Schema the runbook schema file actually uses
  (`type`, `const`, `enum`, `pattern`, `minLength`, `minItems`,
  `items.type`, `required`, `additionalProperties`).
- `validate.py` hard-requires the runbook markdown's
  very first non-blank line to be `# <Title>` (`text.lstrip().startswith("# ")`).
  This validator must not break it, so the RunbookV1
  frontmatter block is placed as a `---`-fenced block immediately *after*
  the H1 title (the closest position to conventional "front" matter that
  does not disturb the first-line invariant), not before it.
- `docs/runbooks/index.yaml` and its restricted-YAML parser (`parse_index`)
  belong to `validate.py` and are consumed by reference (imported), not forked.

Named failure modes: missing runbook
file, missing alertname, invalid schema, or an alert fixture without a
matching runbook URL each return non-zero.

Usage:
    python3 scripts/runbooks/validate_runbooks.py \
        --schema docs/runbooks/runbook.schema.json \
        --index docs/runbooks/index.yaml \
        --alerts docs/runbooks/testdata/alerts-with-runbooks.json \
        [--report .local/runbooks/results.json]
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

sys.path.insert(0, str(Path(__file__).resolve().parent))
from validate import IndexFormatError, RunbookEntry, parse_index  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]

FRONTMATTER_RE = re.compile(r"^---\s*$", re.MULTILINE)
_LIST_ITEM_RE = re.compile(r'^-\s*"?(.*?)"?\s*$')
_KEY_ONLY_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*):\s*$")
_KEY_VALUE_RE = re.compile(r'^([A-Za-z_][A-Za-z0-9_]*):\s*(.*)$')


# ---------------------------------------------------------------------------
# Frontmatter extraction and restricted-YAML parsing
# ---------------------------------------------------------------------------


def extract_frontmatter(text: str) -> str | None:
    """Return the raw text between the first pair of `---` lines, or None."""
    matches = list(FRONTMATTER_RE.finditer(text))
    if len(matches) < 2:
        return None
    start = matches[0].end()
    end = matches[1].start()
    return text[start:end]


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        return value[1:-1]
    return value


def parse_frontmatter(raw: str) -> dict:
    """Parse a restricted YAML subset: flat scalars and one-level lists."""
    lines = raw.splitlines()
    result: dict = {}
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        if not line.strip():
            i += 1
            continue
        key_only = _KEY_ONLY_RE.match(line)
        if key_only:
            key = key_only.group(1)
            items: list[str] = []
            i += 1
            while i < n:
                item_line = lines[i]
                if not item_line.strip():
                    i += 1
                    continue
                if not item_line.startswith("  "):
                    break
                m = _LIST_ITEM_RE.match(item_line.strip())
                if not m:
                    raise ValueError(f"unrecognized list item line in frontmatter: {item_line!r}")
                items.append(_unquote(m.group(1)))
                i += 1
            result[key] = items
            continue
        kv = _KEY_VALUE_RE.match(line)
        if kv:
            result[kv.group(1)] = _unquote(kv.group(2))
            i += 1
            continue
        raise ValueError(f"unrecognized frontmatter line: {line!r}")
    return result


# ---------------------------------------------------------------------------
# Minimal JSON Schema subset validator
# ---------------------------------------------------------------------------


def load_schema(path: Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _type_ok(value, expected: str) -> bool:
    if expected == "string":
        return isinstance(value, str)
    if expected == "array":
        return isinstance(value, list)
    if expected == "object":
        return isinstance(value, dict)
    return True


def validate_schema(instance: dict, schema: dict) -> list[str]:
    """Validate `instance` against the subset of JSON Schema the runbook
    schema file uses. Returns a list of human-readable problems; empty
    means valid."""
    problems: list[str] = []

    if not isinstance(instance, dict):
        return [f"instance is not an object: {type(instance)!r}"]

    for req in schema.get("required", []):
        if req not in instance:
            problems.append(f"missing required field {req!r}")

    properties = schema.get("properties", {})
    if not schema.get("additionalProperties", True):
        for key in instance:
            if key not in properties:
                problems.append(f"unexpected field not in schema: {key!r}")

    for key, subschema in properties.items():
        if key not in instance:
            continue
        value = instance[key]
        expected_type = subschema.get("type")
        if expected_type and not _type_ok(value, expected_type):
            problems.append(f"field {key!r} must be of type {expected_type}, got {type(value).__name__}")
            continue

        if "const" in subschema and value != subschema["const"]:
            problems.append(f"field {key!r} must equal {subschema['const']!r}, got {value!r}")

        if "enum" in subschema and value not in subschema["enum"]:
            problems.append(f"field {key!r} must be one of {subschema['enum']}, got {value!r}")

        if expected_type == "string":
            min_len = subschema.get("minLength")
            if min_len is not None and len(value) < min_len:
                problems.append(f"field {key!r} is shorter than minLength {min_len}")
            pattern = subschema.get("pattern")
            if pattern and not re.match(pattern, value):
                problems.append(f"field {key!r} does not match pattern {pattern!r}: {value!r}")

        if expected_type == "array":
            min_items = subschema.get("minItems")
            if min_items is not None and len(value) < min_items:
                problems.append(f"field {key!r} has fewer than minItems {min_items}")
            item_schema = subschema.get("items")
            if item_schema:
                for idx, item in enumerate(value):
                    item_type = item_schema.get("type")
                    if item_type and not _type_ok(item, item_type):
                        problems.append(
                            f"field {key!r}[{idx}] must be of type {item_type}, got {type(item).__name__}"
                        )
                    elif item_type == "string":
                        min_len = item_schema.get("minLength")
                        if min_len is not None and len(item) < min_len:
                            problems.append(f"field {key!r}[{idx}] is shorter than minLength {min_len}")

    return problems


# ---------------------------------------------------------------------------
# Per-runbook checks
# ---------------------------------------------------------------------------


@dataclass
class RunbookFrontmatterCheck:
    id: str
    path: str
    ok: bool
    problems: list[str] = field(default_factory=list)
    frontmatter: dict = field(default_factory=dict)


def check_runbook_frontmatter(entry: RunbookEntry, schema: dict, repo_root: Path) -> RunbookFrontmatterCheck:
    problems: list[str] = []
    file_path = Path(entry.path)
    if not file_path.is_absolute():
        file_path = repo_root / entry.path

    if not file_path.is_file():
        return RunbookFrontmatterCheck(
            id=entry.id,
            path=entry.path,
            ok=False,
            problems=[f"runbook file does not exist: {entry.path}"],
        )

    text = file_path.read_text(encoding="utf-8")

    if not text.lstrip().startswith("# "):
        problems.append("missing H1 title on the first non-blank line")

    raw = extract_frontmatter(text)
    if raw is None:
        return RunbookFrontmatterCheck(
            id=entry.id,
            path=entry.path,
            ok=False,
            problems=problems + ["missing RunbookV1 '---' frontmatter block"],
        )

    try:
        frontmatter = parse_frontmatter(raw)
    except ValueError as exc:
        return RunbookFrontmatterCheck(
            id=entry.id,
            path=entry.path,
            ok=False,
            problems=problems + [f"invalid frontmatter: {exc}"],
        )

    problems.extend(validate_schema(frontmatter, schema))

    if frontmatter.get("id") is not None and frontmatter.get("id") != entry.id:
        problems.append(
            f"frontmatter id {frontmatter.get('id')!r} does not match index id {entry.id!r}"
        )

    return RunbookFrontmatterCheck(id=entry.id, path=entry.path, ok=not problems, problems=problems, frontmatter=frontmatter)


# ---------------------------------------------------------------------------
# Alert-to-runbook link check ("Link from alerts to runbook")
# ---------------------------------------------------------------------------


def load_alerts(path: Path) -> list[dict]:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    alerts = doc.get("alerts", [])
    normalized = []
    for alert in alerts:
        labels = alert.get("labels", {})
        annotations = alert.get("annotations", {})
        normalized.append(
            {
                "alertname": labels.get("alertname"),
                "severity": labels.get("severity"),
                "runbook_url": annotations.get("runbook_url"),
            }
        )
    return normalized


def check_alert_links(alerts: list[dict], checks: list[RunbookFrontmatterCheck]) -> list[str]:
    by_alertname: dict[str, RunbookFrontmatterCheck] = {}
    for c in checks:
        an = c.frontmatter.get("alertname")
        if an:
            by_alertname[an] = c

    problems: list[str] = []
    for alert in alerts:
        alertname = alert.get("alertname")
        runbook_url = alert.get("runbook_url")
        if not alertname:
            problems.append(f"alert is missing labels.alertname: {alert!r}")
            continue
        match = by_alertname.get(alertname)
        if match is None:
            problems.append(
                f"alert {alertname!r} does not match any catalogued runbook's frontmatter alertname"
            )
            continue
        expected_url = match.frontmatter.get("url")
        if runbook_url != expected_url:
            problems.append(
                f"alert {alertname!r} annotations.runbook_url {runbook_url!r} "
                f"does not match runbook {match.id!r}'s frontmatter url {expected_url!r}"
            )
    return problems


# ---------------------------------------------------------------------------
# Evidence and CLI
# ---------------------------------------------------------------------------


def _git(*args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=REPO_ROOT, text=True).strip()


def run(
    schema_path: Path,
    index_path: Path,
    alerts_path: Path,
    repo_root: Path = REPO_ROOT,
) -> tuple[int, dict]:
    schema = load_schema(schema_path)
    entries = parse_index(index_path.read_text(encoding="utf-8"))
    checks = [check_runbook_frontmatter(e, schema, repo_root) for e in entries]
    alerts = load_alerts(alerts_path)
    alert_link_problems = check_alert_links(alerts, checks)

    all_frontmatter_ok = all(c.ok for c in checks)
    all_commands_passed = all_frontmatter_ok and not alert_link_problems

    try:
        commit = _git("rev-parse", "HEAD")
    except Exception:
        commit = "unknown"
    try:
        dirty = _git("status", "--porcelain") != ""
    except Exception:
        dirty = None

    evidence = {
        "schema_version": 1,
        "source_commit": commit,
        "source_tree_dirty": dirty,
        "produced_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "environment": f"local {sys.platform}",
        "python": sys.version.split()[0],
        "schema_path": str(schema_path),
        "index_path": str(index_path),
        "alerts_path": str(alerts_path),
        "frontmatter_checks": [
            {"id": c.id, "path": c.path, "ok": c.ok, "problems": c.problems} for c in checks
        ],
        "alert_link_problems": alert_link_problems,
        "all_commands_passed": all_commands_passed,
        "hosted_ci": "not_run",
    }

    return (0 if all_commands_passed else 1), evidence


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--schema", required=True, type=Path)
    parser.add_argument("--index", required=True, type=Path)
    parser.add_argument("--alerts", required=True, type=Path)
    parser.add_argument("--report", required=False, type=Path)
    args = parser.parse_args(argv)

    for label, path in (("schema", args.schema), ("index", args.index), ("alerts", args.alerts)):
        if not path.is_file():
            print(f"ERROR: {label} file not found: {path}", file=sys.stderr)
            return 1

    try:
        exit_code, evidence = run(args.schema, args.index, args.alerts)
    except IndexFormatError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    for c in evidence["frontmatter_checks"]:
        status = "ok" if c["ok"] else "FAIL"
        print(f"[{status}] {c['id']} ({c['path']})")
        for p in c["problems"]:
            print(f"    - {p}")

    if evidence["alert_link_problems"]:
        print("FAIL: alert-to-runbook link problems:")
        for p in evidence["alert_link_problems"]:
            print(f"    - {p}")
    else:
        print("PASS: every alert links to a catalogued runbook with a matching url.")

    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"evidence written to {args.report}")

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
