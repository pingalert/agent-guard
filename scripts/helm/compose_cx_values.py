#!/usr/bin/env python3
"""Validate and compose CX Helm values fragments against the canonical base values.

Fragments live under deploy/helm/platform/values-fragments/ and are rendered verbatim by
templates/cx-values-fragments.yaml into the platform-cx-values ConfigMap. They are never
merged into values.yaml (which this script never writes). Globs that match nothing are
skipped (skip-if-absent), so limits.yaml and audit-archive.yaml are kept whenever
present and never dropped.

Rules: a fragment must be one the template renders; it may only add CX configuration
(no top-level key already in the base values); fragments may not set the same leaf.
--check-key a.b.c must resolve to a boolean once any present fragment defines its
parent a.b; if no fragment defines the parent, the check reports skip-if-absent.
Without --check-only the composed CX configuration is printed to stdout as JSON.
Both paths (--check-only and the stdout write) first validate the base values plus the
composed CX keys against the closed values.schema.json with scripts/helm/schema_check.py:
a value helm would reject fails here with its dotted path.

The parser accepts the YAML block subset used by chart values (mappings, sequences,
plain/quoted scalars, flow sequences/mappings of scalars) and rejects anchors, aliases,
tags, block scalars and multiple documents rather than guessing.
"""
from __future__ import annotations

import argparse
import copy
import glob as globlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import schema_check  # noqa: E402

TEMPLATE = Path("templates/cx-values-fragments.yaml")
KNOWN_FRAGMENTS = ("limits.yaml", "audit-archive.yaml")


class ComposeError(Exception):
    pass


def validate_composed(chart: Path, composed: dict, report: list[str]) -> None:
    """The composed values must satisfy the closed chart schema.

    Shared by every composer. A violation raises ComposeError listing each dotted path; on
    success the E3 notes (keys templates read from their fragment files, where an -f value
    is validated but does not change rendering) and a 'validated:' line join the report."""
    try:
        notes = schema_check.validate_chart(chart, composed)
    except schema_check.SchemaError as exc:
        raise ComposeError(str(exc)) from None
    report.extend(notes)
    report.append(f"validated: composed values satisfy {schema_check.SCHEMA_FILE}")


# --- minimal YAML subset -------------------------------------------------------------

_INT = re.compile(r"^[-+]?[0-9]+$")
_FLOAT = re.compile(r"^[-+]?([0-9]+\.[0-9]*|\.[0-9]+)([eE][-+]?[0-9]+)?$")


def _strip_comment(line: str) -> str:
    quote = None
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i].rstrip()
    return line.rstrip()


def _scalar(text: str, where: str):
    text = text.strip()
    if text == "":
        return None
    if text[0] in "&*!|>" or text.startswith("%"):
        raise ComposeError(f"{where}: unsupported YAML construct {text[:1]!r}")
    if text[0] == '"':
        if len(text) < 2 or text[-1] != '"':
            raise ComposeError(f"{where}: unterminated string")
        return json.loads(text)
    if text[0] == "'":
        if len(text) < 2 or text[-1] != "'":
            raise ComposeError(f"{where}: unterminated string")
        return text[1:-1].replace("''", "'")
    if text[0] in "[{":
        return _flow(text, where)
    if text in ("true", "True", "TRUE"):
        return True
    if text in ("false", "False", "FALSE"):
        return False
    if text in ("null", "Null", "NULL", "~"):
        return None
    if _INT.match(text):
        return int(text)
    if _FLOAT.match(text):
        return float(text)
    return text


def _split_flow(body: str, where: str) -> list[str]:
    parts, depth, quote, current = [], 0, None, ""
    for ch in body:
        if quote:
            current += ch
            if ch == quote:
                quote = None
            continue
        if ch in "'\"":
            quote = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(current)
            current = ""
        else:
            current += ch
    if quote or depth:
        raise ComposeError(f"{where}: malformed flow collection")
    if current.strip():
        parts.append(current)
    return [p.strip() for p in parts]


def _flow(text: str, where: str):
    closing = {"[": "]", "{": "}"}[text[0]]
    if text[-1] != closing:
        raise ComposeError(f"{where}: malformed flow collection")
    items = _split_flow(text[1:-1], where)
    if text[0] == "[":
        return [_scalar(item, where) for item in items]
    out = {}
    for item in items:
        key, sep, value = item.partition(":")
        if not sep:
            raise ComposeError(f"{where}: malformed flow mapping")
        key = _scalar(key, where)
        if key in out:
            raise ComposeError(f"{where}: duplicate key {key}")
        out[key] = _scalar(value, where)
    return out


def parse_yaml(text: str, name: str):
    lines = []
    for number, raw in enumerate(text.splitlines(), 1):
        if "\t" in raw[: len(raw) - len(raw.lstrip())]:
            raise ComposeError(f"{name}:{number}: tab indentation")
        stripped = _strip_comment(raw)
        if stripped.strip() in ("", "---") and (stripped.strip() == "" or number == 1):
            continue
        if stripped.strip() in ("---", "..."):
            raise ComposeError(f"{name}:{number}: multiple documents are not supported")
        lines.append((len(stripped) - len(stripped.lstrip(" ")), stripped.strip(), f"{name}:{number}"))
    if not lines:
        return {}
    value, index = _block(lines, 0, lines[0][0])
    if index != len(lines):
        raise ComposeError(f"{lines[index][2]}: unexpected indentation")
    return value


def _key_value(content: str, where: str):
    match = re.match(r"^(\"[^\"]*\"|'[^']*'|[^'\"\s:\[{][^:]*?)\s*:(\s+(.*))?$", content)
    if not match:
        return None
    return _scalar(match.group(1), where), (match.group(3) or "")


def _block(lines, index, indent):
    first = lines[index][1]
    if first.startswith("- ") or first == "-":
        out = []
        while index < len(lines) and lines[index][0] == indent and (lines[index][1].startswith("- ") or lines[index][1] == "-"):
            _, content, where = lines[index]
            rest = content[1:].strip()
            index += 1
            if rest == "":
                if index < len(lines) and lines[index][0] > indent:
                    value, index = _block(lines, index, lines[index][0])
                else:
                    value = None
            elif _key_value(rest, where) is not None:
                # "- key: value" starts a mapping item indented past the dash.
                inner = indent + 2
                synthetic = [(inner, rest, where)]
                while index < len(lines) and lines[index][0] >= inner:
                    synthetic.append(lines[index])
                    index += 1
                value, used = _block(synthetic, 0, inner)
                if used != len(synthetic):
                    raise ComposeError(f"{synthetic[used][2]}: unexpected indentation")
            else:
                value = _scalar(rest, where)
            out.append(value)
        return out, index
    out = {}
    while index < len(lines) and lines[index][0] == indent:
        _, content, where = lines[index]
        parsed = _key_value(content, where)
        if parsed is None:
            raise ComposeError(f"{where}: expected 'key: value'")
        key, rest = parsed
        if key in out:
            raise ComposeError(f"{where}: duplicate key {key}")
        index += 1
        if rest.strip() == "":
            if index < len(lines) and lines[index][0] > indent:
                value, index = _block(lines, index, lines[index][0])
            elif index < len(lines) and lines[index][0] == indent and lines[index][1].startswith("- "):
                value, index = _block(lines, index, indent)
            else:
                value = None
        else:
            value = _scalar(rest, where)
        out[key] = value
    return out, index


# --- composition ---------------------------------------------------------------------

def _merge(target: dict, source: dict, origin: str, owners: dict, prefix: str = "") -> None:
    for key, value in source.items():
        path = f"{prefix}{key}"
        if isinstance(value, dict) and isinstance(target.get(key), dict):
            _merge(target[key], value, origin, owners, path + ".")
            continue
        if key in target:
            raise ComposeError(f"{origin}: {path} is already set by {owners.get(path, 'another fragment')}")
        target[key] = value
        owners[path] = origin


def _lookup(document, dotted: str):
    node = document
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return False, None
        node = node[part]
    return True, node


def resolve(root: Path, globs: list[str], explicit: list[str]) -> list[Path]:
    found: dict[str, Path] = {}
    for pattern in globs:
        matches = sorted(globlib.glob(pattern, root_dir=root) if not Path(pattern).is_absolute() else globlib.glob(pattern))
        if not matches:
            print(f"skip-if-absent: no fragment matches {pattern}")
        for match in matches:
            path = (root / match).resolve()
            found[str(path)] = path
    for item in explicit:
        path = (root / item).resolve()
        if not path.is_file():
            raise ComposeError(f"explicit fragment {item} does not exist")
        found[str(path)] = path
    return [found[key] for key in sorted(found)]


def compose(base_path: Path, fragments: list[Path], check_key: str, report: list[str] | None = None) -> tuple[dict, list[str], str]:
    chart = base_path.resolve().parent
    template = chart / TEMPLATE
    try:
        template_text = template.read_text(encoding="utf-8")
    except OSError:
        raise ComposeError(f"compose template {TEMPLATE} is missing from the chart") from None
    for known in KNOWN_FRAGMENTS:
        if f'"values-fragments/{known}"' not in template_text:
            raise ComposeError(f"{TEMPLATE} does not render values-fragments/{known}")
    try:
        base = parse_yaml(base_path.read_text(encoding="utf-8"), str(base_path))
    except OSError:
        raise ComposeError(f"cannot read base values {base_path}") from None
    if not isinstance(base, dict):
        raise ComposeError("base values must be a mapping")
    composed: dict = {}
    owners: dict = {}
    names = []
    for path in fragments:
        try:
            relative = path.relative_to(chart / "values-fragments")
        except ValueError:
            raise ComposeError(f"{path.name}: fragments must live in {chart.name}/values-fragments/") from None
        if relative.as_posix() not in KNOWN_FRAGMENTS:
            raise ComposeError(f"{relative}: not rendered by {TEMPLATE} (known: {', '.join(KNOWN_FRAGMENTS)}); it would be dropped")
        data = parse_yaml(path.read_text(encoding="utf-8"), relative.as_posix())
        if not isinstance(data, dict) or not data:
            raise ComposeError(f"{relative}: fragment must be a non-empty mapping")
        for key in data:
            if key in base:
                raise ComposeError(f"{relative}: top-level key {key} belongs to the canonical values.yaml; fragments may only add CX configuration")
        _merge(composed, data, relative.as_posix(), owners)
        names.append(relative.as_posix())
    parent = check_key.rsplit(".", 1)[0] if "." in check_key else ""
    has_parent, _ = _lookup(composed, parent) if parent else (bool(composed), composed)
    if not has_parent:
        status = f"check-key {check_key}: not provided by any present fragment (skip-if-absent)"
    else:
        present, value = _lookup(composed, check_key)
        if not present or not isinstance(value, bool):
            raise ComposeError(f"check-key {check_key} must resolve to a boolean in the composed fragments")
        status = f"check-key {check_key} = {str(value).lower()}"
    full = copy.deepcopy(base)
    full.update(copy.deepcopy(composed))  # fragment top-level keys are never base keys (checked above)
    validate_composed(chart, full, [] if report is None else report)
    return composed, names, status


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", required=True)
    parser.add_argument("--glob", action="extend", nargs="+", default=[])
    parser.add_argument("--fragment", action="append", default=[])
    parser.add_argument("--check-key", required=True)
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args(argv)
    if not re.match(r"^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$", args.check_key):
        print("error: --check-key must be a dotted key", file=sys.stderr)
        return 2
    report: list[str] = []
    try:
        fragments = resolve(Path.cwd(), args.glob, args.fragment)
        composed, names, status = compose(Path(args.base), fragments, args.check_key, report)
    except ComposeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"fragments: {', '.join(names) or 'none'}")
    print(status)
    for line in report:
        print(line)
    if not args.check_only:
        print(json.dumps({"fragments": names, "cx": composed}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
