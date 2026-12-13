#!/usr/bin/env python3
"""Compose CX OpenAPI path fragments into api/openapi/platform-v1.yaml.

Each fragment (api/openapi/fragments/cx-*.yaml) holds ``paths:``, ``components:``, or
both as its only top-level keys, with entries indented two spaces like the source. Path
fragments are spliced verbatim, sorted by path, at the end of the source ``paths:``
section between ``# >>> cx-fragment <path>`` / ``# <<< cx-fragment <path>`` markers;
when the section holds a P3-managed block (``  # BEGIN p3-fragment ``, written by
scripts/openapi/compose_p3_platform_v1.py) the CX blocks go immediately before the first
one instead, so the two composers agree on one layout.
Fragment ``components:`` may hold only ``headers:`` and ``responses:`` (never
``schemas:``, which stay proto-backed); their entries are merged, in fragment order, into
composer-owned ``components.headers`` / ``components.responses`` blocks appended after
``components.schemas`` between ``# >>> cx-fragment components.<kind>`` markers, so a
components-only fragment such as cx-ratelimit.yaml is composed rather
than dropped. Re-running replaces every managed block, so the operation is idempotent and
a removed fragment drops out.
Globs that match nothing are skipped (skip-if-absent) so sibling fragments such as
cx-ratelimit.yaml and cx-audit-trail.yaml are never dropped. Explicit --fragments must
exist.

Text splicing (not YAML re-serialization) keeps every existing byte of the source.
Fragments are rejected when they would collide with an existing path or component name,
redefine an anchor, alias an anchor they do not define, add components other than
headers/responses, use a non-local $ref (spliced text lives inside platform-v1.yaml, so
only '#/...' resolves), or contain a substring that the proto contract mutation tests
(internal/shared/contracts TestOpenAPIMatchesProto) replace at its FIRST occurrence and
therefore must stay inside components.schemas.
"""
from __future__ import annotations

import argparse
import glob as globlib
import re
import sys
from pathlib import Path

BEGIN = "  # >>> cx-fragment "
P3_BEGIN = "  # BEGIN p3-fragment "
END = "  # <<< cx-fragment "

# First-occurrence mutation targets of TestOpenAPIMatchesProto; they must stay in components.
GUARDED_SUBSTRINGS = (
    "action_id, tenant_id, principal",
    "tenant_id: {type: string",
    "RISK_LEVEL_V1_HIGH]",
    "version: {type: string, const: '1'}",
    "specversion: {type: string, const: '1.0'}",
    "datacontenttype: {type: string, const: application/json}",
    "score: {type: integer, minimum: 0, maximum: 100}",
    "id: {type: string, format: uuid, pattern:",
    "pattern: '^[0-9a-f]{8}-[0-9a-f]{4}-7",
    "traceparent: {type: string, pattern:",
    "additionalProperties: false",
    "maxLength: 256",
    "pattern: '^[ -~]*$'",
    "purpose: {type: string, minLength: 1}",
    "message: {type: string, minLength: 1}",
)

TOP_LEVEL = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*:")
PATH_KEY = re.compile(r"^  (/[^\s:]*|'/[^']*'|\"/[^\"]*\"):\s*$")
ANCHOR = re.compile(r"(?:^|[\s\[{,:-])&([A-Za-z0-9_-]+)")
ALIAS = re.compile(r"(?:^|[\s\[{,:-])\*([A-Za-z0-9_-]+)")
COMPONENT_KINDS = ("headers", "responses")
COMPONENT_KIND = re.compile(r"^  ([A-Za-z_][A-Za-z0-9_]*):\s*$")
COMPONENT_NAME = re.compile(r"^    ([A-Za-z0-9._-]+):")
REF = re.compile(r"""\$ref['"]?\s*:\s*(?:'([^']*)'|"([^"]*)"|([^\s,}]+))""")


class ComposeError(Exception):
    pass


def _strip_quotes(key: str) -> str:
    return key[1:-1] if key[:1] in "'\"" else key


def _section(lines: list[str], key: str, *, required: bool) -> tuple[int, int] | None:
    starts = [i for i, line in enumerate(lines) if line.rstrip("\n") == f"{key}:"]
    if len(starts) != 1:
        if not starts and not required:
            return None
        raise ComposeError(f"source must contain exactly one top-level '{key}:' line")
    start = starts[0]
    end = len(lines)
    for i in range(start + 1, len(lines)):
        if TOP_LEVEL.match(lines[i]):
            end = i
            break
    return start, end


def _paths_section(lines: list[str]) -> tuple[int, int]:
    section = _section(lines, "paths", required=True)
    assert section is not None
    return section


def _strip_managed(section: list[str]) -> list[str]:
    out: list[str] = []
    inside = None
    for line in section:
        text = line.rstrip("\n")
        if text.startswith(BEGIN):
            if inside is not None:
                raise ComposeError("nested cx-fragment marker in source")
            inside = text[len(BEGIN):]
            continue
        if text.startswith(END):
            if inside != text[len(END):]:
                raise ComposeError("unbalanced cx-fragment marker in source")
            inside = None
            continue
        if inside is None:
            out.append(line)
    if inside is not None:
        raise ComposeError("unterminated cx-fragment marker in source")
    return out


def _uncommented(line: str) -> str:
    # Anchors/aliases never appear inside the quoted scalars these fragments use for
    # patterns, so dropping quoted spans before scanning is sufficient.
    return re.sub(r"'[^']*'|\"[^\"]*\"", "''", line.split(" #", 1)[0] if not line.lstrip().startswith("#") else "")


def _anchors(lines: list[str]) -> set[str]:
    found: set[str] = set()
    for line in lines:
        found.update(ANCHOR.findall(_uncommented(line)))
    return found


def _section_body(lines: list[str], start: int, relative: str) -> list[str]:
    body: list[str] = []
    for line in lines[start + 1:]:
        if TOP_LEVEL.match(line):
            break
        stripped = line.strip()
        if "cx-fragment" in stripped and stripped.startswith("#"):
            raise ComposeError(f"{relative}: fragment must not contain cx-fragment markers")
        if stripped == "" or stripped.startswith("#"):
            continue
        if not line.startswith("  "):
            raise ComposeError(f"{relative}: entries must be indented two spaces under their top-level key")
        body.append(line)
    return body


def _read_components(body: list[str], relative: str) -> dict[str, list[str]]:
    kinds: dict[str, list[str]] = {}
    current: list[str] | None = None
    for line in body:
        kind = COMPONENT_KIND.match(line)
        if kind:
            if kind.group(1) not in COMPONENT_KINDS:
                raise ComposeError(f"{relative}: components may hold only headers/responses (schemas stay proto-backed), not {kind.group(1)!r}")
            if kind.group(1) in kinds:
                raise ComposeError(f"{relative}: duplicate components.{kind.group(1)}")
            current = kinds[kind.group(1)] = []
            continue
        if current is None or not line.startswith("    "):
            raise ComposeError(f"{relative}: components entries must be block-style '  headers:' / '  responses:' maps")
        if not current and not COMPONENT_NAME.match(line):
            raise ComposeError(f"{relative}: components entries must be indented four spaces under their kind")
        current.append(line)
    if not kinds or any(not entries for entries in kinds.values()):
        raise ComposeError(f"{relative}: components must define at least one header or response")
    return kinds


def _read_fragment(path: Path, relative: str) -> tuple[list[str], list[str], dict[str, list[str]]]:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ComposeError(f"{relative}: unreadable fragment ({exc.__class__.__name__})") from None
    if "\t" in text:
        raise ComposeError(f"{relative}: tabs are not allowed")
    for guarded in GUARDED_SUBSTRINGS:
        if guarded in text:
            raise ComposeError(f"{relative}: contains contract-guarded substring {guarded!r}; keep it out of path schemas")
    lines = text.splitlines(keepends=True)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    top = [line.rstrip() for line in lines if TOP_LEVEL.match(line)]
    if not top or len(top) != len(set(top)) or not set(top) <= {"paths:", "components:"}:
        raise ComposeError(f"{relative}: fragment top-level keys must be 'paths:' and/or 'components:' (headers/responses only)")
    body: list[str] = []
    keys: list[str] = []
    if "paths:" in top:
        start = next(i for i, line in enumerate(lines) if line.rstrip() == "paths:")
        body = _section_body(lines, start, relative)
        keys = [_strip_quotes(m.group(1)) for m in (PATH_KEY.match(line) for line in body) if m]
        if not keys or not PATH_KEY.match(body[0]):
            raise ComposeError(f"{relative}: fragment must define at least one path")
        if len(keys) != len(set(keys)):
            raise ComposeError(f"{relative}: duplicate path in fragment")
    components: dict[str, list[str]] = {}
    if "components:" in top:
        start = next(i for i, line in enumerate(lines) if line.rstrip() == "components:")
        components = _read_components(_section_body(lines, start, relative), relative)
    every = body + [line for entries in components.values() for line in entries]
    defined = _anchors(every)
    for line in every:
        uncommented = _uncommented_keep_quotes(line)
        for alias in ALIAS.findall(_uncommented(line)):
            if alias not in defined:
                raise ComposeError(f"{relative}: alias *{alias} refers to an anchor outside the fragment")
        for match in REF.finditer(uncommented):
            target = next(group for group in match.groups() if group is not None)
            if not target.startswith("#/"):
                raise ComposeError(f"{relative}: $ref {target!r} must be local ('#/...') once spliced into the source")
    return body, keys, components


def _uncommented_keep_quotes(line: str) -> str:
    return "" if line.lstrip().startswith("#") else line.split(" #", 1)[0]


def resolve_fragments(root: Path, globs: list[str], explicit: list[str]) -> list[tuple[str, Path]]:
    found: dict[str, Path] = {}
    for pattern in globs:
        matches = sorted(globlib.glob(pattern, root_dir=root) if not Path(pattern).is_absolute() else globlib.glob(pattern))
        if not matches:
            print(f"skip-if-absent: no fragment matches {pattern}")
        for match in matches:
            found[_relative(root, match)] = (root / match).resolve()
    for item in explicit:
        path = (root / item).resolve()
        if not path.is_file():
            raise ComposeError(f"explicit fragment {item} does not exist")
        found[_relative(root, item)] = path
    return sorted(found.items())


def _relative(root: Path, item: str) -> str:
    path = (root / item).resolve()
    try:
        return path.relative_to(root.resolve()).as_posix()
    except ValueError:
        raise ComposeError(f"fragment {item} is outside the repository") from None


def compose(source_text: str, fragments: list[tuple[str, Path]]) -> str:
    lines = source_text.splitlines(keepends=True)
    start, end = _paths_section(lines)
    lines = lines[:start + 1] + _strip_managed(lines[start + 1:end]) + lines[end:]
    comp = _section(lines, "components", required=False)
    if comp is not None:
        lines = lines[:comp[0] + 1] + _strip_managed(lines[comp[0] + 1:comp[1]]) + lines[comp[1]:]
    start, end = _paths_section(lines)
    section = lines[start + 1:end]
    base_keys = {_strip_quotes(m.group(1)) for m in (PATH_KEY.match(line) for line in section) if m}
    source_anchors = _anchors(lines)
    seen: dict[str, str] = {}
    blocks: list[str] = []
    fragment_anchors: dict[str, str] = {}
    component_names: dict[tuple[str, str], str] = {}
    component_blocks: dict[str, list[str]] = {kind: [] for kind in COMPONENT_KINDS}
    for relative, path in fragments:
        body, keys, components = _read_fragment(path, relative)
        for key in keys:
            if key in base_keys:
                raise ComposeError(f"{relative}: path {key} already exists in the source")
            if key in seen:
                raise ComposeError(f"{relative}: path {key} collides with {seen[key]}")
            seen[key] = relative
        for kind, entries in components.items():
            for m in (COMPONENT_NAME.match(line) for line in entries):
                if m is None:
                    continue
                if (kind, m.group(1)) in component_names:
                    raise ComposeError(f"{relative}: components.{kind}.{m.group(1)} collides with {component_names[(kind, m.group(1))]}")
                component_names[(kind, m.group(1))] = relative
            component_blocks[kind].extend(entries)
        for anchor in _anchors(body + [line for entries in components.values() for line in entries]):
            if anchor in source_anchors:
                raise ComposeError(f"{relative}: anchor &{anchor} collides with the source")
            if anchor in fragment_anchors:
                raise ComposeError(f"{relative}: anchor &{anchor} collides with {fragment_anchors[anchor]}")
            fragment_anchors[anchor] = relative
        if body:
            blocks.append(f"{BEGIN}{relative}\n")
            blocks.extend(body)
            blocks.append(f"{END}{relative}\n")
    # CX-managed path blocks precede P3-managed ones, so both composers reach one
    # fixed point. Splice before the first p3-fragment block in paths:, else at its end.
    cut = next((i for i, line in enumerate(section) if line.startswith(P3_BEGIN)), len(section))
    lines = lines[:start + 1] + section[:cut] + blocks + section[cut:] + lines[end:]
    managed: list[str] = []
    for kind in COMPONENT_KINDS:
        if component_blocks[kind]:
            managed += [f"{BEGIN}components.{kind}\n", f"  {kind}:\n", *component_blocks[kind], f"{END}components.{kind}\n"]
    if managed:
        comp = _section(lines, "components", required=True)
        assert comp is not None
        for line in lines[comp[0] + 1:comp[1]]:
            kind = COMPONENT_KIND.match(line)
            if kind and kind.group(1) in COMPONENT_KINDS:
                raise ComposeError(f"source already defines components.{kind.group(1)}; fragment components cannot be merged into it")
        if comp[1] == len(lines) and lines and not lines[-1].endswith("\n"):
            lines[-1] += "\n"
        lines = lines[:comp[1]] + managed + lines[comp[1]:]
    return "".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source", required=True)
    # nargs='+' absorbs a shell-expanded glob (several paths after one --glob).
    parser.add_argument("--glob", action="extend", nargs="+", default=[])
    parser.add_argument("--fragments", action="append", default=[])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output")
    mode.add_argument("--check-only", action="store_true")
    args = parser.parse_args(argv)
    root = Path.cwd()
    source = Path(args.source)
    try:
        original = source.read_text(encoding="utf-8")
        fragments = resolve_fragments(root, args.glob, args.fragments)
        composed = compose(original, fragments)
    except OSError:
        print(f"error: cannot read source {args.source}", file=sys.stderr)
        return 1
    except ComposeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    names = ", ".join(name for name, _ in fragments) or "none"
    if args.check_only:
        if composed != original:
            print(f"error: {args.source} is out of date with fragments ({names}); run with --output", file=sys.stderr)
            return 1
        print(f"ok: {args.source} matches composed fragments ({names})")
        return 0
    Path(args.output).write_text(composed, encoding="utf-8")
    print(f"wrote {args.output} with fragments ({names})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
