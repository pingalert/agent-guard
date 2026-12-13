#!/usr/bin/env python3
"""Compose P6 OpenAPI path fragments into api/openapi/platform-v1.yaml.

Fragments are globbed at every run (``--glob 'api/openapi/fragments/p6-*.yaml'``) and are
never a closed list: a glob that matches nothing is skipped (skip-if-absent), and a fragment
(p6-a2a.yaml, p6-shadow.yaml, ...) that lands later is merged by the same command without
changing this script. Every present fragment must parse and merge.
Explicit ``--fragments`` must exist. Fragment file names must match ``p6-<name>.yaml``.

Each fragment holds only a block-style ``paths:`` map with entries indented two spaces
like the source; ``components`` stay proto-backed and are rejected. Path blocks are
spliced verbatim, in fragment-name order, at the END of the source ``paths:`` section
between ``# >>> p6-fragment <path>`` / ``# <<< p6-fragment <path>`` markers. The
managed-block order is CX < P3 < P6: the CX composer inserts before the first P3
block, the P3 composer inserts before the first P6 block, and this composer appends,
so any run order of the three composers reaches one byte-identical fixed point.
Re-running replaces every P6 block, so the operation is idempotent and a removed fragment
drops out.

Text splicing (not YAML re-serialization) keeps every existing byte of the source. A
fragment is rejected when it would collide with an existing path (managed or not),
redefine an anchor, alias an anchor it does not define, use a non-local $ref, contain a
composer marker, or contain a substring the proto contract mutation tests
(internal/shared/contracts TestOpenAPIMatchesProto) replace at its FIRST occurrence. The
fragment reader and those guards are consumed from compose_cx_platform_v1.py, not forked.
"""
from __future__ import annotations

import argparse
import glob as globlib
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_cx_platform_v1 as cx  # noqa: E402

ComposeError = cx.ComposeError
BEGIN = "  # >>> p6-fragment "
END = "  # <<< p6-fragment "
FRAGMENT_NAME = re.compile(r"^p6-[a-z0-9][a-z0-9-]*\.yaml$")
MARKERS = ("cx-fragment", "p3-fragment", "p6-fragment")


def _relative(root: Path, item: str) -> str:
    path = (root / item).resolve()
    try:
        return path.relative_to(root.resolve()).as_posix()
    except ValueError:
        raise ComposeError(f"fragment {item} is outside the repository") from None


def resolve_fragments(root: Path, globs: list[str], explicit: list[str]) -> list[tuple[str, Path]]:
    found: dict[str, Path] = {}
    for pattern in globs:
        matches = sorted(globlib.glob(pattern) if Path(pattern).is_absolute() else globlib.glob(pattern, root_dir=root))
        if not matches:
            print(f"skip-if-absent: no fragment matches {pattern}")
        for match in matches:
            found[_relative(root, match)] = (root / match).resolve()
    for item in explicit:
        path = (root / item).resolve()
        if not path.is_file():
            raise ComposeError(f"explicit fragment {item} does not exist")
        found[_relative(root, item)] = path
    for relative, path in found.items():
        if not FRAGMENT_NAME.match(path.name):
            raise ComposeError(f"{relative}: P6 fragments must be named p6-<name>.yaml")
        if not path.is_file():
            raise ComposeError(f"{relative}: not a file")
    return sorted(found.items())


def read_fragment(path: Path, relative: str) -> tuple[list[str], list[str]]:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ComposeError(f"{relative}: unreadable fragment ({exc.__class__.__name__})") from None
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#") and any(marker in stripped for marker in MARKERS):
            raise ComposeError(f"{relative}: fragment must not contain composer markers")
    body, keys, components = cx._read_fragment(path, relative)
    if components:
        raise ComposeError(f"{relative}: P6 fragments hold only 'paths:' (components stay proto-backed)")
    if not body:
        raise ComposeError(f"{relative}: fragment must define at least one path")
    try:
        import yaml  # optional structural check; the merge itself is dependency-free

        loaded = yaml.safe_load(text)
    except ImportError:
        loaded = {"paths": {}}
    except Exception as exc:  # yaml.YAMLError
        raise ComposeError(f"{relative}: invalid YAML ({exc.__class__.__name__})") from None
    if not isinstance(loaded, dict) or not isinstance(loaded.get("paths"), dict):
        raise ComposeError(f"{relative}: fragment must be a mapping with a paths map")
    return body, keys


def _strip_p6(section: list[str]) -> list[str]:
    out: list[str] = []
    inside = None
    for line in section:
        text = line.rstrip("\n")
        if text.startswith(BEGIN):
            if inside is not None:
                raise ComposeError("nested p6-fragment marker in source")
            inside = text[len(BEGIN):]
            continue
        if text.startswith(END):
            if inside != text[len(END):]:
                raise ComposeError("unbalanced p6-fragment marker in source")
            inside = None
            continue
        if inside is None:
            out.append(line)
    if inside is not None:
        raise ComposeError("unterminated p6-fragment marker in source")
    return out


def compose(source_text: str, fragments: list[tuple[str, Path]]) -> str:
    lines = source_text.splitlines(keepends=True)
    start, end = cx._paths_section(lines)
    lines = lines[:start + 1] + _strip_p6(lines[start + 1:end]) + lines[end:]
    if any(line.startswith((BEGIN, END)) for line in lines):
        raise ComposeError("p6-fragment markers are only valid inside paths:")
    start, end = cx._paths_section(lines)
    section = lines[start + 1:end]
    base_keys = {cx._strip_quotes(m.group(1)) for m in (cx.PATH_KEY.match(line) for line in section) if m}
    source_anchors = cx._anchors(lines)
    seen: dict[str, str] = {}
    anchors: dict[str, str] = {}
    blocks: list[str] = []
    for relative, path in fragments:
        body, keys = read_fragment(path, relative)
        for key in keys:
            if key in base_keys:
                raise ComposeError(f"{relative}: path {key} already exists in the source")
            if key in seen:
                raise ComposeError(f"{relative}: path {key} collides with {seen[key]}")
            seen[key] = relative
        for anchor in cx._anchors(body):
            if anchor in source_anchors:
                raise ComposeError(f"{relative}: anchor &{anchor} collides with the source")
            if anchor in anchors:
                raise ComposeError(f"{relative}: anchor &{anchor} collides with {anchors[anchor]}")
            anchors[anchor] = relative
        blocks += [f"{BEGIN}{relative}\n", *body, f"{END}{relative}\n"]
    if blocks and end > 0 and not lines[end - 1].endswith("\n"):
        lines[end - 1] += "\n"
    return "".join(lines[:end] + blocks + lines[end:])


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
    except OSError:
        print(f"error: cannot read source {args.source}", file=sys.stderr)
        return 1
    try:
        fragments = resolve_fragments(root, args.glob, args.fragments)
        composed = compose(original, fragments)
    except ComposeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    names = ", ".join(name for name, _ in fragments) or "none"
    if args.check_only:
        if composed != original:
            print(f"error: {args.source} is out of date with P6 fragments ({names}); run with --output", file=sys.stderr)
            return 1
        print(f"ok: {args.source} matches composed P6 fragments ({names})")
        return 0
    output = Path(args.output)
    if output.exists() and output.read_text(encoding="utf-8") == composed:
        print(f"{args.output} unchanged with P6 fragments ({names})")
        return 0
    output.write_text(composed, encoding="utf-8")
    print(f"wrote {args.output} with P6 fragments ({names})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
