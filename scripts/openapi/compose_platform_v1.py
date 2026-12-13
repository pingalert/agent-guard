#!/usr/bin/env python3
"""Compose P2 OpenAPI path fragments into api/openapi/platform-v1.yaml.

A later P2 fragment change runs --check-only and never edits platform-v1.yaml or this
script.

It merges exactly the one P2 fragment below. A listed fragment that does not exist is
skipped (skip-if-absent); a present fragment must parse as YAML and merge. Any other fragment
name is rejected, including the four P2 fragments that left with the data plane
(qualification, attestation, notifications and gold export).

  p2-model-gateway.yaml   in-process model gateway v0

Each fragment holds only a block-style ``paths:`` map with entries indented two spaces like
the source; ``components`` stay proto-backed and are rejected. Path blocks are spliced
verbatim between ``# >>> p2-fragment <path>`` / ``# <<< p2-fragment <path>`` markers.

Ordering: managed path blocks are ordered P2 < CX < P3 < P4 < P5 < P6. P2 is the earliest
composer, so this script inserts its blocks before the first marker of ANY other composer in
``paths:`` (``# >>> cx-fragment``, ``# BEGIN p3-fragment``, ``# >>> p4-fragment``,
``# >>> p5-fragment``, ``# >>> p6-fragment``), else at the end of the section. Every later
composer already inserts before its own later composers' markers only, so it leaves P2
blocks where they are and no existing composer needed a change: any run order reaches one
byte-identical fixed point. Unmanaged (hand-written) path blocks belong before the first
``# >>> p2-fragment`` marker. Re-running replaces every P2 block, so the operation is
idempotent and a removed fragment drops out. Because the managed set is replaced as a whole,
--check-only must be given every existing P2 fragment (same rule as the P3/P5 composers).

Text splicing (not YAML re-serialization) keeps every existing byte of the source. A
fragment is rejected when it is not valid YAML, would collide with an existing path (managed
or not), redefine an anchor, alias an anchor it does not define, use a non-local $ref, contain
a composer marker, or contain a substring the proto contract mutation tests
(internal/shared/contracts TestOpenAPIMatchesProto) replace at its FIRST occurrence. The
fragment reader and those guards are consumed from compose_cx_platform_v1.py, not forked.

CLI: --source, repeatable --fragments, and exactly one of --output / --check-only.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_cx_platform_v1 as cx  # noqa: E402

ComposeError = cx.ComposeError
BEGIN = "  # >>> p2-fragment "
END = "  # <<< p2-fragment "
# First marker of every later composer (P2 < CX < P3 < P4 < P5 < P6).
LATER_BEGINS = (
    "  # >>> cx-fragment ",   # scripts/openapi/compose_cx_platform_v1.py
    "  # BEGIN p3-fragment ",  # scripts/openapi/compose_p3_platform_v1.py
    "  # >>> p4-fragment ",   # scripts/openapi/compose_p4_platform_v1.py
    "  # >>> p5-fragment ",   # scripts/openapi/compose_p5_platform_v1.py
    "  # >>> p6-fragment ",   # scripts/openapi/compose_p6_platform_v1.py
)
MARKERS = ("p2-fragment", "cx-fragment", "p3-fragment", "p4-fragment", "p5-fragment", "p6-fragment")
EXPECTED_FRAGMENTS = (
    "p2-model-gateway.yaml",  # the other four P2 fragments left with the data plane
)


def _relative(root: Path, item: str) -> str:
    path = (root / item).resolve()
    try:
        return path.relative_to(root.resolve()).as_posix()
    except ValueError:
        raise ComposeError(f"fragment {item} is outside the repository") from None


def resolve_fragments(root: Path, items: list[str], report: list[str] | None = None) -> list[tuple[str, Path]]:
    """Validate names, skip absent fragments, reject duplicates, and return canonical order."""
    report = [] if report is None else report
    found: dict[str, tuple[str, Path]] = {}
    for item in items:
        name = Path(item).name
        if name not in EXPECTED_FRAGMENTS:
            raise ComposeError(f"unexpected fragment {item}; allowed: {', '.join(EXPECTED_FRAGMENTS)}")
        relative = _relative(root, item)
        if name in found:
            raise ComposeError(f"fragment {name} listed twice")
        path = (root / item).resolve()
        if not path.exists():
            report.append(f"skip-if-absent: {relative}")
            continue
        if not path.is_file():
            raise ComposeError(f"{relative}: not a file")
        found[name] = (relative, path)
    return [found[name] for name in EXPECTED_FRAGMENTS if name in found]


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
        raise ComposeError(f"{relative}: P2 fragments hold only 'paths:' (components stay proto-backed)")
    if not body:
        raise ComposeError(f"{relative}: fragment must define at least one path")
    try:
        import yaml  # required: an invalid fragment must fail the compose, never pass unchecked
    except ImportError:
        raise ComposeError("PyYAML is required to validate fragments") from None
    try:
        loaded = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ComposeError(f"{relative}: invalid YAML ({exc.__class__.__name__})") from None
    if not isinstance(loaded, dict) or set(loaded) != {"paths"} or not isinstance(loaded["paths"], dict):
        raise ComposeError(f"{relative}: fragment must be a mapping with a paths map")
    if sorted(loaded["paths"]) != sorted(keys):
        raise ComposeError(f"{relative}: parsed paths differ from the block-style path keys")
    return body, keys


def _strip_p2(section: list[str]) -> list[str]:
    out: list[str] = []
    inside = None
    for line in section:
        text = line.rstrip("\n")
        if text.startswith(BEGIN):
            if inside is not None:
                raise ComposeError("nested p2-fragment marker in source")
            inside = text[len(BEGIN):]
            continue
        if text.startswith(END):
            if inside != text[len(END):]:
                raise ComposeError("unbalanced p2-fragment marker in source")
            inside = None
            continue
        if inside is None:
            out.append(line)
    if inside is not None:
        raise ComposeError("unterminated p2-fragment marker in source")
    return out


def compose(source_text: str, fragments: list[tuple[str, Path]]) -> str:
    lines = source_text.splitlines(keepends=True)
    start, end = cx._paths_section(lines)
    lines = lines[:start + 1] + _strip_p2(lines[start + 1:end]) + lines[end:]
    if any(line.startswith((BEGIN, END)) for line in lines):
        raise ComposeError("p2-fragment markers are only valid inside paths:")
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
    if not blocks:
        return "".join(lines)
    # Before the first block of any later composer in paths:, else at the end of the section.
    cut = next((i for i, line in enumerate(section) if line.startswith(LATER_BEGINS)), len(section))
    if cut == len(section) and section and not section[-1].endswith("\n"):
        section[-1] += "\n"
    return "".join(lines[:start + 1] + section[:cut] + blocks + section[cut:] + lines[end:])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source", required=True)
    parser.add_argument("--fragments", action="append", default=[])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output")
    mode.add_argument("--check-only", action="store_true")
    args = parser.parse_args(argv)
    root = Path.cwd()
    report: list[str] = []
    try:
        original = Path(args.source).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        print(f"error: cannot read source {args.source}", file=sys.stderr)
        return 1
    try:
        fragments = resolve_fragments(root, args.fragments, report)
        composed = compose(original, fragments)
    except ComposeError as exc:
        for line in report:
            print(line)
        print(f"error: {exc}", file=sys.stderr)
        return 1
    for line in report:
        print(line)
    names = ", ".join(name for name, _ in fragments) or "none"
    if args.check_only:
        if composed != original:
            print(f"error: {args.source} is out of date with P2 fragments ({names}); run with --output", file=sys.stderr)
            return 1
        print(f"ok: {args.source} matches composed P2 fragments ({names})")
        return 0
    output = Path(args.output)
    if output.exists() and output.read_text(encoding="utf-8") == composed:
        print(f"{args.output} unchanged with P2 fragments ({names})")
        return 0
    output.write_text(composed, encoding="utf-8")
    print(f"wrote {args.output} with P2 fragments ({names})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
