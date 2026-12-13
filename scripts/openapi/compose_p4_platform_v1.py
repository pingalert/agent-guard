#!/usr/bin/env python3
"""Compose P4 OpenAPI path fragments into api/openapi/platform-v1.yaml.

Its --check-only verify is what a later P4 fragment change must pass without editing
platform-v1.yaml or this script.

It merges exactly the six P4 fragments below, always in this canonical order whatever
the argument order. A listed fragment that does not exist is skipped (skip-if-absent);
every present fragment must parse and merge. Any other fragment name is rejected, including
the four flywheel fragments that left with the data plane (mining, routing, quality
and workforce).

  p4-delegation.yaml         P4 delegation
  p4-workload-identity.yaml  P4 workload identity (SPIRE)
  p4-risk.yaml               P4 risk scoring
  p4-hitl-approval.yaml      P4 HITL tool approval (not maker-checker)
  p4-maker-checker.yaml      P4 maker-checker ChangeRequest (not HITL)
  p4-autonomy.yaml           P4 l4-autonomy-v1 pack definition

Each fragment holds only a block-style ``paths:`` map with entries indented two spaces like
the source; ``components`` stay proto-backed and are rejected. Path blocks are spliced
verbatim between ``# >>> p4-fragment <path>`` / ``# <<< p4-fragment <path>`` markers.

Managed path blocks are ordered CX < P3 < P4 < P6 and every composer
inserts its blocks before the first marker of any LATER composer. This composer inserts
before the first ``# >>> p6-fragment`` block of ``paths:`` (else at the end of the
section); compose_p3_platform_v1.py inserts before the first P4 or P6 block, the CX composer
before the first P3 block, and the P6 composer appends. Any run order therefore reaches one
byte-identical fixed point. Re-running replaces every P4 block, so the operation is
idempotent and a removed fragment drops out.

Text splicing (not YAML re-serialization) keeps every existing byte of the source. A
fragment is rejected when it would collide with an existing path (managed or not), redefine
an anchor, alias an anchor it does not define, use a non-local $ref, contain a composer
marker, or contain a substring the proto contract mutation tests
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
BEGIN = "  # >>> p4-fragment "
END = "  # <<< p4-fragment "
P5_BEGIN = "  # >>> p5-fragment "  # scripts/openapi/compose_p5_platform_v1.py (P4 < P5)
P6_BEGIN = "  # >>> p6-fragment "  # scripts/openapi/compose_p6_platform_v1.py (P4 < P6)
MARKERS = ("cx-fragment", "p3-fragment", "p4-fragment", "p6-fragment")
EXPECTED_FRAGMENTS = (
    "p4-delegation.yaml",
    "p4-workload-identity.yaml",
    "p4-risk.yaml",
    "p4-hitl-approval.yaml",
    # p4-mining-v1, p4-routing, p4-quality and p4-workforce left with the data plane.
    "p4-maker-checker.yaml",
    "p4-autonomy.yaml",  # appended at the end
)


def _relative(root: Path, item: str) -> str:
    path = (root / item).resolve()
    try:
        return path.relative_to(root.resolve()).as_posix()
    except ValueError:
        raise ComposeError(f"fragment {item} is outside the repository") from None


def resolve_fragments(root: Path, items: list[str], report: list[str] | None = None) -> list[tuple[str, Path]]:
    """Validate names, skip absent fragments, dedupe, and return canonical order."""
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
        raise ComposeError(f"{relative}: P4 fragments hold only 'paths:' (components stay proto-backed)")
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


def _strip_p4(section: list[str]) -> list[str]:
    out: list[str] = []
    inside = None
    for line in section:
        text = line.rstrip("\n")
        if text.startswith(BEGIN):
            if inside is not None:
                raise ComposeError("nested p4-fragment marker in source")
            inside = text[len(BEGIN):]
            continue
        if text.startswith(END):
            if inside != text[len(END):]:
                raise ComposeError("unbalanced p4-fragment marker in source")
            inside = None
            continue
        if inside is None:
            out.append(line)
    if inside is not None:
        raise ComposeError("unterminated p4-fragment marker in source")
    return out


def compose(source_text: str, fragments: list[tuple[str, Path]]) -> str:
    lines = source_text.splitlines(keepends=True)
    start, end = cx._paths_section(lines)
    lines = lines[:start + 1] + _strip_p4(lines[start + 1:end]) + lines[end:]
    if any(line.startswith((BEGIN, END)) for line in lines):
        raise ComposeError("p4-fragment markers are only valid inside paths:")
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
    # before the first P5- or P6-managed block of paths:, else at the end of the section.
    cut = next((i for i, line in enumerate(section) if line.startswith((P5_BEGIN, P6_BEGIN))), len(section))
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
    except OSError:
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
            print(f"error: {args.source} is out of date with P4 fragments ({names}); run with --output", file=sys.stderr)
            return 1
        print(f"ok: {args.source} matches composed P4 fragments ({names})")
        return 0
    output = Path(args.output)
    if output.exists() and output.read_text(encoding="utf-8") == composed:
        print(f"{args.output} unchanged with P4 fragments ({names})")
        return 0
    output.write_text(composed, encoding="utf-8")
    print(f"wrote {args.output} with P4 fragments ({names})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
