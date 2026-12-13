#!/usr/bin/env python3
"""Compose P3 OpenAPI fragments into api/openapi/platform-v1.yaml.

It merges exactly the five P3 fragments below. Missing fragments are skipped;
present fragments must merge without redefining a path, a components entry or a
YAML anchor already defined by the source or another fragment.

The merge is textual so the hand-written source (anchors, flow style, comments)
stays byte-identical: each fragment's `paths` entries are inserted at the end of the
source `paths` map and its `components.<section>` entries at the end of the matching
section, wrapped in `# BEGIN/END p3-fragment <name>` markers. Re-running replaces
the marked blocks, so composition is idempotent and removes vanished fragments.
Fragments may contain only top-level `paths:` and `components:` in block style.
"""

import argparse
import re
import sys
from pathlib import Path

EXPECTED_FRAGMENTS = (
    # p3-invoke.yaml (the run-start break-glass route) left with the run-start gate.
    "p3-tool-registry.yaml",
    "p3-tool-gateway.yaml",
    "p3-kill.yaml",
    "p3-kill-recovery.yaml",
    # Appended at the end (never reorders the existing entries above).
    "p3-capability-graph.yaml",
)

BEGIN = "  # BEGIN p3-fragment "
END = "  # END p3-fragment "
P4_BEGIN = "  # >>> p4-fragment "  # scripts/openapi/compose_p4_platform_v1.py
P5_BEGIN = "  # >>> p5-fragment "  # scripts/openapi/compose_p5_platform_v1.py
P6_BEGIN = "  # >>> p6-fragment "  # scripts/openapi/compose_p6_platform_v1.py
TOP_KEY = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*):\s*$")
TOP_ANY = re.compile(r"^[^\s#]")
PATH_KEY = re.compile(r"^  (\S[^:]*|'[^']*'|\"[^\"]*\"):(\s.*)?$")
SECTION_KEY = re.compile(r"^  ([A-Za-z][A-Za-z0-9]*):\s*$")
ENTRY_KEY = re.compile(r"^    ([A-Za-z0-9_.-]+):(\s.*)?$")
ANCHOR = re.compile(r"&([A-Za-z0-9_-]+)")


class ComposeError(Exception):
    pass


def strip_managed(lines):
    out, inside = [], None
    for line in lines:
        if line.startswith(BEGIN):
            if inside is not None:
                raise ComposeError("nested p3-fragment marker")
            inside = line[len(BEGIN):]
            continue
        if line.startswith(END):
            if inside is None or line[len(END):] != inside:
                raise ComposeError("unbalanced p3-fragment marker")
            inside = None
            continue
        if inside is None:
            out.append(line)
    if inside is not None:
        raise ComposeError(f"unterminated p3-fragment marker {inside}")
    return out


def top_region(lines, key):
    """Return (header index, end index) of a top-level mapping key, or None."""
    for index, line in enumerate(lines):
        if line == f"{key}:":
            end = index + 1
            while end < len(lines) and not TOP_ANY.match(lines[end]):
                end += 1
            return index, end
    return None


def sections(lines, start, end):
    """Map components section name -> (header index, end index)."""
    found, current = {}, None
    for index in range(start + 1, end):
        match = SECTION_KEY.match(lines[index])
        if match:
            if current:
                found[current] = (found[current][0], index)
            current = match.group(1)
            found[current] = (index, end)
    return found


def parse_fragment(path):
    text = Path(path).read_text()
    if "\t" in text:
        raise ComposeError(f"{path.name}: tabs are not allowed")
    try:
        import yaml  # optional structural check; the merge itself is dependency-free

        loaded = yaml.safe_load(text)
    except ImportError:
        loaded = {}
    except Exception as exc:  # yaml.YAMLError
        raise ComposeError(f"{path.name}: invalid YAML") from exc
    if loaded is not None and not isinstance(loaded, dict):
        raise ComposeError(f"{path.name}: fragment must be a mapping")
    result = {"paths": [], "path_keys": [], "components": {}, "anchors": set()}
    top, section = None, None
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        if TOP_ANY.match(line):
            match = TOP_KEY.match(line)
            if not match or match.group(1) not in ("paths", "components"):
                raise ComposeError(f"{path.name}: only block-style paths and components are allowed: {line!r}")
            top, section = match.group(1), None
            continue
        if top is None or not line.startswith("  "):
            raise ComposeError(f"{path.name}: content outside paths/components: {line!r}")
        result["anchors"].update(ANCHOR.findall(line))
        if top == "paths":
            if not line.startswith("   "):
                match = PATH_KEY.match(line)
                key = match.group(1).strip("'\"") if match else ""
                if not key.startswith("/"):
                    raise ComposeError(f"{path.name}: path keys must start with '/': {line!r}")
                result["path_keys"].append(key)
            elif not result["path_keys"]:
                raise ComposeError(f"{path.name}: path body before a path key")
            result["paths"].append(line)
            continue
        if not line.startswith("   "):
            match = SECTION_KEY.match(line)
            if not match:
                raise ComposeError(f"{path.name}: invalid components section {line!r}")
            section = match.group(1)
            result["components"].setdefault(section, {"lines": [], "entries": []})
            continue
        if section is None:
            raise ComposeError(f"{path.name}: component entry outside a section")
        entry = ENTRY_KEY.match(line)
        if entry:
            result["components"][section]["entries"].append(entry.group(1))
        result["components"][section]["lines"].append(line)
    if not result["paths"] and not any(s["lines"] for s in result["components"].values()):
        raise ComposeError(f"{path.name}: fragment declares nothing")
    return result


def compose(source, fragments):
    trailing = source.endswith("\n")
    base = strip_managed(source.splitlines())
    # Canonical EXPECTED_FRAGMENTS order, whatever the argument order: a check that passes
    # every p3-*.yaml in shell-glob (alphabetical) order and must reach the same file.
    rank = {name: index for index, name in enumerate(EXPECTED_FRAGMENTS)}
    present = sorted((Path(p) for p in fragments if Path(p).is_file()), key=lambda p: rank.get(p.name, len(rank)))
    if not present:
        return "\n".join(base) + ("\n" if trailing else "")
    paths_region = top_region(base, "paths")
    components_region = top_region(base, "components")
    if paths_region is None or components_region is None:
        raise ComposeError("source must declare block-style paths and components")
    seen_paths = {m.group(1).strip("'\"") for line in base[paths_region[0] + 1:paths_region[1]] if (m := PATH_KEY.match(line)) and not line.startswith("   ")}
    seen_anchors = set(ANCHOR.findall("\n".join(base)))
    base_sections = sections(base, *components_region)
    seen_entries = {name: {m.group(1) for line in base[start + 1:end] if (m := ENTRY_KEY.match(line))} for name, (start, end) in base_sections.items()}
    # P3 path blocks precede P4- and P6-managed ones
    # (CX < P3 < P4 < P6), so the composers reach one fixed point in any run order. Insert
    # before the first p4-fragment, p5-fragment or p6-fragment block.
    paths_at = next((i for i in range(paths_region[0] + 1, paths_region[1]) if base[i].startswith((P4_BEGIN, P5_BEGIN, P6_BEGIN))), paths_region[1])
    inserts = {}  # index -> lines to insert before that index
    appended = []  # new sections appended at the end of components
    for path in present:
        fragment = parse_fragment(path)
        name = path.name
        for key in fragment["path_keys"]:
            if key in seen_paths:
                raise ComposeError(f"{name}: path {key} already defined")
            seen_paths.add(key)
        for anchor in fragment["anchors"]:
            if anchor in seen_anchors:
                raise ComposeError(f"{name}: anchor &{anchor} already defined")
            seen_anchors.add(anchor)
        if fragment["paths"]:
            inserts.setdefault(paths_at, []).extend([BEGIN + name, *fragment["paths"], END + name])
        for section, body in fragment["components"].items():
            entries = seen_entries.setdefault(section, set())
            for entry in body["entries"]:
                if entry in entries:
                    raise ComposeError(f"{name}: components.{section}.{entry} already defined")
                entries.add(entry)
            if section in base_sections:
                inserts.setdefault(base_sections[section][1], []).extend([BEGIN + name, *body["lines"], END + name])
            else:
                appended.extend([BEGIN + name, f"  {section}:", *body["lines"], END + name])
    if appended:
        inserts.setdefault(components_region[1], []).extend(appended)
    out = list(base)
    for index in sorted(inserts, reverse=True):
        out[index:index] = inserts[index]
    return "\n".join(out) + ("\n" if trailing else "")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Compose P3 OpenAPI fragments into platform-v1.yaml")
    parser.add_argument("--source", required=True)
    parser.add_argument("--fragments", action="append", default=[])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output")
    mode.add_argument("--check-only", action="store_true")
    args = parser.parse_args(argv)
    try:
        for fragment in args.fragments:
            if Path(fragment).name not in EXPECTED_FRAGMENTS:
                raise ComposeError(f"unexpected fragment {fragment}; allowed: {', '.join(EXPECTED_FRAGMENTS)}")
            if not Path(fragment).is_file():
                print(f"skipped missing fragment {fragment}")
        source = Path(args.source).read_text()
        composed = compose(source, args.fragments)
    except (ComposeError, OSError) as exc:
        print(f"compose_p3_platform_v1: {exc}", file=sys.stderr)
        return 2
    if args.check_only:
        if composed != source:
            print(f"{args.source} is stale; rerun with --output", file=sys.stderr)
            return 1
        print(f"{args.source} is current")
        return 0
    output = Path(args.output)
    if not output.exists() or output.read_text() != composed:
        output.write_text(composed)
        print(f"wrote {output}")
    else:
        print(f"{output} unchanged")
    return 0


if __name__ == "__main__":
    sys.exit(main())
