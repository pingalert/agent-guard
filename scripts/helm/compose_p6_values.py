#!/usr/bin/env python3
"""Compose the P6 Helm values fragments onto the canonical base values (never written).

It validates the composed values against the closed schema and never writes
deploy/helm/platform/values.yaml.

The six P6 fragments are chart files under values-fragments/:

  a2a.yaml  marketplace.yaml  shadow.yaml  kafka.yaml
  object-store-replication.yaml  saas-inventory.yaml

templates/p6-values-fragments.yaml loads all six with ``.Files.Get`` at render time
(skip-if-absent). This script takes the same files through ``--glob`` (and explicit
``--fragment``) at every run; it never bakes a closed list, so a Wave A fragment that lands
later is merged by the same command.

Rules
- A --glob that matches nothing is skipped and reported (skip-if-absent). An explicit
  --fragment must exist. Every present fragment must parse to a non-empty mapping and be
  one of the six P6 files that the template loads.
- marketplace.yaml may only set ``agp.marketplace``. No two fragments may set the same leaf,
  and no fragment may change a leaf the unmanaged base values already set.
- ``agp.marketplace.enabled: true`` is rejected unless ``modules.governance.enabled`` is
  true (the AGP packs live inside the governance plane, as in compose_p3_values.py).
- Every --check-key must resolve to a boolean in the composed values; absent is an error.
- A composed top-level key that the base already defines fails (fragments only add keys).
- Schema: the composed values (base plus fragments) are validated against
  the closed values.schema.json with scripts/helm/schema_check.py, which admits every P6 key
  with a closed sub-schema; a value helm would reject fails here with its dotted path. This
  replaces the former ``blocked:`` refusal. The E3 notes printed for keys templates read
  from their fragment files say an operator -f value there is validated but does not change
  rendering.
- values.yaml is never written (composers never write values.yaml); the P6
  keys stay in their fragment files, which the chart loads. The former managed block between
  ``# >>> p6-values-fragments`` / ``# <<< p6-values-fragments`` is no longer produced; a base
  that still carries one fails, so a stale copy is never mistaken for the fragments.
  --check-only and the default mode run the same checks and both leave the base unchanged.

YAML parsing reuses the dependency-free subset parser of scripts/helm/compose_cx_values.py.
"""
from __future__ import annotations

import argparse
import copy
import glob as globlib
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from compose_cx_values import ComposeError, parse_yaml, validate_composed  # noqa: E402

TEMPLATE = Path("templates/p6-values-fragments.yaml")
KNOWN_FRAGMENTS = ("a2a.yaml", "marketplace.yaml", "shadow.yaml", "kafka.yaml", "object-store-replication.yaml", "saas-inventory.yaml")
OWNED_SUBTREES = {"marketplace.yaml": ("agp", "marketplace"), "saas-inventory.yaml": ("agp", "shadow", "saas_inventory")}
BEGIN = "# >>> p6-values-fragments (scripts/helm/compose_p6_values.py)"
END = "# <<< p6-values-fragments"
DOTTED = re.compile(r"^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$")


def chart_contract(chart: Path) -> None:
    try:
        template = (chart / TEMPLATE).read_text(encoding="utf-8")
    except OSError:
        raise ComposeError(f"{TEMPLATE} is missing from the chart") from None
    for name in KNOWN_FRAGMENTS:
        if f'.Files.Get "values-fragments/{name}"' not in template:
            raise ComposeError(f"{TEMPLATE} does not load values-fragments/{name} with .Files.Get")


def resolve(chart: Path, globs: list[str], explicit: list[str], report: list[str]) -> list[Path]:
    found: dict[str, Path] = {}
    for pattern in globs:
        matches = sorted(globlib.glob(pattern))
        if not matches:
            report.append(f"skip-if-absent: {pattern}")
        for match in matches:
            found[str(Path(match).resolve())] = Path(match).resolve()
    for item in explicit:
        path = Path(item).resolve()
        if not path.is_file():
            raise ComposeError(f"explicit fragment {item} does not exist")
        found[str(path)] = path
    root = (chart / "values-fragments").resolve()
    out = []
    for path in sorted(found.values(), key=lambda p: KNOWN_FRAGMENTS.index(p.name) if p.name in KNOWN_FRAGMENTS else -1):
        if path.parent != root:
            raise ComposeError(f"{path}: fragments must live in {chart.name}/values-fragments/")
        if path.name not in KNOWN_FRAGMENTS:
            raise ComposeError(f"{path.name}: not a P6 fragment (known: {', '.join(KNOWN_FRAGMENTS)})")
        out.append(path)
    return out


def leaves(document, prefix: tuple = ()):
    if isinstance(document, dict) and document:
        for key, value in document.items():
            yield from leaves(value, prefix + (key,))
    else:
        yield prefix, document


def lookup(document, parts):
    node = document
    for part in parts:
        if not isinstance(node, dict) or part not in node:
            return False, None
        node = node[part]
    return True, node


def overlay(target: dict, source: dict) -> None:
    for key, value in source.items():
        if isinstance(value, dict) and isinstance(target.get(key), dict):
            overlay(target[key], value)
        else:
            target[key] = copy.deepcopy(value)


def reject_managed_block(text: str) -> None:
    """A base still carrying the former p6 managed block fails: values.yaml is never written."""
    lines = text.splitlines()
    if BEGIN in lines or END in lines:
        raise ComposeError("base values carry a p6-values-fragments block; composers never write values.yaml: "
                           "remove the block, the P6 keys live in their fragment files")


def compose(base_path: Path, globs: list[str], explicit: list[str], check_keys: list[str], report: list[str]) -> dict:
    """Return the composed values (base plus the P6 fragments), validated against the schema."""
    chart = base_path.resolve().parent
    chart_contract(chart)
    try:
        current = base_path.read_text(encoding="utf-8")
    except OSError:
        raise ComposeError(f"cannot read base values {base_path}") from None
    reject_managed_block(current)
    base = parse_yaml(current, str(base_path))
    if not isinstance(base, dict):
        raise ComposeError("base values must be a mapping")
    fragments = resolve(chart, globs, explicit, report)
    managed: dict = {}
    owners: dict = {}
    for path in fragments:
        name = f"values-fragments/{path.name}"
        data = parse_yaml(path.read_text(encoding="utf-8"), name)
        if not isinstance(data, dict) or not data:
            raise ComposeError(f"{name}: must be a non-empty mapping")
        for parts, value in leaves(data):
            if path.name in OWNED_SUBTREES and parts[:len(OWNED_SUBTREES[path.name])] != OWNED_SUBTREES[path.name]:
                raise ComposeError(f"{name}: may only set {'.'.join(OWNED_SUBTREES[path.name])}, also sets {'.'.join(parts)}")
            dotted = ".".join(parts)
            if dotted in owners:
                raise ComposeError(f"{name}: {dotted} is already set by {owners[dotted]}")
            present, existing = lookup(base, parts)
            if present and existing != value:
                raise ComposeError(f"{name}: {dotted} would change a base value")
            owners[dotted] = name
        overlay(managed, data)
        report.append(f"applied: {name}")
    for key in managed:
        if key in base:
            raise ComposeError(f"top-level key {key!r} is already defined in the base values")
    composed = copy.deepcopy(base)
    overlay(composed, managed)
    # Same reconciliation as compose_p3_values.py: agp packs live inside the governance plane.
    if lookup(composed, ("agp", "marketplace", "enabled")) == (True, True) and lookup(composed, ("modules", "governance", "enabled")) != (True, True):
        raise ComposeError("agp.marketplace.enabled requires modules.governance.enabled: true")
    for dotted in check_keys:
        present, value = lookup(composed, dotted.split("."))
        if not present:
            raise ComposeError(f"check-key {dotted}: absent from base values and every present fragment")
        if not isinstance(value, bool):
            raise ComposeError(f"check-key {dotted}: must be a boolean, got {type(value).__name__}")
        report.append(f"check-key {dotted} = {str(value).lower()}")
    validate_composed(chart, composed, report)
    return composed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", required=True)
    # nargs='+' absorbs a shell-expanded glob.
    parser.add_argument("--glob", action="extend", nargs="+", default=[])
    parser.add_argument("--fragment", action="append", default=[])
    parser.add_argument("--check-key", action="append", default=[])
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args(argv)
    for dotted in args.check_key:
        if not DOTTED.match(dotted):
            print(f"error: --check-key {dotted!r} must be a dotted key", file=sys.stderr)
            return 2
    base = Path(args.base)
    try:
        before = base.read_bytes()
    except OSError:
        print(f"error: cannot read base values {args.base}", file=sys.stderr)
        return 1
    report: list[str] = []
    try:
        compose(base, args.glob, args.fragment, args.check_key, report)
    except ComposeError as exc:
        for line in report:
            print(line)
        print(f"error: {exc}", file=sys.stderr)
        return 1
    for line in report:
        print(line)
    if base.read_bytes() != before:  # defensive: this script never writes the base
        print("error: base values changed during compose", file=sys.stderr)
        return 1
    print(("verified" if args.check_only else "composed") + f": {args.base} unchanged (P6 keys are carried by their fragment files)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
