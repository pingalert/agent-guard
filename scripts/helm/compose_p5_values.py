#!/usr/bin/env python3
"""Compose the P5 Helm values fragments onto the canonical base values.

The seven P5 fragments are chart files loaded verbatim by templates/p5-values-fragments.yaml
with ``.Files.Get``:

  context-fw.yaml     agp.context (context firewall)
  taint.yaml          agp.context.taint (IFC destination guard)
  envoy-ai-gw.yaml    Envoy AI gateway config
  hybrid-split.yaml   agp.hybrid
  policy-bundle.yaml  policy bundle distribution
  sre.yaml            agp.sre (runaway detector, cost, SLO)
  clickhouse.yaml     optional ClickHouse

CLI: --base, repeatable --fragment, optional repeatable --check-key, optional --check-only.

Rules
- A --fragment that does not exist is skipped (skip-if-absent) and reported, so this
  script always composes with whichever fragments already exist. A
  present fragment must parse to a non-empty mapping, be one of the seven known files, live
  in the chart's values-fragments/ and be loaded by the template.
- hybrid-split.yaml sets exactly ``agp.hybrid`` (a mapping with a boolean ``enabled``) and
  nothing else. No other fragment may set ``agp.hybrid``, except that
  policy-bundle.yaml may set leaves under ``agp.hybrid.bundles.*`` and only
  those, and no other fragment (hybrid-split.yaml included) may set ``agp.hybrid.bundles``; no two fragments may set the same
  leaf; no fragment may change a leaf the base values already set.
- Every --check-key must resolve to a boolean in the composed values (absent is an error,
  never a silent default).
- Schema: the composed values (base plus fragments) are validated against
  the closed values.schema.json with scripts/helm/schema_check.py, which admits every P5
  key with a closed sub-schema; a value helm would reject fails here with its dotted path.
  The E3 notes printed for keys templates read from their fragment files say that an
  operator -f value there is validated but does not change rendering.
- values.yaml is never written: the P5 keys stay in their fragment files, which the chart
  loads. --check-only makes that explicit and is the follow-on verify later P5 fragment
  PRs run without editing values.yaml or this script.

YAML parsing reuses the dependency-free subset parser of scripts/helm/compose_cx_values.py.
"""
from __future__ import annotations

import argparse
import copy
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from compose_cx_values import ComposeError, parse_yaml, validate_composed  # noqa: E402

TEMPLATE = Path("templates/p5-values-fragments.yaml")
KNOWN_FRAGMENTS = (
    "context-fw.yaml", "taint.yaml", "envoy-ai-gw.yaml", "hybrid-split.yaml",
    "policy-bundle.yaml", "sre.yaml", "clickhouse.yaml",
)
HYBRID_FRAGMENT = "hybrid-split.yaml"
HYBRID_PATH = ("agp", "hybrid")
# policy-bundle.yaml owns leaves under
# agp.hybrid.bundles.* only; the rest of agp.hybrid stays owned by hybrid-split.yaml.
BUNDLE_FRAGMENT = "policy-bundle.yaml"
BUNDLE_PATH = ("agp", "hybrid", "bundles")
DOTTED = re.compile(r"^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$")


def template_contract(chart: Path) -> None:
    """The template must load every known fragment with .Files.Get."""
    try:
        template = (chart / TEMPLATE).read_text(encoding="utf-8")
    except OSError:
        raise ComposeError(f"{TEMPLATE} is missing from the chart") from None
    for name in KNOWN_FRAGMENTS:
        if f'.Files.Get "values-fragments/{name}"' not in template:
            raise ComposeError(f"{TEMPLATE} does not load values-fragments/{name} with .Files.Get")


def leaves(node, prefix: tuple = ()) -> dict[tuple, object]:
    if isinstance(node, dict) and node:
        out: dict[tuple, object] = {}
        for key, value in node.items():
            out.update(leaves(value, prefix + (str(key),)))
        return out
    return {prefix: node}


def lookup(document, dotted: str):
    node = document
    for part in dotted.split("."):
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


def check_hybrid(data: dict) -> None:
    extra = sorted(str(k) for k in data if k != "agp")
    agp = data.get("agp")
    if extra or not isinstance(agp, dict) or sorted(agp) != ["hybrid"]:
        raise ComposeError(f"values-fragments/{HYBRID_FRAGMENT}: may only set 'agp.hybrid'")
    hybrid = agp["hybrid"]
    if not isinstance(hybrid, dict) or not isinstance(hybrid.get("enabled"), bool):
        raise ComposeError(f"values-fragments/{HYBRID_FRAGMENT}: agp.hybrid.enabled must be a boolean")


def compose(base_path: Path, fragments: list[str], check_keys: list[str], report: list[str] | None = None) -> tuple[dict, list[str], list[str]]:
    chart = base_path.resolve().parent
    report = [] if report is None else report
    template_contract(chart)
    try:
        base = parse_yaml(base_path.read_text(encoding="utf-8"), str(base_path))
    except OSError:
        raise ComposeError(f"cannot read base values {base_path}") from None
    if not isinstance(base, dict):
        raise ComposeError("base values must be a mapping")
    composed = copy.deepcopy(base)
    base_leaves = leaves(base)
    owners: dict[tuple, str] = {}
    applied: list[str] = []
    seen: list[str] = []
    fragment_root = (chart / "values-fragments").resolve()
    for item in fragments:
        path = Path(item).resolve()
        if path.parent != fragment_root:
            raise ComposeError(f"{item}: fragments must live in {chart.name}/values-fragments/")
        if path.name not in KNOWN_FRAGMENTS:
            raise ComposeError(f"{path.name}: not a P5 fragment (known: {', '.join(KNOWN_FRAGMENTS)})")
        if path.name in seen:
            raise ComposeError(f"{path.name}: listed twice")
        seen.append(path.name)
        if not path.is_file():
            # An absent fragment is skipped (skip-if-absent), never invented here.
            report.append(f"skip-if-absent: values-fragments/{path.name}")
            continue
        data = parse_yaml(path.read_text(encoding="utf-8"), f"values-fragments/{path.name}")
        if not isinstance(data, dict) or not data:
            raise ComposeError(f"values-fragments/{path.name}: must be a non-empty mapping")
        if path.name == HYBRID_FRAGMENT:
            check_hybrid(data)
        for leaf in leaves(data):
            under_bundles = leaf[:3] == BUNDLE_PATH and len(leaf) > 3
            if leaf[:3] == BUNDLE_PATH and path.name != BUNDLE_FRAGMENT:
                raise ComposeError(f"values-fragments/{path.name}: agp.hybrid.bundles is owned by {BUNDLE_FRAGMENT}")
            if path.name == BUNDLE_FRAGMENT and leaf[:2] == HYBRID_PATH and not under_bundles:
                raise ComposeError(f"values-fragments/{path.name}: may set only agp.hybrid.bundles.*; agp.hybrid is owned by {HYBRID_FRAGMENT}")
            if path.name not in (HYBRID_FRAGMENT, BUNDLE_FRAGMENT) and leaf[:2] == HYBRID_PATH:
                raise ComposeError(f"values-fragments/{path.name}: agp.hybrid is owned by {HYBRID_FRAGMENT}")
            if leaf in base_leaves:
                raise ComposeError(f"values-fragments/{path.name}: {'.'.join(leaf)} is already set by the base values")
            for other_leaf, owner in owners.items():
                if leaf[:len(other_leaf)] == other_leaf or other_leaf[:len(leaf)] == leaf:
                    raise ComposeError(f"values-fragments/{path.name}: {'.'.join(leaf)} collides with {owner}")
        for leaf in leaves(data):
            owners[leaf] = path.name
        overlay(composed, data)
        applied.append(path.name)
        report.append(f"applied: values-fragments/{path.name}")
    for dotted in check_keys:
        present, value = lookup(composed, dotted)
        if not present:
            raise ComposeError(f"check-key {dotted}: absent from base values and every present fragment")
        if not isinstance(value, bool):
            raise ComposeError(f"check-key {dotted}: must be a boolean, got {type(value).__name__}")
        report.append(f"check-key {dotted} = {str(value).lower()}")
    validate_composed(chart, composed, report)
    return composed, applied, report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", required=True)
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
        _, applied, _ = compose(base, args.fragment, args.check_key, report)
    except ComposeError as exc:
        for line in report:
            print(line)
        print(f"error: {exc}", file=sys.stderr)
        return 1
    for line in report:
        print(line)
    print(f"fragments applied: {', '.join(applied) or 'none'}")
    if base.read_bytes() != before:  # defensive: this script never writes the base
        print("error: base values changed during compose", file=sys.stderr)
        return 1
    print(("verified" if args.check_only else "composed") + f": {args.base} unchanged (P5 keys are carried by their fragment files)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
