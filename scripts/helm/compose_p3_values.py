#!/usr/bin/env python3
"""Overlay the P3 Helm values fragments onto the canonical base values.

The seven P3 fragments are chart files loaded verbatim by
templates/p3-values-fragments.yaml with ``.Files.Get``; each owns one dotted subtree:

  agp-core.yaml      agp.core
  agp-tools.yaml     agp.tools
  tool-executor.yaml toolExecutor
  kill.yaml          kill
  sdk.yaml           sdkAttach     (documentation marker)
  deny-fixture.yaml  agp.controlStarter
  agp-graph.yaml     agp.graph

Rules
- A --fragment that does not exist is skipped (skip-if-absent) and reported.
- A present fragment must parse, be one of the seven known files, be loaded by the
  template, and set exactly its owned subtree (a mapping) and nothing else; agp-core.yaml
  and agp-tools.yaml share the ``agp`` parent but may each touch only their own child.
- Overlay: fragment leaves override the base under the owned subtree.
- Helm-key reconciliation: ``modules.governance.enabled`` (P0 chart module switch) gates
  the governance plane; ``agp.core.enabled`` / ``agp.tools.enabled`` are the AGP pack
  switches inside it. Composed values that enable either pack while
  ``modules.governance.enabled`` is not true are rejected.
- Every --check-key must resolve to a boolean in the composed values. An absent key is an
  error, never a silent default.
- The composed values (base plus fragments) are validated against the closed
  values.schema.json with scripts/helm/schema_check.py before anything is reported as
  composed or written: a value helm would reject fails here, with its path.
- With --output the composed values are written as JSON (valid YAML for ``helm -f``).
  The base file is never written.

YAML parsing reuses the dependency-free subset parser of scripts/helm/compose_cx_values.py.
The Chart.yaml annotation used by the P2 compose is not required here.
"""
from __future__ import annotations

import argparse
import copy
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from compose_cx_values import ComposeError, parse_yaml, validate_composed  # noqa: E402

TEMPLATE = Path("templates/p3-values-fragments.yaml")
OWNED = {
    "agp-core.yaml": "agp.core",
    "agp-tools.yaml": "agp.tools",
    "tool-executor.yaml": "toolExecutor",
    "kill.yaml": "kill",
    "sdk.yaml": "sdkAttach",
    "deny-fixture.yaml": "agp.controlStarter",
    "agp-graph.yaml": "agp.graph",
}
KNOWN_FRAGMENTS = tuple(OWNED)
PACK_KEYS = ("agp.core.enabled", "agp.tools.enabled")
GOVERNANCE_KEY = "modules.governance.enabled"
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


def overlay(target: dict, source: dict) -> None:
    for key, value in source.items():
        if isinstance(value, dict) and isinstance(target.get(key), dict):
            overlay(target[key], value)
        else:
            target[key] = copy.deepcopy(value)


def lookup(document, dotted: str):
    node = document
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return False, None
        node = node[part]
    return True, node


def owned_subtree(name: str, data) -> None:
    """A fragment may set its owned dotted subtree and nothing else."""
    owned = OWNED[name]
    node = data
    path = []
    for part in owned.split("."):
        if not isinstance(node, dict) or part not in node:
            raise ComposeError(f"values-fragments/{name}: required key {owned!r} is missing")
        extra = sorted(str(k) for k in node if k != part)
        if extra:
            where = ".".join(path) or "top level"
            raise ComposeError(f"values-fragments/{name}: may only set {owned!r}, also sets {', '.join(extra)} at {where}")
        path.append(part)
        node = node[part]
    if not isinstance(node, dict):
        raise ComposeError(f"values-fragments/{name}: {owned!r} must be a mapping")


def reconcile(composed: dict) -> None:
    present, governance = lookup(composed, GOVERNANCE_KEY)
    for key in PACK_KEYS:
        found, value = lookup(composed, key)
        if found and value is True and not (present and governance is True):
            raise ComposeError(f"{key} is true but {GOVERNANCE_KEY} is not: AGP packs live inside the governance module")


def compose(base_path: Path, fragments: list[str], check_keys: list[str], report: list[str] | None = None) -> tuple[dict, list[str], list[str]]:
    chart = base_path.resolve().parent
    template_contract(chart)
    try:
        base = parse_yaml(base_path.read_text(encoding="utf-8"), str(base_path))
    except OSError:
        raise ComposeError(f"cannot read base values {base_path}") from None
    if not isinstance(base, dict):
        raise ComposeError("base values must be a mapping")
    composed = copy.deepcopy(base)
    report = [] if report is None else report
    applied: list[str] = []
    seen: list[str] = []
    fragment_root = (chart / "values-fragments").resolve()
    for item in fragments:
        path = Path(item).resolve()
        if path.parent != fragment_root:
            raise ComposeError(f"{item}: fragments must live in {chart.name}/values-fragments/")
        if path.name not in OWNED:
            raise ComposeError(f"{path.name}: not a P3 fragment (known: {', '.join(KNOWN_FRAGMENTS)})")
        if path.name in seen:
            raise ComposeError(f"{path.name}: listed twice")
        seen.append(path.name)
        if not path.is_file():
            report.append(f"skip-if-absent: values-fragments/{path.name}")
            continue
        data = parse_yaml(path.read_text(encoding="utf-8"), f"values-fragments/{path.name}")
        if not isinstance(data, dict):
            raise ComposeError(f"values-fragments/{path.name}: required key {OWNED[path.name]!r} is missing")
        owned_subtree(path.name, data)
        overlay(composed, data)
        applied.append(path.name)
        report.append(f"applied: values-fragments/{path.name} ({OWNED[path.name]})")
    reconcile(composed)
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
    parser.add_argument("--output")
    args = parser.parse_args(argv)
    for dotted in args.check_key:
        if not DOTTED.match(dotted):
            print(f"error: --check-key {dotted!r} must be a dotted key", file=sys.stderr)
            return 2
    if args.output and Path(args.output).resolve() == Path(args.base).resolve():
        print("error: --output must not overwrite the base values", file=sys.stderr)
        return 2
    report: list[str] = []
    try:
        composed, applied, _ = compose(Path(args.base), args.fragment, args.check_key, report)
    except ComposeError as exc:
        for line in report:
            print(line)
        print(f"error: {exc}", file=sys.stderr)
        return 1
    for line in report:
        print(line)
    print(f"fragments applied: {', '.join(applied) or 'none'}")
    if args.output:
        out = Path(args.output)
        out.write_text(json.dumps(composed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
