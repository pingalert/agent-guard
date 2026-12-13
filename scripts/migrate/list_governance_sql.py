#!/usr/bin/env python3
"""Enumerate governance module migrations and prove the runner manifest registers them.

Files matching ^[0-9]{4}_.+\\.up\\.sql$ are listed in lexicographic order.
The per-module runner (internal/shared/migrate.ParseManifest) decodes manifests
strictly and requires a contiguous version list, so this enumerator cross-checks
the discovered files against that manifest: an unregistered file, a registered file that
is missing, or an up file without its down file all fail. Dependency-free by design.
"""

import argparse
import re
import sys
from pathlib import Path

UP_SQL = re.compile(r"^[0-9]{4}_.+\.up\.sql$")
FILE_PARTS = re.compile(r"^([0-9]{4})_(.+)\.up\.sql$")
NAME = re.compile(r"^[a-z0-9_]+$")
ENTRY_FIELD = re.compile(r"^(?:  - |    )(version|name|phase): (\S+)$")


class ListError(Exception):
    pass


def parse_manifest(path):
    """Parse the runner manifest format written by this repository (block style only)."""
    try:
        lines = Path(path).read_text().splitlines()
    except OSError as exc:
        raise ListError(f"manifest unavailable: {path}") from exc
    if len(lines) < 2 or lines[0] != "module: governance":
        raise ListError("manifest module must be governance")
    if lines[1] == "migrations: []":
        if len(lines) != 2:
            raise ListError("unexpected content after empty migrations list")
        return []
    if lines[1] != "migrations:":
        raise ListError("manifest must declare migrations")
    entries, current = [], None
    for line in lines[2:]:
        match = ENTRY_FIELD.match(line)
        if not match:
            raise ListError(f"unsupported manifest line: {line!r}")
        if line.startswith("  - "):
            current = {}
            entries.append(current)
        elif current is None:
            raise ListError("manifest field outside an entry")
        key, value = match.groups()
        if key in current:
            raise ListError(f"duplicate manifest field {key}")
        current[key] = value
    last_phase = "expand"
    for index, entry in enumerate(entries, start=1):
        if set(entry) != {"version", "name", "phase"}:
            raise ListError("manifest entry needs version, name and phase")
        if entry["version"] != str(index):
            raise ListError("manifest versions must be contiguous from 1")
        if not NAME.match(entry["name"]) or entry["phase"] not in ("expand", "contract"):
            raise ListError(f"invalid manifest entry {index}")
        if last_phase == "contract" and entry["phase"] == "expand":
            raise ListError("expand migration after contract")
        last_phase = entry["phase"]
    return [f"{int(e['version']):04d}_{e['name']}.up.sql" for e in entries]


def list_sql(directory, manifest):
    directory = Path(directory)
    if not directory.is_dir():
        raise ListError(f"directory unavailable: {directory}")
    files = sorted(p.name for p in directory.iterdir() if p.is_file() and UP_SQL.match(p.name))
    for name in files:
        down = name[: -len(".up.sql")] + ".down.sql"
        if not (directory / down).is_file():
            raise ListError(f"{down} is missing for {name}")
    registered = parse_manifest(manifest)
    for name in files:
        if name not in registered:
            raise ListError(f"{name} is not registered in {manifest}")
    for name in registered:
        if name not in files:
            raise ListError(f"{name} is missing from {directory}")
    if files != registered:
        raise ListError("manifest order differs from filename order")
    return files


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--directory", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--require", action="append", default=[], help="filename that must be listed (repeatable)")
    args = parser.parse_args(argv)
    try:
        for required in args.require:
            if not UP_SQL.match(required) or "/" in required:
                raise ListError(f"invalid --require {required!r}")
        files = list_sql(args.directory, args.manifest)
        for required in args.require:
            if required not in files:
                raise ListError(f"required migration {required} not listed")
    except ListError as exc:
        print(f"list_governance_sql: {exc}", file=sys.stderr)
        return 1
    for name in files:
        print(name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
