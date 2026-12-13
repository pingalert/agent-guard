#!/usr/bin/env python3
"""Check that each deploy/local/Dockerfile.<svc> COPYs every package of this module its binary imports.

For every Dockerfile with a matching cmd/<svc>, `go list -deps ./cmd/<svc>` gives the import closure; any
package of the module that no COPY source equals or sits under is reported. Exit 1 with the list, 0 when complete.

    python3 scripts/deploy/check_dockerfile_copies.py [--root DIR]

Needs the pinned Go toolchain on PATH (source the environment file first). Standard library only.
"""
import argparse
import re
import subprocess
import sys
from pathlib import Path



def module_path(root):
    """The module path from root/go.mod, so the check holds under any module name (the public export rewrites it)."""
    for line in (Path(root) / "go.mod").read_text(encoding="utf-8").splitlines():
        fields = line.split("//", 1)[0].split()
        if len(fields) == 2 and fields[0] == "module":
            return fields[1].strip("\"`")
    raise ValueError(f"{Path(root) / 'go.mod'} has no module line")


def copy_sources(text):
    """Build-context sources of every COPY line (COPY --from=... excluded), as clean relative paths."""
    sources = []
    for line in re.sub(r"\\\r?\n", " ", text).splitlines():
        parts = line.split()
        if not parts or parts[0].upper() != "COPY":
            continue
        args = [p for p in parts[1:] if not p.startswith("--")]
        if any(p.startswith("--from") for p in parts[1:]) or len(args) < 2:
            continue
        for src in args[:-1]:
            sources.append(src.removeprefix("./").rstrip("/") or ".")
    return sources


def covered(pkg_dir, sources):
    return any(s == "." or pkg_dir == s or pkg_dir.startswith(s + "/") for s in sources)


def go_deps(root, svc):
    out = subprocess.run(["go", "list", "-deps", f"./cmd/{svc}"], cwd=root, capture_output=True, text=True, check=True)
    return out.stdout.split()


def missing_for(root, dockerfile, svc, deps=go_deps):
    sources = copy_sources(Path(dockerfile).read_text(encoding="utf-8"))
    prefix = module_path(root) + "/"
    pkgs = sorted({d[len(prefix):] for d in deps(root, svc) if d.startswith(prefix)})
    return [p for p in pkgs if not covered(p, sources)]


def check(root, deps=go_deps):
    root = Path(root)
    problems = {}
    for dockerfile in sorted((root / "deploy/local").glob("Dockerfile.*")):
        svc = dockerfile.name.removeprefix("Dockerfile.")
        if not (root / "cmd" / svc).is_dir():
            continue
        missing = missing_for(root, dockerfile, svc, deps)
        if missing:
            problems[dockerfile.name] = missing
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=Path(__file__).resolve().parents[2])
    args = parser.parse_args(argv)
    problems = check(args.root)
    for name, missing in problems.items():
        print(f"{name}: no COPY covers", file=sys.stderr)
        for pkg in missing:
            print(f"  {pkg}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
