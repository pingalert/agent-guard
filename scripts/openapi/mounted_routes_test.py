#!/usr/bin/env python3
"""Mounted Go routes against api/openapi/platform-v1.yaml.

A route literal such as "GET /v1/agent-runs" in non-test Go code under internal/ and cmd/ must
be a path and method of the composed OpenAPI document, or be listed in UNDOCUMENTED below.
UNDOCUMENTED is a ratchet, not a licence: a new route that is in neither fails the first test,
and a listed route that has since been documented fails the second, so the list can only
shrink. Path parameter names are ignored ({id} and {run} compare equal).

Go files covered by an entry of scripts/split/dataeval-paths.txt are not scanned: they are the
data plane, which no binary here composes (TestNoDataPlaneImports). A route whose
handler stays in the tree but that no binary mounts is in NOT_COMPOSED: the scan must still find
it and the document must not hold it, so a stale entry fails.
"""
from __future__ import annotations

import re
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/split"))
from check_manifest import covers, read_entries  # noqa: E402

DATA_PLANE = read_entries((ROOT / "scripts/split/dataeval-paths.txt").read_text(encoding="utf-8"))
ROUTE = re.compile(r'"(GET|POST|PUT|PATCH|DELETE) (/(?:api/)?v1/[^"\s]*)"')
PARAM = re.compile(r"\{[^}]*\}")

# Route literals whose handler stays but that no binary of this build mounts, so the document
# must not hold them.
NOT_COMPOSED = {
    ("POST", "/v1/agents/{}/runs/break-glass"): "run-start break-glass (internal/modules/governance/invoke/qualify.go): "
    "control-api composes no qualification gate; kept for an external issuer and listed in control-api's "
    "inventoryExclusions",
}

# Routes that are mounted but not yet in the OpenAPI document. Each entry is a follow-up to
# document; remove it when its path is added (documented the policy studio, advisor,
# verdict, compliance-report, injection-classify and tenant routes; removed them here).
UNDOCUMENTED = {
    ("GET", "/api/v1/packs"),
    ("POST", "/api/v1/datasets/{}/records"),
    ("POST", "/v1/execute"),
}


def normalize(path: str) -> str:
    return PARAM.sub("{}", path)


def documented() -> set[tuple[str, str]]:
    doc = yaml.safe_load((ROOT / "api/openapi/platform-v1.yaml").read_text(encoding="utf-8"))
    return {
        (method.upper(), normalize(path))
        for path, item in doc["paths"].items()
        for method in item
        if method in {"get", "post", "put", "patch", "delete"}
    }


def mounted(root: Path = ROOT) -> dict[tuple[str, str], str]:
    found: dict[tuple[str, str], str] = {}
    for top in ("internal", "cmd"):
        for source in sorted((root / top).rglob("*.go")):
            relative = source.relative_to(root).as_posix()
            if source.name.endswith("_test.go") or any(covers(entry, relative) for entry in DATA_PLANE):
                continue
            for match in ROUTE.finditer(source.read_text(encoding="utf-8")):
                found.setdefault((match.group(1), normalize(match.group(2))), relative)
    return found


class MountedRoutesTests(unittest.TestCase):
    def test_every_mounted_route_is_documented_or_listed(self):
        spec = documented()
        missing = sorted(f"{m} {p} ({src})" for (m, p), src in mounted().items()
                         if (m, p) not in spec and (m, p) not in UNDOCUMENTED and (m, p) not in NOT_COMPOSED)
        self.assertEqual([], missing, "add the route to api/openapi (fragment and composer, or the agent block)")

    def test_the_undocumented_list_holds_only_undocumented_mounted_routes(self):
        spec, found = documented(), mounted()
        self.assertEqual([], sorted(r for r in UNDOCUMENTED if r in spec), "documented now: remove from UNDOCUMENTED")
        self.assertEqual([], sorted(r for r in UNDOCUMENTED if r not in found), "no longer mounted: remove from UNDOCUMENTED")

    def test_not_composed_routes_are_found_and_undocumented(self):
        spec, found = documented(), mounted()
        self.assertEqual([], sorted(r for r in NOT_COMPOSED if r not in found), "no longer in the tree: remove from NOT_COMPOSED")
        self.assertEqual([], sorted(r for r in NOT_COMPOSED if r in spec), "documented although no binary mounts it")
        self.assertEqual([], sorted(r for r in NOT_COMPOSED if r in UNDOCUMENTED), "listed twice")

    def test_data_plane_sources_are_not_scanned(self):
        # Positive control on a scratch tree: the data-plane file's literal is skipped, the governance one is found.
        self.assertIn("internal/modules/dataeval/", DATA_PLANE)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for relative, route in (("internal/modules/dataeval/datasets/http.go", "GET /v1/datasets"),
                                    ("internal/modules/governance/agent/http.go", "GET /v1/agents")):
                (root / relative).parent.mkdir(parents=True)
                (root / relative).write_text(f'package x\n\nconst route = "{route}"\n', encoding="utf-8")
            self.assertEqual({("GET", "/v1/agents"): "internal/modules/governance/agent/http.go"}, mounted(root))
        self.assertEqual([], sorted(f"{r} ({src})" for r, src in mounted().items() if any(covers(e, src) for e in DATA_PLANE)))

    def test_the_d15_and_d16_routes_are_documented(self):
        spec = documented()
        for route in (
            ("GET", "/v1/approvals/{}/result"),
            ("POST", "/v1/agents/{}/runs/{}/end"),
            ("GET", "/v1/agent-runs"),
            ("GET", "/v1/agent-runs/{}/timeline"),
            ("GET", "/v1/policy-decisions"),
            ("GET", "/v1/policy-decisions/summary"),
            ("GET", "/v1/policy-decisions/{}"),
        ):
            self.assertIn(route, spec)


if __name__ == "__main__":
    unittest.main()
