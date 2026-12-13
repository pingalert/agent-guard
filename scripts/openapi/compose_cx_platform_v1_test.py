#!/usr/bin/env python3
"""Tests for scripts/openapi/compose_cx_platform_v1.py."""
from __future__ import annotations

import contextlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_cx_platform_v1 as compose  # noqa: E402
import compose_p3_platform_v1 as compose_p3  # noqa: E402

# A P3-managed fragment (CX blocks must sit before P3 blocks in paths:).
P3_TOOLS = """paths:
  /v1/tools:
    get:
      responses:
        '200': {description: tools}
"""
P3_BEGIN_LINE = "  # BEGIN p3-fragment p3-tool-registry.yaml\n"
CX_BEGIN_LINE = "  # >>> cx-fragment api/openapi/fragments/cx-tenant-lifecycle.yaml\n"

SOURCE = """openapi: 3.1.0
info:
  title: t
paths:
  /v1/base:
    get:
      responses:
        '401': &unauthenticated
          description: x
components:
  schemas:
    ErrorV1:
      type: object
      additionalProperties: false
"""

TENANT = """# lifecycle
paths:
  /api/v1/tenants:
    post:
      responses:
        '201': &cxTenantView
          description: created
  /api/v1/tenants/{id}/suspend:
    post:
      responses:
        '200': *cxTenantView
"""

RATELIMIT = """paths:
  /api/v1/tenants/{id}/edition:
    get:
      responses:
        '200': {description: edition}
"""

LIMIT_COMPONENTS = """# components-only, like the rate-limit fragment (cx-ratelimit.yaml)
components:
  headers:
    RetryAfterV1:
      schema: {type: integer, minimum: 1}
  responses:
    RateLimitedV1:
      description: >
        quota exceeded
      headers:
        Retry-After: {$ref: '#/components/headers/RetryAfterV1'}
      content:
        application/json:
          schema: {$ref: '#/components/schemas/ErrorV1'}
"""

AUDIT = """paths:
  /api/v1/audit/trail:
    get:
      responses:
        '200': {description: trail}
"""


class ComposeTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "api/openapi/fragments").mkdir(parents=True)
        self.source = self.root / "api/openapi/platform-v1.yaml"
        self.source.write_text(SOURCE)
        self.cwd = os.getcwd()
        os.chdir(self.root)

    def tearDown(self) -> None:
        os.chdir(self.cwd)
        self.tmp.cleanup()

    def fragment(self, name: str, text: str) -> None:
        (self.root / "api/openapi/fragments" / name).write_text(text)

    def run_cli(self, *args: str) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = compose.main(list(args))
        return code, out.getvalue()

    def output(self) -> tuple[int, str]:
        return self.run_cli("--source", "api/openapi/platform-v1.yaml", "--glob", "api/openapi/fragments/cx-*.yaml", "--output", "api/openapi/platform-v1.yaml")

    def check(self) -> tuple[int, str]:
        return self.run_cli("--source", "api/openapi/platform-v1.yaml", "--glob", "api/openapi/fragments/cx-*.yaml", "--check-only")

    def test_absent_glob_is_skipped(self) -> None:
        code, out = self.output()
        self.assertEqual(code, 0, out)
        self.assertIn("skip-if-absent", out)
        self.assertEqual(self.source.read_text(), SOURCE)
        self.assertEqual(self.check()[0], 0)

    def test_compose_is_idempotent_and_before_components(self) -> None:
        self.fragment("cx-tenant-lifecycle.yaml", TENANT)
        self.assertEqual(self.output()[0], 0)
        first = self.source.read_text()
        self.assertLess(first.index("/api/v1/tenants:"), first.index("components:"))
        self.assertIn("  # >>> cx-fragment api/openapi/fragments/cx-tenant-lifecycle.yaml\n", first)
        self.assertTrue(first.startswith(SOURCE.split("components:")[0]))
        self.assertTrue(first.endswith("components:" + SOURCE.split("components:")[1]))
        self.assertEqual(self.output()[0], 0)
        self.assertEqual(self.source.read_text(), first)
        self.assertEqual(self.check()[0], 0)

    def test_check_only_detects_drift(self) -> None:
        self.fragment("cx-tenant-lifecycle.yaml", TENANT)
        code, out = self.check()
        self.assertEqual(code, 1)
        self.assertIn("out of date", out)
        self.assertEqual(self.source.read_text(), SOURCE, "check-only must never write")

    def test_sibling_fragments_are_never_dropped(self) -> None:
        self.fragment("cx-tenant-lifecycle.yaml", TENANT)
        self.assertEqual(self.output()[0], 0)
        self.fragment("cx-ratelimit.yaml", RATELIMIT)
        self.fragment("cx-audit-trail.yaml", AUDIT)
        self.assertEqual(self.check()[0], 1)
        self.assertEqual(self.output()[0], 0)
        text = self.source.read_text()
        for path in ("/api/v1/tenants:", "/api/v1/tenants/{id}/edition:", "/api/v1/audit/trail:"):
            self.assertEqual(text.count(path), 1, path)
        order = [text.index(f"cx-fragment api/openapi/fragments/{n}") for n in ("cx-audit-trail.yaml", "cx-ratelimit.yaml", "cx-tenant-lifecycle.yaml")]
        self.assertEqual(order, sorted(order))

    def test_components_only_fragment_merges_after_schemas(self) -> None:
        self.fragment("cx-ratelimit.yaml", LIMIT_COMPONENTS)
        self.fragment("cx-tenant-lifecycle.yaml", TENANT)
        code, out = self.output()
        self.assertEqual(code, 0, out)
        first = self.source.read_text()
        self.assertTrue(first.endswith("  # <<< cx-fragment components.responses\n"), first)
        self.assertIn((
            "      additionalProperties: false\n"
            "  # >>> cx-fragment components.headers\n  headers:\n    RetryAfterV1:\n"
            "      schema: {type: integer, minimum: 1}\n  # <<< cx-fragment components.headers\n"
            "  # >>> cx-fragment components.responses\n  responses:\n    RateLimitedV1:\n"), first)
        self.assertNotIn("components-only", first)
        self.assertLess(first.index("  schemas:"), first.index("  headers:"))
        self.assertEqual(self.output()[0], 0)
        self.assertEqual(self.source.read_text(), first)
        self.assertEqual(self.check()[0], 0)
        (self.root / "api/openapi/fragments/cx-ratelimit.yaml").unlink()
        (self.root / "api/openapi/fragments/cx-tenant-lifecycle.yaml").unlink()
        self.assertEqual(self.output()[0], 0)
        self.assertEqual(self.source.read_text(), SOURCE)

    def test_component_rejections(self) -> None:
        cases = {
            "schemas": "components:\n  schemas:\n    X:\n      type: object\n",
            "securitySchemes": "components:\n  securitySchemes:\n    X:\n      type: http\n",
            "flow_style": "components:\n  headers: {X: {schema: {type: integer}}}\n",
            "empty_kind": "components:\n  headers:\n",
            "duplicate_kind": "components:\n  headers:\n    X:\n      schema: {}\n  headers:\n    Y:\n      schema: {}\n",
            "relative_ref": "components:\n  responses:\n    X:\n      content: {application/json: {schema: {$ref: '../platform-v1.yaml#/components/schemas/ErrorV1'}}}\n",
            "path_relative_ref": "paths:\n  /x:\n    get:\n      responses:\n        '200': {$ref: \"other.yaml#/x\"}\n",
            "unknown_top": "paths:\n  /x:\n    get: {}\ninfo:\n  title: x\n",
        }
        for name, text in cases.items():
            with self.subTest(name):
                self.fragment("cx-bad.yaml", text)
                code, out = self.output()
                self.assertEqual(code, 1, out)
                self.assertEqual(self.source.read_text(), SOURCE, "failed compose must not write")
        (self.root / "api/openapi/fragments/cx-bad.yaml").unlink()
        self.fragment("cx-a.yaml", LIMIT_COMPONENTS)
        self.fragment("cx-b.yaml", LIMIT_COMPONENTS)
        code, out = self.output()
        self.assertEqual(code, 1, out)
        self.assertIn("components.headers.RetryAfterV1 collides", out)

    def test_source_owned_component_kind_is_not_merged(self) -> None:
        self.source.write_text(SOURCE + "  responses:\n    Own:\n      description: x\n")
        self.fragment("cx-ratelimit.yaml", LIMIT_COMPONENTS)
        code, out = self.output()
        self.assertEqual(code, 1, out)
        self.assertIn("source already defines components.responses", out)

    def test_shell_expanded_glob(self) -> None:
        self.fragment("cx-ratelimit.yaml", RATELIMIT)
        self.fragment("cx-tenant-lifecycle.yaml", TENANT)
        code, out = self.run_cli("--source", "api/openapi/platform-v1.yaml", "--glob", "api/openapi/fragments/cx-ratelimit.yaml", "api/openapi/fragments/cx-tenant-lifecycle.yaml", "--output", "api/openapi/platform-v1.yaml")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.check()[0], 0)

    def test_removed_fragment_drops_out(self) -> None:
        self.fragment("cx-tenant-lifecycle.yaml", TENANT)
        self.assertEqual(self.output()[0], 0)
        (self.root / "api/openapi/fragments/cx-tenant-lifecycle.yaml").unlink()
        self.assertEqual(self.output()[0], 0)
        self.assertEqual(self.source.read_text(), SOURCE)

    def test_rejections(self) -> None:
        cases = {
            "base_collision": "paths:\n  /v1/base:\n    get: {}\n",
            "components": TENANT + "components:\n  schemas: {}\n",
            "guarded_substring": "paths:\n  /x:\n    get:\n      schema: {type: object, additionalProperties: false}\n",
            "guarded_uuid_pattern": "paths:\n  /x:\n    get:\n      id: {type: string, pattern: '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]'}\n",
            "foreign_alias": "paths:\n  /x:\n    get:\n      responses:\n        '401': *unauthenticated\n",
            "anchor_collision": "paths:\n  /x:\n    get:\n      responses:\n        '401': &unauthenticated\n          description: y\n",
            "bad_indent": "paths:\n    /x:\n      get: {}\n",
            "no_paths": "paths:\n",
            "tabs": "paths:\n  /x:\n\tget: {}\n",
            "marker": "paths:\n  /x:\n  # >>> cx-fragment evil\n",
        }
        for name, text in cases.items():
            with self.subTest(name):
                self.fragment("cx-bad.yaml", text)
                code, out = self.output()
                self.assertEqual(code, 1, out)
                self.assertEqual(self.source.read_text(), SOURCE, "failed compose must not write")
        (self.root / "api/openapi/fragments/cx-bad.yaml").unlink()
        self.fragment("cx-a.yaml", RATELIMIT)
        self.fragment("cx-b.yaml", RATELIMIT)
        self.assertEqual(self.output()[0], 1, "path collision between fragments")

    def test_explicit_fragment_must_exist_and_stay_in_repo(self) -> None:
        code, _ = self.run_cli("--source", "api/openapi/platform-v1.yaml", "--fragments", "api/openapi/fragments/cx-missing.yaml", "--check-only")
        self.assertEqual(code, 1)
        outside = Path(self.tmp.name).parent / "cx-outside.yaml"
        outside.write_text(RATELIMIT)
        try:
            code, out = self.run_cli("--source", "api/openapi/platform-v1.yaml", "--fragments", str(outside), "--check-only")
            self.assertEqual(code, 1)
            self.assertIn("outside the repository", out)
        finally:
            outside.unlink()

    def compose_p3(self, text: str) -> str:
        return compose_p3.compose(text, [str(self.root / "api/openapi/fragments/p3-tool-registry.yaml")])

    def test_cx_blocks_precede_p3_managed_block(self) -> None:
        """with a P3-managed block in paths:, CX blocks are spliced just before it."""
        self.fragment("cx-tenant-lifecycle.yaml", TENANT)
        self.fragment("p3-tool-registry.yaml", P3_TOOLS)
        self.source.write_text(self.compose_p3(SOURCE))
        self.assertEqual(self.output()[0], 0)
        text = self.source.read_text()
        self.assertLess(text.index("/v1/base:"), text.index(CX_BEGIN_LINE))
        self.assertLess(text.index(CX_BEGIN_LINE), text.index(P3_BEGIN_LINE))
        self.assertLess(text.index(P3_BEGIN_LINE), text.index("components:"))
        self.assertEqual(self.check()[0], 0)
        # A CX block placed after the P3 block is drift for CX --check-only.
        cx = text[text.index(CX_BEGIN_LINE):text.index(P3_BEGIN_LINE)]
        moved = text.replace(cx, "", 1).replace("components:", cx + "components:", 1)
        self.source.write_text(moved)
        code, out = self.check()
        self.assertEqual(code, 1, out)
        self.assertIn("out of date", out)

    def test_cx_and_p3_composers_reach_one_fixed_point(self) -> None:
        """P3 then CX and CX then P3 give byte-identical output that both composers accept."""
        self.fragment("cx-tenant-lifecycle.yaml", TENANT)
        self.fragment("cx-ratelimit.yaml", RATELIMIT)
        self.fragment("p3-tool-registry.yaml", P3_TOOLS)
        self.source.write_text(self.compose_p3(SOURCE))
        self.assertEqual(self.output()[0], 0)
        p3_then_cx = self.source.read_text()
        self.source.write_text(SOURCE)
        self.assertEqual(self.output()[0], 0)
        cx_then_p3 = self.compose_p3(self.source.read_text())
        self.assertEqual(p3_then_cx, cx_then_p3)
        self.source.write_text(cx_then_p3)
        self.assertEqual(self.check()[0], 0)
        self.assertEqual(self.compose_p3(cx_then_p3), cx_then_p3)
        self.assertEqual(self.output()[0], 0)
        self.assertEqual(self.source.read_text(), cx_then_p3, "re-running CX moved blocks")

    def test_exactly_one_mode(self) -> None:
        for args in ([], ["--output", "x.yaml", "--check-only"]):
            with self.subTest(args), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    compose.main(["--source", "api/openapi/platform-v1.yaml", *args])


class RepositoryTest(unittest.TestCase):
    def test_repository_platform_v1_is_composed(self) -> None:
        cwd = os.getcwd()
        os.chdir(REPO)
        try:
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                code = compose.main(["--source", "api/openapi/platform-v1.yaml", "--glob", "api/openapi/fragments/cx-*.yaml", "--check-only"])
            self.assertEqual(code, 0, out.getvalue())
            text = (REPO / "api/openapi/platform-v1.yaml").read_text()
            for path in ("/api/v1/tenants:", "/api/v1/tenants/{id}/suspend:", "/api/v1/tenants/{id}/resume:", "/api/v1/tenants/{id}/offboard:", "/api/v1/tenants/{id}/legal-hold:"):
                self.assertIn(path, text)
            for component in ("    RetryAfterV1:", "    RateLimitedV1:", "    RateLimitStoreUnavailableV1:"):
                self.assertEqual(text.count(component), 1, component)
            self.assertNotIn("price", (REPO / "api/openapi/fragments/cx-tenant-lifecycle.yaml").read_text().lower())
            # the repository contract is also current for the P3 composer.
            p3 = [str(REPO / "api/openapi/fragments" / name) for name in compose_p3.EXPECTED_FRAGMENTS]
            self.assertEqual(compose_p3.compose(text, p3), text)
        finally:
            os.chdir(cwd)


if __name__ == "__main__":
    unittest.main(verbosity=2)
