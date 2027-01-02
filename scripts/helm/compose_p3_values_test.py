#!/usr/bin/env python3
"""Tests for scripts/helm/compose_p3_values.py.

Every mutating case runs against a temporary copy of the real chart, so the repository's
values-fragments/ directory (owned by other tasks) is never written. The real
agp-core.yaml and agp-tools.yaml fragments are exercised read-only. The copy carries the real
closed values.schema.json, which the composer validates against.
"""
from __future__ import annotations

import contextlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_p3_values as compose  # noqa: E402

CHART = REPO / "deploy/helm/platform"
NAMES = compose.KNOWN_FRAGMENTS
REAL_OWNED = ("agp-core.yaml", "agp-tools.yaml")


class ComposeP3ValuesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.chart = self.tmp / "platform"
        shutil.copytree(CHART, self.chart, ignore=shutil.ignore_patterns("values-fragments"))
        (self.chart / "values-fragments").mkdir()
        self.base = self.chart / "values.yaml"
        self.base_before = self.base.read_bytes()

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp)

    def fragment(self, name: str) -> str:
        return str(self.chart / "values-fragments" / name)

    def all_fragments(self) -> list[str]:
        args = []
        for name in NAMES:
            args += ["--fragment", self.fragment(name)]
        return args

    def write(self, name: str, text: str) -> None:
        Path(self.fragment(name)).write_text(text, encoding="utf-8")

    def copy_real(self) -> None:
        for name in REAL_OWNED:
            shutil.copy(CHART / "values-fragments" / name, self.fragment(name))

    def run_main(self, *args: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = compose.main(["--base", str(self.base), *args])
        return code, out.getvalue(), err.getvalue()

    def assertBaseUntouched(self) -> None:
        self.assertEqual(self.base.read_bytes(), self.base_before, "values.yaml must never be rewritten")

    # --- the plan command shape -----------------------------------------------------------

    def test_real_fragments_compose_with_absent_siblings_skipped(self) -> None:
        self.copy_real()
        code, out, err = self.run_main(*self.all_fragments(), "--check-key", "agp.core.enabled", "--check-key", "agp.tools.enabled")
        self.assertEqual(code, 0, err)
        self.assertIn("applied: values-fragments/agp-core.yaml (agp.core)", out)
        self.assertIn("applied: values-fragments/agp-tools.yaml (agp.tools)", out)
        for name in ("tool-executor.yaml", "kill.yaml", "sdk.yaml", "deny-fixture.yaml", "agp-graph.yaml"):
            self.assertIn(f"skip-if-absent: values-fragments/{name}", out)
        self.assertIn("check-key agp.core.enabled = false", out)
        self.assertIn("check-key agp.tools.enabled = false", out)
        self.assertBaseUntouched()

    def test_shared_agp_parent_merges_and_output_is_json(self) -> None:
        self.copy_real()
        self.write("kill.yaml", "kill:\n  enabled: false\n  ttlSeconds: 20\n")
        output = self.tmp / "composed.json"
        code, out, err = self.run_main(*self.all_fragments(), "--check-key", "agp.tools.enabled", "--check-key", "kill.enabled", "--output", str(output))
        self.assertEqual(code, 0, err)
        composed = json.loads(output.read_text(encoding="utf-8"))
        # (N2) adds the agp.tools.gateway defaults to agp-tools.yaml;
        # the S3 model path adds agp.tools.gateway.injection; adds agp.tools.gateway.runBinding;
        # adds agp.tools.gateway.runRelay; adds agp.tools.gateway.outputTaint.
        gateway = {"replicas": 2, "riskMapConfigMap": "tool-gw-risk-map", "hitlEnabled": False, "ingressNamespaces": [],
                   "injection": {"enabled": False, "classifyTimeout": "10s", "failMode": "closed"},
                   "runRelay": {"enabled": False, "perMinute": 30, "timeout": "5s"}, "runBinding": {"exceptTenants": []},
                   "outputTaint": {"enforce": "", "exceptTenants": []},
                   "trustedIssuers": {"enabled": False, "egressPorts": [443]}}
        self.assertEqual(composed["agp"], {"core": {"enabled": False}, "tools": {"enabled": False, "gateway": gateway}})
        self.assertEqual(composed["kill"]["ttlSeconds"], 20)
        self.assertIn("validated: composed values satisfy values.schema.json", out)
        self.assertIn("note: agp.core: ", out)
        self.assertIn("note: kill: ", out)
        self.assertEqual(composed["topology"], "staging", "base values must be carried through")
        self.assertFalse(composed["modules"]["governance"]["enabled"])
        self.assertBaseUntouched()

    def test_owned_keys(self) -> None:
        self.assertEqual(compose.OWNED, {
            "agp-core.yaml": "agp.core", "agp-tools.yaml": "agp.tools", "tool-executor.yaml": "toolExecutor",
            "kill.yaml": "kill", "sdk.yaml": "sdkAttach", "deny-fixture.yaml": "agp.controlStarter", "agp-graph.yaml": "agp.graph",
        })

    # --- helm-key reconciliation ----------------------------------------------------------

    def test_pack_enabled_without_governance_module_fails(self) -> None:
        self.write("agp-tools.yaml", "agp:\n  tools:\n    enabled: true\n")
        code, _, err = self.run_main(*self.all_fragments(), "--check-key", "agp.tools.enabled")
        self.assertEqual(code, 1)
        self.assertIn("modules.governance.enabled is not", err)

    def test_pack_enabled_with_governance_module_passes(self) -> None:
        self.base.write_text(self.base.read_text(encoding="utf-8").replace("  governance:\n    enabled: false", "  governance:\n    enabled: true"), encoding="utf-8")
        self.write("agp-core.yaml", "agp:\n  core:\n    enabled: true\n")
        self.write("agp-tools.yaml", "agp:\n  tools:\n    enabled: true\n")
        code, out, err = self.run_main(*self.all_fragments(), "--check-key", "agp.core.enabled", "--check-key", "agp.tools.enabled")
        self.assertEqual(code, 0, err)
        self.assertIn("check-key agp.tools.enabled = true", out)

    # --- named failure cases --------------------------------------------------------------

    def test_absent_check_key_fails(self) -> None:
        code, out, err = self.run_main(*self.all_fragments(), "--check-key", "agp.core.enabled")
        self.assertEqual(code, 1)
        self.assertIn("check-key agp.core.enabled: absent", err)
        self.assertIn("skip-if-absent: values-fragments/agp-core.yaml", out)

    def test_invalid_yaml_fragment_fails(self) -> None:
        self.write("agp-tools.yaml", "agp:\n  tools:\n    enabled: [true\n")
        code, _, err = self.run_main(*self.all_fragments(), "--check-key", "agp.tools.enabled")
        self.assertEqual(code, 1)
        self.assertIn("agp-tools.yaml", err)

    def test_empty_fragment_fails(self) -> None:
        self.write("sdk.yaml", "# nothing\n")
        code, _, err = self.run_main(*self.all_fragments())
        self.assertEqual(code, 1)
        self.assertIn("required key 'sdkAttach'", err)

    def test_fragment_touching_sibling_subtree_fails(self) -> None:
        self.write("agp-core.yaml", "agp:\n  core:\n    enabled: false\n  tools:\n    enabled: true\n")
        code, _, err = self.run_main(*self.all_fragments())
        self.assertEqual(code, 1)
        self.assertIn("may only set 'agp.core', also sets tools at agp", err)

    def test_fragment_touching_other_top_level_keys_fails(self) -> None:
        self.write("agp-tools.yaml", "agp:\n  tools:\n    enabled: false\npostgres:\n  image: evil\n")
        code, _, err = self.run_main(*self.all_fragments())
        self.assertEqual(code, 1)
        self.assertIn("also sets postgres at top level", err)

    def test_owned_value_must_be_mapping(self) -> None:
        self.write("agp-tools.yaml", "agp:\n  tools: true\n")
        code, _, err = self.run_main(*self.all_fragments())
        self.assertEqual(code, 1)
        self.assertIn("must be a mapping", err)

    def test_non_boolean_check_key_fails(self) -> None:
        self.write("agp-tools.yaml", "agp:\n  tools:\n    enabled: \"false\"\n")
        code, _, err = self.run_main(*self.all_fragments(), "--check-key", "agp.tools.enabled")
        self.assertEqual(code, 1)
        self.assertIn("must be a boolean", err)

    def test_unknown_or_foreign_fragment_fails(self) -> None:
        self.write("limits.yaml", "ratelimit:\n  counterStore: valkey\n")
        code, _, err = self.run_main("--fragment", self.fragment("limits.yaml"))
        self.assertEqual(code, 1)
        self.assertIn("not a P3 fragment", err)
        outside = self.tmp / "agp-tools.yaml"
        outside.write_text("agp:\n  tools:\n    enabled: true\n", encoding="utf-8")
        code, _, err = self.run_main("--fragment", str(outside))
        self.assertEqual(code, 1)
        self.assertIn("must live in", err)

    def test_duplicate_fragment_fails(self) -> None:
        code, _, err = self.run_main("--fragment", self.fragment("kill.yaml"), "--fragment", self.fragment("kill.yaml"))
        self.assertEqual(code, 1)
        self.assertIn("listed twice", err)

    def test_template_must_load_every_fragment(self) -> None:
        template = self.chart / compose.TEMPLATE
        template.write_text(template.read_text(encoding="utf-8").replace('"values-fragments/deny-fixture.yaml"', '"values-fragments/other.yaml"'), encoding="utf-8")
        code, _, err = self.run_main(*self.all_fragments())
        self.assertEqual(code, 1)
        self.assertIn("does not load values-fragments/deny-fixture.yaml", err)

    def test_output_cannot_overwrite_base(self) -> None:
        code, _, err = self.run_main("--output", str(self.base))
        self.assertEqual(code, 2)
        self.assertIn("must not overwrite", err)
        self.assertBaseUntouched()

    def test_bad_check_key_syntax(self) -> None:
        code, _, _ = self.run_main("--check-key", "agp..enabled")
        self.assertEqual(code, 2)

    # --- schema validation ------------------------------------------------

    def test_composed_values_are_schema_checked(self) -> None:
        output = self.tmp / "composed.json"
        cases = {
            "unknown nested key": ("agp-tools.yaml", "agp:\n  tools:\n    enabled: false\n    gateway:\n      bogus: 1\n",
                                   "agp.tools.gateway.bogus: additional property not allowed"),
            "unknown key in kill": ("kill.yaml", "kill:\n  enabled: false\n  snapshotTTL: 30s\n",
                                    "kill.snapshotTTL: additional property not allowed"),
            "wrong type": ("tool-executor.yaml", "toolExecutor:\n  enabled: false\n  timeoutSeconds: ten\n",
                           "toolExecutor.timeoutSeconds: expected integer, got string"),
            "out of range": ("kill.yaml", "kill:\n  enabled: false\n  ttlSeconds: 31\n",
                             "kill.ttlSeconds: 31 is above maximum 30"),
            "out of set": ("tool-executor.yaml", "toolExecutor:\n  enabled: false\n  credentialMint:\n    mode: real\n",
                           'toolExecutor.credentialMint.mode: must be "stub"'),
        }
        for name, (fragment, text, expected) in cases.items():
            with self.subTest(case=name):
                for other in NAMES:
                    Path(self.fragment(other)).unlink(missing_ok=True)
                self.write(fragment, text)
                code, _, err = self.run_main(*self.all_fragments(), "--output", str(output))
                self.assertEqual(code, 1)
                self.assertIn("values.schema.json rejects the composed values", err)
                self.assertIn(expected, err)
                self.assertFalse(output.exists(), "--output must not be written when validation fails")
                self.assertBaseUntouched()

    def test_repository_fragments_compose_and_validate(self) -> None:
        """All six P3 fragments on main compose and validate (: the OWNED keys for sdk.yaml and
        deny-fixture.yaml match what the fragments set: sdkAttach and agp.controlStarter)."""
        output = self.tmp / "composed.json"
        args = []
        for name in compose.KNOWN_FRAGMENTS:
            args += ["--fragment", str(CHART / "values-fragments" / name)]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = compose.main(["--base", str(CHART / "values.yaml"), *args, "--check-key", "kill.enabled", "--output", str(output)])
        self.assertEqual(code, 0, err.getvalue())
        self.assertIn("validated: composed values satisfy values.schema.json", out.getvalue())

    # --- the real chart -------------------------------------------------------------------

    def test_real_chart_contract(self) -> None:
        compose.template_contract(CHART)
        for name in REAL_OWNED:
            data = compose.parse_yaml((CHART / "values-fragments" / name).read_text(encoding="utf-8"), name)
            compose.owned_subtree(name, data)
        values = compose.parse_yaml((CHART / "values.yaml").read_text(encoding="utf-8"), "values.yaml")
        self.assertNotIn("agp", values, "values.schema.json is closed; agp.* must stay in fragments")
        self.assertFalse(values["modules"]["governance"]["enabled"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
