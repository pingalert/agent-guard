#!/usr/bin/env python3
"""Unit tests for scripts/contracts/lint_error_catalog.py.

Covers the spec's named failure modes: unfrozen catalog, renamed ErrorV1
code, missing required field, and OpenAPI breaking rename without a version
bump — each must be detected and reported non-ok, never silently passed.
"""
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import lint_error_catalog as m  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REAL_OPENAPI = os.path.join(ROOT, "api", "openapi", "platform-v1.yaml")
REAL_RULES = os.path.join(ROOT, "ci", "contracts", "spectral-rules.yaml")
VALID_CATALOG = os.path.join(os.path.dirname(__file__), "testdata", "error-catalog-valid.json")
UNFROZEN_CATALOG = os.path.join(os.path.dirname(__file__), "testdata", "error-catalog-unfrozen.json")
BREAKING_RENAME_OPENAPI = os.path.join(os.path.dirname(__file__), "testdata", "openapi-breaking-rename.json")
LINT_SCRIPT = os.path.join(os.path.dirname(__file__), "lint_error_catalog.py")


class ValidCatalogPasses(unittest.TestCase):
    def test_valid_catalog_matches_real_openapi_and_freeze_pin(self):
        catalog = m.load_json(VALID_CATALOG)
        openapi_doc = m.load_openapi(REAL_OPENAPI)
        rules = m.load_yaml(REAL_RULES)

        result = m.run_lint(catalog, openapi_doc, rules)

        self.assertTrue(result.ok, msg="; ".join(result.findings))
        self.assertEqual(result.catalog_version, "1.0.0")
        for check in (
            "catalog-shape",
            "error-v1-schema-present",
            "error-v1-codes-match-proto",
            "error-v1-required-fields-present",
            "error-v1-http-status-drift",
            "error-catalog-frozen",
        ):
            self.assertEqual(result.checks.get(check), "pass", msg=f"{check} did not pass")

    def test_cli_exits_zero_and_writes_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            report_path = os.path.join(tmp, "results.json")
            completed = subprocess.run(
                [
                    sys.executable,
                    LINT_SCRIPT,
                    "--catalog",
                    VALID_CATALOG,
                    "--openapi",
                    REAL_OPENAPI,
                    "--rules",
                    REAL_RULES,
                    "--report",
                    report_path,
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(completed.returncode, 0, msg=completed.stderr)
            with open(report_path) as handle:
                report = json.load(handle)
            self.assertEqual(report["result"], "pass")
            self.assertEqual(report["catalog_version"], "1.0.0")


class UnfrozenCatalogFails(unittest.TestCase):
    def test_unfrozen_catalog_fails_without_version_bump(self):
        catalog = m.load_json(UNFROZEN_CATALOG)
        openapi_doc = m.load_openapi(REAL_OPENAPI)
        rules = m.load_yaml(REAL_RULES)

        result = m.run_lint(catalog, openapi_doc, rules)

        self.assertFalse(result.ok)
        self.assertEqual(result.checks.get("error-catalog-frozen"), "fail")
        self.assertTrue(
            any("unfrozen error catalog" in finding for finding in result.findings),
            msg=result.findings,
        )

    def test_cli_exits_nonzero_for_unfrozen_catalog(self):
        completed = subprocess.run(
            [
                sys.executable,
                LINT_SCRIPT,
                "--catalog",
                UNFROZEN_CATALOG,
                "--openapi",
                REAL_OPENAPI,
                "--rules",
                REAL_RULES,
            ],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("FAIL", completed.stderr)


class RenamedCodeDetected(unittest.TestCase):
    def test_renamed_error_code_detected(self):
        catalog = m.load_json(VALID_CATALOG)
        breaking_doc = m.load_openapi(BREAKING_RENAME_OPENAPI)
        rules = m.load_yaml(REAL_RULES)

        result = m.run_lint(catalog, breaking_doc, rules)

        self.assertFalse(result.ok)
        self.assertEqual(result.checks.get("error-v1-codes-match-proto"), "fail")
        self.assertTrue(
            any("ERROR_CODE_V1_PRECONDITION_FAILED" in finding for finding in result.findings),
            msg=result.findings,
        )
        self.assertTrue(
            any("ERROR_CODE_V1_FAILED_PRECONDITION" in finding for finding in result.findings),
            msg=result.findings,
        )


class MissingRequiredFieldDetected(unittest.TestCase):
    def test_missing_required_field_detected(self):
        catalog = m.load_json(VALID_CATALOG)
        breaking_doc = m.load_openapi(BREAKING_RENAME_OPENAPI)
        rules = m.load_yaml(REAL_RULES)

        result = m.run_lint(catalog, breaking_doc, rules)

        self.assertFalse(result.ok)
        self.assertEqual(result.checks.get("error-v1-required-fields-present"), "fail")
        self.assertTrue(
            any("request_id" in finding for finding in result.findings),
            msg=result.findings,
        )

    def test_catalog_entry_missing_field_detected(self):
        catalog = copy.deepcopy(m.load_json(VALID_CATALOG))
        catalog["errors"][0]["fields"] = ["code", "message"]  # drop request_id
        openapi_doc = m.load_openapi(REAL_OPENAPI)
        rules = m.load_yaml(REAL_RULES)

        result = m.run_lint(catalog, openapi_doc, rules)

        self.assertFalse(result.ok)
        self.assertEqual(result.checks.get("error-v1-required-fields-present"), "fail")


class HTTPStatusDriftDetected(unittest.TestCase):
    def test_http_status_drift_detected(self):
        catalog = copy.deepcopy(m.load_json(VALID_CATALOG))
        for entry in catalog["errors"]:
            if entry["code"] == "ERROR_CODE_V1_NOT_FOUND":
                entry["http_status"] = 400  # drift from the documented 404
        openapi_doc = m.load_openapi(REAL_OPENAPI)
        rules = m.load_yaml(REAL_RULES)

        result = m.run_lint(catalog, openapi_doc, rules)

        self.assertFalse(result.ok)
        self.assertEqual(result.checks.get("error-v1-http-status-drift"), "fail")
        self.assertTrue(
            any("ERROR_CODE_V1_NOT_FOUND" in finding for finding in result.findings),
            msg=result.findings,
        )


class AddedOrRemovedCodeDetected(unittest.TestCase):
    def test_added_code_not_in_openapi_fails(self):
        catalog = copy.deepcopy(m.load_json(VALID_CATALOG))
        catalog["errors"].append(
            {
                "code": "ERROR_CODE_V1_DEADLINE_EXCEEDED",
                "http_status": 504,
                "retryable": True,
                "fields": ["code", "message", "request_id"],
            }
        )
        openapi_doc = m.load_openapi(REAL_OPENAPI)
        rules = m.load_yaml(REAL_RULES)

        result = m.run_lint(catalog, openapi_doc, rules)

        self.assertFalse(result.ok)
        self.assertEqual(result.checks.get("error-v1-codes-match-proto"), "fail")

    def test_removed_code_fails(self):
        catalog = copy.deepcopy(m.load_json(VALID_CATALOG))
        catalog["errors"] = [e for e in catalog["errors"] if e["code"] != "ERROR_CODE_V1_UNAVAILABLE"]
        openapi_doc = m.load_openapi(REAL_OPENAPI)
        rules = m.load_yaml(REAL_RULES)

        result = m.run_lint(catalog, openapi_doc, rules)

        self.assertFalse(result.ok)
        self.assertEqual(result.checks.get("error-v1-codes-match-proto"), "fail")


class CatalogShapeValidation(unittest.TestCase):
    def test_malformed_catalog_root_rejected(self):
        problems = m.validate_catalog_shape([])
        self.assertTrue(problems)

    def test_missing_keys_rejected(self):
        problems = m.validate_catalog_shape({"version": "1.0.0"})
        self.assertTrue(any("errors" in p for p in problems))

    def test_entry_missing_keys_rejected(self):
        problems = m.validate_catalog_shape(
            {"version": "1.0.0", "errors": [{"code": "X"}]}
        )
        self.assertTrue(any("http_status" in p for p in problems))


class CanonicalHashStability(unittest.TestCase):
    def test_hash_is_order_independent(self):
        errors = m.load_json(VALID_CATALOG)["errors"]
        reversed_errors = list(reversed(errors))
        self.assertEqual(m.canonical_hash(errors), m.canonical_hash(reversed_errors))

    def test_hash_changes_on_content_change(self):
        errors = copy.deepcopy(m.load_json(VALID_CATALOG)["errors"])
        base_hash = m.canonical_hash(errors)
        errors[0]["retryable"] = not errors[0]["retryable"]
        self.assertNotEqual(base_hash, m.canonical_hash(errors))


if __name__ == "__main__":
    unittest.main()
