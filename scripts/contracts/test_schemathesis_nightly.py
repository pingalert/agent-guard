#!/usr/bin/env python3
"""Unit tests for scripts/contracts/schemathesis_nightly.py."""
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import schemathesis_nightly as m  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REAL_OPENAPI = os.path.join(ROOT, "api", "openapi", "platform-v1.yaml")
FIXTURE = os.path.join(os.path.dirname(__file__), "testdata", "staging-recorded.json")
NIGHTLY_SCRIPT = os.path.join(os.path.dirname(__file__), "schemathesis_nightly.py")


class RecordedFixtureReplays(unittest.TestCase):
    def test_recorded_fixture_matches_real_openapi(self):
        fixture = m.load_json(FIXTURE)
        openapi_doc = m.load_openapi(REAL_OPENAPI)

        result = m.replay(fixture, openapi_doc)

        self.assertTrue(result.ok, msg=result.failures)
        self.assertGreaterEqual(result.total, 8)

    def test_fixture_declares_recorded_local_not_staging(self):
        fixture = m.load_json(FIXTURE)
        self.assertEqual(fixture.get("fixture_kind"), "recorded/local")
        provenance = fixture.get("provenance", "")
        self.assertIn("No staging environment exists", provenance)

    def test_cli_exits_zero_and_writes_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            report_path = os.path.join(tmp, "schemathesis.json")
            completed = subprocess.run(
                [
                    sys.executable,
                    NIGHTLY_SCRIPT,
                    "--openapi",
                    REAL_OPENAPI,
                    "--fixture",
                    FIXTURE,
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
            self.assertFalse(report["paid_model_api_called"])
            self.assertEqual(report["network_calls_made"], 0)


class MalformedRecordedBodyFails(unittest.TestCase):
    def test_missing_required_field_in_recorded_body_fails(self):
        fixture = copy.deepcopy(m.load_json(FIXTURE))
        for entry in fixture["entries"]:
            if entry["path"] == "/v1/agents" and entry["status"] == 400:
                del entry["body"]["request_id"]
        openapi_doc = m.load_openapi(REAL_OPENAPI)

        result = m.replay(fixture, openapi_doc)

        self.assertFalse(result.ok)
        self.assertTrue(any("request_id" in str(f["errors"]) for f in result.failures))

    def test_wrong_enum_value_in_recorded_body_fails(self):
        fixture = copy.deepcopy(m.load_json(FIXTURE))
        for entry in fixture["entries"]:
            if entry["path"] == "/v1/agents" and entry["status"] == 400:
                entry["body"]["code"] = "ERROR_CODE_V1_NOT_A_REAL_CODE"
        openapi_doc = m.load_openapi(REAL_OPENAPI)

        result = m.replay(fixture, openapi_doc)

        self.assertFalse(result.ok)

    def test_unknown_path_in_fixture_fails(self):
        fixture = copy.deepcopy(m.load_json(FIXTURE))
        fixture["entries"] = [
            {"path": "/v1/does-not-exist", "method": "get", "status": 200, "body": {}}
        ]
        openapi_doc = m.load_openapi(REAL_OPENAPI)

        result = m.replay(fixture, openapi_doc)

        self.assertFalse(result.ok)
        self.assertIn("not found", result.failures[0]["errors"][0])


class PaidModelAPIRefused(unittest.TestCase):
    def test_fixture_declaring_paid_model_api_call_fails_dod(self):
        fixture = copy.deepcopy(m.load_json(FIXTURE))
        fixture["paid_model_api_called"] = True
        openapi_doc = m.load_openapi(REAL_OPENAPI)

        with self.assertRaises(m.FixtureFormatError):
            m.replay(fixture, openapi_doc)

    def test_fixture_declaring_live_network_call_fails_dod(self):
        fixture = copy.deepcopy(m.load_json(FIXTURE))
        fixture["live_network_call"] = True
        openapi_doc = m.load_openapi(REAL_OPENAPI)

        with self.assertRaises(m.FixtureFormatError):
            m.replay(fixture, openapi_doc)

    def test_fixture_not_labeled_recorded_local_fails(self):
        fixture = copy.deepcopy(m.load_json(FIXTURE))
        fixture["fixture_kind"] = "staging-live"
        openapi_doc = m.load_openapi(REAL_OPENAPI)

        with self.assertRaises(m.FixtureFormatError):
            m.replay(fixture, openapi_doc)


class SchemaValidatorUnitChecks(unittest.TestCase):
    def test_ref_resolution(self):
        doc = {"components": {"schemas": {"A": {"type": "string"}}}}
        self.assertEqual(m.validate("x", {"$ref": "#/components/schemas/A"}, doc), [])
        self.assertNotEqual(m.validate(1, {"$ref": "#/components/schemas/A"}, doc), [])

    def test_additional_properties_false_rejects_unknown_key(self):
        schema = {"type": "object", "additionalProperties": False, "properties": {"a": {"type": "string"}}}
        self.assertEqual(m.validate({"a": "x"}, schema, {}), [])
        self.assertNotEqual(m.validate({"a": "x", "b": 1}, schema, {}), [])

    def test_nullable_type_array(self):
        schema = {"type": ["string", "null"]}
        self.assertEqual(m.validate(None, schema, {}), [])
        self.assertEqual(m.validate("x", schema, {}), [])
        self.assertNotEqual(m.validate(1, schema, {}), [])


if __name__ == "__main__":
    unittest.main()
