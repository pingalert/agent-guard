import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_redaction  # noqa: E402


class FindSecretsTests(unittest.TestCase):
    def test_clean_line_has_no_findings(self):
        self.assertEqual(
            check_redaction.find_secrets(
                'INFO auth header received authorization=[REDACTED]'
            ),
            [],
        )

    def test_bearer_jwt_detected(self):
        line = (
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0."
            "FAKESIGNATURE1234567890"
        )
        findings = check_redaction.find_secrets(line)
        categories = {f["category"] for f in findings}
        self.assertIn("bearer_token", categories)
        self.assertIn("jwt", categories)

    def test_openai_style_key_detected(self):
        findings = check_redaction.find_secrets("api_key=sk-FAKEEXAMPLE1234567890AB")
        self.assertTrue(any(f["category"] == "openai_style_api_key" for f in findings))

    def test_github_token_detected(self):
        findings = check_redaction.find_secrets("token=ghp_FAKEEXAMPLE1234567890abcdEF")
        self.assertTrue(any(f["category"] == "github_token" for f in findings))

    def test_private_key_block_detected(self):
        findings = check_redaction.find_secrets("-----BEGIN RSA PRIVATE KEY-----")
        self.assertTrue(any(f["category"] == "private_key_block" for f in findings))

    def test_aws_secret_detected(self):
        findings = check_redaction.find_secrets(
            "AWS_SECRET_ACCESS_KEY=FAKEwJalrXUtnFEMIFAKEKEYEXAMPLEAB"
        )
        self.assertTrue(any(f["category"] == "aws_secret" for f in findings))

    def test_credential_url_detected(self):
        findings = check_redaction.find_secrets(
            "target=https://svc:hunter2FAKEEXAMPLE@example.com/callback"
        )
        self.assertTrue(any(f["category"] == "credential_url" for f in findings))

    def test_redacted_placeholder_not_flagged(self):
        for line in (
            'api_key=[REDACTED]',
            'password="[REDACTED]"',
            'token=***',
            'secret=REDACTED',
        ):
            with self.subTest(line=line):
                self.assertEqual(check_redaction.find_secrets(line), [])


class LoadLinesFailClosedTests(unittest.TestCase):
    def test_missing_file_raises(self):
        with self.assertRaises(ValueError):
            check_redaction._load_lines(Path("/nonexistent/does-not-exist.json"))

    def test_malformed_json_raises(self):
        import tempfile

        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            fh.write("{not valid json")
            path = Path(fh.name)
        try:
            with self.assertRaises(ValueError):
                check_redaction._load_lines(path)
        finally:
            path.unlink()

    def test_non_list_shape_raises(self):
        import tempfile

        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump({"not": "a list"}, fh)
            path = Path(fh.name)
        try:
            with self.assertRaises(ValueError):
                check_redaction._load_lines(path)
        finally:
            path.unlink()

    def test_non_string_items_raise(self):
        import tempfile

        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump([1, 2, 3], fh)
            path = Path(fh.name)
        try:
            with self.assertRaises(ValueError):
                check_redaction._load_lines(path)
        finally:
            path.unlink()

    def test_empty_list_raises(self):
        import tempfile

        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump([], fh)
            path = Path(fh.name)
        try:
            with self.assertRaises(ValueError):
                check_redaction._load_lines(path)
        finally:
            path.unlink()


class MainIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(__file__).resolve().parents[2]
        self.clean = self.root / "scripts/sec/testdata/clean-log.json"
        self.dirty = self.root / "scripts/sec/testdata/token-in-log.json"

    def test_real_fixtures_pass_and_report_written(self):
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            report_path = Path(d) / "results.json"
            code = check_redaction.main(
                [
                    "--clean",
                    str(self.clean),
                    "--dirty",
                    str(self.dirty),
                    "--report",
                    str(report_path),
                ]
            )
            self.assertEqual(code, 0)
            report = json.loads(report_path.read_text())
            self.assertEqual(report["status"], "pass")
            self.assertEqual(report["findings"]["clean"], [])
            self.assertTrue(report["findings"]["dirty"])
            self.assertIn("blocked_by", report)
            self.assertIn("appsec_scanners", report)
            self.assertEqual(report["hosted_ci"], "not_run")

    def test_swapped_fixtures_fail(self):
        """If the clean fixture were dirty (or vice versa) this must fail —
        proves the checker cannot be satisfied by a fixture that lies."""
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            report_path = Path(d) / "results.json"
            code = check_redaction.main(
                [
                    "--clean",
                    str(self.dirty),
                    "--dirty",
                    str(self.clean),
                    "--report",
                    str(report_path),
                ]
            )
            self.assertEqual(code, 1)
            report = json.loads(report_path.read_text())
            self.assertEqual(report["status"], "fail")

    def test_missing_fixture_fails_closed(self):
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            report_path = Path(d) / "results.json"
            code = check_redaction.main(
                [
                    "--clean",
                    str(self.root / "scripts/sec/testdata/does-not-exist.json"),
                    "--dirty",
                    str(self.dirty),
                    "--report",
                    str(report_path),
                ]
            )
            self.assertEqual(code, 1)
            report = json.loads(report_path.read_text())
            self.assertEqual(report["status"], "fail")
            self.assertIn("error", report["findings"]["clean"])


class ReportLimitationsTests(unittest.TestCase):
    """the report states the pinned-scanner reality, not the pre-R70(b) unpinned state."""

    def test_limitations_and_toolchain_name_every_pinned_scanner(self):
        import tempfile
        from unittest import mock

        root = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as d, mock.patch.object(
                check_redaction, "assess_toolchain", return_value={"scanners": [], "blocked_by": []}):
            report_path = Path(d) / "results.json"
            code = check_redaction.main(["--clean", str(root / "scripts/sec/testdata/clean-log.json"),
                                         "--dirty", str(root / "scripts/sec/testdata/token-in-log.json"),
                                         "--report", str(report_path)])
            self.assertEqual(code, 0)
            report = json.loads(report_path.read_text())
        text = " ".join(report["limitations"]).lower()
        for stale in ("no pin", "unpinned", "adding a pin is a program change"):
            self.assertNotIn(stale, text)
        for tool, spec in check_redaction.run_appsec.PINNED_TOOLS.items():
            self.assertIn(f"{tool} {spec['pin']}", " ".join(report["limitations"]))
            self.assertEqual(spec["pin"], report["toolchain"][f"{tool}_pin"])


if __name__ == "__main__":
    unittest.main()
