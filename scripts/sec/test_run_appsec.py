import importlib.util
import json
import re
import shutil
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import run_appsec  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
SCANNERS = ("trivy", "pnpm", "gosec", "govulncheck", "gitleaks")


def contract_versions():
    """The [versions] table of deploy/toolchain.toml, keyed by component name."""
    return tomllib.loads((ROOT / "deploy/toolchain.toml").read_text(encoding="utf-8"))["versions"]


def fake_run(outcomes):
    """subprocess.run stand-in: outcomes maps argv[0] to (returncode, stdout, stderr, report_text).

    report_text, when not None, is written to the path following -out / --report-path, as the
    real scanners do."""
    calls = []

    def run(cmd, **kwargs):
        calls.append(list(cmd))
        code, out, err, report = outcomes[cmd[0]]
        if isinstance(code, BaseException):
            raise code
        for flag in ("-out", "--report-path"):
            if flag in cmd and report is not None:
                Path(cmd[cmd.index(flag) + 1]).write_text(report, encoding="utf-8")
        return subprocess.CompletedProcess(cmd, code, out, err)

    return run, calls


CLEAN = {
    "trivy": (0, "", "", None),
    "pnpm": (0, "", "", None),
    "gosec": (0, "", "", json.dumps({"Issues": [], "Golang errors": {}, "Stats": {"found": 0}})),
    "govulncheck": (0, "No vulnerabilities found.\n", "", None),
    "gitleaks": (0, "", "", "[]"),
}


def all_ready():
    return mock.patch.multiple(
        "run_appsec",
        check_tool=lambda name: {"tool": name, "status": "ready", "reason": "pinned", "version": run_appsec.PINNED_TOOLS[name]["pin"]},
    )


class PinsMatchVersionContractTests(unittest.TestCase):
    def test_every_scanner_is_pinned(self):
        self.assertEqual(set(run_appsec.PINNED_TOOLS), set(SCANNERS))
        self.assertFalse(hasattr(run_appsec, "UNPINNED_TOOLS") and run_appsec.UNPINNED_TOOLS)

    def test_pins_equal_the_toolchain_pin_file(self):
        versions = contract_versions()
        expected = {"trivy": versions["Trivy"], "pnpm": versions["pnpm"], "gosec": versions["gosec"],
                    "govulncheck": versions["govulncheck"], "gitleaks": versions["gitleaks"]}
        self.assertEqual({k: v["pin"] for k, v in run_appsec.PINNED_TOOLS.items()}, expected)
        self.assertEqual(expected["gosec"], "2.29.0")
        self.assertEqual(expected["gitleaks"], "8.30.1")
        self.assertEqual(expected["govulncheck"], "1.8.0")

    def test_policy_yaml_repeats_contract_pins_and_has_no_unpinned_list(self):
        text = (ROOT / "ci/sec/policy.yaml").read_text(encoding="utf-8")
        for name, spec in run_appsec.PINNED_TOOLS.items():
            self.assertEqual(re.findall(rf'(?m)^{name}: "([^"]+)"$', text), [spec["pin"]], name)
        self.assertNotIn("unpinned_tools", text)
        self.assertRegex(text, r"(?m)^fail_on_scanner_error: true$")
        self.assertRegex(text, r"(?m)^allow_bypass: false$")

    def test_policy_yaml_records_the_r92b_gosec_floor(self):
        text = (ROOT / "ci/sec/policy.yaml").read_text(encoding="utf-8")
        self.assertRegex(text, r"(?m)^gosec_fail_on: unlisted_high_or_medium$")
        self.assertRegex(text, r"(?m)^gosec_report_only: \[LOW\]$")
        self.assertRegex(text, r"(?m)^gosec_triage: ci/sec/gosec-triage\.md$")
        self.assertEqual(run_appsec.GOSEC_TRIAGE, ROOT / "ci/sec/gosec-triage.md")
        self.assertEqual(run_appsec.GOSEC_FLOOR, ("HIGH", "MEDIUM"))
        self.assertEqual(run_appsec.GOSEC_REPORT_ONLY, ("LOW",))


class VersionParsingTests(unittest.TestCase):
    REAL = {
        "gosec": ("Version: 2.29.0\nGit tag: v2.29.0\nBuild date: 2026-08-26T08:27:32Z\n", "2.29.0"),
        "govulncheck": ("Go: go1.27.1\nScanner: govulncheck@v1.8.0\nDB: https://vuln.go.dev\n", "1.8.0"),
        "gitleaks": ("8.30.1\n", "8.30.1"),
    }
    NEAR_MISS = {
        "gosec": "Version: 2.29.01\n",
        "govulncheck": "Scanner: govulncheck@v1.8.01\n",
        "gitleaks": "v8.30.1-dirty\n",
    }

    def _version(self, name, output):
        with mock.patch("run_appsec.subprocess.run", return_value=subprocess.CompletedProcess([], 0, output, "")):
            return run_appsec._installed_version(name)

    def test_real_version_output_parses_to_pin(self):
        for name, (output, version) in self.REAL.items():
            with self.subTest(tool=name):
                self.assertEqual(self._version(name, output), version)

    def test_near_miss_version_never_equals_pin(self):
        for name, output in self.NEAR_MISS.items():
            with self.subTest(tool=name):
                self.assertNotEqual(self._version(name, output), run_appsec.PINNED_TOOLS[name]["pin"])

    def test_scanner_version_mismatch_is_blocked(self):
        for name in ("gosec", "govulncheck", "gitleaks"):
            with self.subTest(tool=name), \
                 mock.patch("run_appsec.shutil.which", return_value="/bin/" + name), \
                 mock.patch("run_appsec._installed_version", return_value="0.0.1"):
                result = run_appsec.check_tool(name)
            self.assertEqual(result["status"], "blocked")
            self.assertIn(run_appsec.PINNED_TOOLS[name]["pin"], result["reason"])

    def test_scanner_missing_is_blocked_not_skipped(self):
        for name in ("gosec", "govulncheck", "gitleaks"):
            with self.subTest(tool=name), mock.patch("run_appsec.shutil.which", return_value=None):
                result = run_appsec.check_tool(name)
            self.assertEqual(result["status"], "blocked")
            self.assertIn("not installed locally", result["reason"])


class PinnedToolReadinessTests(unittest.TestCase):
    def test_trivy_and_pnpm_are_pinned(self):
        self.assertEqual(run_appsec.PINNED_TOOLS["trivy"]["pin"], "0.74.0")
        self.assertEqual(run_appsec.PINNED_TOOLS["pnpm"]["pin"], "12.29.0")

    def test_missing_binary_is_blocked_not_skipped(self):
        with mock.patch("run_appsec.shutil.which", return_value=None):
            result = run_appsec.check_tool("trivy")
        self.assertEqual(result["status"], "blocked")
        self.assertIn("not installed locally", result["reason"])
        self.assertIn("0.74.0", result["reason"])

    def test_version_mismatch_is_blocked_never_run(self):
        with mock.patch("run_appsec.shutil.which", return_value="/usr/local/bin/trivy"), \
             mock.patch("run_appsec._installed_version", return_value="0.60.0"):
            result = run_appsec.check_tool("trivy")
        self.assertEqual(result["status"], "blocked")
        self.assertIn("0.60.0", result["reason"])
        self.assertIn("0.74.0", result["reason"])

    def test_matching_pin_is_ready(self):
        with mock.patch("run_appsec.shutil.which", return_value="/usr/local/bin/trivy"), \
             mock.patch("run_appsec._installed_version", return_value="0.74.0"):
            result = run_appsec.check_tool("trivy")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["version"], "0.74.0")

    def test_version_cmd_failure_is_blocked(self):
        with mock.patch("run_appsec.shutil.which", return_value="/usr/local/bin/trivy"), \
             mock.patch("run_appsec._installed_version", return_value=None):
            result = run_appsec.check_tool("trivy")
        self.assertEqual(result["status"], "blocked")


class RealScannerResultsFailClosedTests(unittest.TestCase):
    def assess(self, outcomes):
        run, calls = fake_run(outcomes)
        with all_ready(), mock.patch("run_appsec.subprocess.run", side_effect=run):
            summary = run_appsec.assess_toolchain()
        return summary, calls

    def test_clean_results_pass_and_every_scanner_actually_runs(self):
        summary, calls = self.assess(CLEAN)
        self.assertEqual(summary["blocked_by"], [])
        expected = {("pnpm-audit" if n == "pnpm" else n): "pass" for n in SCANNERS}
        self.assertEqual({s["tool"]: s["status"] for s in summary["scanners"]}, expected)
        self.assertEqual(sorted(c[0] for c in calls), sorted(SCANNERS + ("pnpm",)))

    def test_pnpm_audit_covers_the_root_and_the_console(self):
        _, calls = self.assess(CLEAN)
        self.assertEqual([c for c in calls if c[0] == "pnpm"], [["pnpm", "audit", "--audit-level", "critical"],
                                                                ["pnpm", "audit", "--audit-level", "critical", "--dir",
                                                                 "console"]])

    def test_a_console_critical_finding_fails_the_pnpm_audit(self):
        run, _ = fake_run(CLEAN)

        def console_fails(cmd, **kwargs):
            if cmd[0] == "pnpm" and "console" in cmd:
                return subprocess.CompletedProcess(cmd, 1, "1 critical", "")
            return run(cmd, **kwargs)

        with all_ready(), mock.patch("run_appsec.subprocess.run", side_effect=console_fails):
            summary = run_appsec.assess_toolchain()
        entry = next(s for s in summary["scanners"] if s["tool"] == "pnpm-audit")
        self.assertEqual((entry["status"], entry["exit_status"]), ("fail", 1))
        self.assertIn("--dir console", entry["result"])
        self.assertTrue(any(r.startswith("pnpm") for r in summary["blocked_by"]))

    def test_scanner_commands_cover_the_whole_repository(self):
        _, calls = self.assess(CLEAN)
        by_tool = {c[0]: c for c in calls}
        self.assertEqual(by_tool["gosec"][-1], "./...")
        self.assertIn("-fmt", by_tool["gosec"])
        self.assertEqual(by_tool["govulncheck"][-1], "./...")
        self.assertNotIn("json", by_tool["govulncheck"])  # -format json always exits 0
        self.assertEqual(by_tool["gitleaks"][1], "git")  # full history, not just the work tree
        self.assertIn("--redact", by_tool["gitleaks"])
        # gitleaks defaults to `git log --all`, which would judge other branches' commits;
        # the gate covers exactly the checked-out commit and its ancestors.
        self.assertIn("--log-opts=HEAD", by_tool["gitleaks"])
        self.assertEqual(by_tool["gitleaks"][by_tool["gitleaks"].index("--exit-code") + 1], "1")

    def test_each_scanner_finding_fails_closed(self):
        findings = {
            "gosec": (1, "", "", json.dumps({"Issues": [{"severity": "HIGH", "rule_id": "G703"}], "Golang errors": {}, "Stats": {"found": 1}})),
            "govulncheck": (3, "Vulnerability #1: GO-2026-6444\n", "", None),
            "gitleaks": (1, "", "leaks found: 1", json.dumps([{"RuleID": "generic-api-key", "File": "x"}])),
        }
        for name, outcome in findings.items():
            with self.subTest(tool=name):
                summary, _ = self.assess({**CLEAN, name: outcome})
                entry = next(s for s in summary["scanners"] if s["tool"] == name)
                self.assertEqual(entry["status"], "fail")
                self.assertTrue(any(r.startswith(name + ":") for r in summary["blocked_by"]))

    def test_finding_counts_are_recorded(self):
        summary, _ = self.assess({
            **CLEAN,
            "gosec": (0, "", "", json.dumps({"Issues": [gosec_issue("HIGH", "G703", "nowhere.go", "1"), gosec_issue("LOW", "G104", "nowhere.go", "2")], "Golang errors": {"f.go": [{}]}, "Stats": {}})),
            "gitleaks": (1, "", "", json.dumps([{}, {}, {}])),
        })
        by_tool = {s["tool"]: s for s in summary["scanners"]}
        self.assertEqual(by_tool["gosec"]["findings"], {"HIGH": 1, "LOW": 1})
        self.assertEqual(by_tool["gosec"]["load_errors"], 1)
        self.assertEqual(by_tool["gitleaks"]["findings"], {"total": 3})

    def test_scanner_errors_and_unparseable_reports_fail_closed(self):
        cases = {
            "gosec exit 0 without report": ("gosec", (0, "", "", None)),
            "gosec exit 0 malformed report": ("gosec", (0, "", "", "{not json")),
            "gosec unlisted medium": ("gosec", (0, "", "", json.dumps({"Issues": [{"severity": "MEDIUM", "rule_id": "G304", "file": str(ROOT / "nowhere.go"), "line": "1"}]}))),
            "govulncheck tool error": ("govulncheck", (1, "", "go: cannot load packages", None)),
            "gitleaks exit 0 malformed report": ("gitleaks", (0, "", "", "nope")),
            "gitleaks exit 0 but leaks listed": ("gitleaks", (0, "", "", json.dumps([{}]))),
            "gosec timeout": ("gosec", (subprocess.TimeoutExpired(["gosec"], 1), "", "", None)),
            "gitleaks cannot start": ("gitleaks", (OSError("exec format error"), "", "", None)),
        }
        for label, (name, outcome) in cases.items():
            with self.subTest(case=label):
                summary, _ = self.assess({**CLEAN, name: outcome})
                entry = next(s for s in summary["scanners"] if s["tool"] == name)
                self.assertEqual(entry["status"], "fail")
                self.assertTrue(any(r.startswith(name + ":") for r in summary["blocked_by"]))

    def test_main_exit_status_follows_real_results(self):
        for outcomes, expected in ((CLEAN, 0), ({**CLEAN, "govulncheck": (3, "", "", None)}, 1)):
            run, _ = fake_run(outcomes)
            with self.subTest(expected=expected), all_ready(), mock.patch("run_appsec.subprocess.run", side_effect=run):
                self.assertEqual(run_appsec.main([]), expected)


def _vuln_block(n, vid, module="github.com/docker/docker", found="github.com/docker/docker@v28.5.2+incompatible"):
    return (
        f"Vulnerability #{n}: {vid}\n"
        "    Summary line\n"
        f"  More info: https://pkg.go.dev/vuln/{vid}\n"
        f"  Module: {module}\n"
        f"    Found in: {found}\n"
        "    Fixed in: N/A\n"
        "    Example traces found:\n"
        "      #1: internal/shared/testkit/testdb.go:21:2: testkit.init calls compose.init, which eventually calls namesgenerator.init\n\n"
    )


def govulncheck_text(blocks, modules=None):
    """govulncheck v1.8.0 default text output (shape of the real run in fix-a10-report.md)."""
    count = len(blocks)
    mods = modules if modules is not None else len({(b[1] if len(b) > 1 else "github.com/docker/docker") for b in blocks})
    body = "".join(_vuln_block(i + 1, *b) for i, b in enumerate(blocks))
    noun = "vulnerability" if count == 1 else "vulnerabilities"
    mnoun = "module" if mods == 1 else "modules"
    return (
        "=== Symbol Results ===\n\n" + body
        + f"Your code is affected by {count} {noun} from {mods} {mnoun}.\n"
        "This scan also found 0 vulnerabilities in packages you import and 4\n"
        "vulnerabilities in modules you require, but your code doesn't appear to call\n"
        "these vulnerabilities.\nUse '-show verbose' for more details.\n"
    )


DOCKER_ONLY = govulncheck_text([("GO-2026-4887",), ("GO-2026-4883",)])
TODAY = run_appsec.date(2026, 10, 1)


def synthetic_stdlib_block(n=1, vid="GO-2026-9001", package="html/template", version="go1.27.1", fixed="html/template@go1.27.2"):
    """Invented pinned-format test data, not reconstructed historical scanner output."""
    return (f"Vulnerability #{n}: {vid}\n    Synthetic standard-library advisory\n"
            f"  More info: https://pkg.go.dev/vuln/{vid}\n  Standard library\n"
            f"    Found in: {package}@{version}\n    Fixed in: {fixed}\n"
            "    Example traces found:\n      #1: fixture.go:1:1: synthetic trace\n\n")


class GovulncheckFormatTests(unittest.TestCase):
    """Strict 1.8.0 format using synthetic output and mocked scanner execution only."""
    STDLIB = "=== Symbol Results ===\n\n" + synthetic_stdlib_block() + "Your code is affected by 1 vulnerability from the Go standard library.\n"

    def scan(self, out, code=3):
        with mock.patch("run_appsec.subprocess.run", return_value=subprocess.CompletedProcess([], code, out, "")):
            return run_appsec.run_govulncheck_scan(today=TODAY)

    def assert_unparseable(self, out):
        result = self.scan(out)
        self.assertEqual("fail", result["status"])
        self.assertIn("unparseable", result["result"])
        self.assertEqual([], result["excluded"])

    def test_stdlib_finding_is_unexcluded_security_failure(self):
        try:
            findings = run_appsec.parse_govulncheck_text(self.STDLIB)
        except ValueError as error:
            self.fail("valid synthetic standard-library format refused: " + str(error))
        self.assertEqual([{"id": "GO-2026-9001", "module": "stdlib", "version": "go1.27.1"}], findings)
        result = self.scan(self.STDLIB)
        self.assertEqual("fail", result["status"])
        self.assertEqual(3, result["exit_status"])
        self.assertEqual(["GO-2026-9001"], result["reachable"])
        self.assertEqual([], result["excluded"])
        self.assertEqual(["GO-2026-9001"], result["unexcluded"])
        self.assertNotIn("unparseable", result["result"])

    def test_mixed_modules_keep_exact_docker_exclusions_and_fail_stdlib(self):
        out = "=== Symbol Results ===\n\n" + _vuln_block(1, "GO-2026-4887") + _vuln_block(2, "GO-2026-4883") + synthetic_stdlib_block(3) + "Your code is affected by 3 vulnerabilities from 1 module and the Go standard library.\n"
        result = self.scan(out)
        self.assertEqual(("fail", 3), (result["status"], result["exit_status"]))
        self.assertEqual(["GO-2026-4887", "GO-2026-4883", "GO-2026-9001"], result["reachable"])
        self.assertEqual(["GO-2026-4883", "GO-2026-4887"], sorted(e["id"] for e in result["excluded"]))
        self.assertEqual(["GO-2026-9001"], result["unexcluded"])

    def test_multiple_stdlib_packages_and_fallback_do_not_count_as_modules(self):
        out = "=== Symbol Results ===\n\n" + synthetic_stdlib_block() + synthetic_stdlib_block(2, "GO-2026-9002", "stdlib", "go1.27rc1", "N/A") + "Your code is affected by 2 vulnerabilities from the Go standard library.\n"
        result = self.scan(out)
        self.assertEqual("fail", result["status"])
        self.assertEqual(["GO-2026-9001", "GO-2026-9002"], result["reachable"])
        self.assertEqual(result["reachable"], result["unexcluded"])
        self.assertEqual([], result["excluded"])

    def test_zero_called_and_clean_formats_preserve_exit_status_rules(self):
        for out in ("No vulnerabilities found.\n", "=== Symbol Results ===\n\nNo vulnerabilities found.\n\nYour code is affected by 0 vulnerabilities.\n"):
            with self.subTest(out=out):
                result = self.scan(out, 0)
                self.assertEqual(("pass", 0, [], [], []), (result["status"], result["exit_status"], result["reachable"], result["excluded"], result["unexcluded"]))
                self.assertEqual("fail", self.scan(out, 3)["status"])
        self.assertEqual("fail", self.scan(self.STDLIB, 0)["status"])
        self.assertEqual("fail", self.scan(self.STDLIB, 1)["status"])

    def test_stdlib_cannot_match_approved_docker_identity(self):
        out = self.STDLIB.replace("GO-2026-9001", "GO-2026-4883")
        result = self.scan(out)
        self.assertEqual("fail", result["status"])
        self.assertEqual([], result["excluded"])
        self.assertEqual(["GO-2026-4883"], result["unexcluded"])

    def test_identity_and_found_markers_are_exact_and_unique(self):
        for old, new in (("  Standard library\n", "  Standard library\n  Module: html/template\n"),
                         ("  Standard library\n", "  Standard library\n  Standard library\n"),
                         ("  Standard library\n", "  Standard library extra\n"),
                         ("  Standard library\n", ""),
                         ("    Found in: html/template@go1.27.1\n", ""),
                         ("    Found in: html/template@go1.27.1\n", "    Found in: html/template@go1.27.1\n    Found in: malformed\n"),
                         ("    Found in: html/template@go1.27.1", "    Found in: github.com/docker/docker@v28.5.2+incompatible")):
            with self.subTest(new=new): self.assert_unparseable(self.STDLIB.replace(old, new))
        for out in (DOCKER_ONLY.replace("  Module: github.com/docker/docker\n", "  Module: github.com/docker/docker\n  Module : malformed\n", 1),
                    DOCKER_ONLY.replace("    Found in: github.com/docker/docker@v28.5.2+incompatible\n", "    Found in: github.com/docker/docker@v28.5.2+incompatible\n    Found in malformed\n", 1)):
            self.assert_unparseable(out)

    def test_stdlib_paths_and_go_versions_refuse_unsafe_external_or_malformed_identity(self):
        for package in ("../template", "/html/template", "html/../template", "github.com/docker/docker", "html template", "html//template", "html@template"):
            with self.subTest(package=package): self.assert_unparseable(self.STDLIB.replace("html/template@", package + "@"))
        for version in ("v1.27.1", "go1.27.1junk", "go01.27.1", "go1.27.1@evil", "go1.27.1 extra"):
            with self.subTest(version=version): self.assert_unparseable(self.STDLIB.replace("html/template@go1.27.1", "html/template@" + version))

    def test_fixed_metadata_cannot_relabel_or_duplicate_stdlib_identity(self):
        for fixed in ("other/package@go1.27.2", "html/template@v1.27.2", "html/template@go1.27.2 extra", "N/A\n    Fixed in: N/A"):
            with self.subTest(fixed=fixed): self.assert_unparseable(self.STDLIB.replace("html/template@go1.27.2", fixed))

    def test_advisory_ids_and_numbering_are_unique_and_complete(self):
        self.assert_unparseable(DOCKER_ONLY.replace("GO-2026-4883", "GO-2026-4887"))
        for out in (self.STDLIB.replace("#1:", "#2:"), DOCKER_ONLY.replace("#2:", "#1:"), DOCKER_ONLY.replace("#2:", "#3:"), self.STDLIB.replace("Vulnerability #1:", "Vulnerability #bad:"), self.STDLIB + "Vulnerability #malformed\n"):
            with self.subTest(out=out): self.assert_unparseable(out)

    def test_summary_counts_external_modules_and_stdlib_presence_exactly(self):
        for out in (DOCKER_ONLY.replace("from 1 module.", "from 2 modules."),
                    DOCKER_ONLY.replace("from 1 module.", "from 1 module and the Go standard library."),
                    self.STDLIB.replace("from the Go standard library.", "from 1 module."),
                    self.STDLIB.replace("by 1 vulnerability", "by 2 vulnerabilities"),
                    self.STDLIB.replace("by 1 vulnerability", "by 1 vulnerabilities"),
                    DOCKER_ONLY.replace("from 1 module.", "from 1 modules."),
                    self.STDLIB.replace("from the Go standard library", "from 0 modules and the Go standard library"),
                    self.STDLIB.replace(" from the Go standard library", "")):
            with self.subTest(out=out): self.assert_unparseable(out)

    def test_summary_and_symbol_sections_refuse_missing_repeated_or_malformed_candidates(self):
        summary = "Your code is affected by 1 vulnerability from the Go standard library.\n"
        for out in (self.STDLIB.replace(summary, ""), self.STDLIB + summary,
                    DOCKER_ONLY + "Your code is affected by many vulnerabilities.\n",
                    self.STDLIB + "=== Symbol Results ===\n", self.STDLIB.replace("=== Symbol Results ===", "=== Symbol Results ==== malformed"),
                    self.STDLIB.replace("=== Symbol Results ===\n", ""),
                    self.STDLIB + "No vulnerabilities found.\n"):
            with self.subTest(out=out): self.assert_unparseable(out)


def multi_module_block(n=1, vid="GO-2026-4887", modules=("github.com/docker/docker", "github.com/moby/moby")):
    """One advisory with several Module sections, as the pinned renderer prints them."""
    sections = "".join(f"  Module: {m}\n    Found in: {m}@v28.5.2+incompatible\n    Fixed in: N/A\n"
                       "    Example traces found:\n      #1: fixture.go:1:1: synthetic trace\n\n" for m in modules)
    return f"Vulnerability #{n}: {vid}\n    Summary line\n  More info: https://pkg.go.dev/vuln/{vid}\n" + sections


class GovulncheckMultiModuleTests(unittest.TestCase):
    """several Module sections under one advisory are parsed, counted and excluded per section."""
    HEAD = "=== Symbol Results ===\n\n"

    def scan(self, out, code=3):
        with mock.patch("run_appsec.subprocess.run", return_value=subprocess.CompletedProcess([], code, out, "")):
            return run_appsec.run_govulncheck_scan(today=TODAY)

    def text(self, body, summary="Your code is affected by 1 vulnerability from 2 modules.\n"):
        return self.HEAD + body + summary

    def test_two_modules_under_one_advisory_give_one_finding_each(self):
        findings = run_appsec.parse_govulncheck_text(self.text(multi_module_block()))
        self.assertEqual([("GO-2026-4887", "github.com/docker/docker"), ("GO-2026-4887", "github.com/moby/moby")],
                         [(f["id"], f["module"]) for f in findings])

    def test_unlisted_second_module_keeps_the_advisory_unexcluded(self):
        result = self.scan(self.text(multi_module_block()))
        self.assertEqual("fail", result["status"])
        self.assertNotIn("unparseable", result["result"])
        self.assertEqual(["GO-2026-4887"], result["reachable"])
        self.assertEqual(["GO-2026-4887"], result["unexcluded"])
        self.assertEqual(["GO-2026-4887"], [e["id"] for e in result["excluded"]])

    def test_every_section_listed_passes(self):
        out = self.text(multi_module_block(modules=("github.com/docker/docker",)), "Your code is affected by 1 vulnerability from 1 module.\n")
        self.assertEqual("pass", self.scan(out)["status"])

    def test_external_and_standard_library_sections_mix_in_one_advisory(self):
        block = (multi_module_block(modules=("github.com/docker/docker",))
                 + "  Standard library\n    Found in: html/template@go1.27.1\n    Fixed in: html/template@go1.27.2\n\n")
        out = self.text(block, "Your code is affected by 1 vulnerability from 1 module and the Go standard library.\n")
        self.assertEqual(["github.com/docker/docker", "stdlib"],
                         [f["module"] for f in run_appsec.parse_govulncheck_text(out)])
        result = self.scan(out)
        self.assertEqual(["GO-2026-4887"], result["unexcluded"], "the standard-library section is never excluded")

    def test_malformed_multi_module_output_is_refused(self):
        good = multi_module_block()
        for name, out in (
                ("repeated module", self.text(multi_module_block(modules=("github.com/moby/moby",) * 2))),
                ("second section without Found in", self.text(good.replace("    Found in: github.com/moby/moby@v28.5.2+incompatible\n", ""))),
                ("two Found in in one section", self.text(good.replace("    Fixed in: N/A\n", "    Found in: github.com/docker/docker@v1.0.0\n    Fixed in: N/A\n", 1))),
                ("found outside any section", self.text(good.replace("  Module: github.com/docker/docker\n", "    Found in: x@v1\n  Module: github.com/docker/docker\n", 1))),
                ("module does not match Found in", self.text(good.replace("Found in: github.com/moby/moby@", "Found in: github.com/other/x@"))),
                ("summary module count", self.text(good, "Your code is affected by 1 vulnerability from 3 modules.\n")),
                ("summary advisory count", self.text(good, "Your code is affected by 2 vulnerabilities from 2 modules.\n"))):
            with self.subTest(name):
                with self.assertRaises(ValueError):
                    run_appsec.parse_govulncheck_text(out)
                result = self.scan(out)
                self.assertEqual("fail", result["status"])
                self.assertIn("unparseable", result["result"])
                self.assertEqual([], result["excluded"])


class GovulncheckMarkerProseLimitTests(unittest.TestCase):
    """Documented limit of parse_govulncheck_text: marker-like advisory prose fails closed, never passes."""

    def test_marker_like_prose_is_unparseable(self):
        base = "=== Symbol Results ===\n\n" + _vuln_block(1, "GO-2026-4887") + "Your code is affected by 1 vulnerability from 1 module.\n"
        self.assertEqual(1, len(run_appsec.parse_govulncheck_text(base)))
        for prose in ("Module path handling is wrong", "Found in the wild", "Fixed in a later release"):
            with self.subTest(prose=prose):
                out = base.replace("    Summary line\n", f"    {prose}\n", 1)
                with self.assertRaises(ValueError):
                    run_appsec.parse_govulncheck_text(out)


class GovulncheckExclusionTests(unittest.TestCase):
    """GO-2026-4883, GO-2026-4887 and GO-2026-7067 on github.com/docker/docker v28.5.2+incompatible are
    excluded by exact ID, module and version until their review date; anything else fails."""

    def scan(self, code, out, exclusions=None, today=TODAY):
        with mock.patch("run_appsec.subprocess.run", return_value=subprocess.CompletedProcess(["govulncheck"], code, out, "")):
            return run_appsec.run_govulncheck_scan(exclusions=exclusions, today=today)

    def test_committed_exclusions_are_exactly_the_three_docker_advisories(self):
        entries = run_appsec.load_govulncheck_exclusions(run_appsec.GOVULNCHECK_EXCLUSIONS)
        self.assertEqual(sorted(e["id"] for e in entries), ["GO-2026-4883", "GO-2026-4887", "GO-2026-7067"])
        approved = {"GO-2026-4883": "2026-10-01", "GO-2026-4887": "2026-10-01", "GO-2026-7067": "2026-12-11"}
        for e in entries:
            with self.subTest(id=e["id"]):
                self.assertEqual(e["module"], "github.com/docker/docker")
                self.assertEqual(e["version"], "v28.5.2+incompatible")
                self.assertEqual(e["owner"], "appsec maintainers")
                self.assertEqual(e["review_by"], "2027-06-30")
                self.assertIn("namesgenerator.init", e["trace"])
                self.assertIn("testkit", e["trace"])
                self.assertIn("no fixed release", e["reason"])
                self.assertEqual(e["approval"], "reviewed and accepted " + approved[e["id"]])
        policy = (ROOT / "ci/sec/policy.yaml").read_text(encoding="utf-8")
        self.assertRegex(policy, r"(?m)^govulncheck_exclusions: ci/sec/govulncheck-exclusions\.json$")

    def test_only_the_two_excluded_findings_pass_and_are_reported_excluded(self):
        result = self.scan(3, DOCKER_ONLY)
        self.assertEqual(result["status"], "pass")
        self.assertEqual(result["exit_status"], 3)
        self.assertEqual(result["reachable"], ["GO-2026-4887", "GO-2026-4883"])
        self.assertEqual(sorted(x["id"] for x in result["excluded"]), ["GO-2026-4883", "GO-2026-4887"])
        self.assertTrue(all(x["owner"] == "appsec maintainers" and x["review_by"] == "2027-06-30" for x in result["excluded"]))
        self.assertEqual(result["unexcluded"], [])
        self.assertIn("2 excluded", result["result"])

    def test_any_other_govulncheck_id_still_fails(self):
        for other in (("GO-2026-6444", "github.com/containerd/containerd/v2", "github.com/containerd/containerd/v2@v2.2.5"),
                      ("GO-2026-6355", "golang.org/x/crypto", "golang.org/x/crypto@v0.55.0")):
            with self.subTest(id=other[0]):
                out = govulncheck_text([("GO-2026-4887",), ("GO-2026-4883",), other], modules=2)
                result = self.scan(3, out)
                self.assertEqual(result["status"], "fail")
                self.assertEqual(result["unexcluded"], [other[0]])
                self.assertIn(other[0], result["result"])
                self.assertEqual(len(result["excluded"]), 2)
        result = self.scan(3, govulncheck_text([("GO-2026-6444", "github.com/containerd/containerd/v2", "github.com/containerd/containerd/v2@v2.2.5")]))
        self.assertEqual(result["status"], "fail")

    def test_exclusion_matches_exact_id_only(self):
        for near in ("GO-2026-48830", "GO-2026-04883", "GO-2025-4883", "GO-2026-4884", "GO-2026-14883"):
            with self.subTest(id=near):
                result = self.scan(3, govulncheck_text([(near,)]))
                self.assertEqual(result["status"], "fail")
                self.assertEqual(result["unexcluded"], [near])
                self.assertEqual(result["excluded"], [])

    def test_lowercase_or_decorated_id_is_unparseable_and_fails_closed(self):
        for bad in ("go-2026-4883", "GO-2026-4883x", "GO-2026-4883 (withdrawn)", "GO-2026-488", " GO-2026-4883"):
            with self.subTest(id=bad):
                result = self.scan(3, govulncheck_text([(bad,)]))
                self.assertEqual(result["status"], "fail")
                self.assertEqual(result["excluded"], [])

    def test_same_id_on_another_module_or_version_is_not_excluded(self):
        cases = {
            "other module": ("GO-2026-4883", "github.com/moby/moby", "github.com/moby/moby@v28.5.2+incompatible"),
            "other version": ("GO-2026-4883", "github.com/docker/docker", "github.com/docker/docker@v28.5.3+incompatible"),
        }
        for label, block in cases.items():
            with self.subTest(case=label):
                result = self.scan(3, govulncheck_text([block]))
                self.assertEqual(result["status"], "fail")
                self.assertEqual(result["unexcluded"], ["GO-2026-4883"])

    def test_exclusion_lapses_after_review_date(self):
        self.assertEqual(self.scan(3, DOCKER_ONLY, today=run_appsec.date(2027, 6, 30))["status"], "pass")
        result = self.scan(3, DOCKER_ONLY, today=run_appsec.date(2027, 7, 1))
        self.assertEqual(result["status"], "fail")
        self.assertEqual(result["unexcluded"], ["GO-2026-4887", "GO-2026-4883"])
        self.assertIn("expired", result["result"])

    def test_unparseable_or_inconsistent_output_fails_closed(self):
        cases = {
            "exit 3, no blocks": (3, ""),
            "exit 3, blocks but no summary": (3, DOCKER_ONLY.split("Your code")[0]),
            "summary count disagrees": (3, DOCKER_ONLY.replace("affected by 2 vulnerabilities", "affected by 3 vulnerabilities")),
            "block without module": (3, DOCKER_ONLY.replace("  Module: github.com/docker/docker\n", "", 1)),
            "exit 0 but blocks listed": (0, DOCKER_ONLY),
            "tool error": (1, DOCKER_ONLY),
        }
        for label, (code, out) in cases.items():
            with self.subTest(case=label):
                self.assertEqual(self.scan(code, out)["status"], "fail")

    def test_clean_run_passes_with_nothing_excluded(self):
        result = self.scan(0, "No vulnerabilities found.\n")
        self.assertEqual(result["status"], "pass")
        self.assertEqual(result["excluded"], [])

    def test_invalid_exclusion_config_fails_closed(self):
        import tempfile

        good = json.loads((ROOT / "ci/sec/govulncheck-exclusions.json").read_text(encoding="utf-8"))
        entry = good["exclusions"][0]
        bad_docs = {
            "duplicate key": '{"schema_version": 1, "schema_version": 1, "exclusions": []}',
            "case-variant key": json.dumps({"schema_version": 1, "Exclusions": []}),
            "unknown top-level key": json.dumps({**good, "extra": 1}),
            "unknown entry key": json.dumps({**good, "exclusions": [{**entry, "match": "prefix"}]}),
            "missing owner": json.dumps({**good, "exclusions": [{k: v for k, v in entry.items() if k != "owner"}]}),
            "wildcard id": json.dumps({**good, "exclusions": [{**entry, "id": "GO-2026-*"}]}),
            "duplicate id": json.dumps({**good, "exclusions": [entry, entry]}),
            "bad review date": json.dumps({**good, "exclusions": [{**entry, "review_by": "2026-02-30"}]}),
            "empty reason": json.dumps({**good, "exclusions": [{**entry, "reason": ""}]}),
            "schema version": json.dumps({**good, "schema_version": 2}),
            "not json": "{",
        }
        for label, text in bad_docs.items():
            with self.subTest(case=label), tempfile.TemporaryDirectory() as d:
                path = Path(d) / "x.json"
                path.write_text(text, encoding="utf-8")
                with self.assertRaises(ValueError):
                    run_appsec.load_govulncheck_exclusions(path)
                with mock.patch("run_appsec.GOVULNCHECK_EXCLUSIONS", path):
                    result = self.scan(3, DOCKER_ONLY)
                self.assertEqual(result["status"], "fail")
                self.assertIn("exclusion config", result["result"])


def gosec_issue(severity, rule, rel, line):
    return {"severity": severity, "rule_id": rule, "file": str(ROOT / rel), "line": line}


TRIAGE_FIXTURE = """# gosec triage

| rule | file and anchor | verdict | reason |
|---|---|---|---|
| G703 (+G304) | cmd/a/main.go `data, err := os.ReadFile(path)` | FALSE POSITIVE | operator env path |
| G124 | internal/x/http.go `http.SetCookie(w, &http.Cookie{Name: n})` | ACCEPTED (intended) | double-submit CSRF |
| G304 | internal/y/read.go `data, err := os.ReadFile(q)` | untriaged | owner decision pending |
| G204 | cmd/b/main.go `out, err := exec.Command("git", arg).Output()` | REAL, fixed | fixed upstream |
"""


def triage_root(root):
    """Resolve the triage rows' source lines under ``root`` (issues keep their real repo paths)."""
    original = run_appsec.load_gosec_triage
    return mock.patch("run_appsec.load_gosec_triage", side_effect=lambda path, r=None: original(path, root))


def make_fixture_root():
    """A source tree holding the line every TRIAGE_FIXTURE row anchors on, so every row resolves."""
    import tempfile

    d = tempfile.TemporaryDirectory()
    root = Path(d.name)
    for rel, lineno, text in (("cmd/a/main.go", 10, "data, err := os.ReadFile(path)"),
                              ("internal/x/http.go", 20, "http.SetCookie(w, &http.Cookie{Name: n})"),
                              ("internal/y/read.go", 30, "data, err := os.ReadFile(q)"),
                              ("cmd/b/main.go", 40, 'out, err := exec.Command("git", arg).Output()')):
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        lines = ["// filler"] * 40
        lines[lineno - 1] = text
        target.write_text("\n".join(lines), encoding="utf-8")
    return d, root


def triage_table(*rows):
    return "| rule | file and anchor | verdict | reason |\n|---|---|---|---|\n" + "".join(f"{row}\n" for row in rows)


class GosecFloorTests(unittest.TestCase):
    """fail on any HIGH or MEDIUM gosec finding that ci/sec/gosec-triage.md does not
    list as a false positive or accepted; LOW findings are reported but never fail. Rows anchor on
    the whole text of their line, never a line number."""

    def scan(self, issues, triage=TRIAGE_FIXTURE, code=0, errors=None):
        import tempfile

        fixture, fixture_root = make_fixture_root()
        self.addCleanup(fixture.cleanup)
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "gosec-triage.md"
            if triage is not None:
                path.write_text(triage, encoding="utf-8")
            report = json.dumps({"Issues": issues, "Golang errors": errors or {}, "Stats": {}})
            run, calls = fake_run({"gosec": (code, "", "", report)})
            with mock.patch("run_appsec.GOSEC_TRIAGE", path), triage_root(fixture_root), \
                    mock.patch("run_appsec.subprocess.run", side_effect=run):
                return run_appsec.run_gosec_scan(), calls

    def test_gosec_runs_with_no_fail_so_exit_status_means_scanner_error(self):
        _, calls = self.scan([])
        self.assertIn("-no-fail", calls[0])
        result, _ = self.scan([], code=1)
        self.assertEqual(result["status"], "fail")

    def test_unlisted_high_or_medium_fails(self):
        for severity in ("HIGH", "MEDIUM"):
            with self.subTest(severity=severity):
                result, _ = self.scan([gosec_issue(severity, "G304", "internal/z/new.go", "7")])
                self.assertEqual(result["status"], "fail")
                self.assertEqual(result["unlisted"], [f"{severity} G304 internal/z/new.go:7"])

    def test_listed_false_positive_and_accepted_findings_pass(self):
        result, _ = self.scan([
            gosec_issue("HIGH", "G703", "cmd/a/main.go", "10"),
            gosec_issue("MEDIUM", "G304", "cmd/a/main.go", "10"),
            gosec_issue("MEDIUM", "G124", "internal/x/http.go", "20-22"),
        ])
        self.assertEqual(result["status"], "pass", result["result"])
        self.assertEqual(result["unlisted"], [])
        self.assertEqual(result["listed"], 3)

    def test_low_findings_are_reported_but_do_not_fail(self):
        result, _ = self.scan([gosec_issue("LOW", "G104", "internal/q/store.go", "5")])
        self.assertEqual(result["status"], "pass", result["result"])
        self.assertEqual(result["findings"], {"LOW": 1})
        self.assertEqual(result["low_reported"], ["G104 internal/q/store.go:5"])
        self.assertEqual(result["result"], "no unlisted HIGH/MEDIUM issues; 0 listed in gosec-triage.md, 1 LOW reported")

    def test_listing_must_match_rule_anchored_line_and_an_allowing_verdict(self):
        cases = {
            "wrong line": gosec_issue("HIGH", "G703", "cmd/a/main.go", "11"),
            "wrong rule": gosec_issue("HIGH", "G702", "cmd/a/main.go", "10"),
            "wrong file": gosec_issue("HIGH", "G703", "cmd/a/other.go", "10"),
            "untriaged row": gosec_issue("MEDIUM", "G304", "internal/y/read.go", "30"),
            "real row": gosec_issue("MEDIUM", "G204", "cmd/b/main.go", "40"),
            "unknown severity": gosec_issue("CRITICAL", "G703", "cmd/a/main.go", "10"),
        }
        for label, issue in cases.items():
            with self.subTest(case=label):
                result, _ = self.scan([issue])
                self.assertEqual(result["status"], "fail")

    def test_missing_or_malformed_triage_fails_closed(self):
        cases = {
            "missing": None,
            "no rows": "# gosec triage\n",
            "old file:line location": TRIAGE_FIXTURE + "| G101 | cmd/c/main.go:12 | FALSE POSITIVE | old form |\n",
            "two backticked fragments": TRIAGE_FIXTURE + "| G101 | cmd/c/main.go `a := 1` `b := 2` | FALSE POSITIVE | two |\n",
            "bad rule": TRIAGE_FIXTURE + "| G1 | cmd/c/main.go `x := 1` | FALSE POSITIVE | short id |\n",
            "too few cells": TRIAGE_FIXTURE + "| G101 | cmd/c/main.go `x := 1` |\n",
        }
        for label, triage in cases.items():
            with self.subTest(case=label):
                result, _ = self.scan([], triage=triage)
                self.assertEqual(result["status"], "fail")
                self.assertIn("triage", result["result"])
        with self.subTest(case="whitespace-only anchor"):
            with self.assertRaisesRegex(ValueError, "backticked fragment"):
                run_appsec.parse_gosec_triage(triage_table("| G101 | cmd/c/main.go ` ` | FALSE POSITIVE | blank |"))

    def test_issue_without_rule_file_or_line_fails_closed(self):
        result, _ = self.scan([{"severity": "MEDIUM"}])
        self.assertEqual(result["status"], "fail")

    def test_main_gosec_triage_flag_selects_the_allowlist(self):
        import tempfile

        issue = gosec_issue("MEDIUM", "G124", "internal/x/http.go", "20")
        report = json.dumps({"Issues": [issue], "Golang errors": {}, "Stats": {}})
        g124 = "| G124 | internal/x/http.go `http.SetCookie(w, &http.Cookie{Name: n})` | ACCEPTED (intended) | double-submit CSRF |\n"
        self.assertIn(g124, TRIAGE_FIXTURE)
        with tempfile.TemporaryDirectory() as d:
            listed = Path(d) / "listed.md"
            listed.write_text(TRIAGE_FIXTURE, encoding="utf-8")
            unlisted = Path(d) / "unlisted.md"
            unlisted.write_text(TRIAGE_FIXTURE.replace(g124, ""), encoding="utf-8")
            fixture, fixture_root = make_fixture_root()
            self.addCleanup(fixture.cleanup)
            for path, expected in ((listed, 0), (unlisted, 1)):
                run, _ = fake_run({**CLEAN, "gosec": (0, "", "", report)})
                with self.subTest(triage=path.name), all_ready(), triage_root(fixture_root), \
                        mock.patch("run_appsec.GOSEC_TRIAGE", run_appsec.GOSEC_TRIAGE), \
                        mock.patch("run_appsec.subprocess.run", side_effect=run):
                    self.assertEqual(run_appsec.main(["--gosec-triage", str(path)]), expected)

    def _triage_with_nosec_row(self, source, anchor="a.go `x := f() // #nosec G304 -- why`", rules="G304",
                               reason="`#nosec`: operator path", verdict="FALSE POSITIVE"):
        import tempfile

        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        root = Path(d.name)
        (root / "a.go").write_text(source, encoding="utf-8")
        triage = root / "t.md"
        triage.write_text(triage_table(f"| {rules} | {anchor} | {verdict} | {reason} |"), encoding="utf-8")
        return triage, root

    def test_nosec_claiming_row_passes_when_the_line_names_every_rule(self):
        triage, root = self._triage_with_nosec_row("package a\nx := f() // #nosec G304 G703 -- why\n",
                                                   "a.go `x := f() // #nosec G304 G703 -- why`", rules="G703 (+G304)")
        self.assertEqual({("G703", "a.go:2"), ("G304", "a.go:2")}, run_appsec.load_gosec_triage(triage, root))

    def test_nosec_row_fails_closed_when_its_annotation_names_another_rule(self):
        cases = {
            "other rule": ("package a\nf, err := os.Open(p) // #nosec G101 -- why\n",
                           "a.go `f, err := os.Open(p) // #nosec G101 -- why`", "G304"),
            "one of two rules missing": ("package a\nx := f() // #nosec G304\n", "a.go `x := f() // #nosec G304`",
                                         "G304 (+G703)"),
            "bare nosec names no rule": ("package a\nx := f() // #nosec\n", "a.go `x := f() // #nosec`", "G304"),
        }
        for name, (source, anchor, rules) in cases.items():
            with self.subTest(name):
                triage, root = self._triage_with_nosec_row(source, anchor, rules)
                with self.assertRaisesRegex(ValueError, "holds no #nosec naming"):
                    run_appsec.load_gosec_triage(triage, root)

    def test_nosec_claiming_row_fails_closed_when_the_file_is_missing(self):
        triage, root = self._triage_with_nosec_row("package a\n", "missing.go `x := f() // #nosec G304 -- why`")
        with self.assertRaisesRegex(ValueError, "unreadable"):
            run_appsec.load_gosec_triage(triage, root)

    def test_allowing_row_without_a_nosec_claim_must_point_at_the_construct_its_rule_names(self):
        triage, root = self._triage_with_nosec_row("package a\ndata, err := os.ReadFile(p)\n",
                                                   "a.go `data, err := os.ReadFile(p)`", reason="operator path, reviewed")
        self.assertEqual({("G304", "a.go:2")}, run_appsec.load_gosec_triage(triage, root))
        triage, root = self._triage_with_nosec_row("package a\nvar x = 1\n", "a.go `var x = 1`", reason="reviewed")
        with self.assertRaisesRegex(ValueError, "does not hold the construct G304 names"):
            run_appsec.load_gosec_triage(triage, root)

    def test_row_follows_its_line_when_code_moves(self):
        line = "x := f() // #nosec G304 -- why\n"
        for source, at in (("package a\n" + line, "a.go:2"), ("package a\n" + "// moved\n" * 7 + line, "a.go:9")):
            with self.subTest(at=at):
                triage, root = self._triage_with_nosec_row(source)
                self.assertEqual({("G304", at)}, run_appsec.load_gosec_triage(triage, root))

    def test_allowing_row_with_an_unknown_rule_and_no_nosec_fails_closed(self):
        triage, root = self._triage_with_nosec_row("package a\nx := f()\n", "a.go `x := f()`", rules="G999", reason="reviewed")
        with self.assertRaisesRegex(ValueError, "no line pattern is known for G999"):
            run_appsec.load_gosec_triage(triage, root)

    def test_old_line_number_rows_are_malformed(self):
        with self.assertRaisesRegex(ValueError, "need a file, a backticked fragment"):
            run_appsec.parse_gosec_triage(triage_table("| G101 | cmd/c/main.go:12 | FALSE POSITIVE | reviewed |"))

    def test_row_path_outside_the_repository_is_malformed(self):
        for rel in ("../x.go", "/abs/x.go", "a/../../x.go"):
            with self.subTest(rel=rel):
                with self.assertRaisesRegex(ValueError, "outside the repository"):
                    run_appsec.parse_gosec_triage(triage_table(f"| G101 | {rel} `x := 1` | FALSE POSITIVE | reviewed |"))

    def test_nosec_row_fragment_must_hold_the_annotation(self):
        with self.assertRaisesRegex(ValueError, "put #nosec in the fragment"):
            run_appsec.parse_gosec_triage(triage_table("| G304 | a.go `os.Open(p)` | FALSE POSITIVE | `#nosec`: why |"))

    def test_row_matching_no_line_fails_closed(self):
        triage, root = self._triage_with_nosec_row("package a\nx := g()\n", "a.go `f() // #nosec G304 -- gone`")
        with self.assertRaisesRegex(ValueError, "matches no line"):
            run_appsec.load_gosec_triage(triage, root)

    def test_row_matching_several_lines_fails_closed(self):
        source = "package a\nf() // #nosec G304 -- why\nx := 1\nf() // #nosec G304 -- why\n"
        triage, root = self._triage_with_nosec_row(source, "a.go `f() // #nosec G304 -- why`")
        with self.assertRaisesRegex(ValueError, "matches lines 2, 4"):
            run_appsec.load_gosec_triage(triage, root)

    def test_row_survives_gofmt_realignment(self):
        source = 'package a\n\nconst (\n\tenvSecretDir          = "X" // #nosec G101 -- name\n)\n'
        triage, root = self._triage_with_nosec_row(source, 'a.go `envSecretDir = "X" // #nosec G101 -- name`', rules="G101")
        self.assertEqual({("G101", "a.go:4")}, run_appsec.load_gosec_triage(triage, root))

    def test_non_allowing_rows_are_shape_checked_only(self):
        triage, root = self._triage_with_nosec_row("package a\n", "a.go `x := f() // #nosec G304 -- on no line`", verdict="REAL")
        self.assertEqual(set(), run_appsec.load_gosec_triage(triage, root))
        triage, root = self._triage_with_nosec_row("package a\n", "a.go:2", verdict="REAL")
        with self.assertRaisesRegex(ValueError, "need a file, a backticked fragment"):
            run_appsec.load_gosec_triage(triage, root)

    def test_line_with_a_backtick_or_pipe_anchors_on_the_text_before_it(self):
        cases = (("package a\nf() // #nosec G304 -- runs `go list` x\n", "a.go `f() // #nosec G304 -- runs`", "a.go:2"),
                 ("package a\n\nf() // #nosec G304 -- runs oidc|saml\n", "a.go `f() // #nosec G304 -- runs oidc`", "a.go:3"))
        for source, anchor, at in cases:
            with self.subTest(source=source):
                triage, root = self._triage_with_nosec_row(source, anchor)
                self.assertEqual({("G304", at)}, run_appsec.load_gosec_triage(triage, root))

    def test_line_cut_inside_code_fails_closed(self):
        # spec: a backtick or `|` before the line's // comment (or anywhere, with no comment) would leave part of the
        # code unanchored, so such a line is never resolved: it is triaged by hand at full tier.
        cases = {
            "pipe in a string": ('package a\ntoken = "a|b"\n', 'a.go `token = "a`'),
            "raw string": ("package a\nq := `select 1` // reviewed\n", "a.go `q :=`"),
            "pipe after // inside a string": ('package a\nu := "http://x|y" + p\n', 'a.go `u := "http://x`'),
            "escaped quote before // inside a string": ('package a\ns := "\\"//" + "a|b"\n', 'a.go `s := "\\"//" + "a`'),
            "// inside a block comment": ("package a\nx := f() /* see // */ || g() // #nosec G101 -- r\n",
                                          "a.go `x := f() /* see // */`"),
            "pipe inside a block comment": ("package a\nx := f() /* a|b */ + g() // #nosec G101 -- r\n", "a.go `x := f() /* a`"),
            "single slash in code": ("package a\nx := a / b || c // #nosec G101 -- r\n", "a.go `x := a / b`"),
        }
        for name, (source, anchor) in cases.items():
            with self.subTest(name):
                triage, root = self._triage_with_nosec_row(source, anchor, rules="G101", reason="reviewed")
                with self.assertRaisesRegex(ValueError, "is cut inside its code; triage it by hand at full tier"):
                    run_appsec.load_gosec_triage(triage, root)

    def test_line_numbers_count_newlines_only(self):
        # Go and gosec count lines by \n only; a separator Python's splitlines() (or read_text's newline translation)
        # also breaks on must not move the row onto the next Go line.
        for sep in ("\u2028", "\u2029", "\v", "\f", "\x1c", "\x1d", "\x1e", "\x85", "\r"):
            with self.subTest(sep=repr(sep)):
                source = f"package a\n// x{sep}y\nb := f() // #nosec G304 -- why\nc := g()\n"
                triage, root = self._triage_with_nosec_row(source, "a.go `b := f() // #nosec G304 -- why`")
                (root / "a.go").write_bytes(source.encode("utf-8"))
                self.assertEqual({("G304", "a.go:3")}, run_appsec.load_gosec_triage(triage, root))

    def test_annotation_copied_onto_other_code_does_not_reuse_the_row(self):
        triage, root = self._triage_with_nosec_row("package a\nb := os.ReadFile(q) // #nosec G304 -- why\n",
                                                   "a.go `#nosec G304 -- why`")
        with self.assertRaisesRegex(ValueError, "matches no line"):
            run_appsec.load_gosec_triage(triage, root)

    def test_partial_fragment_does_not_anchor(self):
        triage, root = self._triage_with_nosec_row("package a\nx := f() // #nosec G304 -- longer\n", "a.go `#nosec G304`")
        with self.assertRaisesRegex(ValueError, "matches no line"):
            run_appsec.load_gosec_triage(triage, root)

    def test_reason_appended_in_source_needs_a_row_edit(self):
        triage, root = self._triage_with_nosec_row("package a\nx // #nosec G304 -- why, and more\n",
                                                   "a.go `x // #nosec G304 -- why`")
        with self.assertRaisesRegex(ValueError, "matches no line"):
            run_appsec.load_gosec_triage(triage, root)

    def test_committed_triage_file_resolves_every_allowing_row(self):
        allowed = run_appsec.load_gosec_triage(ROOT / "ci/sec/gosec-triage.md")
        self.assertTrue(allowed)
        lines = (ROOT / "cmd/agent-guard-hook/gateway.go").read_text(encoding="utf-8").splitlines()
        at = [n for n, text in enumerate(lines, 1) if "#nosec G304 G703 -- the operator's own setting" in text]
        self.assertEqual(1, len(at), at)
        self.assertIn(("G304", f"cmd/agent-guard-hook/gateway.go:{at[0]}"), allowed)
        self.assertIn(("G703", f"cmd/agent-guard-hook/gateway.go:{at[0]}"), allowed)

    def test_committed_rows_follow_their_lines_when_code_moves(self):
        import tempfile

        triage = ROOT / "ci/sec/gosec-triage.md"
        rows = run_appsec.parse_gosec_triage(triage.read_text(encoding="utf-8"))
        files = sorted({row["file"] for row in rows if row["allowing"]})
        self.assertTrue(files)
        with tempfile.TemporaryDirectory() as d:
            for rel in files:
                target = Path(d) / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("// moved\n" * 7 + (ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")
            moved = run_appsec.load_gosec_triage(triage, Path(d))
        shifted = set()
        for rule, location in run_appsec.load_gosec_triage(triage):
            rel, line = location.rsplit(":", 1)
            shifted.add((rule, f"{rel}:{int(line) + 7}"))
        self.assertEqual(shifted, moved)


class AssessToolchainTests(unittest.TestCase):
    def test_never_installed_environment_blocks_everything(self):
        with mock.patch("run_appsec.shutil.which", return_value=None):
            summary = run_appsec.assess_toolchain()
        statuses = {s["tool"]: s["status"] for s in summary["scanners"]}
        self.assertEqual(statuses, {n: "blocked" for n in SCANNERS})
        self.assertEqual(len(summary["blocked_by"]), 5)
        self.assertTrue(all("not installed locally" in r for r in summary["blocked_by"]))

    def test_ready_tool_with_critical_finding_adds_to_blocked_by(self):
        fake_trivy_outcome = {
            "tool": "trivy",
            "command": "trivy fs ...",
            "exit_status": 1,
            "status": "fail",
            "stdout_tail": "CRITICAL finding",
            "stderr_tail": "",
        }
        with mock.patch("run_appsec.shutil.which") as which, \
             mock.patch("run_appsec._installed_version") as installed, \
             mock.patch("run_appsec.run_trivy_scan", return_value=fake_trivy_outcome):
            which.side_effect = lambda name: "/usr/bin/" + name if name == "trivy" else None
            installed.side_effect = lambda name: "0.74.0" if name == "trivy" else None
            summary = run_appsec.assess_toolchain()
        self.assertTrue(any("trivy" in reason for reason in summary["blocked_by"]))


class VerifyChecksumTests(unittest.TestCase):
    def test_matching_checksum(self):
        import hashlib
        import tempfile

        with tempfile.NamedTemporaryFile(delete=False) as fh:
            fh.write(b"fake-binary-bytes")
            path = Path(fh.name)
        try:
            expected = hashlib.sha256(b"fake-binary-bytes").hexdigest()
            self.assertTrue(run_appsec.verify_checksum(path, expected))
            self.assertTrue(run_appsec.verify_checksum(path, expected.upper()))
            self.assertFalse(run_appsec.verify_checksum(path, "0" * 64))
        finally:
            path.unlink()


class MainExitStatusTests(unittest.TestCase):
    def test_main_fails_closed_when_anything_blocked(self):
        with mock.patch("run_appsec.shutil.which", return_value=None):
            code = run_appsec.main([])
        self.assertEqual(code, 1)

    def test_main_writes_report_when_requested(self):
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            report_path = Path(d) / "scanners.json"
            with mock.patch("run_appsec.shutil.which", return_value=None):
                run_appsec.main(["--report", str(report_path)])
            data = json.loads(report_path.read_text())
            self.assertIn("scanners", data)
            self.assertIn("blocked_by", data)


# --- gitleaks: the committed config, with or without an allowlist ------------------------------------------------
# The entries of this repository's allowlist are tested in a separate private file. The public tree ships the
# upstream default rules plus id-and-reason entries for its own test files.

GITLEAKS_TOML = ROOT / "ci/sec/gitleaks.toml"
DEFAULT_ONLY = 'title = "gitleaks config"\n\n[extend]\nuseDefault = true\n'
PLAIN_ENTRY = r'''
[[allowlists]]
description = "fixture-sentinel | reason: a fake value that a test fixture carries on purpose"
targetRules = ["generic-api-key"]
condition = "AND"
paths = ["^scripts/sec/testdata/x\\.json$"]
regexTarget = "secret"
regexes = ["^FIXTURE[_]PLACEHOLDER$"]
'''
REVIEWED_ENTRY = PLAIN_ENTRY.replace(
    "fixture-sentinel | reason:",
    "fixture-reviewed | owner: someone | approval: R1 | review_by: 2099-01-01 | reason:")


def load_without_private_policy(test):
    """run_appsec.py copied alone into a temporary scripts/sec/, as a tree without gitleaks_private_policy.py holds
    it, and imported from there; its REPO_ROOT is the temporary directory."""
    import tempfile
    d = tempfile.TemporaryDirectory()
    test.addCleanup(d.cleanup)
    sec = Path(d.name) / "scripts" / "sec"
    sec.mkdir(parents=True)
    shutil.copyfile(ROOT / "scripts" / "sec" / "run_appsec.py", sec / "run_appsec.py")
    spec = importlib.util.spec_from_file_location("run_appsec_without_private_policy", sec / "run_appsec.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class GitleaksPublicConfigTests(unittest.TestCase):
    def write(self, text):
        import tempfile
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        path = Path(d.name) / "gitleaks.toml"
        path.write_text(text, encoding="utf-8")
        return path

    def load_or_fail(self, path, today=TODAY):
        try:
            return run_appsec.load_gitleaks_allowlist(path, today=today)
        except ValueError as exc:
            self.fail(f"refused: {exc}")

    def test_config_without_an_allowlist_loads_as_no_entries(self):
        self.assertEqual(self.load_or_fail(self.write(DEFAULT_ONLY)), [])

    def test_an_empty_allowlists_array_is_still_refused(self):
        path = self.write('title = "x"\nallowlists = []\n\n[extend]\nuseDefault = true\n')
        with self.assertRaisesRegex(ValueError, "non-empty list"):
            run_appsec.load_gitleaks_allowlist(path, today=TODAY)

    def test_other_top_level_keys_are_still_refused(self):
        for text in (DEFAULT_ONLY + '\n[[rules]]\nid = "x"\nregex = "x"\n',
                     DEFAULT_ONLY.replace("useDefault = true", "useDefault = false")):
            with self.assertRaises(ValueError, msg=text):
                run_appsec.load_gitleaks_allowlist(self.write(text), today=TODAY)

    def test_the_committed_config_loads(self):
        records = self.load_or_fail(GITLEAKS_TOML, today=run_appsec.date(2026, 12, 30))
        self.assertTrue(records)
        self.assertIn(len({bool(r["owner"]) for r in records}), (1,))

    def test_policy_wires_the_committed_config(self):
        lines = [l for l in (ROOT / "ci/sec/policy.yaml").read_text(encoding="utf-8").splitlines()
                 if "gitleaks_config:" in l]
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0].split(":", 1)[1].strip(), "ci/sec/gitleaks.toml")
        self.assertEqual(run_appsec.GITLEAKS_CONFIG, GITLEAKS_TOML)

    def test_id_and_reason_entries_load_without_owner_or_review_date(self):
        records = self.load_or_fail(self.write(DEFAULT_ONLY + PLAIN_ENTRY), today=run_appsec.date(2099, 12, 31))
        self.assertEqual(records, [{
            "id": "fixture-sentinel", "reason": "a fake value that a test fixture carries on purpose", "owner": "",
            "approval": "", "review_by": "", "rule": "generic-api-key", "regexTarget": "secret"}])

    def test_id_and_reason_entries_are_only_test_file_sentinels(self):
        cases = {
            "not a test file": PLAIN_ENTRY.replace("scripts/sec/testdata/x", "cmd/a"),
            "test-file sentinel": PLAIN_ENTRY.replace('regexTarget = "secret"', 'regexTarget = "line"'),
            "test-file sentinel ": PLAIN_ENTRY.replace('regexTarget = "secret"', 'regexTarget = "secret"\ncommits = ["abc"]'),
            "description must record": PLAIN_ENTRY.replace("| reason: a fake", "| reason: a | fake"),
        }
        for pattern, entry in cases.items():
            with self.assertRaisesRegex(ValueError, pattern.strip(), msg=pattern):
                run_appsec.load_gitleaks_allowlist(self.write(DEFAULT_ONLY + entry), today=TODAY)


class WithoutPrivatePolicyTests(unittest.TestCase):
    """A tree without gitleaks_private_policy.py (the public export) runs run_appsec.py: the short description form
    loads, every other entry form is refused, and the scanners still run and fail closed."""

    def setUp(self):
        self.module = load_without_private_policy(self)
        self.root = self.module.REPO_ROOT
        (self.root / "ci" / "sec").mkdir(parents=True)

    def write(self, text):
        path = self.root / "ci" / "sec" / "gitleaks.toml"
        path.write_text(text, encoding="utf-8")
        return path

    def test_it_loads_without_the_private_policy(self):
        self.assertIsNone(getattr(self.module, "PRIVATE_POLICY", "missing"))
        self.assertEqual(getattr(self.module, "PRIVATE_POLICY_PATH", None),
                         self.root / "scripts" / "sec" / "gitleaks_private_policy.py")
        records = self.module.load_gitleaks_allowlist(self.write(DEFAULT_ONLY + PLAIN_ENTRY), today=TODAY)
        self.assertEqual([r["id"] for r in records], ["fixture-sentinel"])

    def test_every_other_entry_form_is_refused(self):
        cases = {
            "description must record only id and reason": REVIEWED_ENTRY,
            "test-file sentinel": PLAIN_ENTRY.replace('regexTarget = "secret"', 'regexTarget = "secret"\ncommits = ["abc"]'),
            "test-file sentinel ": PLAIN_ENTRY.replace('regexTarget = "secret"', 'regexTarget = "line"'),
        }
        for pattern, entry in cases.items():
            with self.subTest(pattern), self.assertRaisesRegex(ValueError, pattern.strip()):
                self.module.load_gitleaks_allowlist(self.write(DEFAULT_ONLY + entry), today=TODAY)

    def test_the_gitleaks_scan_runs_with_the_public_config(self):
        self.write(DEFAULT_ONLY + PLAIN_ENTRY)
        run, calls = fake_run(CLEAN)
        with mock.patch.object(self.module.subprocess, "run", side_effect=run):
            outcome = self.module.run_gitleaks_scan(str(self.root), today=TODAY)
        self.assertEqual(outcome["status"], "pass", outcome)
        self.assertEqual(outcome["result"], "no findings; reviewed allowlist ci/sec/gitleaks.toml (1 entries)")
        self.assertEqual(calls[0][0], "gitleaks")

    def test_main_fails_closed_when_no_scanner_is_installed(self):
        with mock.patch.object(self.module.shutil, "which", return_value=None):
            self.assertEqual(self.module.main([]), 1)


SEC_WORKFLOW = ".github/workflows/sec.yml"
# A public export ships no sec.yml; the tests of its jobs run wherever the workflow is.
needs_sec_workflow = unittest.skipUnless((ROOT / SEC_WORKFLOW).is_file(), SEC_WORKFLOW + " is not in this tree")


def _sec_workflow():
    result = subprocess.run(
        ["ruby", "-rjson", "-ryaml", "-e", "puts JSON.generate(YAML.load_file(ARGV.fetch(0)))", ".github/workflows/sec.yml"],
        cwd=ROOT, capture_output=True, text=True, check=True)
    return json.loads(result.stdout)


class ZapBaselineTests(unittest.TestCase):
    """the ZAP baseline rules file and the sec.yml zap-baseline job."""

    ZAP_IMAGE = ("docker.io/zaproxy/zap-stable:2.17.0@sha256:"
                 "781a2bdaea47324e7bab583e2263f21d257b0aee61ed51521a5be45f5f5081ef")

    def rules(self):
        rows = {}
        for line in (ROOT / "ci/sec/zap-baseline.conf").read_text(encoding="utf-8").splitlines():
            if not line or line.startswith("#"):
                continue
            cols = line.split("\t")
            self.assertEqual(3, len(cols), f"rule row must be <id>TAB<level>TAB(<name>): {line!r}")
            self.assertRegex(cols[0], r"^[0-9]{5}$")
            self.assertIn(cols[1], {"IGNORE", "INFO", "WARN", "FAIL"})
            self.assertNotIn(cols[0], rows, "duplicate rule")
            rows[cols[0]] = cols[1]
        return rows

    def test_rules_file_fails_on_the_r116_header_rules_and_keeps_hsts_warn(self):
        rows = self.rules()
        for rule in ("10038", "10020", "10021", "10055"):
            self.assertEqual("FAIL", rows.get(rule), rule)
        self.assertEqual("WARN", rows.get("10035"))
        self.assertNotIn("IGNORE", rows.values(), "no rule may be silenced")
        text = (ROOT / "ci/sec/zap-baseline.conf").read_text(encoding="utf-8")
        self.assertRegex(text, r"(?m)^#.*plain HTTP")  # the HSTS reason is recorded

    def test_image_is_the_contract_pin(self):
        pins = tomllib.loads((ROOT / "deploy/toolchain.toml").read_text(encoding="utf-8"))
        self.assertEqual(pins["scanner_zap"]["image"], self.ZAP_IMAGE)

    @needs_sec_workflow
    def test_sec_yml_zap_job_scans_the_local_stack_with_the_rules_file_and_fails_on_fail(self):
        job = _sec_workflow()["jobs"]["zap-baseline"]
        self.assertNotIn("if", job)
        self.assertNotIn("continue-on-error", job)
        steps = job["steps"]
        runs = "\n".join(s.get("run", "") for s in steps)
        self.assertIn("bash scripts/provision_toolchain.sh", runs)
        up = next(s for s in steps if re.search(r"(?m)^\s*make up\s*$", s.get("run", "")))
        self.assertNotIn("if", up)
        scan = next(s for s in steps if "zap-baseline.py" in s.get("run", ""))
        self.assertNotIn("if", scan)
        self.assertNotIn("|| true", scan["run"])
        self.assertIn(self.ZAP_IMAGE, scan["run"])
        self.assertIn("-c zap-baseline.conf", scan["run"])
        self.assertIn("cp ci/sec/zap-baseline.conf", scan["run"])
        for target in ("http://control-api:8080", "http://ui:3000"):
            self.assertIn(target, scan["run"])
        self.assertIn('--network "${project}_edge"', scan["run"])
        # zap-baseline exits 1 on FAIL and 3 on error; only 0 and 2 (WARN only) pass.
        self.assertRegex(scan["run"], r"0\|2\)")
        self.assertIn("exit 1", scan["run"])
        down = next(s for s in steps if re.search(r"(?m)^\s*make down\s*$", s.get("run", "")))
        self.assertEqual("always()", down.get("if"))
        self.assertIn("_postgres_data", down["run"])  # down -v equivalent
        self.assertLess(steps.index(up), steps.index(scan))
        self.assertLess(steps.index(scan), steps.index(down))
        uploads = [s for s in steps if s.get("uses", "").startswith("actions/upload-artifact@")]
        self.assertEqual(1, len(uploads))
        self.assertEqual("always()", uploads[0].get("if"))

    @needs_sec_workflow
    def test_appsec_job_is_unchanged_by_the_zap_job(self):
        jobs = _sec_workflow()["jobs"]
        self.assertEqual({"appsec", "zap-baseline"}, set(jobs))
        self.assertNotIn("zap", json.dumps(jobs["appsec"]).lower())


class GovulncheckRealOutputTests(unittest.TestCase):
    """Real govulncheck 1.8.0 output (4 vulnerabilities, 3 external modules in sections, summary says 2)."""
    REAL = (Path(__file__).parent / "testdata" / "govulncheck-multi-section-summary.txt").read_text()

    def test_real_output_parses_to_every_section(self):
        findings = run_appsec.parse_govulncheck_text(self.REAL)
        self.assertEqual(
            [("GO-2026-6974", "go.opentelemetry.io/otel/sdk"), ("GO-2026-6974", "go.opentelemetry.io/otel/trace"),
             ("GO-2026-6865", "github.com/klauspost/compress"), ("GO-2026-6859", "stdlib"), ("GO-2026-6809", "stdlib")],
            [(f["id"], f["module"]) for f in findings])

    def test_summary_cannot_claim_more_modules_than_sections(self):
        bad = self.REAL.replace("from 2 modules", "from 4 modules")
        with self.assertRaises(ValueError):
            run_appsec.parse_govulncheck_text(bad)

    def test_summary_claiming_no_modules_with_external_sections_is_refused(self):
        bad = self.REAL.replace("from 2 modules and the Go", "from the Go")
        with self.assertRaises(ValueError):
            run_appsec.parse_govulncheck_text(bad)


if __name__ == "__main__":
    unittest.main()

