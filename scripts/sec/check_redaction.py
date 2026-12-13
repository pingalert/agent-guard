#!/usr/bin/env python3
"""Detect unredacted tokens/secrets in rendered log lines (fail-closed).

Scans two JSON fixtures:

  --clean  MUST show zero token/secret-shaped matches (the app's redaction
           worked: sensitive fields are already replaced, e.g. "[REDACTED]").
  --dirty  MUST show at least one match (a known-bad line that redaction
           would have caught, used as a negative control so this checker
           cannot silently stop detecting anything).

and writes the combined result, plus a toolchain-pin assessment of the other
AppSec scanners (see run_appsec.assess_toolchain), to --report. This is the
single evidence file for the AppSec gate.

Fail-closed: an unreadable file, malformed JSON, or a fixture that is not a
JSON array of strings is treated as a failure (never as "nothing found").
An empty fixture is also refused for the same reason.

Token/secret shapes detected here are aligned with the repo's existing
redaction rules (internal/exec/modelgw/redact.go's sensitiveKeys: api_key,
authorization, secret, password, token, access_token, credential(s)) plus
the explicit shapes of the AppSec redaction
requirement: `sk-`, `ghp_`,
`-----BEGIN`, `AWS_SECRET`, `Bearer ey` (a bearer-carried JWT).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

try:
    import run_appsec
except ImportError:  # pragma: no cover - direct script execution
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import run_appsec

assess_toolchain = run_appsec.assess_toolchain

REPO_ROOT = Path(__file__).resolve().parents[2]

# (category, compiled pattern). For "generic_secret_assignment" the value is
# captured in group 2; every other pattern's match text is the whole finding.
PATTERNS: list[tuple[str, "re.Pattern[str]"]] = [
    ("bearer_token", re.compile(r"Bearer\s+[A-Za-z0-9._~+/-]{10,}={0,2}")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}")),
    ("openai_style_api_key", re.compile(r"\bsk-[A-Za-z0-9]{10,}\b")),
    ("github_token", re.compile(r"\bghp_[A-Za-z0-9]{20,}\b")),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("aws_secret", re.compile(r"AWS_SECRET[A-Z_]*\s*[:=]\s*\S+")),
    (
        "credential_url",
        re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s/:@'\"]+:[^\s/:@'\"]+@[^\s/'\"]+"),
    ),
    (
        "generic_secret_assignment",
        re.compile(
            r'(?i)\b(api[_-]?key|apikey|secret|password|token|access[_-]?token|credentials?)\b'
            r'\s*[:=]\s*["\']?([A-Za-z0-9/+_=\-]{12,})["\']?'
        ),
    ),
]

# Values the generic assignment pattern may legitimately match that are
# already-redacted placeholders, not a real secret shape.
_SAFE_VALUES = {"redacted", "null", "none", "changeme", "example"}


def find_secrets(text: str) -> list[dict[str, str]]:
    """Return every token/secret-shaped match in text. Empty means clean."""
    findings: list[dict[str, str]] = []
    for category, pattern in PATTERNS:
        for m in pattern.finditer(text):
            if category == "generic_secret_assignment":
                value = m.group(2)
                bare = value.strip("\"'").strip("*").lower()
                if bare in _SAFE_VALUES or set(bare) <= {"*", "x"}:
                    continue
            findings.append({"category": category, "match": m.group(0)})
    return findings


def _load_lines(path: Path) -> list[str]:
    """Fail closed: any read/parse/shape error raises ValueError."""
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot read fixture {path}: {exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"malformed JSON fixture {path}: {exc}") from exc
    if not isinstance(data, list) or not all(isinstance(x, str) for x in data):
        raise ValueError(f"fixture {path} must be a JSON array of log line strings")
    if not data:
        raise ValueError(f"fixture {path} is empty; refusing to treat as clean")
    return data


def scan_fixture(path: Path) -> list[dict[str, object]]:
    """Fail closed: propagates _load_lines errors; never returns [] for a
    file it could not read."""
    findings: list[dict[str, object]] = []
    for index, line in enumerate(_load_lines(path)):
        for finding in find_secrets(line):
            findings.append({"line_index": index, **finding})
    return findings


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _current_commit() -> str:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
            cwd=REPO_ROOT,
            timeout=10,
        )
        return result.stdout.strip()
    except Exception:
        return "unknown"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clean", required=True, type=Path, help="fixture that must show zero findings")
    parser.add_argument("--dirty", required=True, type=Path, help="fixture that must show at least one finding")
    parser.add_argument("--report", required=True, type=Path, help="path to write gate evidence JSON")
    args = parser.parse_args(argv)

    started = datetime.now(timezone.utc)
    command_results: list[dict[str, object]] = []
    fixture_hashes: dict[str, str] = {}
    findings_by_fixture: dict[str, object] = {}
    status = "pass"

    for label, path, must_be_empty in (("clean", args.clean, True), ("dirty", args.dirty, False)):
        try:
            findings = scan_fixture(path)
            fixture_hashes[str(path)] = _sha256(path)
            findings_by_fixture[label] = findings
            ok = (not findings) if must_be_empty else bool(findings)
            if not ok:
                status = "fail"
            command_results.append(
                {"command": f"scan:{label}:{path}", "exit_status": 0 if ok else 1}
            )
        except ValueError as exc:
            status = "fail"
            findings_by_fixture[label] = {"error": str(exc)}
            command_results.append({"command": f"scan:{label}:{path}", "exit_status": 1})

    # The scanner/toolchain-pin assessment is recorded as evidence alongside
    # the redaction result, but it does not change this command's own exit
    # status: check_redaction's job is the redaction fixture check. A
    # missing or version-mismatched scanner (every scanner is pinned) is reported
    # honestly (never as "passed") in blocked_by/appsec_scanners, and it is that non-empty blocked_by list
    # — not a fabricated pass — that must gate release acceptance for the
    # scanners it names.
    toolchain = assess_toolchain()

    finished = datetime.now(timezone.utc)
    commit = _current_commit()
    local_tests = [f"{cr['command']}: exit {cr['exit_status']}" for cr in command_results]
    pins = ", ".join(f"{name} {spec['pin']}" for name, spec in run_appsec.PINNED_TOOLS.items())
    limitations = [
        f"Every AppSec scanner is pinned in deploy/toolchain.toml ({pins}). "
        "scripts/sec/run_appsec.py runs a scanner only when the installed "
        "binary matches its pin exactly; a missing or mismatched binary is reported as blocked, "
        "never as passed, and appears in blocked_by.",
        "Scanner allowlists are reviewed files only: ci/sec/gosec-triage.md (HIGH and MEDIUM floor), "
        "ci/sec/govulncheck-exclusions.json and ci/sec/gitleaks.toml; see appsec_scanners "
        "for what each run excluded or listed.",
        "This command's own exit status reflects the redaction fixtures only; the scanner gate is "
        "run_appsec.py's exit status (sec.yml step 'Run pinned scanners').",
        "Hosted CI was not run by this command; hosted_ci is not_run.",
    ]
    report = {
        "source_binding": "commit_bound",
        "implementation_commit": commit,
        "hosted_ci": "not_run",
        "environment": f"local {platform.system().lower()}/{platform.machine()}",
        "produced_at_utc": finished.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "toolchain": {
            "python": platform.python_version(),
            **{f"{name}_pin": spec["pin"] for name, spec in run_appsec.PINNED_TOOLS.items()},
        },
        "local_tests": local_tests,
        "status": status,
        "started_at": started.isoformat(),
        "finished_at": finished.isoformat(),
        "findings": findings_by_fixture,
        "fixture_hashes": fixture_hashes,
        "command_results": command_results,
        "appsec_scanners": toolchain["scanners"],
        "blocked_by": toolchain["blocked_by"],
        "limitations": limitations,
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if status == "fail":
        print(f"check_redaction: FAIL — see {args.report}", file=sys.stderr)
        return 1
    print(f"check_redaction: PASS (redaction fixtures) — see {args.report}")
    if toolchain["blocked_by"]:
        print(
            f"check_redaction: note — {len(toolchain['blocked_by'])} scanner(s) blocked "
            "(missing, version-mismatched or failing); see blocked_by in the report",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
