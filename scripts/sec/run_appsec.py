#!/usr/bin/env python3
"""Orchestrate the AppSec scanners: gosec, govulncheck, npm/pnpm audit,
Trivy, and gitleaks.

Toolchain pin policy (deploy/toolchain.toml): Trivy `0.74.0`, pnpm
`12.29.0`, and (user-approved 2026-10-01) gosec `2.29.0`, govulncheck
`1.8.0` and gitleaks `8.30.1`. This script never invents a pin and never
falls back to "latest":

  * A scanner runs only if it is installed AND its detected version exactly
    matches the pin. Not installed, version mismatch, or a `--version`
    failure is reported as `blocked`, never as passed.
  * Real scanner results fail closed. gosec (floor) fails on any HIGH
    or MEDIUM finding that ci/sec/gosec-triage.md does not list, by rule and
    the line its row anchors on (: the whole line's text, not an exact
    file:line), as a FALSE POSITIVE or ACCEPTED; LOW findings are reported
    but never fail. govulncheck fails on any vulnerability reachable from this
    repository's code, and gitleaks on any secret in git history. Trivy and
    pnpm audit fail at critical severity. A scanner error, timeout, missing
    report, or a report or triage file that cannot be parsed also fails.
    Nothing is suppressed outside the three reviewed allowlists below; an
    allowlist entry needs a justification and an owner, and changing one is a
    reviewed change.
  * gosec's allowlist is the triage file ci/sec/gosec-triage.md.
  * govulncheck's allowlist is ci/sec/govulncheck-exclusions.json (
    user-approved 2026-10-01). An entry excludes a reachable govulncheck
    finding only on an exact match of advisory ID, module and found version,
    and only until its review date; every other finding still fails. The
    excluded findings are reported, never hidden.
  * gitleaks reads exactly one reviewed allowlist, ci/sec/gitleaks.toml (
    user-approved 2026-10-01): named fake test sentinels, matched by exact
    value in their listed test files, and the entries this repository's own
    history needs, which only the private policy module
    gitleaks_private_policy.py accepts (the public export leaves it out, and
    without it every such entry is refused). The file
    is loaded strictly before gitleaks runs and an invalid or expired entry
    fails the scanner. Inline `gitleaks:allow` comments and any .gitleaksignore
    are not honoured, so nothing outside that reviewed file can suppress a leak.

This script does not download any tool itself. Pinned-tool provisioning
with published-checksum verification is scripts/provision_toolchain.sh
(owned by) run earlier in CI; verify_checksum below is the
reusable check a caller uses on anything it does download before trusting
it, so that guarantee is not silently dropped if a future caller adds a
download step here.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from datetime import date
from pathlib import Path

# Tools with a checked-in pin (deploy/toolchain.toml) this script may
# actually invoke, and how to read their installed version.
PINNED_TOOLS: dict[str, dict[str, object]] = {
    "trivy": {
        "pin": "0.74.0",
        "version_cmd": ["trivy", "--version"],
        "version_pattern": re.compile(r"Version:\s*([0-9][0-9.]*)"),
    },
    "pnpm": {
        "pin": "12.29.0",
        "version_cmd": ["pnpm", "--version"],
        "version_pattern": re.compile(r"([0-9][0-9.]*)"),
    },
    "gosec": {
        "pin": "2.29.0",
        "version_cmd": ["gosec", "-version"],
        "version_pattern": re.compile(r"(?m)^Version:[ \t]*([0-9]+\.[0-9]+\.[0-9]+)[ \t]*$"),
    },
    "govulncheck": {
        "pin": "1.8.0",
        "version_cmd": ["govulncheck", "-version"],
        "version_pattern": re.compile(r"(?m)^Scanner:[ \t]*govulncheck@v([0-9]+\.[0-9]+\.[0-9]+)[ \t]*$"),
    },
    "gitleaks": {
        "pin": "8.30.1",
        "version_cmd": ["gitleaks", "version"],
        "version_pattern": re.compile(r"(?m)^([0-9]+\.[0-9]+\.[0-9]+)[ \t]*$"),
    },
}

SCANNER_ORDER: tuple[str, ...] = ("trivy", "pnpm", "gosec", "govulncheck", "gitleaks")

REPO_ROOT = Path(__file__).resolve().parents[2]
# the reviewed govulncheck allowlist (see the module docstring).
GOVULNCHECK_EXCLUSIONS = REPO_ROOT / "ci" / "sec" / "govulncheck-exclusions.json"
_EXCLUSION_KEYS = {"id", "module", "version", "aliases", "trace", "reason", "owner", "approval", "review_by"}
_VULN_ID = re.compile(r"GO-[0-9]{4}-[0-9]{4,}")
# the reviewed gitleaks allowlist (see the module docstring and the file's header).
GITLEAKS_CONFIG = REPO_ROOT / "ci" / "sec" / "gitleaks.toml"
ROOT = REPO_ROOT  # fix/gosec-triage's name for the same path
# gosec floor: HIGH and MEDIUM fail unless listed in the triage file; LOW is reported only.
GOSEC_TRIAGE = ROOT / "ci" / "sec" / "gosec-triage.md"
GOSEC_FLOOR = ("HIGH", "MEDIUM")
GOSEC_REPORT_ONLY = ("LOW",)
# Triage verdicts that excuse a listed finding. Anything else (untriaged, REAL, ...) does not.
GOSEC_ALLOWING_VERDICTS = ("FALSE POSITIVE", "ACCEPTED")
_TRIAGE_RULE = re.compile(r"G[0-9]{3}")
_TRIAGE_RULE_CELL = re.compile(r"^G[0-9]{3}(?: \(\+G[0-9]{3}(?:, ?G[0-9]{3})*\)| G[0-9]{3})*$")
# a row anchors on its Go file and the whole text of the triaged line, never a line number.
_TRIAGE_ANCHOR = re.compile(r"^([A-Za-z0-9_./-]+\.go) `([^`]+)`$")


def verify_checksum(path: Path, expected_sha256: str) -> bool:
    """True iff path's sha256 matches expected_sha256 (lowercase hex).

    Used by any caller that downloads a pinned binary before trusting it;
    this script itself never downloads anything (see module docstring).
    """
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    return actual.lower() == expected_sha256.lower()


def _installed_version(name: str) -> str | None:
    spec = PINNED_TOOLS[name]
    try:
        result = subprocess.run(
            spec["version_cmd"], capture_output=True, text=True, timeout=15
        )
    except (OSError, subprocess.SubprocessError):
        return None
    match = spec["version_pattern"].search(result.stdout + result.stderr)
    return match.group(1) if match else None


def check_tool(name: str) -> dict[str, str]:
    """Assess one scanner's readiness. Never returns status "pass" here —
    that is reserved for an actual scan result recorded by run_tool()."""
    spec = PINNED_TOOLS[name]
    pin = spec["pin"]
    if shutil.which(name) is None:
        return {
            "tool": name,
            "status": "blocked",
            "reason": f"{name} not installed locally; pinned version {pin} required (never substituting latest)",
        }
    version = _installed_version(name)
    if version != pin:
        return {
            "tool": name,
            "status": "blocked",
            "reason": f"{name} version {version!r} does not match pinned {pin}; refusing to run an unpinned/mismatched binary",
        }
    return {
        "tool": name,
        "status": "ready",
        "reason": f"{name} {version} matches pin {pin}",
        "version": version,
    }


def run_trivy_scan(target: str = ".") -> dict[str, object]:
    """Run a critical-severity Trivy filesystem scan. Caller must have
    already confirmed check_tool("trivy")["status"] == "ready"."""
    cmd = [
        "trivy",
        "fs",
        "--scanners",
        "vuln",
        "--severity",
        "CRITICAL",
        "--exit-code",
        "1",
        "--quiet",
        target,
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    return {
        "tool": "trivy",
        "command": " ".join(cmd),
        "exit_status": result.returncode,
        "status": "fail" if result.returncode != 0 else "pass",
        "result": f"critical finding(s) or scanner error (exit {result.returncode})" if result.returncode != 0 else "no findings",
        "stdout_tail": result.stdout[-4000:],
        "stderr_tail": result.stderr[-4000:],
    }


# The pnpm audits, run from the repository root: the root lockfile, then the console's own lockfile.
PNPM_AUDITS: tuple[tuple[str, ...], ...] = (
    ("pnpm", "audit", "--audit-level", "critical"),
    ("pnpm", "audit", "--audit-level", "critical", "--dir", "console"),
)


def run_pnpm_audit() -> dict[str, object]:
    """Run pnpm audit at critical severity on every lockfile in PNPM_AUDITS; any
    non-zero exit fails. Caller must have already confirmed
    check_tool("pnpm")["status"] == "ready"."""
    results = [subprocess.run(list(cmd), capture_output=True, text=True, timeout=300) for cmd in PNPM_AUDITS]
    failed = [" ".join(cmd) for cmd, result in zip(PNPM_AUDITS, results) if result.returncode != 0]
    exit_status = next((result.returncode for result in results if result.returncode != 0), 0)
    return {
        "tool": "pnpm-audit",
        "command": "; ".join(" ".join(cmd) for cmd in PNPM_AUDITS),
        "exit_status": exit_status,
        "status": "fail" if failed else "pass",
        "result": f"critical finding(s) or scanner error ({', '.join(failed)})" if failed else "no findings",
        "stdout_tail": "".join(result.stdout for result in results)[-4000:],
        "stderr_tail": "".join(result.stderr for result in results)[-4000:],
    }


def _run_scanner(tool: str, cmd: list[str], timeout: int) -> tuple[int | None, str, str, str | None]:
    """Run one scanner; returns (exit status, stdout, stderr, launch error).

    A launch failure or timeout is reported as an error, never as a pass."""
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, "", "", f"{tool} timed out after {timeout}s"
    except OSError as exc:
        return None, "", "", f"{tool} could not start: {exc}"
    return result.returncode, result.stdout, result.stderr, None


def _outcome(tool: str, cmd: list[str], code: int | None, out: str, err: str, problem: str | None, **extra) -> dict[str, object]:
    return {
        "tool": tool,
        "command": " ".join(cmd),
        "exit_status": code,
        "status": "fail" if problem else "pass",
        "result": problem or "no findings",
        "stdout_tail": out[-4000:],
        "stderr_tail": err[-4000:],
        **extra,
    }


def _read_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8")), None
    except (OSError, ValueError) as exc:
        return None, f"report unreadable: {exc}"


_NOSEC_ANNOTATION = re.compile(r"#nosec\b((?:[\s,]+G[0-9]{3})*)")


# What each triaged rule looks for on a line that carries no #nosec: the construct the rule
# names. A row whose line lacks it has drifted (or never pointed at the finding).
_RULE_LINE_PATTERNS = {
    "G101": r"=\s*[\"`]|:\s*[\"`]",
    "G115": r"\b(u?int(8|16|32|64)?|float(32|64)|rune|byte)\(",
    "G124": r"(?i)cookie|httponly|samesite",
    "G202": r"\+|Sprintf|Query|Exec",
    "G204": r"\bexec\.Command|\bCommand(Context)?\(",
    "G301": r"\b(Mkdir|MkdirAll)\b|0o?[0-7]{3}",
    "G302": r"\b(Chmod|OpenFile)\b|0o?[0-7]{3}",
    "G304": r"\b(Open|OpenFile|ReadFile|Stat|Lstat|ReadDir|Readlink|EvalSymlinks)\b|\b[Rr]ead\w*\(",
    "G306": r"\b(WriteFile|OpenFile|Create)\b|0o?[0-7]{3}",
    "G402": r"(?i)tls\.|InsecureSkipVerify|MinVersion|tls",
    "G404": r"\brand\.|\brand\b",
    "G702": r"\b(exec\.Command|Command(Context)?)\b",
    "G703": r"\b(Open|OpenFile|ReadFile|Stat|Lstat|ReadDir|Create|WriteFile|Remove|Rename|Chmod|Mkdir\w*)\b|\b[Rr]ead\w*\(",
    "G704": r"\bhttp\.|\.Do\(|\bGet\(|\bPost\(|NewRequest|Dial",
    "G705": r"\bWrite\w*\(|Fprint|Fprintf|Execute|template",
    "G710": r"(?i)redirect|Location",
}


def _squash(text: str) -> str:
    """Runs of whitespace as one space, so gofmt realigning a const block or a comment does not move an anchor."""
    return " ".join(text.split())


def _line_anchor(text: str) -> str:
    """What a row anchors on for this line: the whole line, code and comment, cut before its first backtick or `|`
    (a table cell cannot hold either), whitespace squashed."""
    return _squash(re.split(r"[`|]", text, maxsplit=1)[0])


def _cut_inside_code(text: str) -> bool:
    """spec: the line holds a backtick or `|` before its // comment starts (anywhere, for a line with no
    comment), so its anchor would stop inside the code. A // inside a string or rune literal or a /* */ block comment
    does not start the comment; a backtick outside a comment is code (it opens a raw string)."""
    quote = None
    i = 0
    while i < len(text):
        ch = text[i]
        if ch in "`|":
            return True
        if quote is not None:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif text.startswith("//", i):
            return False
        elif text.startswith("/*", i):
            # A block comment: a // inside it starts nothing, and a backtick or `|` inside it still falls before the
            # code after it. With no closing */ on the line, whatever follows decides.
            end = text.find("*/", i + 2)
            rest = text[i + 2:] if end < 0 else text[i + 2:end]
            if "`" in rest or "|" in rest:
                return True
            if end < 0:
                return False
            i = end + 2
            continue
        i += 1
    return False


def parse_gosec_triage(text: str) -> list[dict]:
    """The triage rows of the file in order, each {number, rules, file, fragment, allowing, claims_nosec}.

    A table row whose first cell starts with G is a triage row and must read `| rules | path.go `anchor` | verdict |
    reason |`: a repository-relative Go file, one space and the backticked text of the triaged line. A row whose
    reason starts with `#nosec` anchors on a line carrying the annotation, so its anchor holds `#nosec`. Any other
    shape, the old `path.go:line` included, rejects the whole file (ValueError): the floor fails closed."""
    rows = []
    for number, line in enumerate(text.splitlines(), 1):
        cells = [c.strip() for c in line.strip().strip("|").split("|")] if line.lstrip().startswith("|") else []
        if not cells or not cells[0].startswith("G"):
            continue
        if len(cells) < 4 or not _TRIAGE_RULE_CELL.match(cells[0]):
            raise ValueError(f"gosec triage line {number}: malformed row")
        anchor = _TRIAGE_ANCHOR.match(cells[1])
        if anchor is None or not _squash(anchor.group(2)) or not cells[2]:
            raise ValueError(f"gosec triage line {number}: need a file, a backticked fragment of its line and a verdict")
        rel, fragment = anchor.group(1), anchor.group(2)
        if rel.startswith("/") or ".." in rel.split("/"):
            raise ValueError(f"gosec triage line {number}: {rel} is outside the repository")
        claims_nosec = cells[3].lstrip("`").startswith("#nosec")
        if claims_nosec and "#nosec" not in fragment:
            raise ValueError(f"gosec triage line {number}: a #nosec row anchors on its annotation; put #nosec in the fragment")
        rows.append({"number": number, "rules": _TRIAGE_RULE.findall(cells[0]), "file": rel, "fragment": fragment,
                     "allowing": cells[2].upper().startswith(GOSEC_ALLOWING_VERDICTS), "claims_nosec": claims_nosec})
    if not rows:
        raise ValueError("gosec triage file has no triage rows")
    return rows


def resolve_triage_row(row: dict, root: Path) -> int:
    """The one line of the row's file under root whose own anchor equals the row's anchor (equality, not a substring),
    checked as a triaged line. No line, several lines, an unreadable file, a line cut inside its code or a line
    that fails the check raise ValueError."""
    where = f"gosec triage line {row['number']}: {row['file']} `{row['fragment']}`"
    try:
        # Go and gosec count lines by \n only: splitlines() would also break on U+2028, \f, \x1c and the like, and
        # read_text() turns a lone \r into a newline, either of which shifts every line below it.
        lines = (root / row["file"]).read_bytes().decode("utf-8").split("\n")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"{where} unreadable ({exc.__class__.__name__}); re-anchor the row") from exc
    want = _squash(row["fragment"])
    hits = [n for n, text in enumerate(lines, 1) if _line_anchor(text) == want]
    if not hits:
        raise ValueError(f"{where} matches no line; re-anchor the row on the whole triaged line")
    if len(hits) > 1:
        raise ValueError(f"{where} matches lines {', '.join(map(str, hits))}; the anchor must name one line")
    if _cut_inside_code(lines[hits[0] - 1]):
        raise ValueError(f"{where} (line {hits[0]}) is cut inside its code; triage it by hand at full tier")
    _check_triage_row_line(lines[hits[0] - 1], row["rules"], row["claims_nosec"], f"{where} (line {hits[0]})")
    return hits[0]


def _check_triage_row_line(text: str, rules: list[str], claims_nosec: bool, where: str) -> None:
    """A triaged line carries a `#nosec` naming every rule of the row, or (only when the row does not claim a #nosec)
    the construct each rule names. Anything else fails closed."""
    named = set()
    for found in _NOSEC_ANNOTATION.finditer(text):
        named.update(re.findall(r"G[0-9]{3}", found.group(1)))
    missing = [rule for rule in rules if rule not in named]
    if not missing:
        return
    if claims_nosec:
        raise ValueError(f"{where} holds no #nosec naming {', '.join(missing)}; anchor the row on the annotation")
    for rule in missing:
        pattern = _RULE_LINE_PATTERNS.get(rule)
        if pattern is None:
            raise ValueError(f"{where}: no line pattern is known for {rule}; add a #nosec or a pattern")
        if re.search(pattern, text) is None:
            raise ValueError(f"{where} does not hold the construct {rule} names; re-anchor the row")


def load_gosec_triage(path: Path, root: Path | None = None) -> set[tuple[str, str]]:
    """(rule, "file:line") pairs that ci/sec/gosec-triage.md lists as FALSE POSITIVE or ACCEPTED, the line being the
    one each row's anchor resolves to under ``root`` (default: the repository). A malformed row, or an allowing row
    that resolves to no line, several lines or a line that fails its check, raises ValueError."""
    root = ROOT if root is None else root
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"gosec triage file unreadable: {exc}") from exc
    allowed: set[tuple[str, str]] = set()
    for row in parse_gosec_triage(text):
        if row["allowing"]:
            at = resolve_triage_row(row, root)
            for rule in row["rules"]:
                allowed.add((rule, f"{row['file']}:{at}"))
    return allowed


def _gosec_location(issue: dict, root: Path) -> str | None:
    file, line = issue.get("file"), str(issue.get("line", ""))
    start = line.split("-", 1)[0]
    if not isinstance(file, str) or not file or not start.isdigit():
        return None
    path = Path(file)
    rel = path.as_posix()
    if path.is_absolute():
        # Lexical first (a checkout reached through a symlink keeps gosec's paths under root),
        # then fully resolved (e.g. /tmp vs /private/tmp). Outside root never matches a row.
        for base, candidate in ((root, path), (root.resolve(), path.resolve())):
            try:
                rel = candidate.relative_to(base).as_posix()
                break
            except ValueError:
                continue
    return f"{rel}:{start}"


def run_gosec_scan(target: str = "./...") -> dict[str, object]:
    """gosec over every package with the floor. `-no-fail` keeps gosec's exit status for
    scanner errors only; the floor then fails on any HIGH/MEDIUM finding not listed in
    GOSEC_TRIAGE (or an issue it cannot place), a non-zero exit, or a report or triage file that
    is missing or malformed. LOW findings are reported and never fail. Package load errors are
    counted and reported."""
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "gosec.json"
        cmd = ["gosec", "-quiet", "-no-fail", "-fmt", "json", "-out", str(report), target]
        code, out, err, problem = _run_scanner("gosec", cmd, 1800)
        findings: dict[str, int] = {}
        unlisted: list[str] = []
        low_reported: list[str] = []
        listed = 0
        load_errors = 0
        if problem is None and code != 0:
            problem = f"scanner error (exit {code})"
        if problem is None:
            data, problem = _read_json(report)
            if problem is None and (not isinstance(data, dict) or not isinstance(data.get("Issues"), list)):
                problem = "report has no Issues list"
        if problem is None:
            try:
                allowed = load_gosec_triage(GOSEC_TRIAGE)
            except ValueError as exc:
                problem = str(exc)
        if problem is None:
            for issue in data["Issues"]:
                issue = issue if isinstance(issue, dict) else {}
                severity = str(issue.get("severity", "UNKNOWN"))
                rule = str(issue.get("rule_id", ""))
                findings[severity] = findings.get(severity, 0) + 1
                location = _gosec_location(issue, ROOT)
                label = f"{rule or '?'} {location or '?'}"
                if severity in GOSEC_REPORT_ONLY and rule and location:
                    low_reported.append(label)
                elif severity in GOSEC_FLOOR and location and (rule, location) in allowed:
                    listed += 1
                else:
                    unlisted.append(f"{severity} {label}")
            errors = data.get("Golang errors") or {}
            load_errors = len(errors) if isinstance(errors, dict) else 1
            if unlisted:
                problem = f"{len(unlisted)} HIGH/MEDIUM issue(s) not listed in {GOSEC_TRIAGE.name}: " + "; ".join(unlisted[:20])
    outcome = _outcome("gosec", cmd, code, out, err, problem, findings=findings, load_errors=load_errors,
                       unlisted=unlisted, listed=listed, low_reported=low_reported)
    if problem is None:
        outcome["result"] = (f"no unlisted HIGH/MEDIUM issues; {listed} listed in {GOSEC_TRIAGE.name}, "
                             f"{len(low_reported)} LOW reported")
    return outcome


def _reject_duplicate_keys(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError(f"duplicate key in {keys}")
    return dict(pairs)


def load_govulncheck_exclusions(path: Path) -> list[dict[str, object]]:
    """Strictly load the govulncheck exclusion file. Raises ValueError on any
    duplicate or unknown key (exact case), missing or empty field, non-exact
    advisory ID, duplicate ID or invalid review date."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"unreadable: {exc}") from exc
    if not isinstance(data, dict) or set(data) != {"schema_version", "exclusions"}:
        raise ValueError("top level must have exactly schema_version and exclusions")
    if data["schema_version"] != 1 or isinstance(data["schema_version"], bool):
        raise ValueError("unsupported schema_version")
    if not isinstance(data["exclusions"], list):
        raise ValueError("exclusions must be a list")
    seen: set[str] = set()
    for entry in data["exclusions"]:
        if not isinstance(entry, dict) or set(entry) != _EXCLUSION_KEYS:
            raise ValueError(f"entry keys must be exactly {sorted(_EXCLUSION_KEYS)}")
        for key in _EXCLUSION_KEYS - {"aliases"}:
            if not isinstance(entry[key], str) or not entry[key].strip():
                raise ValueError(f"{key} must be a non-empty string")
        if not isinstance(entry["aliases"], list) or not all(isinstance(a, str) and a for a in entry["aliases"]):
            raise ValueError("aliases must be a list of strings")
        if not _VULN_ID.fullmatch(entry["id"]):
            raise ValueError(f"id {entry['id']!r} is not an exact GO-YYYY-NNNN advisory ID")
        if entry["id"] in seen:
            raise ValueError(f"duplicate id {entry['id']}")
        seen.add(entry["id"])
        try:
            date.fromisoformat(entry["review_by"])
        except ValueError as exc:
            raise ValueError(f"review_by: {exc}") from exc
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", entry["review_by"]):
            raise ValueError("review_by must be YYYY-MM-DD")
    return data["exclusions"]


_BLOCK_HEADER = re.compile(r"(?m)^Vulnerability #([1-9][0-9]*): (\S.*)$")
_SUMMARY = re.compile(
    r"Your code is affected by (0|[1-9][0-9]*) (vulnerability|vulnerabilities)"
    r"(?: from (?:([1-9][0-9]*) (module|modules)( and the Go standard library)?"
    r"|(the Go standard library)))?\.")
_GO_RELEASE = re.compile(r"go[1-9][0-9]*\.(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)|(?:beta|rc)[1-9][0-9]*)?")
_STDLIB_PACKAGE = re.compile(r"[A-Za-z0-9_]+(?:/[A-Za-z0-9_.-]+)*")


def parse_govulncheck_text(out: str) -> list[dict[str, str]]:
    """Validate pinned 1.8.0 symbol text; recognizing stdlib never excludes it. One finding per (advisory, module
section): an advisory may list several modules.

    Accepting several Module sections under one advisory is the scoped correction of fail-closed stance on
    that format; it is a parser correction, not an AppSec pass: every section is still validated and an
    unlisted module still fails the scan.

    Known limit (fail-closed, no reproduced occurrence): advisory prose is not distinguished from markers. A line
    whose stripped text starts with "Module", "Standard library", "Found in" or "Fixed in" is read as a marker, so
    such prose makes the whole output unparseable (ValueError, the scan fails) instead of being skipped."""
    sections = re.findall(r"(?m)^===.*$", out)
    if sections and sections != ["=== Symbol Results ==="]:
        raise ValueError("ambiguous or malformed Symbol Results section")
    headers = list(_BLOCK_HEADER.finditer(out))
    candidates = re.findall(r"(?m)^[ \t]*Vulnerability[ \t]*#.*$", out)
    if len(candidates) != len(headers) or (headers and not sections):
        raise ValueError("malformed vulnerability header or missing Symbol Results section")
    findings: list[dict[str, str]] = []
    seen: set[str] = set()
    external_modules: set[str] = set()
    has_stdlib = False
    for index, header in enumerate(headers):
        if int(header.group(1)) != index + 1:
            raise ValueError("vulnerability blocks are not numbered 1..N")
        vid = header.group(2)
        if not _VULN_ID.fullmatch(vid) or vid in seen:
            raise ValueError(f"unrecognized or repeated advisory ID {vid!r}")
        seen.add(vid)
        end = headers[index + 1].start() if index + 1 < len(headers) else len(out)
        block = out[header.end():end]
        lines = block.splitlines()
        # The pinned renderer prints one identity section per affected module under a single advisory:
        # "  Module: <path>" or "  Standard library", each followed by its own Found in (and, for the standard
        # library, Fixed in) lines. Every section is validated exactly as a one-section block always was.
        starts = [i for i, line in enumerate(lines) if line.lstrip().startswith(("Module", "Standard library"))]
        if not starts:
            raise ValueError(f"{vid}: block lacks one exact module or standard-library identity")
        if any(line.lstrip().startswith(("Found in", "Fixed in")) for line in lines[:starts[0]]):
            raise ValueError(f"{vid}: Found in or Fixed in outside a module section")
        advisory_modules: set[str] = set()
        for number, start in enumerate(starts):
            section = lines[start:starts[number + 1] if number + 1 < len(starts) else len(lines)]
            text = "\n".join(section)
            module = re.findall(r"(?m)^  Module: ([^\s@]+)$", section[0])
            stdlib = [line for line in section[:1] if line == "  Standard library"]
            if len(module) + len(stdlib) != 1:
                raise ValueError(f"{vid}: block lacks one exact module or standard-library identity")
            found_candidates = [line for line in section if line.lstrip().startswith("Found in")]
            found = re.findall(r"(?m)^    Found in: ([^\s@]+)@([^\s@]+)$", text)
            if len(found_candidates) != 1 or len(found) != 1:
                raise ValueError(f"{vid}: block lacks one exact Found in line")
            package, version = found[0]
            if stdlib:
                if not _STDLIB_PACKAGE.fullmatch(package) or any(part in (".", "..") for part in package.split("/")):
                    raise ValueError(f"{vid}: unsafe or external standard-library package")
                if not _GO_RELEASE.fullmatch(version):
                    raise ValueError(f"{vid}: malformed standard-library Go version")
                fixed_candidates = [line for line in section if line.lstrip().startswith("Fixed in")]
                fixed = re.findall(r"(?m)^    Fixed in: (N/A|[^\s@]+@[^\s@]+)$", text)
                if len(fixed_candidates) != 1 or len(fixed) != 1:
                    raise ValueError(f"{vid}: block lacks one exact Fixed in line")
                if fixed[0] != "N/A":
                    fixed_package, fixed_version = fixed[0].split("@")
                    if fixed_package != package or not _GO_RELEASE.fullmatch(fixed_version):
                        raise ValueError(f"{vid}: inconsistent standard-library Fixed in identity")
                module_name = "stdlib"
                has_stdlib = True
            else:
                if package != module[0] or module[0] == "stdlib":
                    raise ValueError(f"{vid}: Module does not match Found in identity")
                module_name = module[0]
                external_modules.add(module_name)
            if module_name in advisory_modules:
                raise ValueError(f"{vid}: repeated {module_name} section")
            advisory_modules.add(module_name)
            findings.append({"id": vid, "module": module_name, "version": version})
    summary_candidates = [line for line in out.splitlines() if line.lstrip().startswith("Your code")]
    clean = [line for line in out.splitlines() if line == "No vulnerabilities found."]
    if findings or summary_candidates:
        if len(summary_candidates) != 1:
            raise ValueError("missing or repeated reachable summary")
        summary = _SUMMARY.fullmatch(summary_candidates[0])
        if summary is None:
            raise ValueError("malformed reachable summary")
        count, noun, modules, module_noun, mixed, std = summary.groups()
        if noun != ("vulnerability" if int(count) == 1 else "vulnerabilities"):
            raise ValueError("inconsistent vulnerability summary grammar")
        if modules and module_noun != ("module" if int(modules) == 1 else "modules"):
            raise ValueError("inconsistent module summary grammar")
        if int(count) != len(headers):
            raise ValueError("summary count does not match parsed vulnerability blocks")
        # govulncheck 1.8.0 counts modules per advisory, not per printed Module section: an advisory with
        # sdk and trace sections (GO-2026-6974) adds one to the summary, not two. The summary can therefore
        # be lower than the distinct sections parsed but never higher, and is zero only without any.
        if int(modules or 0) > len(external_modules) or (int(modules or 0) == 0) != (not external_modules):
            raise ValueError("summary module count is inconsistent with the parsed external modules")
        if bool(mixed or std) != has_stdlib:
            raise ValueError("summary standard-library presence does not match parsed findings")
    elif len(clean) != 1:
        raise ValueError("missing clean result or reachable summary")
    if len(clean) > 1 or (clean and findings):
        raise ValueError("contradictory or repeated clean result")
    return findings


def run_govulncheck_scan(target: str = "./...", exclusions: list[dict[str, object]] | None = None,
                         today: date | None = None) -> dict[str, object]:
    """govulncheck in its default (text) mode, whose exit status is 3 when
    reachable vulnerabilities exist. JSON mode always exits 0, so it is not used.

    Exit 3 passes only if every parsed reachable finding exactly matches an
    unexpired entry of ci/sec/govulncheck-exclusions.json; matched
    findings are reported under "excluded". Anything unparseable fails."""
    cmd = ["govulncheck", target]
    code, out, err, problem = _run_scanner("govulncheck", cmd, 1800)
    today = today or date.today()
    reachable: list[str] = []
    excluded: list[dict[str, object]] = []
    unexcluded: list[str] = []
    if problem is None:
        try:
            if exclusions is None:
                exclusions = load_govulncheck_exclusions(GOVULNCHECK_EXCLUSIONS)
        except ValueError as exc:
            problem = f"govulncheck exclusion config invalid: {exc}"
    if problem is None and code not in (0, 3):
        problem = f"scanner error (exit {code})"
    if problem is None:
        try:
            findings = parse_govulncheck_text(out)
        except ValueError as exc:
            problem = f"unparseable govulncheck output (exit {code}): {exc}"
            findings = []
        reachable = list(dict.fromkeys(f["id"] for f in findings))
        if problem is None and code == 0 and findings:
            problem = "exit 0 but vulnerabilities listed"
        elif problem is None and code == 3 and not findings:
            problem = "exit 3 but no vulnerability parsed"
        expired: list[str] = []
        for finding in findings:
            match = next((e for e in exclusions or [] if e["id"] == finding["id"]
                          and e["module"] == finding["module"] and e["version"] == finding["version"]), None)
            if match is not None and date.fromisoformat(str(match["review_by"])) >= today:
                excluded.append({"id": finding["id"], "module": finding["module"], "version": finding["version"],
                                 "owner": match["owner"], "review_by": match["review_by"],
                                 "approval": match["approval"], "reason": match["reason"], "trace": match["trace"]})
            else:
                if finding["id"] not in unexcluded:
                    unexcluded.append(finding["id"])
                if match is not None:
                    expired.append(f"{finding['id']} (exclusion expired {match['review_by']})")
        if problem is None and unexcluded:
            problem = f"{len(unexcluded)} reachable vulnerabilit{'y' if len(unexcluded) == 1 else 'ies'} not excluded: " + ", ".join(
                expired + [v for v in unexcluded if not any(x.startswith(v + " ") for x in expired)])
    outcome = _outcome("govulncheck", cmd, code, out, err, problem,
                       reachable=reachable, excluded=excluded, unexcluded=unexcluded)
    if problem is None and excluded:
        outcome["result"] = f"no unexcluded findings; {len(excluded)} excluded (" + ", ".join(x["id"] for x in excluded) + ")"
    return outcome


_GITLEAKS_ENTRY_KEYS = {"description", "targetRules", "condition", "paths", "regexTarget", "regexes"}
# The only optional key. A production-code (non-test) path is accepted only on an entry pinned to
# exactly one historical commit that the private policy lists, with exactly the path listed for it
# and exact values; the test-path rule is otherwise unchanged. gitleaks then matches the value only
# in that commit, so the same value in any other commit (or at HEAD) still fires.
_GITLEAKS_OPTIONAL_KEYS = {"commits"}
# The private policy module beside this file: the owner and approval form of a reviewed entry, the
# reviewed historical commits with the one path each may name, the evidence line entries and the
# reviewed historical entries. The public export leaves the file out; without it only the short
# description form below loads, and every reviewed, commit-pinned or evidence entry is refused.
PRIVATE_POLICY_PATH = Path(__file__).resolve().with_name("gitleaks_private_policy.py")


def _load_private_policy(path: Path = PRIVATE_POLICY_PATH):
    """The private policy module, or None when its file is absent. A file that is present but does not
    load raises, so a broken policy never reads as no policy."""
    if not path.is_file():
        return None
    spec = importlib.util.spec_from_file_location("gitleaks_private_policy", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PRIVATE_POLICY = _load_private_policy()
# The short description form, id and reason only, as the public export's config writes it. It is accepted
# only for test-file sentinels and only when no entry uses the private policy's reviewed form.
_GITLEAKS_PLAIN_DESCRIPTION = re.compile(r"(?P<id>[a-z0-9]+(?:-[a-z0-9]+)*) \| reason: (?P<reason>[^|]*\S)")
# A literal file path written as an anchored regex: only path characters and escaped dots.
_LITERAL_PATH = re.compile(r"\^((?:[A-Za-z0-9_/-]|\\\.)+)\$")
# Sentinel files: Go tests, testdata, Python tests, UI e2e fixtures, UI unit tests
# (ui/tests/**/*.test.ts[x]) and Playwright specs (ui/e2e/*.spec.ts), and the one more
# path pattern the private policy may add (_sentinel_path).
_TEST_PATH = re.compile(r"(?:[\w./-]+_test\.go|(?:[\w.-]+/)+testdata/[\w./-]+|(?:[\w.-]+/)*test_[\w.-]+\.py"
                        r"|ui/e2e/fixtures/[\w.-]+"
                        r"|ui/tests/[\w./-]+\.test\.tsx?|ui/e2e/[\w.-]+\.spec\.ts)")
# Evidence entries match a whole line; the value must be exactly 64 lowercase hex characters.
_SHA256_VALUE = "[0-9a-f]{64}"


def _sentinel_path(path: str) -> bool:
    """True iff path is a test file or fixture, or matches the private policy's added sentinel pattern."""
    extra = PRIVATE_POLICY.SENTINEL_PATH if PRIVATE_POLICY is not None else None
    return bool(_TEST_PATH.fullmatch(path) or (extra is not None and re.fullmatch(extra, path)))


def _exact_value(pattern: str) -> bool:
    """True iff an anchored regex matches one literal string: escapes, single-character
    classes such as [_] (used so the config never contains a detectable token itself) and
    -{5} are the only regex syntax allowed."""
    if not (pattern.startswith("^") and pattern.endswith("$")) or pattern.endswith("\\$"):
        return False
    body = re.sub(r"\\.|\[[^\]\\^]\]|-\{5\}", "", pattern[1:-1])
    return not re.search(r"[.^$*+?()\[\]{}|\\]", body)


def _literal_from_exact(pattern: str) -> str:
    if not _exact_value(pattern):
        raise ValueError("not an exact value")
    body, out, i = pattern[1:-1], [], 0
    while i < len(body):
        if body.startswith("-{5}", i):
            out.append("-----")
            i += 5
        elif body[i] == "\\" and i + 1 < len(body):
            out.append(body[i + 1])
            i += 2
        elif body[i] == "[" and i + 2 < len(body) and body[i + 2] == "]" and body[i + 1] not in "]\\^":
            out.append(body[i + 1])
            i += 3
        else:
            out.append(body[i])
            i += 1
    return "".join(out)


def load_gitleaks_allowlist(path: Path, today: date | None = None) -> list[dict[str, str]]:
    """Strictly load a gitleaks config (ci/sec/gitleaks.toml) and return one record per allowlist entry.

    Raises ValueError unless: the top level is exactly title + [extend] useDefault = true,
    optionally with [[allowlists]] (no rule overrides, no global allowlist; a config without
    [[allowlists]] is the upstream default rules alone and loads as no entries); every entry has exactly the keys
    description, targetRules (one rule), condition = "AND", paths, regexTarget and regexes;
    and every path and regex is anchored. An entry described as `<id> | reason: <reason>` (the
    public export's form) must be a test-file sentinel (regexTarget secret, no commits). Only with
    the private policy (PRIVATE_POLICY) may an entry instead record id, owner, approval, review_by
    and reason in the policy's form; its owner is the policy's, its review_by has not passed, and
    the two forms never mix in one config. A "secret" entry names literal test-file paths and
    exact values only, unless it is pinned to one historical commit the policy lists. A "line"
    entry, with the policy only, is evidence: paths under the policy's evidence prefix ending .json
    and whole-line regexes holding an exact 64-hex value."""
    today = today or date.today()
    try:
        data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ValueError(f"unreadable: {exc}") from exc
    if set(data) not in ({"title", "extend"}, {"title", "extend", "allowlists"}):
        raise ValueError("top level must be exactly title, [extend] and optionally [[allowlists]]")
    if data["extend"] != {"useDefault": True}:
        raise ValueError("[extend] must be exactly useDefault = true")
    entries = data.get("allowlists", [])
    if not isinstance(entries, list) or ("allowlists" in data and not entries):
        raise ValueError("[[allowlists]] must be a non-empty list")
    records: list[dict[str, str]] = []
    plain_forms: set[bool] = set()
    reviewed_form = PRIVATE_POLICY.DESCRIPTION if PRIVATE_POLICY is not None else None
    for entry in entries:
        if not isinstance(entry, dict) or not (_GITLEAKS_ENTRY_KEYS <= set(entry) <= _GITLEAKS_ENTRY_KEYS | _GITLEAKS_OPTIONAL_KEYS):
            raise ValueError(f"entry keys must be exactly {sorted(_GITLEAKS_ENTRY_KEYS)} (plus commits)")
        meta = reviewed_form.fullmatch(str(entry["description"])) if reviewed_form is not None else None
        plain = _GITLEAKS_PLAIN_DESCRIPTION.fullmatch(str(entry["description"])) if meta is None else None
        if meta is None and plain is None:
            forms = "id, owner, approval, review_by and reason, or only " if reviewed_form is not None else "only "
            raise ValueError(f"description must record {forms}id and reason: {entry['description']!r}")
        plain_forms.add(plain is not None)
        if len(plain_forms) > 1:
            raise ValueError("every entry must use the same description form: owner, approval and review_by on all, or on none")
        record = meta.groupdict() if meta is not None else {**plain.groupdict(), "owner": "", "approval": "", "review_by": ""}
        label = record["id"]
        if plain is not None:
            if entry["regexTarget"] != "secret" or "commits" in entry:
                raise ValueError(f"{label}: an entry without owner and review_by must be a test-file sentinel (regexTarget secret, no commits)")
        else:
            if record["owner"] != PRIVATE_POLICY.OWNER:
                raise ValueError(f"{label}: owner must be {PRIVATE_POLICY.OWNER}")
            try:
                review_by = date.fromisoformat(record["review_by"])
            except ValueError as exc:
                raise ValueError(f"{label}: review_by: {exc}") from exc
            if review_by < today:
                raise ValueError(f"{label}: allowlist entry expired (review_by {record['review_by']})")
        if any(r["id"] == label for r in records):
            raise ValueError(f"duplicate entry id {label}")
        rules, paths, regexes = entry["targetRules"], entry["paths"], entry["regexes"]
        if not (isinstance(rules, list) and len(rules) == 1 and isinstance(rules[0], str)
                and re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", rules[0])):
            raise ValueError(f"{label}: targetRules must name exactly one rule")
        if entry["condition"] != "AND":
            raise ValueError(f"{label}: condition must be AND (path and value must both match)")
        for name, values in (("paths", paths), ("regexes", regexes)):
            if not (isinstance(values, list) and values and all(isinstance(v, str) for v in values)):
                raise ValueError(f"{label}: {name} must be a non-empty list of strings")
            for value in values:
                if not (value.startswith("^") and value.endswith("$")) or value.endswith("\\$"):
                    raise ValueError(f"{label}: {name} entry {value!r} must be anchored with ^ and $")
                try:
                    re.compile(value)
                except re.error as exc:
                    raise ValueError(f"{label}: {name} entry does not compile: {exc}") from exc
        commits = entry.get("commits")
        if PRIVATE_POLICY is not None:
            PRIVATE_POLICY.check_entry(label, entry, record)
        if commits is not None:
            # One pinned historical commit that the private policy lists, its one listed path, exact values only.
            pinned = PRIVATE_POLICY.COMMIT_PINNED_PATHS if PRIVATE_POLICY is not None else {}
            if not (isinstance(commits, list) and len(commits) == 1 and commits[0] in pinned):
                raise ValueError(f"{label}: commits must be exactly one reviewed pinned commit")
            if entry["regexTarget"] != "secret":
                raise ValueError(f"{label}: a commit-pinned entry must target the secret value")
            literal = _LITERAL_PATH.fullmatch(paths[0]) if len(paths) == 1 else None
            if literal is None or literal.group(1).replace("\\.", ".") != pinned[commits[0]]:
                raise ValueError(f"{label}: a commit-pinned entry must name exactly {pinned[commits[0]]}")
            for value in regexes:
                if not _exact_value(value):
                    raise ValueError(f"{label}: commit-pinned regex must match one exact value")
            PRIVATE_POLICY.check_pinned_entry(label, entry, record, _literal_from_exact)
        elif entry["regexTarget"] == "secret":
            for value in paths:
                literal = _LITERAL_PATH.fullmatch(value)
                if literal is None:
                    raise ValueError(f"{label}: sentinel path {value!r} must be one literal file")
                if not _sentinel_path(literal.group(1).replace("\\.", ".")):
                    raise ValueError(f"{label}: sentinel path {value!r} is not a test file or fixture")
            for value in regexes:
                if not _exact_value(value):
                    raise ValueError(f"{label}: sentinel regex must match one exact value")
        elif entry["regexTarget"] == "line" and PRIVATE_POLICY is not None:
            prefix = PRIVATE_POLICY.EVIDENCE_PATH_PREFIX
            for value in paths:
                if not (value.startswith(prefix) and value.endswith("\\.json$")):
                    raise ValueError(f"{label}: evidence path {value!r} must be under {prefix[1:]} and end .json")
            if regexes == [PRIVATE_POLICY.GOSUM_H1_LINE]:
                # The go.sum-shape line is allowed only in the one evidence file the policy names.
                if paths != [PRIVATE_POLICY.GOSUM_H1_PATH]:
                    raise ValueError(f"{label}: the go.sum h1 line regex is allowed only for {PRIVATE_POLICY.GOSUM_H1_PATH}")
            else:
                for value in regexes:
                    body = value.replace(_SHA256_VALUE, "", 1)
                    if _SHA256_VALUE not in value or re.search(r"\[0-9a-f\]", body):
                        raise ValueError(f"{label}: evidence regex must hold exactly one 64-hex value")
        else:
            raise ValueError(f"{label}: regexTarget must be secret (sentinels) or, with the private policy, line (evidence)")
        records.append({**record, "rule": rules[0], "regexTarget": entry["regexTarget"],
                        **({"commit": commits[0]} if commits is not None else {})})
    return records


def gitleaks_command(source: str, report: Path, config: Path, ignore_dir: Path) -> list[str]:
    """The gitleaks invocation: full history of HEAD, redacted, the reviewed config only.
    ignore_dir is an empty directory, so no .gitleaksignore fingerprint list is ever read, and
    inline `gitleaks:allow` comments are ignored."""
    return ["gitleaks", "git", "--log-opts=HEAD", "--redact", "--no-banner", "--exit-code", "1",
            "--config", str(config), "--ignore-gitleaks-allow", "--gitleaks-ignore-path", str(ignore_dir),
            "--report-format", "json", "--report-path", str(report), source]


def run_gitleaks_scan(source: str = ".", today: date | None = None) -> dict[str, object]:
    """gitleaks over the full history of HEAD (redacted; not `--all`, which
    would judge unrelated branches) with the reviewed allowlist. Fails on
    any leak, a non-zero exit, a report that is missing or malformed, or an
    allowlist that is invalid or past its review date (then gitleaks never runs)."""
    config = GITLEAKS_CONFIG
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "gitleaks.json"
        ignore_dir = Path(tmp) / "no-gitleaksignore"
        ignore_dir.mkdir()
        cmd = gitleaks_command(source, report, config, ignore_dir)
        try:
            allowlist = load_gitleaks_allowlist(config, today=today)
        except ValueError as exc:
            return _outcome("gitleaks", cmd, None, "", "", f"gitleaks allowlist config invalid: {exc}",
                            findings={"total": 0}, allowlist=[])
        code, out, err, problem = _run_scanner("gitleaks", cmd, 1800)
        total = 0
        if problem is None:
            data, problem = _read_json(report)
            if problem is None and not isinstance(data, list):
                problem = "report is not a list"
            elif problem is None:
                total = len(data)
        if problem is None and (code != 0 or total):
            problem = f"{total} leak(s), exit {code}"
    outcome = _outcome("gitleaks", cmd, code, out, err, problem, findings={"total": total},
                       allowlist=[{k: e[k] for k in ("id", "rule", "owner", "review_by")} for e in allowlist])
    if problem is None:
        outcome["result"] = f"no findings; reviewed allowlist {config.relative_to(REPO_ROOT) if config.is_relative_to(REPO_ROOT) else config} ({len(allowlist)} entries)"
    return outcome


_RUNNERS = {
    "trivy": "run_trivy_scan",
    "pnpm": "run_pnpm_audit",
    "gosec": "run_gosec_scan",
    "govulncheck": "run_govulncheck_scan",
    "gitleaks": "run_gitleaks_scan",
}
_FAILURE = {
    "trivy": "critical finding(s), see command output",
    "pnpm": "critical finding(s), see command output",
}


def assess_toolchain() -> dict[str, object]:
    """Assess every AppSec scanner. Ready pinned tools are actually run and
    their real results decide pass/fail; missing or mismatched tools are
    reported as blocked and never run and never marked as passed."""
    scanners: list[dict[str, object]] = []
    blocked_by: list[str] = []
    for name in SCANNER_ORDER:
        readiness = check_tool(name)
        if readiness["status"] == "ready":
            runner = globals()[_RUNNERS[name]]
            outcome = runner()
            scanners.append({**readiness, **outcome})
            if outcome["status"] != "pass":
                blocked_by.append(f"{name}: {_FAILURE.get(name, outcome.get('result', 'failed'))}")
        else:
            scanners.append(readiness)
            blocked_by.append(readiness["reason"])
    return {"scanners": scanners, "blocked_by": blocked_by}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, default=None, help="optional path to write scanner JSON summary")
    parser.add_argument("--gosec-triage", type=Path, default=None,
                        help="gosec triage allowlist (the HIGH and MEDIUM floor); default ci/sec/gosec-triage.md")
    args = parser.parse_args(argv)
    if args.gosec_triage is not None:
        global GOSEC_TRIAGE
        GOSEC_TRIAGE = args.gosec_triage

    summary = assess_toolchain()

    for entry in summary["scanners"]:
        stream = sys.stdout if entry["status"] == "pass" else sys.stderr
        print(f"{entry['tool']}: {entry['status']} — {entry.get('result', entry['reason'])}", file=stream)

    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    # Fail closed: any blocked (missing/mismatched) or failed scanner fails
    # this command. This is what keeps a CI run from silently treating
    # "we could not run gosec" as "gosec passed".
    return 1 if summary["blocked_by"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
