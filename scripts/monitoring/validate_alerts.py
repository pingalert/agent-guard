#!/usr/bin/env python3
"""Validate P0 golden-signal alert rules and the local test receiver config.

Validates the alert rules and the receiver configuration. A missing
receiver secret, an invalid rule, an absent runbook, a raw tenant or
customer label, or an unrouted P0 alert each fail this validator.

Checked against `--rules` (a plain Prometheus rule-group file, e.g.
deploy/monitoring/rules/p0.yaml):
  - well-formed `groups: [{name, rules: [...]}]` structure;
  - every rule has `alert`, `expr`, `for`, `labels`, `annotations`;
  - `labels` uses only the allowed keys (service, environment,
    severity, pack, and a bounded `signal` classifier — see the header
    comment in deploy/monitoring/rules/p0.yaml for why `signal` is
    included) and never a tenant/customer/principal identifier or a
    UUID-shaped label value;
  - `labels.severity` is one of critical/warning/info;
  - `expr` only references metric names in ALLOWED_METRICS (the metrics
    internal/shared/telemetry/otel.go actually registers) and has balanced
    parens/braces/brackets;
  - `annotations.runbook_url` points at a `docs/runbooks/<id>.md` path that
    (a) exists, (b) is catalogued in docs/runbooks/index.yaml, and (c) has
    RunbookV1 frontmatter whose own `alertname` matches this rule's `alert`
    and whose own `url` matches this rule's `runbook_url` exactly (reusing
    scripts/runbooks/validate_runbooks.py's frontmatter parser rather than
    forking it).

Checked against `--receiver` (a literal Alertmanager config, e.g.
deploy/monitoring/test-receiver.yaml, used only for the local synthetic
test in scripts/test_alerts.sh):
  - `route`/`receivers` structure is present;
  - every distinct `alert` name from the rules file has a `route.routes[]`
    entry that matches it to a *named, non-default* receiver ("missing
    receiver" / "unrouted P0 alert" failure modes);
  - that receiver has at least one `webhook_configs` entry;
  - no `pagerduty_configs` block and no `webhook_configs[].url` that is not
    loopback/host.docker.internal ("missing receiver secret" failure mode:
    a real secret must never be committed to this file; local-only literal
    URLs are the sole exception, gated on the "LOCAL TEST ONLY" file
    marker).

Usage:
    python3 scripts/monitoring/validate_alerts.py \
        --rules deploy/monitoring/rules/p0.yaml \
        --receiver deploy/monitoring/test-receiver.yaml \
        [--report .local/monitoring/validate-alerts.json]
"""
from __future__ import annotations

import argparse
import datetime
import json
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse

try:
    import yaml
except ImportError:  # pragma: no cover
    print("ERROR: PyYAML is required (python3 -c 'import yaml' failed)", file=sys.stderr)
    raise SystemExit(1)

REPO_ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(0, str(REPO_ROOT / "scripts" / "runbooks"))
from validate import IndexFormatError, parse_index  # noqa: E402
from validate_runbooks import extract_frontmatter, parse_frontmatter  # noqa: E402

# Metrics genuinely registered by internal/shared/telemetry/otel.go. A rule
# `expr` referencing anything else never fires and is rejected.
ALLOWED_METRICS = {
    "control_api_http_requests_total",
    "control_api_http_request_duration_seconds_bucket",
    "control_api_http_request_duration_seconds_sum",
    "control_api_http_request_duration_seconds_count",
    "control_api_telemetry_dropped_spans_total",
    "control_api_dependency_ready",
    # tool-gw loader metrics (internal/exec/toolgw/bundle_fetch.go, kill_fetch.go).
    "toolgw_kill_fetch_total",
    "toolgw_kill_snapshot_age_seconds",
    "toolgw_bundle_cache_age_seconds",
    # tool-gw call SLIs (internal/exec/toolgw/gateway.go).
    "toolgw_invocations_total",
    "toolgw_invocation_duration_seconds_bucket",
    "toolgw_invocation_duration_seconds_count",
    # control-api kill containment (cmd/control-api/kill_contain.go).
    "control_api_kill_containment_total",
    # control-api SCIM deprovision (cmd/control-api/scim.go).
    "control_api_scim_deprovision_logins_total",
}

# PromQL aggregation/range/comparison keywords and functions that appear as
# bare identifiers in an expr but are not metric names.
PROMQL_KEYWORDS = {
    "sum", "rate", "clamp_min", "clamp_max", "histogram_quantile", "by", "on",
    "without", "le", "avg", "max", "min", "count", "irate", "increase",
    "absent", "absent_over_time", "vector", "scalar", "bool", "and", "or",
    "unless", "group_left", "group_right", "offset", "ignoring",
}
IDENTIFIER_RE = re.compile(r"[A-Za-z_:][A-Za-z0-9_:]*")

ALLOWED_LABEL_KEYS = {"service", "environment", "severity", "pack", "signal"}
FORBIDDEN_LABEL_KEY_RE = re.compile(r"tenant|customer|principal|account|org(anization)?", re.IGNORECASE)
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
VALID_SEVERITIES = {"critical", "warning", "info"}
RUNBOOK_REF_RE = re.compile(r"docs/runbooks/([\w.-]+)\.md")
LOCAL_TEST_ONLY_MARKER = "LOCAL TEST ONLY"
ALLOWED_WEBHOOK_HOSTS = {"127.0.0.1", "localhost", "host.docker.internal"}


def fail(problems: list[str], msg: str) -> None:
    problems.append(msg)


def check_balanced(expr: str) -> bool:
    pairs = {")": "(", "]": "[", "}": "{"}
    stack: list[str] = []
    for ch in expr:
        if ch in "([{":
            stack.append(ch)
        elif ch in ")]}":
            if not stack or stack.pop() != pairs[ch]:
                return False
    return not stack


RANGE_DURATION_RE = re.compile(r"\[\s*[0-9]+[smhdwy]\s*\]")
QUOTED_STRING_RE = re.compile(r'"[^"]*"')


def check_metrics(expr: str, problems: list[str], rule_label: str) -> None:
    if not check_balanced(expr):
        fail(problems, f"{rule_label}: expr has unbalanced parens/braces/brackets: {expr!r}")
        return
    # Strip quoted label-matcher values (e.g. "5xx") and range-vector
    # durations (e.g. [5m]) before tokenizing: neither is a PromQL
    # identifier, but both contain letters that the identifier regex would
    # otherwise mistake for a bare (and therefore metric-shaped) name.
    scrubbed = QUOTED_STRING_RE.sub('""', expr)
    scrubbed = RANGE_DURATION_RE.sub("[]", scrubbed)
    for tok in IDENTIFIER_RE.findall(scrubbed):
        if tok in PROMQL_KEYWORDS:
            continue
        if tok in ALLOWED_METRICS:
            continue
        # label keys/values (e.g. status_class, dependency, le, 5xx-adjacent
        # strings) are quoted or appear inside {..}; a bare identifier
        # outside ALLOWED_METRICS and PROMQL_KEYWORDS that is not a label
        # key we recognize is suspicious enough to flag, EXCEPT the small
        # set of label keys these specific metrics carry.
        if tok in {"status_class", "dependency", "method", "result", "kind"}:
            continue
        fail(problems, f"{rule_label}: expr references a name that is not an allowed metric, PromQL keyword, or known label key: {tok!r} in {expr!r}")


def load_yaml(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def check_rules(rules_path: Path, problems: list[str]) -> list[dict]:
    doc = load_yaml(rules_path)
    groups = doc.get("groups")
    if not isinstance(groups, list) or not groups:
        fail(problems, f"{rules_path}: missing non-empty top-level 'groups' list")
        return []

    rules: list[dict] = []
    seen_signals: dict[tuple, str] = {}
    for gi, group in enumerate(groups):
        group_rules = group.get("rules") if isinstance(group, dict) else None
        if not isinstance(group_rules, list) or not group_rules:
            fail(problems, f"{rules_path}: groups[{gi}] has no non-empty 'rules' list")
            continue
        for ri, rule in enumerate(group_rules):
            label = f"{rules_path}: groups[{gi}].rules[{ri}]"
            if not isinstance(rule, dict):
                fail(problems, f"{label}: not a mapping")
                continue
            for field in ("alert", "expr", "for", "labels", "annotations"):
                if field not in rule:
                    fail(problems, f"{label}: missing required field {field!r}")
            alertname = rule.get("alert")
            expr = rule.get("expr")
            labels = rule.get("labels") or {}
            annotations = rule.get("annotations") or {}

            if isinstance(expr, str):
                check_metrics(expr, problems, label)
            elif "expr" in rule:
                fail(problems, f"{label}: expr must be a string")

            if isinstance(labels, dict):
                for key, value in labels.items():
                    if key not in ALLOWED_LABEL_KEYS:
                        fail(problems, f"{label}: label key {key!r} is not in the allowed set {sorted(ALLOWED_LABEL_KEYS)}")
                    if FORBIDDEN_LABEL_KEY_RE.search(key):
                        fail(problems, f"{label}: label key {key!r} looks tenant/customer-identifying")
                    if isinstance(value, str) and UUID_RE.match(value):
                        fail(problems, f"{label}: label {key!r} has a UUID-shaped value (possible raw tenant/principal ID): {value!r}")
                if labels.get("severity") not in VALID_SEVERITIES:
                    fail(problems, f"{label}: labels.severity must be one of {sorted(VALID_SEVERITIES)}, got {labels.get('severity')!r}")
                if not labels.get("service"):
                    fail(problems, f"{label}: labels.service is required and must be non-empty")
            else:
                fail(problems, f"{label}: labels must be a mapping")

            runbook_url = annotations.get("runbook_url") if isinstance(annotations, dict) else None
            if not runbook_url:
                fail(problems, f"{label}: annotations.runbook_url is required (every routed alert must link an executable runbook)")
            elif not isinstance(annotations, dict) or not annotations.get("summary") or not annotations.get("description"):
                fail(problems, f"{label}: annotations.summary and annotations.description are required")

            signal = labels.get("signal") if isinstance(labels, dict) else None
            if signal:
                # Alertmanager groups by (alertname, signal): two rules sharing both fold into one page.
                first = seen_signals.setdefault((alertname, signal), label)
                if first != label:
                    fail(problems, f"{label}: signal {signal!r} of alert {alertname!r} is already used by {first}")

            rules.append({
                "alert": alertname,
                "severity": labels.get("severity") if isinstance(labels, dict) else None,
                "signal": labels.get("signal") if isinstance(labels, dict) else None,
                "runbook_url": runbook_url,
            })

    return rules


def check_runbook_links(rules: list[dict], problems: list[str]) -> None:
    index_path = REPO_ROOT / "docs" / "runbooks" / "index.yaml"
    try:
        entries = parse_index(index_path.read_text(encoding="utf-8"))
    except (IndexFormatError, OSError) as exc:
        fail(problems, f"cannot read/parse {index_path}: {exc}")
        return
    catalogued = {e.id: e.path for e in entries}

    for r in rules:
        url = r.get("runbook_url")
        if not url:
            continue
        m = RUNBOOK_REF_RE.search(url)
        if not m:
            fail(problems, f"alert {r['alert']!r}: runbook_url {url!r} does not contain a docs/runbooks/<id>.md path")
            continue
        rid = m.group(1)
        if rid not in catalogued:
            fail(problems, f"alert {r['alert']!r}: runbook id {rid!r} (from {url!r}) is not catalogued in {index_path}")
            continue
        rb_path = REPO_ROOT / catalogued[rid]
        if not rb_path.is_file():
            fail(problems, f"alert {r['alert']!r}: runbook file does not exist: {rb_path}")
            continue
        text = rb_path.read_text(encoding="utf-8")
        raw = extract_frontmatter(text)
        if raw is None:
            fail(problems, f"alert {r['alert']!r}: runbook {rb_path} has no RunbookV1 frontmatter")
            continue
        try:
            fm = parse_frontmatter(raw)
        except ValueError as exc:
            fail(problems, f"alert {r['alert']!r}: runbook {rb_path} frontmatter unparsable: {exc}")
            continue
        if fm.get("alertname") != r["alert"]:
            fail(problems, f"alert {r['alert']!r}: runbook {rb_path} frontmatter alertname is {fm.get('alertname')!r}, expected {r['alert']!r}")
        if fm.get("url") != url:
            fail(problems, f"alert {r['alert']!r}: runbook_url {url!r} does not equal runbook {rb_path} frontmatter url {fm.get('url')!r}")


def check_receiver(receiver_path: Path, rules: list[dict], problems: list[str]) -> None:
    text = receiver_path.read_text(encoding="utf-8")
    doc = load_yaml(receiver_path)

    if LOCAL_TEST_ONLY_MARKER not in text:
        fail(problems, f"{receiver_path}: must be marked '{LOCAL_TEST_ONLY_MARKER}' in a header comment (this file is loaded verbatim into a throwaway local Alertmanager container, never a real environment)")

    route = doc.get("route")
    receivers = doc.get("receivers")
    if not isinstance(route, dict):
        fail(problems, f"{receiver_path}: missing top-level 'route'")
        route = {}
    if not isinstance(receivers, list) or not receivers:
        fail(problems, f"{receiver_path}: missing non-empty top-level 'receivers'")
        receivers = []

    receivers_by_name = {r.get("name"): r for r in receivers if isinstance(r, dict)}
    default_receiver = route.get("receiver")
    routes = route.get("routes") or []

    for recv in receivers:
        if not isinstance(recv, dict):
            continue
        if "pagerduty_configs" in recv:
            fail(problems, f"{receiver_path}: receiver {recv.get('name')!r} uses pagerduty_configs; this local-test file must use a plaintext webhook only, never a real PagerDuty integration key")
        for wc in recv.get("webhook_configs", []) or []:
            url = wc.get("url")
            if url:
                host = urlparse(url).hostname
                if host not in ALLOWED_WEBHOOK_HOSTS:
                    fail(problems, f"{receiver_path}: receiver {recv.get('name')!r} webhook_configs.url host {host!r} is not loopback/host.docker.internal; a real receiver URL must never be committed here")
            elif not wc.get("url_file"):
                fail(problems, f"{receiver_path}: receiver {recv.get('name')!r} webhook_configs entry has neither url nor url_file")

    alertnames = sorted({r["alert"] for r in rules if r.get("alert")})
    for alertname in alertnames:
        matched = None
        for rt in routes:
            if not isinstance(rt, dict):
                continue
            match = rt.get("match") or {}
            if match.get("alertname") == alertname:
                matched = rt
                break
        if matched is None:
            fail(problems, f"{receiver_path}: no route.routes[] entry matches alertname {alertname!r} (unrouted P0 alert)")
            continue
        recv_name = matched.get("receiver")
        if not recv_name or recv_name == default_receiver:
            fail(problems, f"{receiver_path}: alertname {alertname!r} is routed to the default/unnamed receiver, not a dedicated paging receiver")
            continue
        recv = receivers_by_name.get(recv_name)
        if recv is None:
            fail(problems, f"{receiver_path}: route for {alertname!r} references undefined receiver {recv_name!r}")
            continue
        if not recv.get("webhook_configs"):
            fail(problems, f"{receiver_path}: receiver {recv_name!r} (for alertname {alertname!r}) has no webhook_configs (missing receiver secret/path)")


def _git(*args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=REPO_ROOT, text=True).strip()


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rules", required=True, type=Path)
    parser.add_argument("--receiver", required=True, type=Path)
    parser.add_argument("--report", required=False, type=Path)
    args = parser.parse_args(argv)

    problems: list[str] = []

    for label, path in (("rules", args.rules), ("receiver", args.receiver)):
        if not path.is_file():
            print(f"ERROR: {label} file not found: {path}", file=sys.stderr)
            return 1

    rules = check_rules(args.rules, problems)
    if rules:
        check_runbook_links(rules, problems)
    check_receiver(args.receiver, rules, problems)

    ok = not problems
    if ok:
        print(f"PASS: {len(rules)} alert rule(s) in {args.rules} validated against {args.receiver}; every alert is routed to a webhook receiver and links a catalogued, matching runbook.")
    else:
        print("FAIL:")
        for p in problems:
            print(f"  - {p}")

    if args.report:
        try:
            commit = _git("rev-parse", "HEAD")
        except Exception:
            commit = "unknown"
        try:
            dirty = _git("status", "--porcelain") != ""
        except Exception:
            dirty = None
        evidence = {
            "schema_version": 1,
            "check": "validate_alerts",
            "source_commit": commit,
            "source_tree_dirty": dirty,
            "produced_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "environment": f"local {sys.platform}",
            "python": sys.version.split()[0],
            "rules_path": str(args.rules),
            "receiver_path": str(args.receiver),
            "rule_count": len(rules),
            "problems": problems,
            "all_commands_passed": ok,
            "hosted_ci": "not_run",
        }
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"evidence written to {args.report}")

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
