"""the multi-window burn-rate SLO alert rules and the SLO page.

Run: python3 -B -m unittest discover -s scripts/monitoring -p 'test_burn_rate_rules.py'
"""
from __future__ import annotations

import importlib.util
import re
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
RULES = ROOT / "deploy/monitoring/rules/p0.yaml"
RECEIVER = ROOT / "deploy/monitoring/test-receiver.yaml"
TEMPLATE = ROOT / "deploy/helm/platform/templates/prometheusrules.yaml"
PAGING = ROOT / "docs/runbooks/paging.md"
SLO_DOC = ROOT / "docs/operator/service-level-objectives.md"
GROUP = "p0-slo-burn-rate"
RUNBOOK_URL = "https://github.com/pingalert/agent-guard/blob/main/docs/runbooks/paging.md"

# long window, short window, burn rate, hold time
PAIRS = [("1h", "5m", 14.4, "2m"), ("6h", "30m", 6, "15m"), ("1d", "2h", 3, "1h"), ("3d", "6h", 1, "3h")]
GATEWAY_BAD = 'toolgw_invocations_total{result="unavailable"}'
GATEWAY_ALL = "toolgw_invocations_total"
GATEWAY_FAST = 'toolgw_invocation_duration_seconds_bucket{le="1"}'
GATEWAY_COUNT = "toolgw_invocation_duration_seconds_count"
API_BAD = 'control_api_http_requests_total{status_class="5xx"}'
API_ALL = "control_api_http_requests_total"


def availability(bad: str, total: str):
    return lambda window: f"sum(rate({bad}[{window}])) / sum(rate({total}[{window}]))"


def latency(good: str, total: str):
    return lambda window: f"1 - sum(rate({good}[{window}])) / sum(rate({total}[{window}]))"


# journey: (service, objective, ratio of bad events over a window, severity per pair)
SLOS = {
    "gateway_availability": ("tool-gw", 0.999, availability(GATEWAY_BAD, GATEWAY_ALL), ["critical", "critical", "warning", "warning"]),
    "gateway_latency": ("tool-gw", 0.99, latency(GATEWAY_FAST, GATEWAY_COUNT), ["warning"] * 4),
    "control_api_availability": ("control-api", 0.999, availability(API_BAD, API_ALL), ["critical", "critical", "warning", "warning"]),
}
# threshold written in the rules: burn rate times the budget (one minus the objective)
THRESHOLDS = {
    ("gateway_availability", 0): "0.0144", ("gateway_availability", 1): "0.006", ("gateway_availability", 2): "0.003", ("gateway_availability", 3): "0.001",
    ("gateway_latency", 0): "0.144", ("gateway_latency", 1): "0.06", ("gateway_latency", 2): "0.03", ("gateway_latency", 3): "0.01",
    ("control_api_availability", 0): "0.0144", ("control_api_availability", 1): "0.006", ("control_api_availability", 2): "0.003", ("control_api_availability", 3): "0.001",
}


def load_validator():
    spec = importlib.util.spec_from_file_location("validate_alerts", ROOT / "scripts/monitoring/validate_alerts.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def groups_of(doc: dict) -> dict:
    return {g["name"]: g["rules"] for g in doc["groups"]}


def template_doc() -> dict:
    text = TEMPLATE.read_text(encoding="utf-8")
    text = re.sub(r"\{\{-\s*/\*.*?\*/\s*-\}\}", "", text, flags=re.S)
    kept = [line for line in text.splitlines() if not line.lstrip().startswith("{{")]
    return yaml.safe_load("\n".join(kept))["spec"]


def expected_rules() -> dict:
    """signal -> (expr, for, labels), built from the table above."""
    out = {}
    for key, (service, _objective, ratio, severities) in SLOS.items():
        for index, (long, short, _burn, hold) in enumerate(PAIRS):
            threshold = THRESHOLDS[(key, index)]
            expr = f"({ratio(long)} > {threshold}) and ({ratio(short)} > {threshold})"
            signal = f"{key}_burn_{long}"
            out[signal] = (expr, hold, {"severity": severities[index], "service": service, "signal": signal})
    return out


class BurnRateRules(unittest.TestCase):
    def rules(self) -> list:
        return groups_of(yaml.safe_load(RULES.read_text(encoding="utf-8")))[GROUP]

    def test_thresholds_are_burn_rate_times_budget(self) -> None:
        for key, (_service, objective, _ratio, _severities) in SLOS.items():
            for index, (_long, _short, burn, _hold) in enumerate(PAIRS):
                self.assertAlmostEqual(float(THRESHOLDS[(key, index)]), burn * (1 - objective), places=9, msg=f"{key} {index}")

    def test_rules_are_pinned(self) -> None:
        want = expected_rules()
        rules = self.rules()
        self.assertEqual([r["labels"]["signal"] for r in rules], list(want))
        for rule in rules:
            expr, hold, labels = want[rule["labels"]["signal"]]
            self.assertEqual(rule["alert"], "P0GoldenSignalBreach")
            self.assertEqual(" ".join(rule["expr"].split()), expr)
            self.assertEqual(rule["for"], hold)
            self.assertEqual(rule["labels"], labels)
            self.assertEqual(rule["annotations"]["runbook_url"], RUNBOOK_URL)
            self.assertTrue(rule["annotations"]["summary"] and rule["annotations"]["description"])

    def test_every_pair_has_a_long_and_a_short_window(self) -> None:
        for rule in self.rules():
            windows = re.findall(r"\[(\w+)\]", rule["expr"])
            self.assertEqual(len(windows), 4, rule["labels"]["signal"])
            self.assertEqual(windows[0], windows[1])
            self.assertEqual(windows[2], windows[3])
            self.assertNotEqual(windows[0], windows[2])

    def test_validator_accepts_the_rules_and_routing(self) -> None:
        self.assertEqual(load_validator().main(["--rules", str(RULES), "--receiver", str(RECEIVER)]), 0)

    def test_validator_rejects_a_duplicate_alert_signal(self) -> None:
        rule = {"alert": "P0GoldenSignalBreach", "expr": "max(control_api_dependency_ready) > 0", "for": "1m",
                "labels": {"severity": "warning", "service": "control-api", "signal": "same"},
                "annotations": {"summary": "s", "description": "d", "runbook_url": RUNBOOK_URL}}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rules.yaml"
            path.write_text(yaml.safe_dump({"groups": [{"name": "g", "rules": [rule, dict(rule)]}]}), encoding="utf-8")
            problems: list[str] = []
            load_validator().check_rules(path, problems)
        self.assertTrue(any("already used" in p for p in problems), problems)

    def test_validator_rejects_a_summed_metric_nothing_emits(self) -> None:
        problems: list[str] = []
        load_validator().check_metrics("sum(rate(toolgw_invocation_duration_seconds_sum[1h])) > 1", problems, "t")
        self.assertTrue(problems)

    def test_helm_template_mirrors_the_slo_group(self) -> None:
        mirror = groups_of(template_doc())
        source = groups_of(yaml.safe_load(RULES.read_text(encoding="utf-8")))
        self.assertEqual(list(mirror), list(source))
        self.assertEqual(len(mirror[GROUP]), 12)
        for got, want in zip(mirror[GROUP], source[GROUP]):
            for key in ("alert", "for", "labels"):
                self.assertEqual(got[key], want[key])
            self.assertEqual(" ".join(got["expr"].split()), " ".join(want["expr"].split()))
            self.assertEqual(got["annotations"], want["annotations"])

    def test_paging_runbook_covers_each_signal(self) -> None:
        text = PAGING.read_text(encoding="utf-8")
        self.assertIn("## SLO burn-rate signals", text)
        for key in SLOS:
            self.assertIn(f"{key}_burn_1h", text)

    def test_slo_page_states_each_objective_and_is_not_an_sla(self) -> None:
        text = SLO_DOC.read_text(encoding="utf-8")
        self.assertIn("not a service level agreement", text)
        for needle in ("99.9%", "99%", "1 second", "14.4", "p0-slo-burn-rate", "toolgw_invocations_total", "control_api_http_requests_total"):
            self.assertIn(needle, text)


if __name__ == "__main__":
    unittest.main()
