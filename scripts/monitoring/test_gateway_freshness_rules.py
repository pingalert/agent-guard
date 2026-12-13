"""the tool-gw freshness alert rules (kill fetch, kill snapshot age, bundle cache age).

Run: python3 -B -m unittest discover -s scripts/monitoring -p 'test_gateway_freshness_rules.py'
"""
from __future__ import annotations

import importlib.util
import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
RULES = ROOT / "deploy/monitoring/rules/p0.yaml"
RECEIVER = ROOT / "deploy/monitoring/test-receiver.yaml"
TEMPLATE = ROOT / "deploy/helm/platform/templates/prometheusrules.yaml"
PAGING = ROOT / "docs/runbooks/paging.md"
GROUP = "p0-gateway-freshness"
RUNBOOK_URL = "https://github.com/pingalert/agent-guard/blob/main/docs/runbooks/paging.md"
# signal: (expr, for, severity)
EXPECTED = {
    "kill_fetch": ('sum(rate(toolgw_kill_fetch_total{result!="stored"}[2m])) > 0', "1m", "warning"),
    "kill_snapshot_age": ("max(toolgw_kill_snapshot_age_seconds) > 30", "30s", "critical"),
    "bundle_age": ("max(toolgw_bundle_cache_age_seconds) > 180", "2m", "warning"),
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


class GatewayFreshnessRules(unittest.TestCase):
    def test_rules_are_pinned(self) -> None:
        rules = groups_of(yaml.safe_load(RULES.read_text(encoding="utf-8")))[GROUP]
        self.assertEqual({r["labels"]["signal"] for r in rules}, set(EXPECTED))
        for rule in rules:
            expr, hold, severity = EXPECTED[rule["labels"]["signal"]]
            self.assertEqual(rule["alert"], "P0GoldenSignalBreach")
            self.assertEqual(rule["expr"].strip(), expr)
            self.assertEqual(rule["for"], hold)
            self.assertEqual(rule["labels"], {"severity": severity, "service": "tool-gw", "signal": rule["labels"]["signal"]})
            self.assertEqual(rule["annotations"]["runbook_url"], RUNBOOK_URL)

    def test_validator_accepts_the_rules_and_routing(self) -> None:
        self.assertEqual(load_validator().main(["--rules", str(RULES), "--receiver", str(RECEIVER)]), 0)

    def test_validator_rejects_a_metric_nothing_emits(self) -> None:
        problems: list[str] = []
        load_validator().check_metrics("max(toolgw_no_such_metric) > 1", problems, "t")
        self.assertTrue(problems)

    def test_helm_template_mirrors_p0_rules(self) -> None:
        mirror = groups_of(template_doc())
        source = groups_of(yaml.safe_load(RULES.read_text(encoding="utf-8")))
        self.assertEqual(list(mirror), list(source))
        for name, rules in source.items():
            self.assertEqual(len(mirror[name]), len(rules), name)
            for got, want in zip(mirror[name], rules):
                for key in ("alert", "for", "labels"):
                    self.assertEqual(got[key], want[key], name)
                self.assertEqual(" ".join(got["expr"].split()), " ".join(want["expr"].split()), name)
                self.assertEqual(got["annotations"]["summary"], want["annotations"]["summary"], name)
                self.assertEqual(got["annotations"]["runbook_url"], want["annotations"]["runbook_url"], name)

    def test_paging_runbook_covers_each_signal(self) -> None:
        text = PAGING.read_text(encoding="utf-8")
        self.assertIn("## Gateway freshness signals (tool-gw)", text)
        for signal in EXPECTED:
            self.assertIn(f"`signal: {signal}`", text)


if __name__ == "__main__":
    unittest.main()
