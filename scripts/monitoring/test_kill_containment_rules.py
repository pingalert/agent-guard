"""the kill containment alert rules (a stalled consumer, failing steps).

Run: python3 -B -m unittest discover -s scripts/monitoring -p 'test_kill_containment_rules.py'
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
CONSUMER = ROOT / "cmd/control-api/kill_contain.go"
GROUP = "p0-kill-containment"
METRIC = "control_api_kill_containment_total"
RUNBOOK_URL = "https://github.com/pingalert/agent-guard/blob/main/docs/runbooks/paging.md"
# signal: (expr, for, severity)
EXPECTED = {
    "kill_containment_stalled": ('sum(increase(control_api_kill_containment_total{kind="pass",result="done"}[2m])) < 1', "3m", "warning"),
    "kill_containment_failed": ('sum(increase(control_api_kill_containment_total{result="failed"}[10m])) > 0', "10m", "warning"),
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


class KillContainmentRules(unittest.TestCase):
    def test_rules_are_pinned(self) -> None:
        rules = groups_of(yaml.safe_load(RULES.read_text(encoding="utf-8")))[GROUP]
        self.assertEqual({r["labels"]["signal"] for r in rules}, set(EXPECTED))
        for rule in rules:
            expr, hold, severity = EXPECTED[rule["labels"]["signal"]]
            self.assertEqual(rule["alert"], "P0GoldenSignalBreach")
            self.assertEqual(rule["expr"].strip(), expr)
            self.assertEqual(rule["for"], hold)
            self.assertEqual(rule["labels"], {"severity": severity, "service": "control-api", "signal": rule["labels"]["signal"]})
            self.assertEqual(rule["annotations"]["runbook_url"], RUNBOOK_URL)

    def test_metric_is_the_consumers(self) -> None:
        source = CONSUMER.read_text(encoding="utf-8")
        self.assertIn(f'Name: "{METRIC}"', source)
        self.assertIn('[]string{"kind", "result"}', source)
        for name, value in (("containPass", "pass"), ("containDone", "done"), ("containFailed", "failed")):
            self.assertRegex(source, rf'{name}\s+= "{value}"')

    def test_validator_accepts_the_rules_and_routing(self) -> None:
        self.assertEqual(load_validator().main(["--rules", str(RULES), "--receiver", str(RECEIVER)]), 0)

    def test_helm_template_mirrors_the_group(self) -> None:
        mirror = groups_of(template_doc())
        source = groups_of(yaml.safe_load(RULES.read_text(encoding="utf-8")))
        self.assertEqual(list(mirror), list(source))
        self.assertEqual(len(mirror[GROUP]), len(source[GROUP]))
        for got, want in zip(mirror[GROUP], source[GROUP]):
            for key in ("alert", "for", "labels"):
                self.assertEqual(got[key], want[key])
            self.assertEqual(" ".join(got["expr"].split()), " ".join(want["expr"].split()))
            self.assertEqual(got["annotations"]["summary"], want["annotations"]["summary"])
            self.assertEqual(got["annotations"]["runbook_url"], want["annotations"]["runbook_url"])

    def test_paging_runbook_covers_each_signal(self) -> None:
        text = PAGING.read_text(encoding="utf-8")
        self.assertIn("## Kill containment signals (control-api)", text)
        for signal in EXPECTED:
            self.assertIn(f"`signal: {signal}`", text)


if __name__ == "__main__":
    unittest.main()
