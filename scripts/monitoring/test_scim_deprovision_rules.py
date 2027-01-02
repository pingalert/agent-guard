"""The SCIM deprovision alert rule: a deactivated user has sign-ins that an operator must decide.

Run: python3 -B -m unittest discover -s scripts/monitoring -p 'test_scim_deprovision_rules.py'
"""
from __future__ import annotations

import re
import unittest

import yaml

import test_kill_containment_rules as shared

GROUP = "p0-scim-deprovision"
METRIC = "control_api_scim_deprovision_logins_total"
SIGNAL = "scim_deprovision_logins_unclear"


def rule_of(groups: dict) -> dict:
    (rule,) = groups[GROUP]
    return rule


class ScimDeprovisionRule(unittest.TestCase):
    def setUp(self) -> None:
        self.rule = rule_of(shared.groups_of(yaml.safe_load(shared.RULES.read_text(encoding="utf-8"))))

    def test_rule_is_pinned(self) -> None:
        self.assertEqual(self.rule["alert"], "P0GoldenSignalBreach")
        self.assertEqual(self.rule["expr"], f'sum(increase({METRIC}{{result="unclear"}}[1h])) > 0')
        self.assertEqual(self.rule["for"], "1m")
        self.assertEqual(self.rule["labels"], {"severity": "warning", "service": "control-api", "signal": SIGNAL})
        self.assertEqual(self.rule["annotations"]["runbook_url"], shared.RUNBOOK_URL)

    def test_metric_is_the_control_apis(self) -> None:
        self.assertIn(f'Name: "{METRIC}"', (shared.ROOT / "cmd/control-api/mount.go").read_text(encoding="utf-8"))
        self.assertRegex((shared.ROOT / "cmd/control-api/scim.go").read_text(encoding="utf-8"), r'loginsUnclear\s+= "unclear"')

    def test_validator_accepts_the_rule_and_routing(self) -> None:
        self.assertEqual(shared.load_validator().main(["--rules", str(shared.RULES), "--receiver", str(shared.RECEIVER)]), 0)

    def test_helm_template_mirrors_the_rule(self) -> None:
        mirror = rule_of(shared.groups_of(shared.template_doc()))
        for key in ("alert", "expr", "for", "labels"):
            self.assertEqual(mirror[key], self.rule[key])
        for key in ("summary", "description", "runbook_url"):
            self.assertEqual(" ".join(mirror["annotations"][key].split()), " ".join(self.rule["annotations"][key].split()))

    def test_paging_runbook_says_what_to_do(self) -> None:
        text = shared.PAGING.read_text(encoding="utf-8")
        section = re.search(r"\n## SCIM deprovision signal \(control-api\)\n(.*?)(?=\n## |\Z)", text, re.S)
        self.assertIsNotNone(section)
        self.assertIn(f"`signal: {SIGNAL}`", section.group(1))
        self.assertIn("section 7", section.group(1))
        self.assertIn("\n### 7. Finish a deactivation", (shared.ROOT / "docs/runbooks/scim-provisioning.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
