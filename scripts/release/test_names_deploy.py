"""The renamed deployment names agree across the files that must change together.

Each test reads the files as text and pins one lockstep: the SPIRE entry names the Go writer and the chart's admission
policy share, the Tool Gateway's default policy paths and the charts' mounts, the data plane's SPIFFE trust domain and
the one control-api accepts, and the local compose names. The old
forms are built by concatenation, so that no old name is written here. Standard library only; nothing is rendered or
run.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OLD = ("ent-" + "harness", "ent" + "harness")


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def go_const(rel: str, name: str) -> str:
    match = re.search(rf'^\s*{name}\s*=\s*"([^"]*)"', read(rel), re.M)
    if not match:
        raise AssertionError(f"{rel}: no string constant {name}")
    return match[1]


class SpireEntryNamesTests(unittest.TestCase):
    MODEL = "internal/modules/governance/spireentries/model.go"
    POLICY = "deploy/helm/platform/templates/agent-spire-entries-rbac.yaml"

    def test_admission_policy_reads_the_agent_id_after_the_go_prefix(self):
        prefix = go_const(self.MODEL, "NamePrefix")
        self.assertEqual(prefix, "agent-guard-agent-")
        policy = read(self.POLICY)
        cuts = {int(n) for n in re.findall(r"metadata\.name\.substring\((\d+)\)", policy)}
        self.assertEqual(cuts, {len(prefix)}, "every substring() of the policy must skip exactly the Go prefix")
        self.assertIn(f"'^{prefix}%s$'", policy)

    def test_admission_policy_names_the_go_label_keys(self):
        keys = {go_const(self.MODEL, name) for name in ("ManagedByLabel", "TenantLabel", "AgentLabel")}
        self.assertTrue(all(k.startswith("agentguard.pingalert.io/") for k in keys), keys)
        used = set(re.findall(r"'(agentguard\.pingalert\.io/[a-z-]+)'", read(self.POLICY)))
        self.assertEqual(used, keys)

    def test_controller_manager_class_and_prefix_are_the_go_class(self):
        cls = go_const(self.MODEL, "ClassName")
        self.assertEqual(cls, "agent-guard")
        for rel in ("deploy/helm/platform/values-fragments/spire.yaml", "deploy/helm/platform/templates/spire-server.yaml"):
            text = read(rel)
            self.assertEqual(set(re.findall(r'className:\s*"?([\w.-]+)"?', text)), {cls}, rel)
            self.assertEqual(set(re.findall(r'entryIDPrefix:\s*"?([\w.-]+)"?', text)), {cls}, rel)


class ToolGatewayPathTests(unittest.TestCase):
    def test_default_policy_files_sit_under_the_charts_policy_mount(self):
        defaults = set(re.findall(r'"(/etc/[\w.-]+/policy/[\w.]+\.rego)"',
                                  read("cmd/tool-gw/main.go") + read("cmd/tool-gw/gates.go")))
        self.assertEqual(defaults, {"/etc/agent-guard/policy/authz.rego", "/etc/agent-guard/policy/risk_map.rego",
                                    "/etc/agent-guard/policy/autonomy.rego"})
        for rel in ("deploy/helm/platform/templates/tool-gw.yaml", "deploy/helm/dataplane/templates/tool-gw.yaml",
                    "deploy/helm/tool-gw/templates/deployment.yaml"):
            self.assertIn("mountPath: /etc/agent-guard/policy\n", read(rel), rel)


class TrustDomainTests(unittest.TestCase):
    def test_dataplane_trust_domain_is_the_one_control_api_accepts(self):
        control = re.search(r'- name: CONTROL_API_DATAPLANE_TRUST_DOMAIN\n\s+value: "([^"]+)"\n',
                            read("deploy/helm/platform/templates/control-api.yaml"))[1]
        self.assertEqual(control, "hybrid.agent-guard.invalid")
        dataplane = set(re.findall(r'^\s+trustDomain: "?([\w.-]+)"?$', read("deploy/helm/dataplane/values.yaml"), re.M))
        dataplane |= set(re.findall(r'\$trustDomain := "([^"]+)"', read("deploy/helm/dataplane/templates/mtls.yaml")))
        dataplane |= set(re.findall(r'trust_domain = "([^"]+)"',
                                    read("deploy/helm/dataplane/templates/spire-optional.yaml")))
        self.assertEqual(dataplane, {control}, "the data plane's certificates and SVIDs must name the trust domain "
                                               "control-api accepts")


class LocalComposeNamesTests(unittest.TestCase):
    def test_bucket_and_kms_key_agree(self):
        compose = read("deploy/local/docker-compose.yml")
        buckets = set(re.findall(r"^\s+\w+_BUCKET:\s*(\S+)$", compose, re.M))
        self.assertEqual(buckets, {"agent-guard-local"})
        script = read("scripts/local_compose.py")
        for name in ("BUCKET_NAME", "MINIO_KMS_KEY_NAME"):
            self.assertEqual(re.search(rf'^{name} = "([^"]+)"$', script, re.M)[1], "agent-guard-local", name)
        self.assertEqual(re.search(r'^S3_BUCKET = "([^"]+)"$', read("deploy/local/demo/seed/clients.py"), re.M)[1],
                         "agent-guard-local")

    def test_project_and_image_labels_are_agent_guard(self):
        self.assertIn('return "agent-guard-p0-" + hashlib.sha256', read("scripts/local_compose.py"))
        compose = read("deploy/local/docker-compose.yml")
        labels = set(re.findall(r"^\s+([\w.-]+-source-sha256):", compose, re.M))
        self.assertTrue(labels and all(k.startswith("io.pingalert.agentguard.local.") for k in labels), labels)

    def test_no_old_name_in_the_compose_file(self):
        compose = read("deploy/local/docker-compose.yml").lower()
        left = [old for old in OLD if old in compose.replace(OLD[0] + "/minio-fixture", "")]
        self.assertEqual(left, [])


if __name__ == "__main__":
    unittest.main()
