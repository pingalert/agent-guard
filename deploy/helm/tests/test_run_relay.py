""" render tests: the hosted run relay. Off (the default, agp.tools.gateway.runRelay in the
agp-tools fragment) nothing of it renders; on, tool-gw gets the TOOLGW_RUN_RELAY* variables and the egress
rule to control-api:8444, and control-api gets the service listener, the allowlist group agent-run-relay
(exactly the two run routes) with tool-gw as its single caller, the ingress rule, and a checksum of the
allowlist on its pod template so a change of it rolls the pods.

Run: python3 -m unittest discover -s deploy/helm/tests
"""
import json, re, shutil, subprocess, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PLATFORM = ROOT / "deploy/helm/platform"
HELM = shutil.which("helm")
KUBE = ["--kube-version", "1.37.0"]
GATEWAY = ("controlApi.modelGateway.file=demo", "controlApi.modelGateway.keySecretName=model-gateway-keys", "objectStore.endpoint=https://objects.example.invalid")
MODEL = "controlApi.injectionModel=demo-chat"
RUNS = ["POST /v1/agents/{id}/runs", "POST /v1/agents/{id}/runs/{run}/end"]


def run(*args):
    return subprocess.run([HELM, *args], capture_output=True, text=True)


def doc(stream, kind, name):
    for d in re.split(r"(?m)^---[ \t]*$", stream):
        if re.search(rf"(?m)^kind: {kind}\nmetadata:\n  name: {re.escape(name)}\n", d):
            return d
    return ""


@unittest.skipUnless(HELM, "helm not on PATH: run relay render tests skipped")
class RunRelay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="ah-0135-")
        cls.chart = Path(cls.tmp.name) / "platform"
        shutil.copytree(PLATFORM, cls.chart)
        frag = cls.chart / "values-fragments"
        cls.tools_off = ("agp:\n  tools:\n    enabled: true\n    gateway:\n      image: \"example.org/tool-gw@sha256:" + "b" * 64 + "\"\n"
                         "      replicas: 2\n      riskMapConfigMap: \"tool-gw-risk-map\"\n      hitlEnabled: false\n      ingressNamespaces: [\"agents\"]\n")
        kill = (frag / "kill.yaml").read_text()
        for old, new in (("kill:\n  enabled: false", "kill:\n  enabled: true"), ('keyId: ""', 'keyId: "kill-1"'),
                         ('publicKeySecretName: ""', 'publicKeySecretName: "kill-pub"'), ('signingKeySecretName: ""', 'signingKeySecretName: "kill-sign"')):
            assert old in kill
            kill = kill.replace(old, new, 1)
        (frag / "kill.yaml").write_text(kill)
        cls.identity = (frag / "agp-identity.yaml").read_text()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        (self.chart / "values-fragments/agp-identity.yaml").write_text(self.identity)

    def tools(self, extra=""):
        (self.chart / "values-fragments/agp-tools.yaml").write_text(self.tools_off + extra)

    def template(self, *sets):
        cmd = ["template", "r", str(self.chart), *KUBE, "-f", str(self.chart / "values-staging.yaml"), "--set", "modules.governance.enabled=true"]
        for s in sets:
            cmd += ["--set", s]
        return run(*cmd)

    def render(self, *sets):
        out = self.template(*sets)
        self.assertEqual(out.returncode, 0, out.stderr)
        return out.stdout

    def refused(self, *sets):
        out = self.template(*sets)
        self.assertNotEqual(out.returncode, 0, f"{sets} rendered")
        return out.stderr

    def allowlist(self, stream):
        cm = doc(stream, "ConfigMap", "control-api-service-allowlist")
        raw = re.search(r"(?m)^  allowlist.json: (.*)$", cm).group(1)
        return json.loads(json.loads(raw))

    def checksum(self, stream):
        m = re.search(r"(?m)^        checksum/service-allowlist: (\S+)$", doc(stream, "Deployment", "control-api"))
        return m.group(1) if m else None

    def server_id(self, stream):
        m = re.search(r'TOOLGW_RUN_RELAY_SERVER_ID\n\s+value: "(spiffe://[^"]+)"', doc(stream, "Deployment", "tool-gw"))
        self.assertIsNotNone(m)
        return re.match(r"spiffe://([^/]+)/ns/([^/]+)/sa/control-api$", m.group(1)).groups()

    def test_relay_off_renders_nothing(self):
        self.tools()
        out = self.render()
        for absent in ("TOOLGW_RUN_RELAY", "agent-run-relay"):
            self.assertNotIn(absent, out)
        self.assertEqual(doc(out, "ConfigMap", "control-api-service-allowlist"), "")
        self.assertNotIn("checksum/service-allowlist", out)
        self.tools("      runRelay:\n        enabled: false\n        perMinute: 30\n        timeout: 5s\n")
        out = self.render()
        self.assertNotIn("TOOLGW_RUN_RELAY", out)
        self.assertNotIn("checksum/service-allowlist", out)

    def test_relay_alone_wires_both_sides(self):
        self.tools("      runRelay:\n        enabled: true\n        perMinute: 12\n        timeout: 3s\n")
        out = self.render()
        gw = doc(out, "Deployment", "tool-gw")
        for want in ("- name: TOOLGW_RUN_RELAY\n              value: \"https://control-api:8444\"",
                     "- name: TOOLGW_RUN_RELAY_PER_MINUTE\n              value: \"12\"",
                     "- name: TOOLGW_RUN_RELAY_TIMEOUT\n              value: \"3s\"",
                     "- name: TOOLGW_SPIFFE_ENDPOINT_SOCKET", "- name: TOOLGW_VALKEY_ADDR"):
            self.assertIn(want, gw)
        td, ns = self.server_id(out)
        allow = self.allowlist(out)
        self.assertEqual(allow["groups"], {"agent-run-relay": RUNS})
        self.assertEqual(allow["callers"], {f"spiffe://{td}/ns/{ns}/sa/tool-gw": {"role": "agent-run-relay", "groups": ["agent-run-relay"]}})
        self.assertIn("CONTROL_API_SERVICE_ADDR", doc(out, "Deployment", "control-api"))
        self.assertRegex(doc(out, "NetworkPolicy", "tool-gw"), r"(?s)app: control-api\n\s+ports:\n\s+- port: 8444")
        self.assertRegex(doc(out, "NetworkPolicy", "control-api"), r"(?s)app: tool-gw\n\s+ports:\n\s+- port: 8444")

    def test_relay_with_injection_keeps_one_entry(self):
        self.tools("      injection:\n        enabled: true\n      runRelay:\n        enabled: true\n")
        out = self.render(MODEL, *GATEWAY)
        td, ns = self.server_id(out)
        allow = self.allowlist(out)
        self.assertEqual(allow["groups"], {"agent-run-relay": RUNS, "injection-classify": ["POST /v1/governance/injection/classify"]})
        self.assertEqual(allow["callers"], {f"spiffe://{td}/ns/{ns}/sa/tool-gw": {"role": "injection-classifier", "groups": ["injection-classify", "agent-run-relay"]}})
        gw = doc(out, "Deployment", "tool-gw")
        self.assertIn("- name: TOOLGW_RUN_RELAY_PER_MINUTE\n              value: \"30\"", gw)
        self.assertIn("- name: TOOLGW_RUN_RELAY_TIMEOUT\n              value: \"5s\"", gw)
        self.assertIn("- name: TOOLGW_INJECTION_MODEL", gw)

    def test_relay_fails_closed(self):
        for bad in ("        enabled: \"yes\"\n", "        enabled: true\n        perMinute: 0\n", "        enabled: true\n        perMinute: 601\n",
                    "        enabled: true\n        timeout: 11s\n", "        enabled: true\n        timeout: 500ms\n"):
            self.tools("      runRelay:\n" + bad)
            self.refused()
        # agp.identity off fails the render with the relay's own message.
        self.tools("      runRelay:\n        enabled: true\n")
        identity_off = self.identity.replace("    enabled: true", "    enabled: false", 1)
        self.assertNotEqual(identity_off, self.identity)
        (self.chart / "values-fragments/agp-identity.yaml").write_text(identity_off)
        self.assertIn("agp.tools.gateway.runRelay.enabled requires agp.identity.enabled", self.refused())

    def test_allowlist_change_rolls_control_api(self):
        self.tools("      injection:\n        enabled: true\n")
        off = self.checksum(self.render(MODEL, *GATEWAY))
        self.assertRegex(off or "", r"^[0-9a-f]{64}$")
        self.tools("      injection:\n        enabled: true\n      runRelay:\n        enabled: true\n")
        on = self.checksum(self.render(MODEL, *GATEWAY))
        self.assertRegex(on or "", r"^[0-9a-f]{64}$")
        self.assertNotEqual(off, on)
        self.tools("      runRelay:\n        enabled: true\n")
        self.assertRegex(self.checksum(self.render()) or "", r"^[0-9a-f]{64}$")
        self.tools()
        self.assertIsNone(self.checksum(self.render()))


if __name__ == "__main__":
    unittest.main()
