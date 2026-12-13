"""S3 model path render tests: the platform chart wires tool-gw's injection classifier to
the control API's classify route. Off (the default) nothing of it renders; on (the agp-tools fragment's
gateway.injection.enabled) the render needs controlApi.injectionModel and a composed model gateway, and
adds the TOOLGW_INJECTION_* variables, the control API's CONTROL_API_INJECTION_MODEL, the allowlist group
injection-classify with tool-gw's SPIFFE ID as role injection-classifier, and the network rules both ways.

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


def run(*args):
    return subprocess.run([HELM, *args], capture_output=True, text=True)


def doc(stream, kind, name):
    for d in re.split(r"(?m)^---[ \t]*$", stream):
        if re.search(rf"(?m)^kind: {kind}\nmetadata:\n  name: {re.escape(name)}\n", d):
            return d
    return ""


@unittest.skipUnless(HELM, "helm not on PATH: injection model render tests skipped")
class InjectionModelPath(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="s3-model-")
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

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def tools(self, injection=""):
        (self.chart / "values-fragments/agp-tools.yaml").write_text(self.tools_off + injection)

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

    def test_off_renders_nothing(self):
        self.tools()
        out = self.render()
        for absent in ("TOOLGW_INJECTION", "CONTROL_API_INJECTION_MODEL", "injection-classif"):
            self.assertNotIn(absent, out)
        # no caller, no allowlist.
        self.assertEqual(doc(out, "ConfigMap", "control-api-service-allowlist"), "")
        # The model alone (no tool-gw switch): the control API serves the route, nobody is allowed to call it.
        out = self.render(MODEL, *GATEWAY)
        self.assertIn("CONTROL_API_INJECTION_MODEL", doc(out, "Deployment", "control-api"))
        self.assertNotIn("TOOLGW_INJECTION", out)
        self.assertEqual(doc(out, "ConfigMap", "control-api-service-allowlist"), "")

    def test_on_wires_both_sides(self):
        self.tools("      injection:\n        enabled: true\n        classifyTimeout: 7s\n")
        out = self.render(MODEL, *GATEWAY)
        gw = doc(out, "Deployment", "tool-gw")
        for want in ("- name: TOOLGW_INJECTION_MODEL\n              value: \"https://control-api:8444\"",
                     "- name: TOOLGW_INJECTION_CREDENTIAL\n              value: spiffe",
                     "- name: TOOLGW_INJECTION_CLASSIFY_TIMEOUT\n              value: \"7s\"",
                     "- name: TOOLGW_SPIFFE_ENDPOINT_SOCKET"):
            self.assertIn(want, gw)
        m = re.search(r'TOOLGW_INJECTION_SERVER_ID\n\s+value: "(spiffe://[^"]+)"', gw)
        self.assertIsNotNone(m)
        api = doc(out, "Deployment", "control-api")
        self.assertIn("- name: CONTROL_API_INJECTION_MODEL\n              value: \"demo-chat\"", api)
        allow = self.allowlist(out)
        td, ns = re.match(r"spiffe://([^/]+)/ns/([^/]+)/sa/control-api$", m.group(1)).groups()
        self.assertEqual(allow["groups"]["injection-classify"], ["POST /v1/governance/injection/classify"])
        self.assertEqual(allow["callers"][f"spiffe://{td}/ns/{ns}/sa/tool-gw"], {"role": "injection-classifier", "groups": ["injection-classify"]})
        self.assertEqual(sorted(allow["groups"]), ["injection-classify"])
        # Both directions of the network rule.
        self.assertRegex(doc(out, "NetworkPolicy", "tool-gw"), r"(?s)app: control-api\n\s+ports:\n\s+- port: 8444")
        self.assertRegex(doc(out, "NetworkPolicy", "control-api"), r"(?s)app: tool-gw\n\s+ports:\n\s+- port: 8444")
        # The default timeout.
        self.tools("      injection:\n        enabled: true\n")
        self.assertIn("TOOLGW_INJECTION_CLASSIFY_TIMEOUT\n              value: \"10s\"", doc(self.render(MODEL, *GATEWAY), "Deployment", "tool-gw"))

    def test_a_model_the_gateway_does_not_serve_is_refused(self):
        # The control API refuses to start on it, so the render does (gateway file models, or mock-echo with the mock).
        self.tools()
        err = self.refused("controlApi.injectionModel=classifier-small", *GATEWAY)
        self.assertIn("is not served by the model gateway", err)
        self.assertIn("demo-chat", err)
        # mock-echo is only served with the mock, which the chart refuses outside topology local.
        self.assertIn("is not served", self.refused("controlApi.injectionModel=mock-echo", *GATEWAY))

    def test_on_fails_closed(self):
        self.tools("      injection:\n        enabled: true\n")
        self.assertIn("requires controlApi.injectionModel", self.refused(*GATEWAY))
        self.assertIn("controlApi.injectionModel needs the model gateway", self.refused(MODEL))
        self.tools("      injection:\n        enabled: true\n        classifyTimeout: 45s\n")
        self.refused(MODEL, *GATEWAY)
        self.tools("      injection:\n        enabled: \"yes\"\n")
        self.refused(MODEL, *GATEWAY)

    def test_fail_mode(self):
        # TOOLGW_GUARDRAIL_FAIL_MODE renders only with the classifier, closed unless set to open.
        self.tools("      injection:\n        enabled: true\n")
        self.assertIn("- name: TOOLGW_GUARDRAIL_FAIL_MODE\n              value: \"closed\"", doc(self.render(MODEL, *GATEWAY), "Deployment", "tool-gw"))
        self.tools("      injection:\n        enabled: true\n        failMode: open\n")
        self.assertIn("- name: TOOLGW_GUARDRAIL_FAIL_MODE\n              value: \"open\"", doc(self.render(MODEL, *GATEWAY), "Deployment", "tool-gw"))
        self.tools("      injection:\n        enabled: false\n        failMode: open\n")
        self.assertNotIn("TOOLGW_GUARDRAIL", self.render(MODEL, *GATEWAY))
        for bad in ("Open", "off", "true"):
            self.tools(f"      injection:\n        enabled: true\n        failMode: {bad}\n")
            self.assertIn("agp.tools.gateway.injection.failMode must be closed or open", self.refused(MODEL, *GATEWAY))

    def test_lint_strict(self):
        self.tools("      injection:\n        enabled: true\n")
        cmd = ["lint", "--strict", str(self.chart), *KUBE, "-f", str(self.chart / "values-staging.yaml"), "--set", "modules.governance.enabled=true",
               *[a for s in (MODEL, *GATEWAY) for a in ("--set", s)]]
        out = run(*cmd)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)


if __name__ == "__main__":
    unittest.main()
