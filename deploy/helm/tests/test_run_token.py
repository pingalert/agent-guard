""" render tests: the run-token key in the platform chart (templates/run-token-key.yaml). With
runToken.existingSecret control-api mounts the key and the run-token public keyring read-only and gets the
SPIRE trust domain, and the platform tool-gw mounts the keyring only (it verifies, never issues) with
TOOLGW_REQUIRE_RUN_TOKEN; unset, nothing renders in any topology. A keyring without the key, the key
without the keyring, a keyring Secret that is the key Secret, require without the key, require not a
boolean, and the key without SPIRE fail the render.

Run: python3 -m unittest discover -s deploy/helm/tests -p test_run_token.py
"""
import re, shutil, subprocess, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PLATFORM = ROOT / "deploy/helm/platform"
HELM = shutil.which("helm")
KUBE = ["--kube-version", "1.37.0"]
ON = ("modules.governance.enabled=true", "runToken.existingSecret=run-token-key", "runToken.publicKeyringSecret=run-token-public-keyring")
TOPOLOGIES = ("values-local.yaml", "values-ci.yaml", "values-staging.yaml", "values-prod-saas.yaml", "values-dedicated.yaml",
              "values-hybrid-control.yaml", "values-hybrid-dp.yaml", "values-airgap.yaml")


def run(*args):
    return subprocess.run([HELM, *args], capture_output=True, text=True)


def doc(stream, kind, name):
    """The rendered document of kind and name (text), or ""."""
    for d in re.split(r"(?m)^---[ \t]*$", stream):
        if re.search(rf"(?m)^kind: {kind}\nmetadata:\n  name: {re.escape(name)}\n", d):
            return d
    return ""


@unittest.skipUnless(HELM, "helm not on PATH: run-token render tests skipped")
class PlatformRunToken(unittest.TestCase):
    def render(self, values, *sets, chart=PLATFORM):
        cmd = ["template", "r", str(chart), *KUBE, "-f", str(chart / values)]
        for s in sets:
            cmd += ["--set", s]
        out = run(*cmd)
        self.assertEqual(out.returncode, 0, out.stderr)
        return out.stdout

    def refused(self, values, *sets, chart=PLATFORM):
        cmd = ["template", "r", str(chart), *KUBE, "-f", str(chart / values)]
        for s in sets:
            cmd += ["--set", s]
        out = run(*cmd)
        self.assertNotEqual(out.returncode, 0, f"{values} {sets} rendered")
        return out.stderr

    def test_off_renders_nothing(self):
        for values in TOPOLOGIES:
            out = self.render(values)
            for absent in ("RUN_TOKEN", "run-token"):
                self.assertNotIn(absent, out, values)

    def test_control_api_mounts_the_key_and_keyring(self):
        api = doc(self.render("values-staging.yaml", *ON), "Deployment", "control-api")
        self.assertIn("- name: CONTROL_API_RUN_TOKEN_KEY_FILE\n              value: /etc/control-api/run-token/private-key.pem", api)
        self.assertIn("- name: CONTROL_API_RUN_TOKEN_KEYRING_FILE\n              value: /etc/control-api/run-token-keyring/keyring.json", api)
        td = re.search(r'(?m)^\s+trustDomain: "([a-z0-9.-]+)"', (PLATFORM / "values-fragments/spire.yaml").read_text()).group(1)
        self.assertIn(f'- name: CONTROL_API_RUN_TOKEN_TRUST_DOMAIN\n              value: "{td}"', api)
        self.assertIn("- name: run-token\n              mountPath: /etc/control-api/run-token\n              readOnly: true", api)
        self.assertIn("- name: run-token-keyring\n              mountPath: /etc/control-api/run-token-keyring\n              readOnly: true", api)
        self.assertIn('- name: run-token\n          secret:\n            secretName: "run-token-key"\n            items:\n'
                      '              - key: "private-key.pem"\n                path: private-key.pem', api)
        self.assertIn('- name: run-token-keyring\n          secret:\n            secretName: "run-token-public-keyring"\n            items:\n'
                      '              - key: "keyring.json"\n                path: keyring.json', api)
        named = doc(self.render("values-staging.yaml", *ON, "runToken.secretKey=p256.pem", "runToken.publicKeyringKey=ring.json"),
                    "Deployment", "control-api")
        self.assertIn('- key: "p256.pem"\n                path: private-key.pem', named)
        self.assertIn('- key: "ring.json"\n                path: keyring.json', named)

    def test_refusals(self):
        for sets, message in (
            (("modules.governance.enabled=true", "runToken.existingSecret=run-token-key"), "runToken.publicKeyringSecret is required"),
            (("modules.governance.enabled=true", "runToken.publicKeyringSecret=run-token-public-keyring"), "requires runToken.existingSecret"),
            (("modules.governance.enabled=true", "runToken.require=true"), "runToken.require needs runToken.existingSecret"),
            (("runToken.existingSecret=run-token-key", "runToken.publicKeyringSecret=run-token-public-keyring"), "needs SPIRE"),
            (("modules.governance.enabled=true", "runToken.existingSecret=run-token-key", "runToken.publicKeyringSecret=run-token-key"),
             "must not be runToken.existingSecret"),
        ):
            self.assertIn(message, self.refused("values-staging.yaml", *sets), sets)
        # The schema refuses these before the template does: a string for require, a name that is not a
        # Secret's, an item name with a slash.
        for bad in ("runToken.require=yes", "runToken.existingSecret=Not_A_Name", "runToken.secretKey=a/b",
                    "runToken.publicKeyringKey=a/b"):
            self.refused("values-staging.yaml", *ON, bad)

    def test_platform_tool_gw_mounts_the_keyring_only(self):
        with tempfile.TemporaryDirectory(prefix="ar029b-toolgw-") as tmp:
            chart = Path(tmp) / "platform"
            shutil.copytree(PLATFORM, chart)
            frag = chart / "values-fragments"
            (frag / "agp-tools.yaml").write_text(
                "agp:\n  tools:\n    enabled: true\n    gateway:\n      image: \"example.org/tool-gw@sha256:" + "b" * 64 + "\"\n"
                "      replicas: 2\n      riskMapConfigMap: \"tool-gw-risk-map\"\n      hitlEnabled: false\n      ingressNamespaces: [\"agents\"]\n")
            kill = (frag / "kill.yaml").read_text()
            for old, new in (("kill:\n  enabled: false", "kill:\n  enabled: true"), ('keyId: ""', 'keyId: "kill-1"'),
                             ('publicKeySecretName: ""', 'publicKeySecretName: "kill-pub"'), ('signingKeySecretName: ""', 'signingKeySecretName: "kill-sign"')):
                self.assertIn(old, kill)
                kill = kill.replace(old, new, 1)
            (frag / "kill.yaml").write_text(kill)
            gw = doc(self.render("values-staging.yaml", "modules.governance.enabled=true", chart=chart), "Deployment", "tool-gw")
            self.assertTrue(gw, "no tool-gw Deployment rendered")
            self.assertNotIn("RUN_TOKEN", gw)
            for require in ("false", "true"):
                gw = doc(self.render("values-staging.yaml", *ON, f"runToken.require={require}", chart=chart), "Deployment", "tool-gw")
                self.assertIn("- name: TOOLGW_RUN_TOKEN_KEYRING_FILE\n              value: /etc/agent-guard/run-token-keyring/keyring.json", gw)
                self.assertIn(f'- name: TOOLGW_REQUIRE_RUN_TOKEN\n              value: "{require}"', gw)
                self.assertIn("- name: run-token-keyring\n              mountPath: /etc/agent-guard/run-token-keyring\n              readOnly: true", gw)
                self.assertIn('- name: run-token-keyring\n          secret:\n            secretName: "run-token-public-keyring"', gw)
                # The gateway never holds the signing key.
                self.assertNotIn('"run-token-key"', gw)
                self.assertNotIn("RUN_TOKEN_KEY_FILE", gw)

    def test_lint_strict(self):
        for sets in ((), ON, (*ON, "runToken.require=true")):
            cmd = ["lint", "--strict", str(PLATFORM), *KUBE, "-f", str(PLATFORM / "values-staging.yaml")]
            for s in sets:
                cmd += ["--set", s]
            out = run(*cmd)
            self.assertEqual(out.returncode, 0, out.stdout + out.stderr)


if __name__ == "__main__":
    unittest.main()
