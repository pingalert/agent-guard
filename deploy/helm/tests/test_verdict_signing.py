""" render tests: the verdict signing key in the platform chart (control-api, tool-gw) and the
data-plane chart (tool-gw). A named Secret is mounted read-only and named by the *_KEY_FILE
variable, with the verdict public keyring Secret beside it (*_PUBLIC_KEYRING_FILE); nothing named
fails the render where the binary would refuse to boot (outside local, ci included; data-plane
tool-gw with identity on), a key without a keyring fails it too, and local renders without
either. The seed values here are render-only test values, never a key in use.

Run: python3 -m unittest discover -s deploy/helm/tests
"""
import re, shutil, subprocess, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PLATFORM = ROOT / "deploy/helm/platform"
DATAPLANE = ROOT / "deploy/helm/dataplane"
HELM = shutil.which("helm")
KUBE = ["--kube-version", "1.37.0"]
TEST_SEED = "5e" * 32  # render-only
DP_BASE = ["--set", "hybrid.tenantID=01999999-0000-7000-8000-000000000001", "--set", "hybrid.dataplaneID=dp-1",
           "--set", "mtls.localInsecureSelfSigned=true"]
DP_SPIRE = ["--set", "spire.enabled=true", "--set", "spire.serverAddress=198.51.100.7", "--set", "spire.jwtIssuer=https://oidc.example.invalid"]
REFUSAL = "verdictSigning.existingSecret (or verdictSigning.seed) is required"
RING_REFUSAL = "verdictSigning.publicKeyringSecret is required with the verdict signing key"


def assert_keyring(test, deployment, env, path, secret="verdict-public-keyring", item="keyring.json"):
    """The verdict public keyring Secret is mounted read-only beside the seed and named by env."""
    test.assertIn(f"- name: {env}\n              value: {path}/keyring.json", deployment)
    test.assertIn(f"- name: verdict-keyring\n              mountPath: {path}\n              readOnly: true", deployment)
    test.assertIn(f'- name: verdict-keyring\n          secret:\n            secretName: "{secret}"\n            items:\n'
                  f'              - key: "{item}"\n                path: keyring.json', deployment)


def run(*args):
    return subprocess.run([HELM, *args], capture_output=True, text=True)


def doc(stream, kind, name):
    """The rendered document of kind and name (text), or ""."""
    for d in re.split(r"(?m)^---[ \t]*$", stream):
        if re.search(rf"(?m)^kind: {kind}\nmetadata:\n  name: {re.escape(name)}\n", d):
            return d
    return ""


@unittest.skipUnless(HELM, "helm not on PATH: verdict signing render tests skipped")
class PlatformVerdictKey(unittest.TestCase):
    def render(self, values, *sets, chart=PLATFORM):
        cmd = ["template", "r", str(chart), *KUBE]
        if values:
            cmd += ["-f", str(chart / values)]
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

    def lint(self, values, *sets):
        cmd = ["lint", "--strict", str(PLATFORM), *KUBE, "-f", str(PLATFORM / values)]
        for s in sets:
            cmd += ["--set", s]
        out = run(*cmd)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)

    def assert_mounted(self, deployment, env, path, secret, item):
        ring_env, ring_path = env.replace("_SIGNING_KEY_FILE", "_PUBLIC_KEYRING_FILE"), path.replace("verdict-signing", "verdict-keyring")
        assert_keyring(self, deployment, ring_env, ring_path)
        self.assertIn(f"- name: {env}\n              value: {path}/seed", deployment)
        self.assertIn(f"- name: verdict-signing\n              mountPath: {path}\n              readOnly: true", deployment)
        self.assertIn(f'- name: verdict-signing\n          secret:\n            secretName: "{secret}"\n            items:\n'
                      f'              - key: "{item}"\n                path: seed', deployment)

    def test_named_secret_is_mounted(self):
        for values in ("values-ci.yaml", "values-staging.yaml", "values-prod-saas.yaml", "values-dedicated.yaml", "values-hybrid-control.yaml", "values-hybrid-dp.yaml"):
            api = doc(self.render(values), "Deployment", "control-api")
            self.assert_mounted(api, "CONTROL_API_VERDICT_SIGNING_KEY_FILE", "/etc/control-api/verdict-signing", "verdict-signing-key", "seed")
        api = doc(self.render("values-staging.yaml", "verdictSigning.existingSecret=ops-verdict", "verdictSigning.secretKey=ed25519-seed"),
                  "Deployment", "control-api")
        self.assert_mounted(api, "CONTROL_API_VERDICT_SIGNING_KEY_FILE", "/etc/control-api/verdict-signing", "ops-verdict", "ed25519-seed")
        # A key named in local is mounted too.
        api = doc(self.render("values-local.yaml", "verdictSigning.existingSecret=verdict-signing-key"), "Deployment", "control-api")
        self.assert_mounted(api, "CONTROL_API_VERDICT_SIGNING_KEY_FILE", "/etc/control-api/verdict-signing", "verdict-signing-key", "seed")

    def test_seed_renders_a_chart_managed_secret(self):
        out = self.render("values-staging.yaml", f"verdictSigning.seed={TEST_SEED}")
        secret = doc(out, "Secret", "platform-verdict-signing-key")
        self.assertIn("type: Opaque", secret)
        self.assertIn("  seed: ", secret)
        self.assert_mounted(doc(out, "Deployment", "control-api"), "CONTROL_API_VERDICT_SIGNING_KEY_FILE", "/etc/control-api/verdict-signing",
                            "platform-verdict-signing-key", "seed")
        # No seed, no chart-managed Secret: the chart never makes one up.
        self.assertEqual(doc(self.render("values-staging.yaml"), "Secret", "platform-verdict-signing-key"), "")
        self.assertEqual(doc(self.render("values-local.yaml"), "Secret", "platform-verdict-signing-key"), "")
        for bad in ("abc", TEST_SEED.upper(), TEST_SEED + "00"):
            self.refused("values-staging.yaml", f"verdictSigning.seed={bad}")

    def test_nothing_named_fails_closed_outside_local(self):
        # ci is not exempt: like every non-local topology it needs the key (the kind setups create it).
        for values in ("values-ci.yaml", "values-staging.yaml", "values-prod-saas.yaml", "values-dedicated.yaml", "values-hybrid-control.yaml", "values-hybrid-dp.yaml"):
            self.assertIn(REFUSAL, self.refused(values, "verdictSigning.existingSecret="), values)
        # Only local renders without the key (and so without the keyring).
        out = self.render("values-local.yaml")
        for absent in ("VERDICT_SIGNING_KEY_FILE", "verdict-signing", "VERDICT_PUBLIC_KEYRING_FILE", "verdict-keyring"):
            self.assertNotIn(absent, out)

    def test_keyring_is_required_with_the_key(self):
        # A key without the verdict public keyring fails the render, named or chart-managed, local too.
        for values, sets in (("values-staging.yaml", ()), ("values-ci.yaml", ()), ("values-staging.yaml", (f"verdictSigning.seed={TEST_SEED}",)),
                             ("values-local.yaml", ("verdictSigning.existingSecret=verdict-signing-key",))):
            self.assertIn(RING_REFUSAL, self.refused(values, *sets, "verdictSigning.publicKeyringSecret="), values)
        api = doc(self.render("values-staging.yaml", "verdictSigning.publicKeyringSecret=ops-ring", "verdictSigning.publicKeyringKey=ring.json"),
                  "Deployment", "control-api")
        assert_keyring(self, api, "CONTROL_API_VERDICT_PUBLIC_KEYRING_FILE", "/etc/control-api/verdict-keyring", "ops-ring", "ring.json")
        for bad in ("verdictSigning.publicKeyringSecret=Not_A_Name", "verdictSigning.publicKeyringKey=a/b"):
            self.refused("values-staging.yaml", bad)

    def test_lint_strict_with_and_without_the_value(self):
        self.lint("values-staging.yaml")
        self.lint("values-staging.yaml", "verdictSigning.existingSecret=ops-verdict")
        self.lint("values-local.yaml")
        self.lint("values-local.yaml", f"verdictSigning.seed={TEST_SEED}")

    def test_platform_tool_gw(self):
        with tempfile.TemporaryDirectory(prefix="s6-toolgw-") as tmp:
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
            sets = ("modules.governance.enabled=true",)
            gw = doc(self.render("values-staging.yaml", *sets, chart=chart), "Deployment", "tool-gw")
            self.assertTrue(gw, "no tool-gw Deployment rendered")
            self.assert_mounted(gw, "TOOLGW_VERDICT_SIGNING_KEY_FILE", "/etc/agent-guard/verdict-signing", "verdict-signing-key", "seed")
            self.assertIn(REFUSAL, self.refused("values-staging.yaml", *sets, "verdictSigning.existingSecret=", chart=chart))
            self.assertIn(RING_REFUSAL, self.refused("values-staging.yaml", *sets, "verdictSigning.publicKeyringSecret=", chart=chart))


@unittest.skipUnless(HELM, "helm not on PATH: verdict signing render tests skipped")
class DataplaneVerdictKey(unittest.TestCase):
    def render(self, *args):
        out = run("template", "dp", str(DATAPLANE), *KUBE, *DP_BASE, *args)
        self.assertEqual(out.returncode, 0, out.stderr)
        return out.stdout

    def test_named_secret_is_mounted(self):
        # Only with identity on: without it tool-gw records nothing to sign.
        self.assertNotIn("verdict-signing", doc(self.render(), "Deployment", "tool-gw"))
        for extra in (DP_SPIRE,):
            gw = doc(self.render(*extra), "Deployment", "tool-gw")
            self.assertIn("- name: TOOLGW_VERDICT_SIGNING_KEY_FILE\n              value: /etc/agent-guard/verdict-signing/seed", gw)
            self.assertIn("- name: verdict-signing\n              mountPath: /etc/agent-guard/verdict-signing\n              readOnly: true", gw)
            # the plane's own key and keyring, never the platform chart's Secrets.
            self.assertIn('secretName: "dataplane-verdict-key"', gw)
            self.assertNotIn('secretName: "verdict-signing-key"', gw)
            assert_keyring(self, gw, "TOOLGW_VERDICT_PUBLIC_KEYRING_FILE", "/etc/agent-guard/verdict-keyring", secret="dataplane-verdict-public-keyring")
            # tool-gw scopes the key by these two: it boots only with a key scoped to this tenant.
            self.assertIn("- name: TOOLGW_ENVIRONMENT\n              value: hybrid-dp", gw)
            self.assertIn('- name: HYBRID_TENANT_ID\n              value: "01999999-0000-7000-8000-000000000001"', gw)
        self.assertNotIn("verdict-keyring", doc(self.render(), "Deployment", "tool-gw"))
        out = self.render("--set", f"verdictSigning.seed={TEST_SEED}", *DP_SPIRE)
        self.assertIn("  seed: ", doc(out, "Secret", "dataplane-verdict-signing-key"))
        self.assertIn('secretName: "dataplane-verdict-signing-key"', doc(out, "Deployment", "tool-gw"))

    def test_identity_on_without_a_key_fails_closed(self):
        out = run("template", "dp", str(DATAPLANE), *KUBE, *DP_BASE, *DP_SPIRE, "--set", "verdictSigning.existingSecret=")
        self.assertNotEqual(out.returncode, 0)
        self.assertIn(REFUSAL, out.stderr)
        # A key without the keyring fails closed too.
        out = run("template", "dp", str(DATAPLANE), *KUBE, *DP_BASE, *DP_SPIRE, "--set", "verdictSigning.publicKeyringSecret=")
        self.assertNotEqual(out.returncode, 0)
        self.assertIn(RING_REFUSAL, out.stderr)
        # Identity off: tool-gw refuses every call before recording, and boots without the key.
        self.assertNotIn("VERDICT_SIGNING_KEY_FILE", self.render("--set", "verdictSigning.existingSecret="))

    def test_platform_seed_secret_is_refused(self):
        # a customer-operated plane never mounts the platform-wide verdict seed.
        for name in ("verdict-signing-key", "platform-verdict-signing-key"):
            for extra in ([], DP_SPIRE):
                out = run("template", "dp", str(DATAPLANE), *KUBE, *DP_BASE, *extra, "--set", f"verdictSigning.existingSecret={name}")
                self.assertNotEqual(out.returncode, 0, name)
                self.assertIn("names the platform chart's verdict seed Secret", out.stderr)
        gw = doc(self.render("--set", "verdictSigning.existingSecret=ops-plane-key", *DP_SPIRE), "Deployment", "tool-gw")
        self.assertIn('secretName: "ops-plane-key"', gw)

    def test_lint_strict(self):
        for extra in ([], ["--set", "verdictSigning.existingSecret="]):
            out = run("lint", "--strict", str(DATAPLANE), *KUBE, *DP_BASE, *extra)
            self.assertEqual(out.returncode, 0, out.stdout + out.stderr)


if __name__ == "__main__":
    unittest.main()
