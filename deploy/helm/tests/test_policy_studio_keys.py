""" render tests: the Policy Studio's keys in the platform chart (control-api, tool-gw,
worker-temporal) and the standalone tool-gw chart. The policy public key is mounted read-only into
control-api, every gateway and a worker that signs; the signing key only into worker-temporal; enabling the studio outside
local without the public key, or a signing key without it, fails the render. Secret names here are
render-only test values.

Run: python3 -m unittest discover -s deploy/helm/tests
"""
import shutil, subprocess, tempfile, unittest
from pathlib import Path

from test_verdict_signing import doc  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]
PLATFORM = ROOT / "deploy/helm/platform"
TOOLGW = ROOT / "deploy/helm/tool-gw"
HELM = shutil.which("helm")
KUBE = ["--kube-version", "1.37.0"]
PUBLIC = "policy-public-keys"
SIGNING = "policy-signing-key"
STUDIO = ["policyStudio.enabled=true", f"policyStudio.publicKeySecretName={PUBLIC}"]
NEEDS_PUBLIC = "policyStudio.enabled outside topology local needs policyStudio.publicKeySecretName"
WORKER = ["temporal.enabled=true", "temporal.worker.workflows={agp.identity.MakerCheckerWorkflow}", "temporal.entitledPacks={agp.identity}",
          "temporal.server.enabled=false", "temporal.external.host=temporal.example.invalid",
          "temporal.worker.image=example.org/worker-temporal@sha256:" + "b" * 64]


def run(*args):
    return subprocess.run([HELM, *args], capture_output=True, text=True)


def render(chart, values, *sets):
    cmd = ["template", "r", str(chart), *KUBE]
    if values:
        cmd += ["-f", str(chart / values)]
    for s in sets:
        cmd += ["--set", s]
    return run(*cmd)


@unittest.skipUnless(HELM, "helm not on PATH: policy studio render tests skipped")
class PlatformPolicyStudio(unittest.TestCase):
    def ok(self, values, *sets, chart=PLATFORM):
        out = render(chart, values, *sets)
        self.assertEqual(out.returncode, 0, out.stderr)
        return out.stdout

    def refused(self, values, *sets, chart=PLATFORM):
        out = render(chart, values, *sets)
        self.assertNotEqual(out.returncode, 0, f"{values} {sets} rendered")
        return out.stderr

    def test_unset_renders_no_policy_key(self):
        for values in ("values-local.yaml", "values-ci.yaml", "values-staging.yaml", "values-dedicated.yaml"):
            out = self.ok(values)
            for absent in ("POLICY_PUBLIC_KEY_FILE", "policy-public", "WORKER_POLICY_SIGNING_KEY_FILE", "worker-policy-signing"):
                self.assertNotIn(absent, out, values)

    def test_control_api_mounts_the_public_key_read_only(self):
        for values in ("values-local.yaml", "values-ci.yaml", "values-staging.yaml", "values-prod-saas.yaml", "values-dedicated.yaml"):
            api = doc(self.ok(values, *STUDIO), "Deployment", "control-api")
            self.assertIn("- name: CONTROL_API_POLICY_PUBLIC_KEY_FILE\n              value: /etc/control-api/policy-public/public-keys.pem", api, values)
            self.assertIn("- name: policy-public\n              mountPath: /etc/control-api/policy-public\n              readOnly: true", api, values)
            self.assertIn(f'- name: policy-public\n          secret:\n            secretName: "{PUBLIC}"\n            items:\n'
                          '              - key: public-keys.pem\n                path: public-keys.pem', api, values)

    def test_enabled_outside_local_without_the_public_key_fails(self):
        for values in ("values-ci.yaml", "values-staging.yaml", "values-prod-saas.yaml", "values-dedicated.yaml", "values-hybrid-control.yaml"):
            self.assertIn(NEEDS_PUBLIC, self.refused(values, "policyStudio.enabled=true"), values)
        # Local may run the studio without publishing: no key, no failure, no mount.
        self.assertNotIn("POLICY_PUBLIC_KEY_FILE", self.ok("values-local.yaml", "policyStudio.enabled=true"))

    def test_signing_key_needs_the_public_key_and_the_studio(self):
        # Outside local the enabled rule fires first (also a refusal); local reaches the signing rule.
        self.refused("values-staging.yaml", "policyStudio.enabled=true", f"policyStudio.signingKeySecretName={SIGNING}")
        self.assertIn("policyStudio.signingKeySecretName needs policyStudio.publicKeySecretName",
                      self.refused("values-local.yaml", "policyStudio.enabled=true", f"policyStudio.signingKeySecretName={SIGNING}"))
        for values in ("values-local.yaml", "values-staging.yaml"):
            self.assertIn("policyStudio.signingKeySecretName needs policyStudio.enabled",
                          self.refused(values, f"policyStudio.publicKeySecretName={PUBLIC}", f"policyStudio.signingKeySecretName={SIGNING}"), values)
        for bad in ("Not_A_Name", "a/b"):
            self.refused("values-staging.yaml", f"policyStudio.publicKeySecretName={bad}")
            self.refused("values-staging.yaml", *STUDIO, f"policyStudio.signingKeySecretName={bad}")

    def test_signing_key_is_worker_only(self):
        out = self.ok("values-staging.yaml", *STUDIO, f"policyStudio.signingKeySecretName={SIGNING}", *WORKER)
        worker = doc(out, "Deployment", "worker-temporal")
        self.assertTrue(worker, "no worker-temporal Deployment rendered")
        self.assertIn("WORKER_POLICY_SIGNING_KEY_FILE", worker)
        self.assertIn("value: /var/run/secrets/worker-policy-signing/private-key.pem", worker)
        self.assertIn(f'secretName: "{SIGNING}"', worker)
        # the worker verifies stored versions with the installation's public keys.
        self.assertIn("- name: WORKER_POLICY_PUBLIC_KEY_FILE\n              value: /etc/platform/policy-public/public-keys.pem", worker)
        self.assertIn("- name: worker-policy-public\n              mountPath: /etc/platform/policy-public\n              readOnly: true", worker)
        self.assertIn(f'- name: worker-policy-public\n          secret:\n            secretName: "{PUBLIC}"\n            items:\n'
                      '              - key: public-keys.pem\n                path: public-keys.pem', worker)
        # Without a signing key the worker gets neither key.
        plain = doc(self.ok("values-staging.yaml", *STUDIO, *WORKER), "Deployment", "worker-temporal")
        self.assertTrue(plain, "no worker-temporal Deployment rendered")
        for absent in ("WORKER_POLICY_SIGNING_KEY_FILE", "WORKER_POLICY_PUBLIC_KEY_FILE", "worker-policy-public", PUBLIC):
            self.assertNotIn(absent, plain)
        # No other workload names the signing Secret.
        for kind, name in (("Deployment", "control-api"), ("Deployment", "tool-gw")):
            self.assertNotIn(SIGNING, doc(out, kind, name), name)
        # The worker needs the maker-checker workflow it signs for.
        self.assertIn("needs the maker-checker workflow",
                      self.refused("values-staging.yaml", *STUDIO, f"policyStudio.signingKeySecretName={SIGNING}",
                                   *[w.replace("agp.identity.MakerCheckerWorkflow", "agp.hybrid.HybridRetentionWorkflow").replace("{agp.identity}", "{agp.hybrid}") for w in WORKER]))

    def test_platform_tool_gw_mounts_the_public_key(self):
        with tempfile.TemporaryDirectory(prefix="f0222-toolgw-") as tmp:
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
            base = ("modules.governance.enabled=true",)
            self.assertNotIn("POLICY_PUBLIC_KEY_FILE", doc(self.ok("values-staging.yaml", *base, chart=chart), "Deployment", "tool-gw"))
            gw = doc(self.ok("values-staging.yaml", *base, *STUDIO, chart=chart), "Deployment", "tool-gw")
            self.assertTrue(gw, "no tool-gw Deployment rendered")
            self.assertIn("- name: TOOLGW_POLICY_PUBLIC_KEY_FILE\n              value: /etc/agent-guard/policy-public/public-keys.pem", gw)
            self.assertIn("- name: policy-public\n              mountPath: /etc/agent-guard/policy-public\n              readOnly: true", gw)
            self.assertIn(f'secretName: "{PUBLIC}"', gw)
            self.assertIn(NEEDS_PUBLIC, self.refused("values-staging.yaml", *base, "policyStudio.enabled=true", chart=chart))

    def test_lint_strict(self):
        for values, sets in (("values-staging.yaml", ()), ("values-staging.yaml", tuple(STUDIO)), ("values-local.yaml", ("policyStudio.enabled=true",))):
            cmd = ["lint", "--strict", str(PLATFORM), *KUBE, "-f", str(PLATFORM / values)]
            for s in sets:
                cmd += ["--set", s]
            out = run(*cmd)
            self.assertEqual(out.returncode, 0, out.stdout + out.stderr)


@unittest.skipUnless(HELM, "helm not on PATH: policy studio render tests skipped")
class ToolGatewayChartPolicyStudio(unittest.TestCase):
    BASE = ["agp.tools.enabled=true"]

    def test_public_key_is_mounted_and_required_outside_local(self):
        plain = render(TOOLGW, None, *self.BASE)
        self.assertEqual(plain.returncode, 0, plain.stderr)
        self.assertNotIn("POLICY_PUBLIC_KEY_FILE", plain.stdout)
        out = render(TOOLGW, None, *self.BASE, *STUDIO)
        self.assertEqual(out.returncode, 0, out.stderr)
        gw = doc(out.stdout, "Deployment", "tool-gw")
        self.assertIn("- name: TOOLGW_POLICY_PUBLIC_KEY_FILE\n              value: /etc/agent-guard/policy-public/public-keys.pem", gw)
        self.assertIn("- name: policy-public\n              mountPath: /etc/agent-guard/policy-public\n              readOnly: true", gw)
        self.assertIn(f'secretName: "{PUBLIC}"', gw)
        refused = render(TOOLGW, None, *self.BASE, "policyStudio.enabled=true")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(NEEDS_PUBLIC, refused.stderr)
        local = render(TOOLGW, None, *self.BASE, "policyStudio.enabled=true", "topology=local")
        self.assertEqual(local.returncode, 0, local.stderr)
        lint = run("lint", "--strict", str(TOOLGW), *KUBE, "--set", "agp.tools.enabled=true", *[a for s in STUDIO for a in ("--set", s)])
        self.assertEqual(lint.returncode, 0, lint.stdout + lint.stderr)


if __name__ == "__main__":
    unittest.main()
