#!/usr/bin/env python3
""" render tests: the control-api SCIM environment and token Secret mount.

Off by default in every topology (no SCIM env, no scim-tokens mount). With
scim.entitlement=enabled the control-api Deployment renders exactly CONTROL_API_SCIM=enabled,
CONTROL_API_SCIM_ISSUER_NAME and CONTROL_API_SCIM_TOKENS_DIR, mounts the scim-tokens volume
read-only and builds it from the operator's token Secret (keys: token SHA-256 hex digests,
values: tenant UUIDv7). An unset Secret name fails the render; an issuer outside the grammar
fails the closed schema. The test sets only scim.* values and asserts neither the presence nor
the absence of the database or Valkey env (owns that wiring).

Run: python3 -m unittest scripts/helm/scim_mount_render_test.py -v
"""
from __future__ import annotations

import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "deploy" / "helm" / "platform"
TOPOLOGIES = ("local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap")
SCIM_ENV = ("CONTROL_API_SCIM", "CONTROL_API_SCIM_ISSUER_NAME", "CONTROL_API_SCIM_TOKENS_DIR")


def render(topology: str, *sets: str) -> subprocess.CompletedProcess:
    args = ["helm", "template", "p", str(CHART), "-f", str(CHART / f"values-{topology}.yaml")]
    for s in sets:
        args += ["--set", s]
    return subprocess.run(args, capture_output=True, text=True, check=False)


def deployment(out: str, name: str = "control-api") -> str | None:
    for chunk in out.split("\n---"):
        if "kind: Deployment" in chunk and f"\n  name: {name}\n" in chunk:
            return chunk
    return None


def env_value(doc: str, name: str) -> str | None:
    lines = doc.splitlines()
    for i, line in enumerate(lines):
        if line.strip() == f"- name: {name}":
            nxt = lines[i + 1].strip()
            if nxt.startswith("value:"):
                return nxt.split(":", 1)[1].strip().strip('"')
            return None
    return None


def block_after(doc: str, marker: str, width: int = 4) -> list[str]:
    lines = doc.splitlines()
    for i, line in enumerate(lines):
        if line.strip() == marker:
            return [l.strip() for l in lines[i:i + width]]
    return []


class SCIMMountRenderTest(unittest.TestCase):
    def test_default_off_renders_no_scim_env(self):
        for topology in TOPOLOGIES:
            with self.subTest(topology=topology):
                res = render(topology)
                self.assertEqual(res.returncode, 0, res.stderr)
                for name in SCIM_ENV:
                    self.assertNotIn(name, res.stdout)
                self.assertNotIn("scim-tokens", res.stdout)
        # Ingress alone never turns the control-api SCIM env on.
        res = render("staging", "scim.ingress.enabled=true")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertNotIn("CONTROL_API_SCIM", res.stdout)

    def test_enabled_renders_env_and_secret_mount(self):
        for topology in TOPOLOGIES:
            with self.subTest(topology=topology):
                res = render(topology, "scim.entitlement=enabled", "scim.tokenSecretName=scim-bearer-tokens")
                self.assertEqual(res.returncode, 0, res.stderr)
                deploy = deployment(res.stdout)
                if topology == "airgap":
                    # The airgap stub renders no workloads (test_helm.sh M3).
                    self.assertIsNone(deploy)
                    self.assertNotIn("CONTROL_API_SCIM", res.stdout)
                    continue
                self.assertIsNotNone(deploy)
                self.assertEqual(env_value(deploy, "CONTROL_API_SCIM"), "enabled")
                self.assertEqual(env_value(deploy, "CONTROL_API_SCIM_ISSUER_NAME"), "agent-guard")
                self.assertEqual(env_value(deploy, "CONTROL_API_SCIM_TOKENS_DIR"), "/etc/control-api/scim-tokens")
                self.assertEqual(block_after(deploy, "- name: scim-tokens", 3),
                                 ["- name: scim-tokens", "mountPath: /etc/control-api/scim-tokens", "readOnly: true"])
                volume = [b for b in deploy.split("- name: scim-tokens") if b.lstrip().startswith("secret:")]
                self.assertEqual(len(volume), 1, "exactly one scim-tokens Secret volume")
                self.assertEqual([l.strip() for l in volume[0].splitlines()[1:3]], ["secret:", 'secretName: "scim-bearer-tokens"'])
                self.assertEqual(deploy.count("scim-tokens"), 4, "mount name, mount path, volume name and Secret name only")
        res = render("staging", "scim.entitlement=enabled", "scim.issuerName=idp-1.example")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(env_value(deployment(res.stdout), "CONTROL_API_SCIM_ISSUER_NAME"), "idp-1.example")

    def test_enabled_adds_exactly_the_allowlisted_lines(self):
        """enabling SCIM changes the control-api Deployment by exactly this closed set of lines (env, mount, volume)."""
        allowed = [
            "- name: CONTROL_API_SCIM", 'value: "enabled"',
            "- name: CONTROL_API_SCIM_ISSUER_NAME", 'value: "agent-guard"',
            "- name: CONTROL_API_SCIM_TOKENS_DIR", "value: /etc/control-api/scim-tokens",
            "- name: scim-tokens", "mountPath: /etc/control-api/scim-tokens", "readOnly: true",
            "# Keys are the SHA-256 hex digests of the SCIM bearer tokens; each value is the tenant UUIDv7.",
            "- name: scim-tokens", "secret:", 'secretName: "scim-bearer-tokens"',
        ]
        for topology in TOPOLOGIES:
            if topology == "airgap":
                continue
            with self.subTest(topology=topology):
                off = render(topology, "scim.tokenSecretName=scim-bearer-tokens")
                on = render(topology, "scim.entitlement=enabled", "scim.tokenSecretName=scim-bearer-tokens")
                self.assertEqual(off.returncode, 0, off.stderr)
                self.assertEqual(on.returncode, 0, on.stderr)
                before = [l.strip() for l in deployment(off.stdout).splitlines()]
                after = [l.strip() for l in deployment(on.stdout).splitlines()]
                added = list(after)
                for line in before:
                    self.assertIn(line, added, f"{line!r} removed when SCIM is enabled")
                    added.remove(line)
                self.assertEqual(sorted(added), sorted(allowed))

    def test_token_secret_name_required(self):
        res = render("staging", "scim.entitlement=enabled", "scim.tokenSecretName=null")
        self.assertNotEqual(res.returncode, 0, "rendered without a token Secret name")
        self.assertIn("scim.tokenSecretName required", res.stderr)
        res = render("staging", "scim.tokenSecretName=null")
        self.assertEqual(res.returncode, 0, "the Secret name is required only when SCIM is enabled: " + res.stderr)

    def test_issuer_refused(self):
        for bad in ("Agent-Guard", ".ent", "agent_guard", "a" * 64):
            with self.subTest(issuer=bad):
                res = render("staging", "scim.entitlement=enabled", "scim.issuerName=" + bad)
                self.assertNotEqual(res.returncode, 0, f"issuer {bad!r} rendered")
                self.assertIn("issuerName", res.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
